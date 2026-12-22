package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ui.html is stored gzipped (1.4: about 108 KB smaller); TestUIGzipUpToDate checks that
// ui.html.gz matches ui.html, and IPSCANNER_GEN=1 go test -run TestGenerateAssets rewrites it.
//
//go:embed ui.html.gz
var uiGz []byte

var (
	uiOnce sync.Once
	uiHead []byte // the page up to "</head>"
	uiTail []byte // "</head>" and the rest
)

func uiPage() ([]byte, []byte) {
	uiOnce.Do(func() {
		zr, err := gzip.NewReader(bytes.NewReader(uiGz))
		if err != nil {
			uiHead = []byte("IP Scanner: the page could not be unpacked.")
			return
		}
		b, _ := io.ReadAll(zr)
		i := bytes.Index(b, []byte("</head>"))
		if i < 0 {
			i = 0
		}
		uiHead, uiTail = b[:i], b[i:]
	})
	return uiHead, uiTail
}

// App ties the scanner, settings and window together.
type App struct {
	token     string
	hostPort  string // "127.0.0.1:port", the only Host header accepted
	dataDir   string
	nextToExe bool
	scanner   *Scanner

	mu        sync.Mutex
	netBanner *NetBanner // a new network was seen (see netprofile.go)
	// One store set per profile folder; switches, profile-list saves and settings
	// read-modify-saves are serialised; profGen changes with every switch.
	storeReg   storeRegistry
	switchMu   sync.Mutex
	profMu     sync.Mutex
	settingsMu sync.Mutex
	profGen    int
	netSeen    map[string]bool // gateway MACs already handled this session
	// the folder is in use on another PC (read-only), and whether the user answered.
	lockOther    *FolderLock
	lockAnswered bool
	lockGone     bool // read-only and the other copy's lock has gone: restart to save again (RV-ro)
	settings     Settings
	adapters     []Adapter
	adapterSeq   int // changes with adapters
	publicIP     string
	publicEr     string
	publicNet    string // the networks the public IP was asked on ("" = never asked)
	igd          *IGDResult
	igdBusy      bool

	beat func(kind, page string, hidden bool) // heartbeat / bye from a page
	bg   sync.WaitGroup                       // background work started by requests (tests wait for it)

	// 1.1
	watcher    *Watcher
	openWindow func(selectIP string) // set by main: focus or open the window
	exit       func()
	selectSeq  int
	selectIP   string
	shareCache map[string][]Share // last listed shares per IP (Open is checked against it)

	// 1.2
	rootDir   string        // folder of IPScanner-profiles.json ("" in tests without profiles)
	profiles  *ProfilesFile // profile list and app-wide settings
	evlog     *EventLog
	announced map[string]bool
	monitor   *Monitor
	jobs      *jobManager

	// 1.3
	lastReport  *NetReport // last finished network check
	checkJob    *Job       // the network check running or last run
	sessionFile string     // IPScanner-session.txt (removed on exit)

	// 1.4
	ready       chan struct{} // closed when profiles, settings and the last results are loaded
	wifiKnown   atomic.Int32  // 0 unknown, 1 no Wi-Fi, 2 Wi-Fi present
	pc          *pcSampler    // This PC graphs (Health tab)
	usage       *selfUsage    // IP Scanner's own CPU over the last minute
	iperfServer *iperfServer  // iPerf3 server mode (nil until first used)
}

// currentAdapters: this PC's connected adapters; refresh asks Windows again. adapterSeq tells
// the page that the list changed (another network, a VPN, a cable), so it reads it again.
func (a *App) currentAdapters(refresh bool) []Adapter {
	a.mu.Lock()
	defer a.mu.Unlock()
	if refresh || a.adapters == nil {
		a.mu.Unlock() // not while Windows answers: every request needs this lock
		ads := adaptersFn()
		a.mu.Lock()
		if !slices.Equal(ads, a.adapters) {
			a.adapterSeq++
		}
		a.adapters = ads
	}
	return append([]Adapter(nil), a.adapters...)
}

func (a *App) env(ids []string, timeoutMs int) scanEnv {
	all := a.currentAdapters(false)
	sel := selectAdapters(all, ids)
	if timeoutMs <= 0 {
		timeoutMs = 400
	}
	return scanEnv{adapters: sel, all: all, timeout: time.Duration(timeoutMs) * time.Millisecond}
}

// checkToken: every API request must carry the per-launch token and come to 127.0.0.1:port
// (a Host check stops DNS-rebinding pages from reaching the API).
func (a *App) checkToken(r *http.Request, allowQuery bool) bool {
	if a.hostPort != "" && r.Host != a.hostPort {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != "http://"+a.hostPort {
		return false
	}
	t := r.Header.Get("X-Token")
	if t == "" && allowQuery {
		t = r.URL.Query().Get("t")
	}
	return t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(a.token)) == 1
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10))
	return dec.Decode(v)
}

func (a *App) handler() http.Handler {
	mux := http.NewServeMux()
	h := a.handlerMux(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.ready != nil { // 1.4: the server listens before the data is loaded; requests wait for it
			select {
			case <-a.ready:
			case <-r.Context().Done():
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func (a *App) handlerMux(mux *http.ServeMux) http.Handler {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		if !a.checkToken(r, true) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		// 1.4: the first info and device list come inline, so the window paints the last
		// results at once. json.Marshal escapes <, > and &, so the data cannot end the tag.
		boot, _ := json.Marshal(map[string]any{"info": a.infoData(false), "state": a.stateData(-1)})
		head, tail := uiPage()
		_, _ = w.Write(head)
		_, _ = w.Write([]byte(`<script id="boot" type="application/json">`))
		_, _ = w.Write(boot)
		_, _ = w.Write([]byte(`</script>`))
		_, _ = w.Write(tail)
	})
	api := func(path, method string, fn func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !a.checkToken(r, path == "/api/bye") {
				fail(w, http.StatusForbidden, "Forbidden")
				return
			}
			if !strings.Contains("|"+method+"|", "|"+r.Method+"|") {
				fail(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			fn(w, r)
		})
	}
	a.register12(api)
	a.registerNetCheck(api)
	a.registerWindowData(api)
	a.registerPC(api)
	a.registerAbout(api)
	a.registerIperf(api)
	api("/api/monitor", "POST", a.apiMonitor)
	api("/api/info", "GET", a.apiInfo)
	api("/api/state", "GET", a.apiState)
	api("/api/netbanner", "POST", a.apiNetBanner)
	api("/api/lock", "POST", a.apiLock)
	api("/api/scan", "POST", a.apiScan)
	api("/api/stop", "POST", func(w http.ResponseWriter, r *http.Request) {
		a.sc().Stop()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api("/api/rescan", "POST", a.apiRescan)
	api("/api/action", "POST", a.apiAction)
	api("/api/known/markall", "POST", func(w http.ResponseWriter, r *http.Request) {
		if err := a.sc().MarkAllKnown(); err != nil {
			fail(w, 500, "Could not save the known-devices list: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api("/api/igd", "GET|POST", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			a.apiIGDRefresh(w, r)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"igd": a.igd, "busy": a.igdBusy})
	})
	api("/api/settings", "POST", a.apiSettings)
	api("/api/device/meta", "POST", a.apiMeta)
	api("/api/wake", "POST", a.apiWake)
	api("/api/shares", "GET", a.apiShares)
	api("/api/openshare", "POST", a.apiOpenShare)
	api("/api/ping", "GET", a.apiPing)
	api("/api/export/csv", "POST", a.apiExportCSV)
	api("/api/clientlog", "POST", a.apiClientLog)
	api("/api/history", "GET", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"scans": listHistory(a.dir())})
	})
	api("/api/history/compare", "POST", a.apiCompare)
	api("/api/heartbeat", "POST", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Page   string `json:"page"`
			Hidden bool   `json:"hidden"`
		}
		_ = readJSON(r, &req) // an empty body (older page) counts as one unnamed page
		if len(req.Page) > 64 {
			req.Page = req.Page[:64]
		}
		if a.beat != nil {
			a.beat("beat", req.Page, req.Hidden)
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api("/api/bye", "POST", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("p")
		if len(page) > 64 {
			page = page[:64]
		}
		if a.beat != nil {
			a.beat("bye", page, false)
		}
		w.WriteHeader(204)
	})
	return mux
}

func (a *App) apiInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.infoData(r.URL.Query().Get("refresh") == "1"))
}

// wifiAvailable: known after the start-up prefetch; asked directly before that.
func (a *App) wifiAvailable() bool {
	if v := a.wifiKnown.Load(); v != 0 {
		return v == 2
	}
	ok := wifiAvailableFn()
	a.setWifiKnown(ok)
	return ok
}

func (a *App) setWifiKnown(ok bool) {
	if ok {
		a.wifiKnown.Store(2)
	} else {
		a.wifiKnown.Store(1)
	}
}

func (a *App) infoData(refresh bool) map[string]any {
	ads := a.currentAdapters(refresh)
	a.mu.Lock()
	s := a.settings
	pub, pubErr := a.publicIP, a.publicEr
	var profs []Profile
	active := ""
	if a.profiles != nil {
		profs = append(profs, a.profiles.Profiles...)
		active = a.profiles.Active
	}
	a.mu.Unlock()
	wifi := a.wifiAvailable()
	// The saved range no longer fits the network the PC is on: offer the adapters' own.
	rangeNote := ""
	if r, changed := effectiveRange(s.Range, selectAdapters(ads, s.Adapters)); changed {
		s.Range = r
		rangeNote = "Network changed: range updated to " + r
	}
	a.mu.Lock()
	var lock *FolderLock
	if a.lockOther != nil {
		l := *a.lockOther
		lock = &l
	}
	lockAsk := a.lockOther != nil && !a.lockAnswered
	a.mu.Unlock()
	out := map[string]any{
		"readOnly":      readOnlyMode.Load(),
		"storageErrors": unreadableFiles(),
		"lockAsk":       lockAsk,
		"syncFolder":    syncServiceOf(a.topDir()),
		"rangeNote":     rangeNote,
		"profiles":      profs,
		"profile":       active,
		"wifi":          wifi,
		"version":       appVersion,
		"adapters":      ads,
		"settings":      s,
		"presets":       presets,
		"commonN":       len(commonPorts),
		"typeLabels":    typeLabels,
		"dataDir":       a.dir(),
		"topDir":        a.topDir(),
		"nextToExe":     a.nextToExe,
		"publicIP":      pub,
		"publicErr":     pubErr,
		"maxHosts":      maxHosts,
	}
	if lock != nil {
		out["lockOther"] = lock
	}
	return out
}

func (a *App) apiState(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("rev"), 10, 64)
	writeJSON(w, 200, a.stateData(since))
}

func (a *App) stateData(since int64) map[string]any {
	st, rev, hosts := a.sc().snapshot(since)
	a.mu.Lock()
	pub, pubErr := a.publicIP, a.publicEr
	igdN, igdFound, igdRouter := -1, false, ""
	if a.igd != nil {
		igdN, igdFound, igdRouter = len(a.igd.Mappings), a.igd.Found, a.igd.Router
	}
	igdBusy := a.igdBusy
	selSeq, selIP := a.selectSeq, a.selectIP
	var banner *NetBanner
	if a.netBanner != nil {
		b := *a.netBanner
		banner = &b
	}
	prof := ""
	if a.profiles != nil {
		prof = a.profiles.Active
	}
	lockGone, adSeq := a.lockGone, a.adapterSeq
	var lo *FolderLock
	if a.lockOther != nil {
		l := *a.lockOther
		lo = &l
	}
	a.mu.Unlock()
	watching, paused := false, false
	if a.watcher != nil {
		a.watcher.mu.Lock()
		watching, paused = a.watcher.on, a.watcher.paused
		a.watcher.mu.Unlock()
	}
	out := map[string]any{"status": st, "rev": rev, "publicIP": pub, "publicErr": pubErr,
		"igdCount": igdN, "igdFound": igdFound, "igdBusy": igdBusy, "igdRouter": igdRouter,
		"selectSeq": selSeq, "selectIP": selIP, "watching": watching, "watchPaused": paused,
		"profile": prof, "readOnly": readOnlyMode.Load(), "lockGone": lockGone,
		"adapterSeq": adSeq, "storageErrors": unreadableFiles()}
	if lo != nil {
		out["lockOther"] = lo
	}
	if banner != nil {
		out["netBanner"] = banner // omitted when there is none (no nulls for the page)
	}
	if hosts != nil {
		out["hosts"] = hosts
	}
	return out
}

func (a *App) apiScan(w http.ResponseWriter, r *http.Request) {
	var req ScanRequest
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	// A range that cannot be scanned is not saved either: background scans use the saved one and
	// would stop finding anything without a word.
	if _, err := parseRange(req.Range); err != nil {
		fail(w, 400, err.Error())
		return
	}
	// Which network is this? A known router of another profile switches to it, an unknown
	// router (when this profile knows its own) makes a new profile, before anything is scanned
	// into the wrong one.
	a.currentAdapters(true) // the network may have changed since the last look
	a.mu.Lock()
	gen := a.profGen
	a.mu.Unlock()
	a.onGateway(a.currentGatewayMAC())
	a.settingsMu.Lock()
	a.mu.Lock()
	if a.profGen != gen {
		// Switched to the profile of this network: the page's range and adapters belong to the
		// other profile. Do not save or scan them; the page reloads (RV14).
		a.mu.Unlock()
		a.settingsMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "profile changed", "profileChanged": true})
		return
	}
	s := a.settings
	s.Adapters, s.Range, s.Preset, s.Custom, s.ScanPorts = req.Adapters, req.Range, req.Preset, req.Custom, req.ScanPorts
	if req.TimeoutMs > 0 {
		s.TimeoutMs = req.TimeoutMs
	}
	s.clamp()
	a.settings = s
	dir := a.dataDir
	a.mu.Unlock()
	_ = saveSettings(dir, s)
	a.settingsMu.Unlock()
	req.TimeoutMs = s.TimeoutMs
	if err := a.sc().StartRange(req, a.env(req.Adapters, s.TimeoutMs)); err != nil {
		fail(w, 400, err.Error())
		return
	}
	// After a scan the router's port mappings are checked again (LAN only, read only).
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		a.sc().Wait()
		a.refreshIGD()
	}()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) apiRescan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP   string `json:"ip"`
		Mode string `json:"mode"` // same | ports | all
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if a.sc().host(req.IP) == nil {
		fail(w, 400, "That device is not in the results")
		return
	}
	a.mu.Lock()
	s := a.settings
	a.mu.Unlock()
	var ports []int
	var err error
	switch req.Mode {
	case "all":
		ports, _ = portsFor("all", "")
	case "ports":
		ports, err = portsFor(s.Preset, s.Custom)
	case "same", "":
		if s.ScanPorts {
			ports, err = portsFor(s.Preset, s.Custom)
		}
	default:
		fail(w, 400, "unknown mode")
		return
	}
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := a.sc().StartHost(req.IP, ports, a.env(s.Adapters, s.TimeoutMs)); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// actionResult tells the page what happened; Copy is text the page puts on the clipboard.
type actionResult struct {
	OK     bool   `json:"ok"`
	Kind   string `json:"kind"`
	Opened string `json:"opened,omitempty"`
	Copy   string `json:"copy,omitempty"`
}

// planAction checks that ip is in the results and port is open there, and works out what to do.
// Nothing from the request is passed on except the validated address and port number.
func planAction(h *Host, ipText string, port int, proto string) (actionResult, error) {
	ip, err := netip.ParseAddr(ipText)
	if err != nil || (!ip.Is4() && !ip.Is6()) {
		return actionResult{}, errors.New("not an IP address")
	}
	if h == nil || h.IP != ip.String() {
		return actionResult{}, errors.New("That device is not in the results")
	}
	if port < 1 || port > 65535 {
		return actionResult{}, errors.New("bad port")
	}
	if proto != "" && proto != "udp" {
		return actionResult{}, errors.New("bad protocol")
	}
	p := h.hasOpenProto(port, proto)
	if p == nil {
		return actionResult{}, errors.New("That port is not open on this device")
	}
	ips := ip.String()
	hp := net.JoinHostPort(ips, strconv.Itoa(port))
	host := ips
	if ip.Is6() {
		host = "[" + ips + "]"
	}
	sv := serviceFor(port)
	res := actionResult{OK: true, Kind: p.Action}
	if proto == "udp" {
		res.Kind = actCopy
		res.Copy = hp + "/udp"
		return res, nil
	}
	if ip.Zone() != "" && (p.Action == actOpenHTTP || p.Action == actOpenHTTPS) {
		// Browsers cannot open link-local IPv6 addresses with a zone; offer the address instead.
		res.Kind = actCopy
		res.Copy = hp
		return res, nil
	}
	switch p.Action {
	case actOpenHTTP:
		res.Opened = "http://" + hp + sv.Path
		if port == 80 {
			res.Opened = "http://" + host + "/"
		}
	case actOpenHTTPS:
		res.Opened = "https://" + hp + "/"
		if port == 443 {
			res.Opened = "https://" + host + "/"
		}
	case actBrowseSMB:
		res.Opened = `\\` + uncHost(ips)
	case actRDP:
		res.Opened = hp
		if port == 3389 {
			res.Opened = host
		}
	case actCopySSH:
		res.Copy = "ssh " + ips
		if port != 22 {
			res.Copy = "ssh -p " + strconv.Itoa(port) + " " + ips
		}
	default:
		res.Kind = actCopy
		res.Copy = hp
	}
	return res, nil
}

func (a *App) apiAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP    string `json:"ip"`
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	res, err := planAction(a.sc().host(req.IP), req.IP, req.Port, req.Proto)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	switch res.Kind {
	case actOpenHTTP, actOpenHTTPS, actBrowseSMB:
		err = shellOpenFn(res.Opened)
	case actRDP:
		err = rdpFn(res.Opened)
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (a *App) apiSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TimeoutMs    *int    `json:"timeoutMs"`
		PublicIP     *bool   `json:"publicIP"`
		ScanPorts    *bool   `json:"scanPorts"`
		Watch        *bool   `json:"watch"`
		WatchMinutes *int    `json:"watchMinutes"`
		ShowOffline  *bool   `json:"showOffline"`
		Monitor      *bool   `json:"monitorInternet"`
		View         *string `json:"view"`
		CacheHours   *int    `json:"cacheHours"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	// The whole read-modify-save under one lock, with the folder taken with the settings (RV3).
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	dir := a.dir()
	a.mu.Lock()
	s := a.settings
	turnedOn := false
	if req.TimeoutMs != nil {
		s.TimeoutMs = *req.TimeoutMs
	}
	if req.PublicIP != nil {
		turnedOn = *req.PublicIP && !s.PublicIP
		s.PublicIP = *req.PublicIP
		if !s.PublicIP {
			a.publicIP, a.publicEr = "", ""
		}
	}
	if req.ScanPorts != nil {
		s.ScanPorts = *req.ScanPorts
	}
	if req.Watch != nil {
		s.Watch = *req.Watch
	}
	if req.WatchMinutes != nil {
		s.WatchMinutes = *req.WatchMinutes
	}
	if req.ShowOffline != nil {
		s.ShowOffline = *req.ShowOffline
	}
	if req.Monitor != nil {
		s.MonitorInternet = *req.Monitor
	}
	if req.View != nil && (*req.View == "list" || *req.View == "groups") {
		s.View = *req.View
	}
	if req.CacheHours != nil {
		s.CacheHours = *req.CacheHours
	}
	s.clamp()
	a.mu.Unlock()
	if a.watcher != nil && (req.Watch != nil || req.WatchMinutes != nil) {
		if err := a.watcher.apply(s); err != nil {
			s.Watch = false
			a.mu.Lock()
			a.settings = s
			a.mu.Unlock()
			_ = saveSettings(dir, s)
			fail(w, 400, "Watching in the tray is not available: "+err.Error())
			return
		}
	}
	a.mu.Lock()
	a.settings = s
	a.mu.Unlock()
	if sc := a.sc(); sc != nil {
		sc.mu.Lock()
		sc.cacheMaxAge = time.Duration(s.CacheHours) * time.Hour
		sc.mu.Unlock()
	}
	if turnedOn {
		a.bg.Add(1)
		go func() { defer a.bg.Done(); a.refreshPublicIP() }()
	}
	if err := saveSettings(dir, s); err != nil && writesAllowed() {
		fail(w, 500, "Could not save settings: "+err.Error())
		return
	}
	a.storeGlobal(s) // read-only: for this session only
	writeJSON(w, 200, map[string]any{"ok": true, "settings": s})
}

// internetNet names the networks that lead to the internet: another router, cable or VPN
// usually means another public IP.
func internetNet(ads []Adapter) string {
	var s []string
	for _, ad := range ads {
		if ad.Gateway != "" {
			s = append(s, ad.ID+" "+ad.Prefix+" "+ad.Gateway)
		}
	}
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, "\n")
}

// publicIPAfterNetworkChange: the shown address belongs to the network it was asked on. On
// another one it is asked again (if the setting is on); without a network it is taken away.
func (a *App) publicIPAfterNetworkChange() {
	a.mu.Lock()
	now := internetNet(a.adapters)
	changed := a.publicNet != "" && a.publicNet != now && a.settings.PublicIP
	if changed {
		a.publicIP, a.publicEr = "", ""
		if now == "none" {
			a.publicEr = "unavailable"
		}
		a.publicNet = now
	}
	a.mu.Unlock()
	if changed && now != "none" {
		a.bg.Add(1)
		go func() { defer a.bg.Done(); a.refreshPublicIP() }()
	}
}

func (a *App) refreshPublicIP() {
	a.mu.Lock()
	on, net := a.settings.PublicIP, internetNet(a.adapters)
	if on {
		a.publicNet = net
	}
	a.mu.Unlock()
	if !on {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ip, err := fetchPublicIPFn(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.settings.PublicIP || a.publicNet != net {
		return // turned off, or this is the late answer of the network the PC has left
	}
	a.publicIP = ip
	a.publicEr = ""
	if err != nil {
		a.publicEr = "unavailable"
	}
}

var checkIGDFn = checkIGD

func (a *App) refreshIGD() *IGDResult {
	a.mu.Lock()
	if a.igdBusy {
		a.mu.Unlock()
		return nil
	}
	a.igdBusy = true
	ids, gen := a.settings.Adapters, a.profGen
	a.mu.Unlock()
	env := a.env(ids, 400)
	gws := map[string]bool{}
	for _, ad := range env.adapters {
		if ad.Gateway != "" {
			gws[ad.Gateway] = true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	res := checkIGDFn(ctx, env.locals(), gws)
	cancel()
	if res.Mappings == nil {
		res.Mappings = []PortMapping{} // the page iterates it
	}
	a.mu.Lock()
	if a.profGen == gen { // else it is the router of the network the PC was on before
		a.igd = &res
	}
	a.igdBusy = false
	a.mu.Unlock()
	return &res
}

func (a *App) apiIGDRefresh(w http.ResponseWriter, r *http.Request) {
	res := a.refreshIGD()
	if res == nil {
		fail(w, 409, "Already checking the router")
		return
	}
	writeJSON(w, 200, map[string]any{"igd": res})
}

// ---- 1.1 endpoints ----

func (a *App) apiMeta(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP    string `json:"ip"`
		Name  string `json:"name"`
		Notes string `json:"notes"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if err := a.sc().SetMeta(req.IP, req.Name, req.Notes); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiWake sends a Wake-on-LAN packet to a device in the results that has a MAC.
func (a *App) apiWake(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	h := a.sc().host(req.IP)
	if h == nil {
		fail(w, 400, "That device is not in the results")
		return
	}
	if h.MAC == "" {
		fail(w, 400, "No MAC address known for this device")
		return
	}
	var local, bcast netip.Addr
	all := a.currentAdapters(false)
	if ip, err := netip.ParseAddr(h.IP); err == nil && ip.Is4() {
		if ad := adapterFor(all, ip); ad != nil {
			local, bcast = ad.addr(), subnetBroadcast(ad.prefix())
		}
	}
	if !local.IsValid() {
		for _, ad := range all {
			if ad.ID == h.Network {
				local, bcast = ad.addr(), subnetBroadcast(ad.prefix())
			}
		}
	}
	sent, err := sendWakeFn(h.MAC, local, bcast)
	if err != nil {
		fail(w, 500, "Could not send the wake packet: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sentTo": sent})
}

// apiShares lists the shared folders of a device with SMB open.
func (a *App) apiShares(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	h := a.sc().host(ip)
	if h == nil {
		fail(w, 400, "That device is not in the results")
		return
	}
	if h.hasOpen(445) == nil && h.hasOpen(139) == nil {
		fail(w, 400, "Shared folders (port 445) are not open on this device")
		return
	}
	type result struct {
		shares []Share
		err    error
	}
	ch := make(chan result, 1)
	go func() { s, err := sharesFn(h.IP); ch <- result{s, err} }()
	var res result
	select {
	case res = <-ch:
	case <-time.After(20 * time.Second):
		res.err = errors.New("the device did not answer in time")
	case <-r.Context().Done():
		return
	}
	if res.err != nil {
		a.mu.Lock()
		delete(a.shareCache, h.IP)
		a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"shares": []Share{}, "denied": errors.Is(res.err, errAccessDenied), "error": res.err.Error(),
			"unc": `\\` + uncHost(h.IP)})
		return
	}
	a.mu.Lock()
	if a.shareCache == nil {
		a.shareCache = map[string][]Share{}
	}
	a.shareCache[h.IP] = res.shares
	a.mu.Unlock()
	if res.shares == nil {
		res.shares = []Share{}
	}
	writeJSON(w, 200, map[string]any{"shares": res.shares, "unc": `\\` + uncHost(h.IP)})
}

// apiOpenShare opens \\ip\share in Explorer, only for a share that was just listed.
func (a *App) apiOpenShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP    string `json:"ip"`
		Share string `json:"share"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	target, err := a.planOpenShare(req.IP, req.Share)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := shellOpenFn(target); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "opened": target})
}

func (a *App) planOpenShare(ip, share string) (string, error) {
	h := a.sc().host(ip)
	if h == nil {
		return "", errors.New("That device is not in the results")
	}
	if !validShareName(share) {
		return "", errors.New("bad share name")
	}
	a.mu.Lock()
	list := a.shareCache[h.IP]
	a.mu.Unlock()
	for _, sh := range list {
		if sh.Name == share {
			return `\\` + uncHost(h.IP) + `\` + sh.Name, nil
		}
	}
	return "", errors.New("That share is not in the list for this device")
}

// apiPing sends one ping for the live ping graph (the page calls it once a second).
func (a *App) apiPing(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("ip")
	target := ""
	if h := a.sc().host(q); h != nil {
		target = h.IP
	} else if a.gatewaySet()[q] || contains(internetTargets, q) || a.onLocalNetwork(q) {
		// The gateway, 1.1.1.1 / 8.8.8.8 when the user added the Internet row, and any
		// address on this PC's own networks: a device being pinged must stay pingable
		// while a new scan is rebuilding the device list (it is briefly not "in the results").
		target = q
	}
	if target == "" {
		fail(w, 400, "That device is not in the results")
		return
	}
	ip, err := netip.ParseAddr(target)
	if err != nil || !ip.Is4() {
		fail(w, 400, "Live ping works for IPv4 addresses")
		return
	}
	ms, ok := icmpFn(ip, time.Second)
	writeJSON(w, 200, map[string]any{"ok": ok, "ms": ms, "t": time.Now().UnixMilli()})
}

func (a *App) apiCompare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	ea, err := loadHistory(a.dir(), req.A)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	eb, err := loadHistory(a.dir(), req.B)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if eb.Time.Before(ea.Time) {
		ea, eb = eb, ea
	}
	writeJSON(w, 200, map[string]any{"older": ea.ID, "newer": eb.ID, "olderTime": ea.Time, "newerTime": eb.Time,
		"sameRange": strings.TrimSpace(ea.Range) == strings.TrimSpace(eb.Range), "changes": diffScans(ea, eb)})
}

// requestSelect asks the page to select a device (notification click).
func (a *App) requestSelect(ip string) {
	a.mu.Lock()
	a.selectSeq++
	a.selectIP = ip
	a.mu.Unlock()
}

// onLocalNetwork reports whether ip is an IPv4 address inside the subnet of one of
// this PC's connected adapters.
func (a *App) onLocalNetwork(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return false
	}
	for _, ad := range a.currentAdapters(false) {
		if p, err := netip.ParsePrefix(ad.Prefix); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}
