package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// ---------- device cache ----------

func TestDeviceCacheStore(t *testing.T) {
	dir := t.TempDir()
	c := loadDeviceCache(dir)
	h := &Host{IP: "192.0.2.20", Up: true, MAC: "00:11:32:00:00:14", Vendor: "Synology", Model: "DS716+II",
		Names: []NameEntry{{Source: "netbios", Name: "NAS"}}, Facts: map[string]string{"mdns:_http._tcp:vendor": "Synology"},
		Services: []string{"SMB"}, SNMP: &SNMPInfo{Descr: "Linux"}, SMB1: true,
		Ports: []Port{{Port: 22, Detail: "OpenSSH 9"}, {Port: 443, TLS: &TLSInfo{Oldest: "TLS 1.2"}}, {Port: 80}}}
	c.put(h, true, time.Now())
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	c2 := loadDeviceCache(dir)
	e := c2.get("00:11:32:00:00:14", "192.0.2.99") // found by MAC whatever the IP
	if e == nil || e.PortSig != "22,80,443" || len(e.Ports) != 2 || e.Model != "DS716+II" {
		t.Fatalf("%+v", e)
	}
	// Identity onto a freshly discovered row; port details only on ports open now.
	n := &Host{IP: "192.0.2.99", Up: true, MAC: "00:11:32:00:00:14", Vendor: "Synology", Ports: []Port{{Port: 22}, {Port: 8080}}}
	e.applyIdentity(n)
	e.applyPorts(n)
	if !n.Cached || n.CachedAt == nil || n.Model != "DS716+II" || n.SNMP == nil || !n.SMB1 || n.Ports[0].Detail != "OpenSSH 9" || len(n.Ports) != 2 || len(n.Names) != 1 {
		t.Fatalf("%+v", n)
	}
	// Another device on the IP, another maker: not usable.
	if e.usable(&Host{MAC: "AA:00:00:00:00:01"}) || e.usable(&Host{Vendor: "Sonos"}) || !e.usable(&Host{}) {
		t.Error("usable")
	}
	// Private MACs change: keyed by IP.
	if cacheKey("DA:A1:19:00:00:01", "1.2.3.4") != "ip:1.2.3.4" || cacheKey("", "1.2.3.4") != "ip:1.2.3.4" {
		t.Error("key")
	}
	// Other version or broken file: start empty.
	os.WriteFile(filepath.Join(dir, deviceCacheFile), []byte(`{"version":99,"entries":{"x":{}}}`), 0o644)
	if loadDeviceCache(dir).size() != 0 {
		t.Error("other version kept")
	}
	os.WriteFile(filepath.Join(dir, deviceCacheFile), []byte(`{garbage`), 0o644)
	if loadDeviceCache(dir).size() != 0 {
		t.Error("broken file kept")
	}
	// Size cap: the oldest go.
	big := loadDeviceCache(dir)
	base := time.Now().Add(-time.Hour)
	for i := 0; i < deviceCacheMax+50; i++ {
		big.put(&Host{IP: "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Up: true}, false, base.Add(time.Duration(i)*time.Second))
	}
	big.save()
	if n := loadDeviceCache(dir).size(); n != deviceCacheMax {
		t.Errorf("cap: %d", n)
	}
	if loadDeviceCache(dir).get("", "10.0.0.0") != nil {
		t.Error("oldest kept")
	}
	// Offline rows are never cached.
	c3 := loadDeviceCache(t.TempDir())
	c3.put(&Host{IP: "1.1.1.1", Offline: true}, false, time.Now())
	if c3.size() != 0 {
		t.Error("offline cached")
	}
}

// cacheNet: four devices; NetBIOS names count how often each was asked.
type cacheNet struct {
	mu      sync.Mutex
	asked   map[string]int
	open    map[string][]int
	tlsRuns atomic.Int32
}

func setupCacheNet(t *testing.T) *cacheNet {
	cn := &cacheNet{asked: map[string]int{}, open: map[string][]int{"192.0.2.20": {443}, "192.0.2.30": {22}}}
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.20": "00:11:32:00:00:14", "192.0.2.30": "D8:BB:C1:00:00:1E", "192.0.2.40": "00:0C:29:00:00:28"}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.2", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	ot, otls, onb := tcpOpenFn, checkTLSFn, queryNetBIOSFn
	t.Cleanup(func() { tcpOpenFn, checkTLSFn, queryNetBIOSFn = ot, otls, onb })
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		cn.mu.Lock()
		defer cn.mu.Unlock()
		for _, p := range cn.open[ip] {
			if p == port {
				return true, false
			}
		}
		return false, false
	}
	checkTLSFn = func(ctx context.Context, ip string, port int) *TLSInfo {
		cn.tlsRuns.Add(1)
		return &TLSInfo{Oldest: "TLS 1.0", SelfSigned: true}
	}
	// NetBIOS names for .20 and .30, counted.
	queryNetBIOSFn = func(ctx context.Context, ip string, to time.Duration) (nbStatus, error) {
		if ip != "192.0.2.20" && ip != "192.0.2.30" {
			return nbStatus{}, fmt.Errorf("no answer")
		}
		cn.mu.Lock()
		cn.asked[ip]++
		cn.mu.Unlock()
		return nbStatus{Names: []nbName{{Name: "DEV" + strings.ReplaceAll(ip, ".", ""), Suffix: 0}}}, nil
	}
	return cn
}

func (cn *cacheNet) count(ip string) int {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.asked[ip]
}

func hostsByIP(t *testing.T, st map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	hs, _ := st["hosts"].([]any)
	for _, h := range hs {
		m := h.(map[string]any)
		out[m["ip"].(string)] = m
	}
	return out
}

func waitAllDone(t *testing.T, url string) map[string]any {
	t.Helper()
	for i := 0; i < 600; i++ {
		_, st := callURL(t, "GET", url+"/api/state", nil)
		s := st["status"].(map[string]any)
		if s["running"] == false && s["refreshing"] != true {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("scan did not end")
	return nil
}

func TestRepeatScanUsesCache(t *testing.T) {
	cn := setupCacheNet(t)
	app, srv := newProfileApp(t)
	scan := func(body map[string]any) map[string]any {
		if c, r := callURL(t, "POST", srv.URL+"/api/scan", body); c != 200 {
			t.Fatalf("%d %v", c, r)
		}
		return waitAllDone(t, srv.URL)
	}
	req := map[string]any{"range": "192.0.2.1-50", "scanPorts": true, "preset": "custom", "custom": "22,443"}
	st := scan(req)
	hs := hostsByIP(t, st)
	if cn.count("192.0.2.20") != 1 || hs["192.0.2.20"]["cached"] == true || hs["192.0.2.20"]["name"] != "DEV1920220" {
		t.Fatalf("first scan: asked %d, %v", cn.count("192.0.2.20"), hs["192.0.2.20"])
	}
	tls1 := cn.tlsRuns.Load()
	// Repeat: names and the TLS check come from the cache, ports are scanned live.
	st = scan(req)
	hs = hostsByIP(t, st)
	nas := hs["192.0.2.20"]
	if cn.count("192.0.2.20") != 1 || nas["cached"] != true || nas["name"] != "DEV1920220" || cn.tlsRuns.Load() != tls1 {
		t.Fatalf("repeat: asked %d, tls %d→%d, %v", cn.count("192.0.2.20"), tls1, cn.tlsRuns.Load(), nas)
	}
	ports := nas["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["tls"] == nil {
		t.Errorf("cached TLS details not on the live port: %v", ports)
	}
	if fc := st["status"].(map[string]any)["fromCache"].(float64); fc < 4 {
		t.Errorf("fromCache %v", fc)
	}
	// A port closes: never shown from the cache; the changed device is looked at again now.
	cn.mu.Lock()
	cn.open["192.0.2.30"] = nil
	cn.mu.Unlock()
	st = scan(req)
	hs = hostsByIP(t, st)
	if p := hs["192.0.2.30"]["ports"].([]any); len(p) != 0 || hs["192.0.2.30"]["cached"] == true || cn.count("192.0.2.30") != 2 {
		t.Errorf("port change: %v asked %d", hs["192.0.2.30"], cn.count("192.0.2.30"))
	}
	// Another device takes .20 (other MAC): full look, new name source asked again.
	arp := arpFn
	arpFn = func(dst, src netip.Addr) (string, bool) {
		if dst.String() == "192.0.2.20" {
			return "00:11:32:00:00:99", true
		}
		return arp(dst, src)
	}
	st = scan(req)
	if hs = hostsByIP(t, st); hs["192.0.2.20"]["cached"] == true || cn.count("192.0.2.20") != 2 {
		t.Errorf("new MAC: %v asked %d", hs["192.0.2.20"], cn.count("192.0.2.20"))
	}
	arpFn = arp
	// Due entries are refreshed after the list: "refreshing" shows, then the row is fresh.
	sc := app.sc()
	sc.mu.Lock()
	sc.cacheMaxAge = time.Nanosecond
	sc.mu.Unlock()
	before := cn.count("192.0.2.30")
	callURL(t, "POST", srv.URL+"/api/scan", req)
	sawRefreshing := false
	for i := 0; i < 400; i++ {
		_, s := callURL(t, "GET", srv.URL+"/api/state", nil)
		ss := s["status"].(map[string]any)
		if ss["running"] == false && ss["refreshing"] == true {
			sawRefreshing = true
		}
		if ss["running"] == false && ss["refreshing"] != true {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st = waitAllDone(t, srv.URL)
	if hs = hostsByIP(t, st); hs["192.0.2.30"]["cached"] == true || cn.count("192.0.2.30") != before+1 || !sawRefreshing {
		t.Errorf("refresh phase: %v asked %d→%d saw %v", hs["192.0.2.30"]["cached"], before, cn.count("192.0.2.30"), sawRefreshing)
	}
	sc.mu.Lock()
	sc.cacheMaxAge = 24 * time.Hour
	sc.mu.Unlock()
	// "Refresh all details now": every device gets the full look.
	b30 := cn.count("192.0.2.30")
	req["refresh"] = true
	scan(req)
	if cn.count("192.0.2.30") != b30+1 {
		t.Error("forced refresh did not ask again")
	}
	// The cache file is in the profile folder.
	if _, err := os.Stat(filepath.Join(app.dir(), deviceCacheFile)); err != nil {
		t.Error(err)
	}
	// Rescan this device: fresh look, not marked cached.
	delete(req, "refresh")
	scan(req)
	b20 := cn.count("192.0.2.20")
	callURL(t, "POST", srv.URL+"/api/rescan", map[string]any{"ip": "192.0.2.20", "mode": "same"})
	st = waitAllDone(t, srv.URL)
	if hs = hostsByIP(t, st); hs["192.0.2.20"]["cached"] == true || cn.count("192.0.2.20") != b20+1 {
		t.Errorf("rescan: %v", hs["192.0.2.20"])
	}
	// Settings: refresh interval.
	if c, r := callURL(t, "POST", srv.URL+"/api/settings", map[string]any{"cacheHours": 6}); c != 200 || r["settings"].(map[string]any)["cacheHours"].(float64) != 6 {
		t.Errorf("%d %v", c, r)
	}
	if app.sc().maxAge() != 6*time.Hour {
		t.Error("max age not applied")
	}
	if c, r := callURL(t, "POST", srv.URL+"/api/settings", map[string]any{"cacheHours": 5}); c != 200 || r["settings"].(map[string]any)["cacheHours"].(float64) != 24 {
		t.Errorf("odd value not clamped: %v", r)
	}
}

// ---------- instant start-up ----------

func TestBootDataInPage(t *testing.T) {
	fakeNet(t, nil)
	app, srv := newTestApp(t)
	sc := app.sc()
	sc.mu.Lock()
	sc.hosts["192.0.2.5"] = &Host{IP: "192.0.2.5", Up: true, Name: `</script><script>alert(1)</script>`, Ports: []Port{}}
	sc.rev++
	sc.mu.Unlock()
	resp, err := http.Get(srv.URL + "/?t=secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 0, 200000)
	buf := make([]byte, 32768)
	for {
		n, err := resp.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	page := string(b)
	i := strings.Index(page, `<script id="boot" type="application/json">`)
	j := strings.Index(page[i:], `</script>`)
	if i < 0 || j < 0 || !strings.Contains(page, "<title>IP Scanner</title>") || i > strings.Index(page, "</head>") {
		t.Fatal("no boot data in the head")
	}
	raw := page[i+len(`<script id="boot" type="application/json">`) : i+j]
	if strings.Contains(raw, "<") {
		t.Error("boot data contains '<'")
	}
	var boot struct {
		Info  map[string]any `json:"info"`
		State map[string]any `json:"state"`
	}
	if err := json.Unmarshal([]byte(raw), &boot); err != nil {
		t.Fatal(err)
	}
	hs := boot.State["hosts"].([]any)
	if boot.Info["version"] != appVersion || len(hs) != 1 || hs[0].(map[string]any)["name"] != `</script><script>alert(1)</script>` {
		t.Errorf("%v", boot)
	}
	if r2, _ := http.Get(srv.URL + "/?t=wrong"); r2.StatusCode != 403 {
		t.Error("page without the token")
	}
}

func TestRequestsWaitUntilLoaded(t *testing.T) {
	app, srv := newTestApp(t)
	app.ready = make(chan struct{})
	got := make(chan int, 1)
	go func() {
		c, _ := callURL(t, "GET", srv.URL+"/api/info", nil)
		got <- c
	}()
	select {
	case <-got:
		t.Fatal("answered before the data was loaded")
	case <-time.After(150 * time.Millisecond):
	}
	close(app.ready)
	select {
	case c := <-got:
		if c != 200 {
			t.Error(c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never answered")
	}
}

// ---------- window data ----------

func TestTrimWindowData(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, windowDirName)
	outside := filepath.Join(root, "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "precious.txt"), []byte("keep me"), 0o644)
	mk := func(p string, n int) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), make([]byte, n), 0o644)
	}
	mk("Local State", 100)
	mk("Default/Preferences", 200)
	mk("Default/Secure Preferences", 50)
	mk("Default/Cache/Cache_Data/data_1", 500000)
	mk("Default/Code Cache/js/x", 300000)
	mk("Default/History", 40000)
	mk("GrShaderCache/a", 100000)
	mk("Crashpad/reports/r1.dmp", 200000)
	mk("OptimizationGuidePredictionModels/m", 900000)
	mk("Unknown Component/x", 1000)
	// Links out of the folder are removed as links, the target stays.
	os.Symlink(outside, filepath.Join(dir, "Default", "Linked"))
	os.Symlink(outside, filepath.Join(dir, "LinkedTop"))
	freed := trimWindowData(dir, false)
	if _, err := os.Stat(filepath.Join(outside, "precious.txt")); err != nil {
		t.Fatal("followed a link out of the folder")
	}
	for _, kept := range []string{"Local State", "Default/Preferences", "Default/Secure Preferences"} {
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Errorf("%s removed", kept)
		}
	}
	for _, gone := range []string{"Default/Cache", "Default/Code Cache", "Default/History", "GrShaderCache", "Crashpad", "OptimizationGuidePredictionModels", "Unknown Component", "Default/Linked", "LinkedTop"} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); err == nil {
			t.Errorf("%s kept", gone)
		}
	}
	if freed < 2000000 || dirSize(dir) != 350 {
		t.Errorf("freed %d, left %d", freed, dirSize(dir))
	}
	// While Edge runs (lock held by a live process) only caches go.
	mk("Default/Cache/x", 1000)
	mk("Default/History", 1000)
	if runtime.GOOS == "windows" { // Edge on Windows holds "lockfile" open
		lk, err := os.Create(filepath.Join(dir, "lockfile"))
		if err != nil {
			t.Fatal(err)
		}
		defer lk.Close()
	} else {
		os.Symlink("host-"+strconv.Itoa(os.Getpid()), filepath.Join(dir, "SingletonLock"))
	}
	trimWindowData(dir, false)
	if _, err := os.Stat(filepath.Join(dir, "Default/History")); err != nil {
		t.Error("removed a non-cache file while running")
	}
	if _, err := os.Stat(filepath.Join(dir, "Default/Cache")); err == nil {
		t.Error("cache kept while running")
	}
	// The folder itself being a link: nothing is touched.
	linkDir := filepath.Join(root, "linkdir")
	os.Symlink(outside, linkDir)
	if trimWindowData(linkDir, false) != 0 {
		t.Error("trimmed through a linked folder")
	}
	if _, err := os.Stat(filepath.Join(outside, "precious.txt")); err != nil {
		t.Fatal("deleted through a linked folder")
	}
	if removeUnder(dir, "..") == nil || removeUnder(dir, "a/b") == nil {
		t.Error("bad names accepted")
	}
	// API: size and clear.
	fakeNet(t, nil)
	app, srv := newProfileApp(t)
	app.rootDir = root
	c, r := callURL(t, "GET", srv.URL+"/api/window", nil)
	if c != 200 || r["size"].(float64) <= 0 {
		t.Errorf("%d %v", c, r)
	}
	if c, r := callURL(t, "POST", srv.URL+"/api/window", map[string]any{}); c != 200 || r["freed"] == nil {
		t.Errorf("%d %v", c, r)
	}
	args := strings.Join(edgeArgs("http://x", dir), " ")
	for _, f := range []string{"--disable-background-networking", "--disable-component-update", "--no-pings", "--disable-domain-reliability", "--disable-breakpad", "OptimizationHints", "Translate", "MediaRouter"} {
		if !strings.Contains(args, f) {
			t.Errorf("edge args lack %s", f)
		}
	}
}

// ---------- monitor sample store ----------

func TestSampleStore(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.Local)
	st := newSampleStore()
	var all []Sample
	add := func(ts time.Time, ms int) {
		s := Sample{T: ts.Unix(), S: map[string]int{"k": ms}}
		writeSample(dir, ts, &s)
		all = append(all, s)
	}
	for m := 0; m < 300; m++ {
		add(day.Add(time.Duration(m)*time.Minute), 3)
	}
	w := st.window(dir, day, day.Add(24*time.Hour))
	if len(w) != 300 {
		t.Fatalf("%d", len(w))
	}
	// Only the new lines are read; a half-written line waits.
	add(day.Add(300*time.Minute), -1)
	f, _ := os.OpenFile(dayFile(dir, day), os.O_APPEND|os.O_WRONLY, 0o644)
	tl := strconv.FormatInt(day.Add(301*time.Minute).Unix(), 10)
	f.WriteString(`{"t":` + tl + `,"s":{"k"`)
	f.Close()
	if w = st.window(dir, day, day.Add(24*time.Hour)); len(w) != 301 || w[300].S["k"] != -1 {
		t.Fatalf("append: %d", len(w))
	}
	f, _ = os.OpenFile(dayFile(dir, day), os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`:5}}` + "\n")
	f.Close()
	if w = st.window(dir, day, day.Add(24*time.Hour)); len(w) != 302 {
		t.Fatalf("completed line: %d", len(w))
	}
	all = append(all, Sample{T: day.Add(301 * time.Minute).Unix(), S: map[string]int{"k": 5}})
	// An outage over midnight counts once, as uptimeStats says.
	next := day.AddDate(0, 0, 1)
	for m := 0; m < 120; m++ {
		ms := 4
		if m < 10 {
			ms = -1
		}
		add(next.Add(time.Duration(m)*time.Minute), ms)
	}
	for i := 0; i < 5; i++ {
		add(day.Add(time.Duration(1439-i)*time.Minute), -1) // end of day 1 down
	}
	// A third day only as totals (not in the raw window).
	third := day.AddDate(0, 0, 2)
	for m := 0; m < 30; m++ {
		add(third.Add(time.Duration(m)*time.Minute), 7)
	}
	want1, want2, want3 := uptimeStats(readSamples(dir, day, third.Add(24*time.Hour)), "k")
	st.window(dir, third, third.Add(time.Hour)) // raw cache now only holds day 3
	got1, got2, got3 := st.uptime(dir, "k", day, third.Add(time.Hour))
	if want1 != got1 || want2 != got2 || want3 != got3 {
		t.Errorf("uptime %v %v %v want %v %v %v", got1, got2, got3, want1, want2, want3)
	}
	// A rewritten (shorter) file is read again from the start.
	os.WriteFile(dayFile(dir, third), []byte(`{"t":`+strconv.FormatInt(third.Unix(), 10)+`,"s":{"k":1}}`+"\n"), 0o644)
	if w = st.window(dir, third, third.Add(time.Hour)); len(w) != 1 {
		t.Errorf("rewrite: %d", len(w))
	}
}

// ---------- This PC ----------

func TestPCStructLayouts(t *testing.T) {
	var r mibIfRow2
	checks := []struct {
		name      string
		got, want uintptr
	}{
		{"MIB_IF_ROW2", unsafe.Sizeof(r), 1352},
		{"InterfaceIndex", unsafe.Offsetof(r.InterfaceIndex), 8},
		{"Alias", unsafe.Offsetof(r.Alias), 28},
		{"Description", unsafe.Offsetof(r.Description), 542},
		{"PhysicalAddressLength", unsafe.Offsetof(r.PhysicalAddressLength), 1056},
		{"Mtu", unsafe.Offsetof(r.Mtu), 1124},
		{"OperStatus", unsafe.Offsetof(r.OperStatus), 1156},
		{"NetworkGuid", unsafe.Offsetof(r.NetworkGuid), 1168},
		{"ConnectionType", unsafe.Offsetof(r.ConnectionType), 1184},
		{"TransmitLinkSpeed", unsafe.Offsetof(r.TransmitLinkSpeed), 1192},
		{"ReceiveLinkSpeed", unsafe.Offsetof(r.ReceiveLinkSpeed), 1200},
		{"InOctets", unsafe.Offsetof(r.InOctets), 1208},
		{"OutOctets", unsafe.Offsetof(r.OutOctets), 1280},
		{"OutQLen", unsafe.Offsetof(r.OutQLen), 1344},
		{"MEMORYSTATUSEX", unsafe.Sizeof(memoryStatusEx{}), 64},
		{"MEMORYSTATUSEX.TotalPhys", unsafe.Offsetof(memoryStatusEx{}.TotalPhys), 8},
		{"PROCESS_MEMORY_COUNTERS", unsafe.Sizeof(processMemoryCounters{}), 72},
		{"PROCESS_MEMORY_COUNTERS.WorkingSetSize", unsafe.Offsetof(processMemoryCounters{}.WorkingSetSize), 16},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestPCParsers(t *testing.T) {
	ct, ok := parseProcStat([]byte("cpu  100 5 50 800 20 1 2 3 7 0\ncpu0 1 2 3 4\n"))
	if !ok || ct.total != 981 || ct.idle != 820 {
		t.Errorf("%+v", ct)
	}
	if _, ok := parseProcStat([]byte("intr 1 2")); ok {
		t.Error("no cpu line")
	}
	tot, av, ok := parseMeminfo([]byte("MemTotal:       16303428 kB\nMemFree:  100 kB\nMemAvailable:    8000000 kB\n"))
	if !ok || tot != 16303428*1024 || av != 8000000*1024 {
		t.Error(tot, av)
	}
	nd := parseNetDev([]byte("Inter-|   Receive |  Transmit\n face |bytes packets\n  eth0: 1234 10 0 0 0 0 0 0 5678 20 0 0 0 0 0 0\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\nbad: x\n"))
	if nd["eth0"] != [2]uint64{1234, 5678} || len(nd) != 2 {
		t.Errorf("%v", nd)
	}
	cpu, ok := parseSelfStat([]byte("1234 (ip scanner (x)) S 1 2 3 4 5 6 7 8 9 10 25 17 0 0"))
	if !ok || cpu != 42 {
		t.Errorf("selfstat %d", cpu)
	}
	if rss, ok := parseVmRSS([]byte("Name: x\nVmRSS:\t   20480 kB\n")); !ok || rss != 20480*1024 {
		t.Error(rss)
	}
	// The real Linux readers work here.
	if _, ok := platformCPUTimes(); !ok {
		t.Error("cpu")
	}
	if selfMemFn() == 0 {
		t.Error("self mem")
	}
}

func FuzzPCParsers(f *testing.F) {
	f.Add([]byte("cpu 1 2 3 4 5 6 7 8\n"))
	f.Add([]byte("eth0: 1 2 3 4 5 6 7 8 9 10\n"))
	f.Add([]byte("1 (a) S 1 2 3 4 5 6 7 8 9 10 11 12"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseProcStat(b)
		parseMeminfo(b)
		parseNetDev(b)
		parseSelfStat(b)
		parseVmRSS(b)
	})
}

func TestPCSampler(t *testing.T) {
	o1, o2, o3, o4, o5 := cpuTimesFn, selfCPUFn, memStatusFn, selfMemFn, ifCountersFn
	t.Cleanup(func() { cpuTimesFn, selfCPUFn, memStatusFn, selfMemFn, ifCountersFn = o1, o2, o3, o4, o5 })
	var cpu cpuTimes
	var self uint64
	var in, out uint64
	idx := 7
	cpuTimesFn = func() (cpuTimes, bool) { return cpu, true }
	selfCPUFn = func() (uint64, bool) { return self, true }
	memStatusFn = func() (uint64, uint64, bool) { return 16 << 30, 6 << 30, true }
	selfMemFn = func() uint64 { return 40 << 20 }
	ifCountersFn = func(ix []int) []IfCounters {
		return []IfCounters{{Index: idx, InBytes: in, OutBytes: out, RxSpeed: 1e9}}
	}
	p := &pcSampler{}
	t0 := time.Unix(1000, 0)
	cpu, self, in, out = cpuTimes{idle: 1000, total: 2000}, 10, 1e6, 1e5
	p.sample(t0, []int{7}) // base
	if pts, _ := p.since(0); len(pts) != 0 {
		t.Fatal("first reading is only the base")
	}
	cpu, self, in, out = cpuTimes{idle: 1600, total: 3000}, 60, 1e6+125000, 1e5+12500
	p.sample(t0.Add(time.Second), []int{7})
	pts, ifs := p.since(0)
	if len(pts) != 1 || pts[0].CPU != 40 || pts[0].SelfCPU != 5 || pts[0].Rx != 1e6 || pts[0].Tx != 1e5 || pts[0].MemUsed != 10<<30 || len(ifs) != 1 {
		t.Fatalf("%+v", pts)
	}
	// Asked again within 0.9 s: no new point.
	p.sample(t0.Add(1500*time.Millisecond), []int{7})
	if pts, _ = p.since(0); len(pts) != 1 {
		t.Error("sampled too often")
	}
	// Counters went backwards (adapter reset) or another adapter: no traffic, no panic.
	in, out = 10, 10
	p.sample(t0.Add(2*time.Second), []int{7})
	idx = 9
	in, out = 5e6, 5e6
	p.sample(t0.Add(3*time.Second), []int{9})
	pts, _ = p.since(0)
	if len(pts) != 3 || pts[1].Rx != 0 || pts[2].Rx != 0 {
		t.Errorf("%+v", pts)
	}
	// since() only returns newer points; the ring keeps 5 minutes.
	if pts, _ = p.since(pts[1].T); len(pts) != 1 {
		t.Error("since")
	}
	for i := 0; i < 400; i++ {
		cpu.total += 100
		p.sample(t0.Add(time.Duration(4+i)*time.Second), []int{9})
	}
	if pts, _ = p.since(0); len(pts) != pcKeep {
		t.Errorf("ring %d", len(pts))
	}
	// API.
	fakeNet(t, nil)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.2", Bits: 24, Prefix: "192.0.2.0/24", Index: 9}}
	}
	_, srv := newTestApp(t)
	c, r := callURL(t, "GET", srv.URL+"/api/pc?since=0", nil)
	if c != 200 || r["points"] == nil || r["adapters"].([]any)[0].(map[string]any)["name"] != "Ethernet" {
		t.Errorf("%d %v", c, r)
	}
}

func TestSelfUsage(t *testing.T) {
	o1, o2 := cpuTimesFn, selfCPUFn
	t.Cleanup(func() { cpuTimesFn, selfCPUFn = o1, o2 })
	var tot, self uint64
	cpuTimesFn = func() (cpuTimes, bool) { return cpuTimes{total: tot}, true }
	selfCPUFn = func() (uint64, bool) { return self, true }
	u := &selfUsage{}
	t0 := time.Now().Add(-time.Minute)
	if _, ok := u.lastMinute(t0); ok {
		t.Error("one reading is not enough")
	}
	for i := 1; i <= 6; i++ {
		tot, self = uint64(i)*10000, uint64(i)*100
		u.note(t0.Add(time.Duration(i) * 10 * time.Second))
	}
	tot, self = 70000, 700
	if pct, ok := u.lastMinute(t0.Add(70 * time.Second)); !ok || pct != 1 {
		t.Errorf("%v %v", pct, ok)
	}
}

// ---------- About ----------

func TestAboutAPI(t *testing.T) {
	fakeNet(t, nil)
	app, srv := newProfileApp(t)
	app.usage = &selfUsage{}
	opened := []string{}
	shellOpenFn = func(p string) error { opened = append(opened, p); return nil }
	c, r := callURL(t, "GET", srv.URL+"/api/about", nil)
	if c != 200 || r["version"] != appVersion || r["buildDate"] != buildDate || r["author"] != "Ilker Yenice" || r["errorLog"] != false || r["folder"] != app.topDir() || r["os"] == "" {
		t.Errorf("%v", r)
	}
	if s := r["self"].(map[string]any); s["mem"].(float64) <= 0 {
		t.Errorf("self %v", s)
	}
	if c, _ := callURL(t, "POST", srv.URL+"/api/about/open", map[string]any{"what": "folder"}); c != 200 || opened[0] != app.topDir() {
		t.Errorf("folder %v", opened)
	}
	if c, _ := callURL(t, "POST", srv.URL+"/api/about/open", map[string]any{"what": "errorlog"}); c != 404 {
		t.Error("missing log")
	}
	os.WriteFile(filepath.Join(app.topDir(), clientLogName), []byte("x"), 0o644)
	if c, _ := callURL(t, "POST", srv.URL+"/api/about/open", map[string]any{"what": "errorlog"}); c != 200 || !strings.HasSuffix(opened[1], clientLogName) {
		t.Error("log")
	}
	for _, bad := range []string{"", "../x", "C:\\Windows", "settings"} {
		if c, _ := callURL(t, "POST", srv.URL+"/api/about/open", map[string]any{"what": bad}); c != 400 {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(opened) != 2 {
		t.Errorf("opened %v", opened)
	}
	// The window title is the name only (focusWindow looks for "IP Scanner").
	head, _ := uiPage()
	if !strings.Contains(string(head), "<title>IP Scanner</title>") || strings.Contains(string(head), `id="ver"`) {
		t.Error("title or version in the header")
	}
}

// ---------- null audit for the 1.4 endpoints ----------

func TestNullAudit14(t *testing.T) {
	fakeNet(t, nil)
	adaptersFn = func() []Adapter { return nil }
	app, srv := newProfileApp(t)
	app.usage = &selfUsage{}
	for _, p := range []string{"/api/pc?since=0", "/api/about", "/api/window", "/api/self"} {
		var nulls []string
		nullPaths(getJSON(t, srv.URL+p), "", &nulls)
		for _, n := range nulls {
			t.Errorf("%s: null at %s", p, n)
		}
	}
}
