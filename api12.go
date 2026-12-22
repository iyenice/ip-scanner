package main

import (
	"context"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 1.2 API: profiles, trust/watch, device history, health, events, tools, Wi-Fi.

func (a *App) register12(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/profiles", "GET|POST", a.apiProfiles)
	api("/api/profiles/switch", "POST", a.apiProfileSwitch)
	api("/api/device/flags", "POST", a.apiDeviceFlags)
	api("/api/device/history", "GET", a.apiDeviceHistory)
	api("/api/device/type", "POST", a.apiDeviceType)
	api("/api/learned", "GET|POST", a.apiLearned)
	api("/api/health", "GET", a.apiHealth)
	api("/api/health/checkinternet", "POST", a.apiCheckInternet)
	api("/api/events", "GET", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 500 {
			n = 50
		}
		evs := a.events().recent(n)
		out := make([]map[string]any, 0, len(evs))
		for _, e := range evs {
			out = append(out, map[string]any{"t": e.T, "kind": e.Kind, "ip": e.IP, "text": e.Text, "level": e.Level()})
		}
		writeJSON(w, 200, map[string]any{"events": out})
	})
	api("/api/tools/ping", "GET", a.apiToolPing)
	api("/api/tools/trace", "POST", a.apiToolTrace)
	api("/api/tools/dns", "POST", a.apiToolDNS)
	api("/api/tools/portscan", "POST", a.apiToolPortScan)
	api("/api/tools/subnet", "GET", func(w http.ResponseWriter, r *http.Request) {
		split, _ := strconv.Atoi(r.URL.Query().Get("split"))
		info, err := calcSubnet(r.URL.Query().Get("q"), split)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, info)
	})
	api("/api/tools/mac", "GET", func(w http.ResponseWriter, r *http.Request) {
		info, err := macLookup(r.URL.Query().Get("q"))
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, info)
	})
	api("/api/tools/wake", "POST", a.apiToolWake)
	api("/api/tools/speed", "POST", func(w http.ResponseWriter, r *http.Request) {
		j := a.jobm().start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, defaultSpeedCfg) })
		writeJSON(w, 200, j.view())
	})
	api("/api/tools/job", "GET", func(w http.ResponseWriter, r *http.Request) {
		j := a.jobm().get(r.URL.Query().Get("id"))
		if j == nil {
			fail(w, 404, "unknown job")
			return
		}
		writeJSON(w, 200, j.view())
	})
	api("/api/tools/stop", "POST", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		if j := a.jobm().get(req.ID); j != nil && j.cancel != nil {
			j.cancel()
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api("/api/wifi", "GET", a.apiWifi)
	api("/api/wifi/location", "POST", func(w http.ResponseWriter, r *http.Request) {
		if err := openSettingsFn("ms-settings:privacy-location"); err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}

func (a *App) jobm() *jobManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jobs == nil {
		a.jobs = newJobManager()
	}
	return a.jobs
}

// ---- profiles ----

func (a *App) profileList() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.profiles == nil {
		return map[string]any{"profiles": []Profile{}, "active": ""}
	}
	return map[string]any{"profiles": append([]Profile(nil), a.profiles.Profiles...), "active": a.profiles.Active}
}

func (a *App) apiProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		var req struct {
			Name string `json:"name"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		if _, err := a.createProfile(req.Name); err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	writeJSON(w, 200, a.profileList())
}

func (a *App) apiProfileSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if err := a.switchProfile(req.ID, ""); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, a.profileList())
}

// ---- device trust / watch / history ----

func (a *App) apiDeviceFlags(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP      string `json:"ip"`
		Trusted *bool  `json:"trusted"`
		Watch   *bool  `json:"watch"`
		Match   string `json:"match"` // "same" / "notSame": the answer to "matched by name" (R2-4)
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if req.Match != "" {
		if req.Match != "same" && req.Match != "notSame" {
			fail(w, 400, "bad request")
			return
		}
		if err := a.sc().ConfirmMatch(req.IP, req.Match == "same"); err != nil {
			fail(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if err := a.sc().SetFlags(req.IP, req.Trusted, req.Watch); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiDeviceType sets a device's type by hand ("" = automatic again).
func (a *App) apiDeviceType(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP   string `json:"ip"`
		Type string `json:"type"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if err := a.sc().SetType(req.IP, req.Type); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiLearned lists the learned device types (GET) or removes one / all (POST).
func (a *App) apiLearned(w http.ResponseWriter, r *http.Request) {
	sc := a.sc()
	l := sc.learned
	if l == nil {
		l = loadLearned("") // no profile folder (tests): an empty list that is not saved
	}
	if r.Method == "POST" {
		var req struct {
			Action string `json:"action"` // remove | clear
			Key    string `json:"key"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		switch req.Action {
		case "remove":
			if !l.remove(req.Key) {
				fail(w, 400, "That rule is not in the list")
				return
			}
		case "clear":
			l.clear()
		default:
			fail(w, 400, "bad request")
			return
		}
		if err := l.save(); err != nil {
			fail(w, 500, err.Error())
			return
		}
		sc.reapplyTypes()
	}
	writeJSON(w, 200, map[string]any{"rules": l.views()})
}

// DeviceHistory is the "Device history" card.
type DeviceHistory struct {
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Online    bool      `json:"online"`
	IPs       []IPSeen  `json:"ips"`
	Uptime    float64   `json:"uptime"`  // percent over 30 days
	Outages   int       `json:"outages"` // separate down periods
	Enough    bool      `json:"enough"`  // enough monitor data for the uptime
	Watched   bool      `json:"watched"`
	// earlier private addresses of this device, recognised by its name.
	MatchedByName []string `json:"matchedByName"`
}

func (a *App) apiDeviceHistory(w http.ResponseWriter, r *http.Request) {
	h := a.sc().host(r.URL.Query().Get("ip"))
	if h == nil {
		fail(w, 400, "That device is not in the results")
		return
	}
	m := a.sc().known.metaAll(h)
	if !m.Found && h.NameMatched != "" {
		m = DeviceMeta{FirstSeen: h.FirstSeen, MergedFrom: []string{"mac:" + h.NameMatched}}
	}
	dh := DeviceHistory{FirstSeen: m.FirstSeen, LastSeen: m.LastSeen, Online: h.Up && !h.Offline, Watched: h.Watched, MatchedByName: []string{}}
	for _, k := range m.MergedFrom {
		dh.MatchedByName = append(dh.MatchedByName, strings.TrimPrefix(strings.TrimPrefix(k, "mac:"), "ip:"))
	}
	if h.Up && !h.Offline {
		dh.LastSeen = time.Now()
	}
	dir := a.dir()
	ips := deviceIPHistory(dir, deviceKey(h))
	for _, x := range m.IPs { // also changes seen by watch scans and rescans
		found := false
		for _, y := range ips {
			if y.IP == x.IP {
				found = true
			}
		}
		if !found {
			ips = append(ips, x)
		}
	}
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].Since.Before(ips[j].Since) })
	if ips == nil {
		ips = []IPSeen{}
	}
	dh.IPs = ips
	key := monitorKeys(a.sc().watchHosts())[h.IP]
	if key == "" {
		key = deviceKey(h)
	}
	if h.Gateway {
		key = keyGateway
	}
	now := time.Now()
	dh.Uptime, dh.Outages, dh.Enough = a.monitor.uptime(dir, key, now.AddDate(0, 0, -30), now)
	writeJSON(w, 200, dh)
}

// ---- health ----

func (a *App) apiHealth(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	dir := a.dir()
	samples := a.monitor.samples(dir, laneStart(now), now)
	a.mu.Lock()
	s := a.settings
	a.mu.Unlock()
	_, _, hosts := a.sc().snapshot(-1)

	gwIP := ""
	for _, ad := range selectAdapters(a.currentAdapters(false), s.Adapters) {
		if ad.Gateway != "" {
			gwIP = ad.Gateway
			break
		}
	}
	gwName := "Gateway"
	lanes := []Lane{{Key: keyInternet, Label: "Internet (1.1.1.1)", IP: internetTargets[0], Watch: s.MonitorInternet}}
	var devLanes []Lane
	online, total := 0, 0
	offline := []string{}
	keys := monitorKeys(a.sc().watchHosts()) // the same list the monitor measures
	for _, h := range hosts {
		name := hostLabel(h)
		if h.Gateway || h.IP == gwIP {
			gwName = "Gateway · " + name
			if h.IP == gwIP && name == h.IP {
				gwName = "Gateway"
			}
		}
		if !h.Self {
			total++
			if h.Up && !h.Offline {
				online++
			} else {
				offline = append(offline, name)
			}
		}
		if h.Watched && !h.Gateway && h.IP != gwIP && !h.Self {
			devLanes = append(devLanes, Lane{Key: firstNonEmpty(keys[h.IP], deviceKey(h)), Label: name, IP: h.IP, Watch: true})
		}
	}
	// Watched devices that left the result (away for more than one scan) are still pinged.
	present := map[string]bool{}
	for _, h := range hosts {
		present[deviceKey(h)] = true
	}
	for _, w := range a.sc().known.watchedAbsent(present, now) {
		if w.IP != gwIP {
			devLanes = append(devLanes, Lane{Key: w.Key, Label: w.Label, IP: w.IP, Watch: true})
		}
	}
	lanes = append(lanes, Lane{Key: keyGateway, Label: gwName, IP: gwIP, Watch: gwIP != ""})
	sort.Slice(devLanes, func(i, j int) bool { return devLanes[i].Label < devLanes[j].Label })
	lanes = append(lanes, devLanes...)
	lanes = buildLanes(samples, now, lanes)

	// Latest values for the tiles.
	var last *Sample
	if len(samples) > 0 {
		last = &samples[len(samples)-1]
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	gwDrops, inetLoss, inetN := 0, 0, 0
	for _, smp := range samples {
		if smp.T < today {
			continue
		}
		if v, ok := smp.S[keyGateway]; ok && v < 0 {
			gwDrops++
		}
		if v, ok := smp.S[keyInternet]; ok {
			inetN++
			if v < 0 {
				inetLoss++
			}
		}
	}
	tiles := map[string]any{"devicesOnline": online, "devicesTotal": total, "offlineNames": offline,
		"gatewayIP": gwIP, "gatewayName": gwName, "gatewayDrops": gwDrops, "monitorInternet": s.MonitorInternet}
	monOn := false
	if a.monitor != nil {
		monOn, _ = a.monitor.status()
	}
	if last != nil && (!monOn || now.Unix()-last.T > 3*int64(monitorInterval/time.Second)) {
		tiles["lastSample"] = time.Unix(last.T, 0)
		last = nil // stale (monitoring stopped): the tiles show no live values
	}
	if last != nil {
		if v, ok := last.S[keyGateway]; ok {
			tiles["gatewayMs"] = v
		}
		if v, ok := last.S[keyInternet]; ok {
			tiles["internetMs"] = v
		}
		if last.DNS != 0 {
			tiles["dnsMs"] = last.DNS
		}
		tiles["lastSample"] = time.Unix(last.T, 0)
	}
	if inetN > 0 {
		tiles["internetLoss"] = float64(inetLoss) * 100 / float64(inetN)
	}
	if a.monitor != nil {
		a.monitor.mu.Lock()
		if a.monitor.lastInet != nil {
			tiles["internetCheck"] = *a.monitor.lastInet
		}
		a.monitor.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"tiles": tiles, "lanes": lanes, "diagnosis": diagnose(lanes, now), "monitoring": a.monitorStatus(),
		"from": laneStart(now), "now": now, "samples": len(samples), "firstSample": firstSampleTime(samples)})
}

func (a *App) apiCheckInternet(w http.ResponseWriter, r *http.Request) {
	if a.monitor == nil {
		a.monitor = newMonitor(a)
	}
	writeJSON(w, 200, a.monitor.checkInternetNow())
}

// ---- tools ----

func (a *App) gatewaySet() map[string]bool {
	g := map[string]bool{}
	for _, ad := range a.currentAdapters(false) {
		if ad.Gateway != "" {
			g[ad.Gateway] = true
		}
	}
	return g
}

func (a *App) apiToolPing(w http.ResponseWriter, r *http.Request) {
	ip, err := resolveHost(r.Context(), r.URL.Query().Get("host"))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	ms, ok := icmpFn(ip, time.Second)
	writeJSON(w, 200, map[string]any{"ok": ok, "ms": ms, "ip": ip.String(), "t": time.Now().UnixMilli()})
}

func (a *App) apiToolTrace(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
		Keep bool   `json:"keep"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if _, err := resolveHost(r.Context(), req.Host); err != nil {
		fail(w, 400, err.Error())
		return
	}
	gws := a.gatewaySet()
	j := a.jobm().start("trace", func(ctx context.Context, j *Job) (any, error) { return runTrace(ctx, j, req.Host, req.Keep, gws) })
	writeJSON(w, 200, j.view())
}

func (a *App) apiToolDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		Public bool   `json:"public"` // also ask 1.1.1.1 and 8.8.8.8 (user's choice)
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	qt, ok := dnsTypes[strings.ToUpper(req.Type)]
	if !ok {
		fail(w, 400, "Choose a record type")
		return
	}
	if _, err := queryName(req.Name, qt); err != nil {
		fail(w, 400, err.Error())
		return
	}
	type srv struct{ ip, label string }
	var servers []srv
	for g := range a.gatewaySet() {
		servers = append(servers, srv{g, "Router"})
		break
	}
	if req.Public {
		servers = append(servers, srv{"1.1.1.1", "1.1.1.1"}, srv{"8.8.8.8", "8.8.8.8"})
	}
	if len(servers) == 0 {
		fail(w, 400, "No router found to ask. Tick 'Also ask 1.1.1.1 and 8.8.8.8' to use public servers.")
		return
	}
	res := make([]DNSServerResult, len(servers))
	done := make(chan int, len(servers))
	for i, s := range servers {
		go func(i int, s srv) { res[i] = dnsLookup(r.Context(), s.ip, s.label, req.Name, qt); done <- i }(i, s)
	}
	for range servers {
		<-done
	}
	writeJSON(w, 200, map[string]any{"name": req.Name, "type": strings.ToUpper(req.Type), "servers": res, "agree": dnsAgree(res)})
}

func (a *App) apiToolPortScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host  string `json:"host"`
		Ports string `json:"ports"`
		UDP   bool   `json:"udp"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	ports, err := parsePorts(req.Ports)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err := resolveHost(r.Context(), req.Host); err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	to := time.Duration(a.settings.TimeoutMs) * time.Millisecond
	a.mu.Unlock()
	if to <= 0 {
		to = 400 * time.Millisecond
	}
	j := a.jobm().start("portscan", func(ctx context.Context, j *Job) (any, error) {
		return runPortScan(ctx, j, req.Host, ports, req.UDP, to)
	})
	writeJSON(w, 200, j.view())
}

// apiToolWake: typed MAC; broadcast must be 255.255.255.255 or a local subnet's broadcast.
func (a *App) apiToolWake(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC       string `json:"mac"`
		Broadcast string `json:"broadcast"`
		Port      int    `json:"port"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	mac := normalizeMAC(req.MAC)
	if mac == "" {
		fail(w, 400, "Enter a MAC address such as 00:11:32:00:02:53")
		return
	}
	if req.Port == 0 {
		req.Port = 9
	}
	if req.Port < 1 || req.Port > 65535 {
		fail(w, 400, "Port must be 1-65535 (usually 9 or 7)")
		return
	}
	ads := a.currentAdapters(false)
	var local, bcast netip.Addr
	if req.Broadcast == "" {
		if len(ads) > 0 {
			local, bcast = ads[0].addr(), subnetBroadcast(ads[0].prefix())
		}
		if !bcast.IsValid() {
			bcast = netip.MustParseAddr("255.255.255.255")
		}
	} else {
		b, err := netip.ParseAddr(strings.TrimSpace(req.Broadcast))
		if err != nil || !b.Is4() {
			fail(w, 400, "Broadcast must be an IPv4 address")
			return
		}
		ok := b.String() == "255.255.255.255"
		for _, ad := range ads {
			if subnetBroadcast(ad.prefix()) == b {
				ok, local = true, ad.addr()
			}
		}
		if !ok {
			fail(w, 400, "Use 255.255.255.255 or the broadcast address of one of this PC's networks")
			return
		}
		bcast = b
	}
	if err := sendWakeToFn(mac, local, bcast, req.Port); err != nil {
		fail(w, 500, "Could not send: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sentTo": bcast.String() + ":" + itoa(req.Port), "mac": mac})
}

// ---- Wi-Fi ----

func (a *App) apiWifi(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.wifiInfo(r.URL.Query().Get("scan") == "1"))
}

// wifiInfo reads Wi-Fi state and names our own access points from the scan results.
func (a *App) wifiInfo(scan bool) WifiInfo {
	info := wifiFn(scan)
	if info.Networks == nil {
		info.Networks = []WifiBSS{}
	}
	// Name our own access points from the scan results (BSSIDs are usually the AP's MAC or close to it).
	_, _, hosts := a.sc().snapshot(-1)
	names := map[string]string{}
	for _, n := range info.Networks {
		if !n.Own {
			continue
		}
		for _, h := range hosts {
			if h.MAC != "" && len(h.MAC) == 17 && h.MAC[:14] == n.BSSID[:14] {
				names[n.BSSID] = firstNonEmpty(h.Custom, h.Name)
			}
		}
	}
	// Radios of access points found in the scan count as ours even with another SSID.
	for i := range info.Networks {
		n := &info.Networks[i]
		if h := apHostFor(n.BSSID, hosts); h != nil && !n.Own && (h.Type == typeAP || h.Type == typeRouter || h.Gateway) {
			n.Own = true
		}
		if n.Own && names[n.BSSID] == "" {
			if nm, _ := apName(*n, hosts); !strings.HasPrefix(nm, "Access point (") {
				names[n.BSSID] = nm
			}
		}
	}
	if info.Current != nil {
		info.Current.APName = names[info.Current.BSSID]
	}
	info.Advice = channelAdvice(&info, hosts)
	info.Suggestion = suggestionFromAdvice(info.Advice, info.Current)
	return info
}

// hostLabel is the short name used in Health lanes and events: the user's
// name, else the detected one, else the device type with the last part of
// the IP ("Access point (.250)"), else the IP.
func hostLabel(h *Host) string {
	if n := firstNonEmpty(h.Custom, h.Name); n != "" {
		return n
	}
	if t, ok := typeLabels[h.Type]; ok && h.Type != typeUnknown {
		ip := h.IP
		if i := strings.LastIndexByte(ip, '.'); i >= 0 && h.addr().Is4() {
			ip = ip[i:]
		}
		return t + " (" + ip + ")"
	}
	return h.IP
}

// firstSampleTime is when the oldest sample in the window was taken (zero
// time when there is none), so the page can say how long it has been
// collecting.
func firstSampleTime(ss []Sample) *time.Time {
	if len(ss) == 0 {
		return nil
	}
	min := ss[0].T
	for _, x := range ss {
		if x.T < min {
			min = x.T
		}
	}
	t := time.Unix(min, 0)
	return &t
}
