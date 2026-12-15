package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- 1 + 6: watched devices that go away stay watched; the monitor uses the last complete result

func TestOfflineDeviceStaysWatched(t *testing.T) {
	gw, nas := "192.0.2.1", "192.0.2.20"
	nasMAC := famMAC(t, "synology", 0x20) // a Synology: watched by default (NAS)
	alive := map[string]string{gw: "74:AC:B9:00:00:01", nas: nasMAC}
	var mu sync.Mutex
	fakeNet(t, nil)
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		m, ok := alive[dst.String()]
		return m, ok
	}
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		_, ok := alive[dst.String()]
		return 2, ok
	}
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: gw, Range: "192.0.2.1 - 192.0.2.30"}}
	}
	app, srv := newProfileApp(t)
	scan := func() {
		t.Helper()
		if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-30"}); c != 200 {
			t.Fatal(c, j)
		}
		waitIdle(t, srv)
		app.sc().Wait()
		app.bg.Wait()
	}
	hasTarget := func(label string) bool {
		for _, tg := range app.monitor.targets() {
			if tg.IP == nas {
				return true
			}
		}
		t.Logf("%s: targets %+v", label, app.monitor.targets())
		return false
	}
	scan()
	if h := app.sc().host(nas); h == nil || h.Type != typeNAS || !h.Watched {
		t.Fatalf("NAS not watched by default: %+v", h)
	}
	if !hasTarget("online") {
		t.Fatal("NAS not a monitor target")
	}
	// The NAS goes down: the next scan shows it as an offline row, still watched.
	mu.Lock()
	delete(alive, nas)
	mu.Unlock()
	scan()
	if h := app.sc().host(nas); h == nil || !h.Offline || !h.Watched || h.Type != typeNAS {
		t.Fatalf("offline NAS: %+v", h)
	}
	if !hasTarget("offline after one scan") {
		t.Fatal("offline NAS dropped from the monitor")
	}
	// A second scan: it is no longer an offline row, but the known list keeps it watched.
	scan()
	if !hasTarget("offline after two scans") {
		t.Fatal("NAS dropped after two scans")
	}
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.Local)
	app.monitor.tick(t0)
	app.monitor.mu.Lock()
	last := app.monitor.last
	app.monitor.mu.Unlock()
	key := "mac:" + nasMAC
	if ms, ok := last.S[key]; !ok || ms >= 0 {
		t.Fatalf("timeline should say down for %s: %v", key, last.S)
	}
	// Back: the monitor logs it.
	mu.Lock()
	alive[nas] = nasMAC
	mu.Unlock()
	app.monitor.tick(t0.Add(time.Minute))
	found := false
	for _, e := range app.events().recent(50) {
		if e.Kind == "online" && e.IP == nas && strings.Contains(e.Text, "back online") {
			found = true
		}
	}
	if !found {
		t.Errorf("no back-online event: %+v", app.events().recent(10))
	}
	// 6: while a scan runs, the results are half built; the monitor uses the last complete one.
	sc := app.sc()
	sc.mu.Lock()
	sc.prev, sc.hosts = sc.hosts, map[string]*Host{}
	sc.st.Running = true
	sc.mu.Unlock()
	gotNAS := false // (the gateway: the NAS itself is no longer in the result after two scans)
	for _, h := range sc.watchHosts() {
		if h.IP == gw {
			gotNAS = true
		}
	}
	sc.mu.Lock()
	sc.hosts, sc.st.Running = sc.prev, false
	sc.mu.Unlock()
	if !gotNAS {
		t.Error("watchHosts during a scan must use the last complete result")
	}
}

func TestDefaultWatchedByRole(t *testing.T) {
	for _, c := range []struct {
		h    Host
		want bool
	}{
		{Host{Type: typeNAS, Offline: true}, true},
		{Host{Type: typeAP}, true},
		{Host{Gateway: true, Type: typeRouter, Offline: true}, true},
		{Host{Type: typePhone}, false},
		{Host{Type: typeNAS, Self: true}, false},
	} {
		if got := defaultWatched(&c.h); got != c.want {
			t.Errorf("%+v: %v", c.h, got)
		}
	}
	k := &KnownDB{Devices: map[string]*KnownDevice{}}
	now := time.Now()
	no := false
	k.Devices["mac:A"] = &KnownDevice{IP: "10.0.0.2", MAC: "A", LastType: typeNAS, LastSeen: now.Add(-time.Hour)}
	k.Devices["mac:B"] = &KnownDevice{IP: "10.0.0.3", MAC: "B", LastType: typeNAS, LastSeen: now.Add(-40 * 24 * time.Hour)} // too old
	k.Devices["mac:C"] = &KnownDevice{IP: "10.0.0.4", MAC: "C", LastType: typeNAS, LastSeen: now, Watch: &no}               // unwatched by hand
	k.Devices["mac:D"] = &KnownDevice{IP: "10.0.0.5", MAC: "D", LastType: typePhone, LastSeen: now}
	k.Devices["mac:E"] = &KnownDevice{IP: "10.0.0.6", MAC: "E", LastType: typeAP, LastSeen: now, MergedInto: "mac:F"}
	got := k.watchedAbsent(map[string]bool{}, now)
	if len(got) != 1 || got[0].Key != "mac:A" {
		t.Errorf("watchedAbsent %+v", got)
	}
	if got := k.watchedAbsent(map[string]bool{"mac:A": true}, now); len(got) != 0 {
		t.Errorf("present devices come from the result: %+v", got)
	}
}

// ---- 2: identity ports for scans without ports; rule keys over the Common ports

func TestIdentityPortsWithoutPortScan(t *testing.T) {
	dir := t.TempDir()
	a := &Host{IP: "192.168.1.10", MAC: "00:11:22:00:00:0A", Vendor: "Acme", Ports: tports(80, 8080)}
	b := &Host{IP: "192.168.1.11", MAC: "00:11:22:00:00:0B", Vendor: "Acme", Ports: tports(80, 8080)}
	s := learnedScanner(t, dir, a, b)
	s.cache = loadDeviceCache(dir)
	for _, h := range []*Host{a, b} {
		s.cache.put(h, true, time.Now())
	}
	if err := s.SetType(a.IP, typeCamera); err != nil {
		t.Fatal(err)
	}
	if b.TypeSource != "learned" {
		t.Fatalf("b not learned: %s", b.TypeSource)
	}
	// A scan without ports: the previous result has the ports.
	s.mu.Lock()
	s.prev, s.hosts = s.hosts, map[string]*Host{}
	nb := &Host{IP: b.IP, MAC: b.MAC, Vendor: b.Vendor, Up: true, Ports: []Port{}}
	nb.finalize()
	s.applyMeta(nb)
	s.hosts[nb.IP] = nb
	s.mu.Unlock()
	if nb.Type != typeCamera || nb.TypeSource != "learned" {
		t.Errorf("discovery-only scan lost the learned type: %s %s", nb.Type, nb.TypeSource)
	}
	if len(nb.Ports) != 0 || nb.PortsScanned {
		t.Error("identity ports must never show as open ports")
	}
	if !defaultWatched(nb) == defaultWatched(b) {
		t.Error("watch default flipped")
	}
	// No previous result (restart): the device cache has the ports.
	s.mu.Lock()
	s.prev = nil
	nc := &Host{IP: b.IP, MAC: b.MAC, Vendor: b.Vendor, Up: true, Ports: []Port{}}
	nc.finalize()
	s.applyMeta(nc)
	s.mu.Unlock()
	if nc.TypeSource != "learned" {
		t.Errorf("cache identity ports not used: %s", nc.TypeSource)
	}
	// A look without ports keeps the cache's port data.
	s.cache.put(nc, false, time.Now())
	if e := s.cache.get(b.MAC, b.IP); e == nil || e.PortSig != "80,8080" || !e.Scanned {
		t.Errorf("cache lost the ports: %+v", e)
	}
	// Port-dependent recognition also uses them: a Samsung TV known by its remote ports.
	tv := &Host{IP: "192.168.1.30", MAC: "AC:5A:F0:00:00:30", Vendor: "Samsung", Up: true, Ports: []Port{}, identPorts: []int{8001, 8002}}
	tv.finalize()
	if tv.Type != typeTV || tv.Confidence != confLikely {
		t.Errorf("identity ports not used to recognise: %s %s", tv.Type, tv.Confidence)
	}
}

func TestLearnedKeyCommonPortsAndMigration(t *testing.T) {
	// The key only counts Common ports: an All-ports scan matches a rule from a Common scan.
	common := &Host{MAC: "00:11:22:00:00:01", PortsScanned: true, Ports: tports(80, 8080)}
	all := &Host{MAC: "00:11:22:00:00:02", PortsScanned: true, Ports: tports(80, 8080, 12345, 50001)}
	k1, _, _ := learnKey(common)
	k2, _, _ := learnKey(all)
	if k1 != k2 || k1 != "00:11:22|80,8080" {
		t.Errorf("keys %q %q", k1, k2)
	}
	if k, _, ok := learnKey(&Host{MAC: "00:11:22:00:00:03"}); ok || k != "" {
		t.Error("a device whose ports were never scanned has no key")
	}
	if k, _, ok := learnKey(&Host{MAC: "00:11:22:00:00:04", identPorts: []int{8080, 80, 9}}); !ok || k != "00:11:22|80,8080" {
		t.Errorf("identity ports key %q", k)
	}
	// Version 1 files: keys over all ports are recomputed; equal ones merge, disagreeing ones go.
	dir := t.TempDir()
	v1 := `{"version":1,"rules":[
{"key":"00:11:22|80,8080,12345","oui":"00:11:22","ports":"80,8080,12345","type":"camera","from":"A","sources":{"mac:00:11:22:00:00:0A":"camera"},"updated":"2026-12-10T10:00:00Z"},
{"key":"00:11:22|80,8080","oui":"00:11:22","ports":"80,8080","type":"camera","from":"B","sources":{"mac:00:11:22:00:00:0B":"camera"},"updated":"2026-12-11T10:00:00Z"},
{"key":"00:11:33|22,40000","oui":"00:11:33","ports":"22,40000","type":"pc","from":"C","sources":{"mac:00:11:33:00:00:0C":"pc"}},
{"key":"00:11:33|22","oui":"00:11:33","ports":"22","type":"nas","from":"D","sources":{"mac:00:11:33:00:00:0D":"nas"}}]}`
	os.WriteFile(filepath.Join(dir, learnedFile), []byte(v1), 0o644)
	l := loadLearned(dir)
	if l.count() != 1 {
		t.Fatalf("migrated rules: %d %+v", l.count(), l.Rules)
	}
	r := l.Rules["00:11:22|80,8080"]
	if r == nil || len(r.Sources) != 2 || r.From != "B" || r.Type != typeCamera {
		t.Errorf("merged rule %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(dir, learnedFile))
	var f struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(b, &f) != nil || f.Version != 2 {
		t.Errorf("file not rewritten as version 2: %.60s", b)
	}
}

// ---- 3: a saved range from another network

func TestEffectiveRange(t *testing.T) {
	home := []Adapter{{ID: "Wi-Fi", Prefix: "192.168.2.0/24", Range: "192.168.2.1 - 192.168.2.254", Gateway: "192.168.2.1"}}
	if r, ch := effectiveRange("192.168.2.1-50", home); ch || r != "192.168.2.1-50" {
		t.Errorf("fitting range changed: %q", r)
	}
	if r, ch := effectiveRange("10.0.0.1 - 10.0.0.254", home); !ch || r != "192.168.2.1 - 192.168.2.254" {
		t.Errorf("stale range: %q %v", r, ch)
	}
	if r, ch := effectiveRange("10.0.0.0/24, 192.168.2.100", home); ch || !strings.HasPrefix(r, "10.0.0.0/24") {
		t.Errorf("partly fitting range: %q %v", r, ch)
	}
	if r, ch := effectiveRange("", home); ch || r != "192.168.2.1 - 192.168.2.254" {
		t.Errorf("empty range: %q %v", r, ch)
	}
	if r, ch := effectiveRange("10.0.0.1-5", nil); ch || r != "10.0.0.1-5" {
		t.Errorf("no adapters: %q", r)
	}
	if _, ch := effectiveRange("not a range", home); ch {
		t.Error("a bad range is left for the scan to report")
	}
	// The page is told.
	fakeNet(t, nil)
	adaptersFn = func() []Adapter { return home }
	app, srv := newTestApp(t)
	app.mu.Lock()
	app.settings.Range, app.settings.Adapters = "10.9.8.1 - 10.9.8.254", []string{"Ethernet"} // adapter gone too
	app.mu.Unlock()
	_, info := call(t, srv, "GET", "/api/info?refresh=1", "secret-token", nil)
	if note, _ := info["rangeNote"].(string); !strings.Contains(note, "192.168.2.1 - 192.168.2.254") {
		t.Errorf("rangeNote %q", note)
	}
	if s := info["settings"].(map[string]any); s["range"] != "192.168.2.1 - 192.168.2.254" {
		t.Errorf("settings range %v", s["range"])
	}
}

// ---- 5: iPerf3 server: datagrams during the parameter exchange; queued streams closed

func freePortUDP(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if u, err := net.ListenUDP("udp4", &net.UDPAddr{Port: p}); err == nil {
			u.Close()
			return p
		}
	}
	t.Fatal("no free port")
	return 0
}

func TestIperfServerUDPDuringParams(t *testing.T) {
	app, _ := newTestApp(t)
	s := app.iperfSrv()
	port := freePortUDP(t)
	if err := s.start(port, false); err != nil {
		t.Fatal(err)
	}
	defer s.stop("test")
	addr := "127.0.0.1:" + strconv.Itoa(port)
	for round := 0; round < 5; round++ {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		cookie := iperfCookie()
		c.Write(cookie)
		if st, err := readState(c); err != nil || st != ipParamExchange {
			t.Fatalf("state %d %v", st, err)
		}
		// Datagrams from the peer while the server reads the parameters.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := net.Dial("udp4", addr)
			if err != nil {
				return
			}
			defer u.Close()
			buf := make([]byte, 64)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				putUDPHeader(buf, time.Now(), uint64(i), false)
				u.Write(buf)
				if i%7 == 0 {
					u.Write(udpHello(udpConnectMsg))
				}
			}
		}()
		time.Sleep(20 * time.Millisecond)
		p := iperfParams{UDP: true, Time: 1, Parallel: 1, Len: 1460, Bandwidth: 1 << 20}
		if err := writeJSONMsg(c, p.json()); err != nil {
			t.Fatal(err)
		}
		st, err := readState(c)
		time.Sleep(20 * time.Millisecond)
		close(stop)
		wg.Wait()
		if err != nil || st != ipCreateStreams {
			t.Fatalf("after params: %d %v", st, err)
		}
		c.Close()
		for i := 0; i < 200; i++ {
			s.mu.Lock()
			busy := s.cur != nil
			s.mu.Unlock()
			if !busy {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func TestIperfServerClosesQueuedStreams(t *testing.T) {
	app, _ := newTestApp(t)
	s := app.iperfSrv()
	port := freePortUDP(t)
	if err := s.start(port, false); err != nil {
		t.Fatal(err)
	}
	defer s.stop("test")
	addr := "127.0.0.1:" + strconv.Itoa(port)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cookie := iperfCookie()
	c.Write(cookie)
	readState(c)
	p := iperfParams{Time: 1, Parallel: 1, Len: 128 << 10}
	writeJSONMsg(c, p.json())
	if st, _ := readState(c); st != ipCreateStreams {
		t.Fatalf("state %d", st)
	}
	// Three stream connections for a one-stream test: two stay queued.
	var extra []net.Conn
	for i := 0; i < 3; i++ {
		d, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		d.Write(cookie)
		extra = append(extra, d)
	}
	time.Sleep(300 * time.Millisecond)
	c.Close() // the client goes away: the test ends
	closed := 0
	for _, d := range extra {
		d.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1<<16)
		for {
			if _, err := d.Read(buf); err != nil {
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					closed++
				}
				break
			}
		}
		d.Close()
	}
	if closed != 3 {
		t.Errorf("%d of 3 stream connections closed by the server", closed)
	}
}

// ---- 7: current channel score

func TestCurrentChannelScore(t *testing.T) {
	nets := []WifiBSS{
		{SSID: "Mine", BSSID: "aa:00:00:00:00:01", Band: "2.4 GHz", Channel: 1, RSSI: -40, Own: true},
		{SSID: "N1", BSSID: "bb:00:00:00:00:01", Band: "2.4 GHz", Channel: 1, RSSI: -50},
		{SSID: "N2", BSSID: "bb:00:00:00:00:02", Band: "2.4 GHz", Channel: 2, RSSI: -55},
	}
	cur := &WifiConn{SSID: "Mine", BSSID: "aa:00:00:00:00:01", Band: "2.4 GHz", Channel: 1}
	adv := channelAdvice(&WifiInfo{Available: true, Connected: true, Current: cur, Networks: nets}, nil)
	var b *BandAdvice
	for i := range adv.Bands {
		if adv.Bands[i].Band == "2.4 GHz" {
			b = &adv.Bands[i]
		}
	}
	if b == nil || b.Current == nil || b.Current.Channel != 1 {
		t.Fatalf("no current score: %+v", adv.Bands)
	}
	if b.Channel == 1 || b.Score-b.Current.Score < 15 {
		t.Errorf("busy channel 1 should score well below the best: best %d (%d), current %d", b.Channel, b.Score, b.Current.Score)
	}
	// Its own access point does not count against the current channel.
	alone := currentChannelScore(cur, nets[:1])
	if alone == nil || alone.Score != 100 {
		t.Errorf("own AP counted: %+v", alone)
	}
	if currentChannelScore(nil, nets) != nil {
		t.Error("not connected: no score")
	}
}

// ---- 9: unknown networks get their own profile

func TestUnknownNetworkNewProfile(t *testing.T) {
	gw := "192.0.2.1"
	var mu sync.Mutex
	gwMAC := "74:AC:B9:00:00:01"
	fakeNet(t, nil)
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if dst.String() == gw {
			return gwMAC, true
		}
		return "", false
	}
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { return -1, false }
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: gw, Range: "192.0.2.1 - 192.0.2.5"}}
	}
	app, srv := newProfileApp(t)
	setGW := func(m string) { mu.Lock(); gwMAC = m; mu.Unlock() }
	app.autoSwitch() // home learns its router
	if app.profiles.find("home").GatewayMAC != "74:AC:B9:00:00:01" {
		t.Fatal("home did not learn its gateway")
	}
	// Another router: a new profile, switched to, with a banner and an event.
	setGW("00:11:32:00:00:99")
	app.autoSwitch()
	if len(app.profiles.Profiles) != 2 || app.profiles.Active == "home" {
		t.Fatalf("no new profile: %+v", app.profiles)
	}
	np := app.profiles.active()
	if np.GatewayMAC != "00:11:32:00:00:99" || !np.Auto || !strings.HasSuffix(np.Name, "192.0.2.0/24") {
		t.Errorf("new profile %+v", np)
	}
	_, st := call(t, srv, "GET", "/api/state?rev=-1", "secret-token", nil)
	ban, _ := st["netBanner"].(map[string]any)
	if ban == nil || ban["kind"] != "new" || ban["previousName"] != "Home" || st["profile"] != np.ID {
		t.Fatalf("banner %v profile %v", ban, st["profile"])
	}
	evOK := false
	for _, e := range app.events().recent(10) {
		if e.Kind == "profile" && strings.Contains(e.Text, "New network") {
			evOK = true
		}
	}
	if !evOK {
		t.Error("no event")
	}
	// Never a second profile for the same router.
	app.autoSwitch()
	if len(app.profiles.Profiles) != 2 {
		t.Error("second profile for the same router")
	}
	// Rename through the banner.
	if c, _ := call(t, srv, "POST", "/api/netbanner", "secret-token", map[string]string{"action": "rename", "name": "Cafe"}); c != 200 {
		t.Fatal("rename", c)
	}
	if app.profiles.find(np.ID).Name != "Cafe" {
		t.Error("not renamed")
	}
	// A third router: then "use Home instead" moves the router to Home and deletes the empty profile.
	setGW("00:11:32:00:00:77")
	app.autoSwitch()
	third := app.profiles.active()
	if third.ID == np.ID || third.ID == "home" {
		t.Fatalf("third network: %+v", third)
	}
	_, st = call(t, srv, "GET", "/api/state?rev=-1", "secret-token", nil)
	if ban, _ = st["netBanner"].(map[string]any); ban == nil || ban["previousName"] != "Cafe" {
		t.Fatalf("banner %v", ban)
	}
	if c, _ := call(t, srv, "POST", "/api/netbanner", "secret-token", map[string]string{"action": "use"}); c != 200 {
		t.Fatal("use", c)
	}
	cafe := app.profiles.find(np.ID)
	if app.profiles.Active != np.ID || !containsFold(cafe.OtherGateways, "00:11:32:00:00:77") || app.profiles.find(third.ID) != nil {
		t.Errorf("use: active %s, cafe %+v, third still there %v", app.profiles.Active, cafe, app.profiles.find(third.ID) != nil)
	}
	if _, err := os.Stat(profileDir(app.rootDir, third.ID)); !os.IsNotExist(err) {
		t.Error("empty profile folder not deleted")
	}
	app.autoSwitch() // that router now means Cafe: no banner, no new profile
	if app.profiles.Active != np.ID || len(app.profiles.Profiles) != 2 {
		t.Errorf("after use: %+v", app.profiles)
	}
	// Back home: switches by itself.
	setGW("74:AC:B9:00:00:01")
	app.autoSwitch()
	if app.profiles.Active != "home" {
		t.Error("did not switch back home")
	}
	// At the cap of 20 profiles: stay, banner with only "use".
	for i := len(app.profiles.Profiles); i < maxProfiles; i++ {
		app.mu.Lock()
		app.profiles.Profiles = append(app.profiles.Profiles, Profile{ID: "p" + strconv.Itoa(i), Name: "P" + strconv.Itoa(i)})
		app.mu.Unlock()
	}
	setGW("00:11:32:00:00:55")
	app.autoSwitch()
	_, st = call(t, srv, "GET", "/api/state?rev=-1", "secret-token", nil)
	ban, _ = st["netBanner"].(map[string]any)
	if app.profiles.Active != "home" || len(app.profiles.Profiles) != maxProfiles || ban == nil || ban["kind"] != "cap" {
		t.Errorf("cap: active %s, %d profiles, banner %v", app.profiles.Active, len(app.profiles.Profiles), ban)
	}
	if c, _ := call(t, srv, "POST", "/api/netbanner", "secret-token", map[string]string{"action": "use"}); c != 200 || !containsFold(app.profiles.find("home").OtherGateways, "00:11:32:00:00:55") {
		t.Error("cap use")
	}
	if c, _ := call(t, srv, "POST", "/api/netbanner", "secret-token", map[string]string{"action": "dismiss"}); c != 400 {
		t.Error("nothing to answer")
	}
}

// ---- 10: rotating private MACs

func TestDistinctiveNames(t *testing.T) {
	generic := []string{"iPhone", "iPhone-2", "iPad", "Android", "Galaxy-S23", "galaxy s23 ultra", "MacBook-Pro", "MacBook-Air.local", "localhost",
		"espressif", "1234", "abc", "Pixel-7a", "Redmi-Note-12", "android.lan", "ipad.fritz.box", "iPhone 15 Pro Max", "Surface-Pro-9"}
	for _, n := range generic {
		if nn := normName(n); !nameIsGeneric(nn) {
			t.Errorf("%q (%q) should be generic", n, nn)
		}
	}
	// Review RV10: room names count as generic too ("KITCHEN-IPAD", "office-laptop" now are).
	for _, n := range []string{"KITCHEN-IPAD", "office-laptop.home.arpa"} {
		if !nameIsGeneric(normName(n)) {
			t.Errorf("%q should be generic", n)
		}
	}
	distinct := map[string]string{"Martas-Tablet.local": "martas-tablet", "android-3f2a9c1d7e6b5a40": "android-3f2a9c1d7e6b5a40",
		"Ma-MacBook-Pro": "ma-macbook-pro"}
	for in, want := range distinct {
		nn := normName(in)
		if nn != want || nameIsGeneric(nn) {
			t.Errorf("%q: %q generic=%v", in, nn, nameIsGeneric(nn))
		}
	}
	h := &Host{MAC: "06:00:00:00:00:01", Names: []NameEntry{{"http", "Hallway tablet web"}, {"mdns", "iPhone.local"}, {"netbios", "MARTAS-TABLET"}}}
	if got := distinctiveName(h); got != "netbios:martas-tablet" { // the key carries the name family
		t.Errorf("distinctiveName %q", got)
	}
	h.MAC = "00:11:22:00:00:01" // a real MAC is identity enough
	if distinctiveName(h) != "" {
		t.Error("only private MACs")
	}
}

func TestPrivateMACMatchedByName(t *testing.T) {
	dir := t.TempDir()
	mk := func(ip, mac string, names ...string) *Host {
		h := &Host{IP: ip, MAC: mac, Vendor: "Private address", Up: true, Ports: []Port{}}
		for _, n := range names {
			h.Names = append(h.Names, NameEntry{"mdns", n})
		}
		return h
	}
	h1 := mk("192.168.1.50", "06:00:00:00:00:01", "Martas-Tablet.local")
	s := learnedScanner(t, dir, h1)
	s.known.add([]*Host{h1}, false)
	if err := s.SetMeta(h1.IP, "Hall tablet", "by the door"); err != nil {
		t.Fatal(err)
	}
	tr := true
	if err := s.SetFlags(h1.IP, &tr, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetType(h1.IP, typePhone); err != nil {
		t.Fatal(err)
	}
	firstSeen := s.known.metaAll(h1).FirstSeen
	// The tablet comes back with a new private MAC.
	h2 := mk("192.168.1.61", "06:00:00:00:00:02", "Martas-Tablet.local")
	s.mu.Lock()
	s.hosts = map[string]*Host{}
	h2.finalize()
	h2.New = s.isNew(h2)
	s.applyMeta(h2)
	s.hosts[h2.IP] = h2
	s.mu.Unlock()
	// Review RV10: name, notes and type carry over; trust does not (it waits for the user), so a
	// device that was trusted still counts as new until confirmed.
	if !h2.New || h2.Custom != "Hall tablet" || h2.Trusted || !h2.TrustPending || h2.TypeSource != "user" || h2.NameMatched != "06:00:00:00:00:01" {
		t.Fatalf("not matched by name: new=%v custom=%q trusted=%v pending=%v type=%s matched=%q", h2.New, h2.Custom, h2.Trusted, h2.TrustPending, h2.TypeSource, h2.NameMatched)
	}
	s.known.add([]*Host{h2}, true) // end of the scan: the entry moves to the new MAC
	d2 := s.known.Devices["mac:06:00:00:00:00:02"]
	d1 := s.known.Devices["mac:06:00:00:00:00:01"]
	if d2 == nil || d2.Custom != "Hall tablet" || d2.Notes != "by the door" || d2.Trusted || !d2.TrustPending || d2.Type != typePhone || !d2.FirstSeen.Equal(firstSeen) || len(d2.MergedFrom) != 1 {
		t.Fatalf("merged entry %+v", d2)
	}
	if !s.known.isNew(h2) {
		t.Error("trust pending: still new until confirmed")
	}
	tr2 := true
	if err := s.SetFlags(h2.IP, &tr2, nil); err != nil {
		t.Fatal(err)
	}
	if s.known.isNew(h2) || !s.known.Devices["mac:06:00:00:00:00:02"].Trusted || s.known.Devices["mac:06:00:00:00:00:02"].TrustPending {
		t.Error("confirming by ticking Trusted")
	}
	if d1 == nil || d1.MergedInto != "mac:06:00:00:00:00:02" {
		t.Fatalf("old entry kept for history: %+v", d1)
	}
	if m := s.known.metaAll(h2); !m.Found || len(m.MergedFrom) != 1 {
		t.Errorf("meta after merge %+v", m)
	}
	// Two devices online at once with that name: different devices, nothing merged.
	a := mk("192.168.1.70", "06:00:00:00:00:03", "Martas-Tablet")
	b := mk("192.168.1.71", "06:00:00:00:00:04", "Martas-Tablet")
	s.mu.Lock()
	s.hosts = map[string]*Host{a.IP: a, b.IP: b}
	newA, newB := s.isNew(a), s.isNew(b)
	s.applyMeta(a)
	s.mu.Unlock()
	if !newA || !newB || a.Custom != "" {
		t.Errorf("same name online twice must not match: %v %v %q", newA, newB, a.Custom)
	}
	s.known.add([]*Host{a, b}, false)
	if s.known.Devices["mac:06:00:00:00:00:02"].MergedInto != "" {
		t.Error("merged although two were online")
	}
	// The known entry's own device online at the same time: no match either.
	c := mk("192.168.1.72", "06:00:00:00:00:05", "Martas-Tablet")
	s.known.Devices["mac:06:00:00:00:00:03"].NameKey, s.known.Devices["mac:06:00:00:00:00:04"].NameKey = "", ""
	s.mu.Lock()
	s.hosts = map[string]*Host{h2.IP: h2, c.IP: c}
	matched := !s.isNew(c)
	s.mu.Unlock()
	if matched {
		t.Error("matched while the known device is online")
	}
	// A generic name never matches.
	g1 := mk("192.168.1.80", "06:00:00:00:00:06", "iPhone.local")
	s.known.add([]*Host{g1}, false)
	g2 := mk("192.168.1.81", "06:00:00:00:00:07", "iPhone.local")
	s.mu.Lock()
	s.hosts = map[string]*Host{g2.IP: g2}
	if !s.isNew(g2) {
		t.Error("generic name matched")
	}
	s.mu.Unlock()
	// Two known entries with one name: ambiguous, no match.
	k := &KnownDB{Devices: map[string]*KnownDevice{
		"mac:06:00:00:00:00:10": {MAC: "06:00:00:00:00:10", NameKey: "den-pc"},
		"mac:06:00:00:00:00:11": {MAC: "06:00:00:00:00:11", NameKey: "den-pc"}}}
	if _, d := k.byNameLocked("den-pc", nil, nil); d != nil {
		t.Error("ambiguous name matched")
	}
}

// ---- 11: folder lock, read-only mode, sync folders

func TestFolderLock(t *testing.T) {
	root := t.TempDir()
	old := computerNameFn
	defer func() { computerNameFn = old }()
	computerNameFn = func() string { return "PC-ONE" }
	now := time.Now()
	if otherLiveLock(root, now) != nil {
		t.Fatal("no lock yet")
	}
	stop := startFolderLock(root)
	if l := readFolderLock(root); l == nil || l.Computer != "PC-ONE" || l.PID != os.Getpid() {
		t.Fatalf("lock %+v", l)
	}
	if otherLiveLock(root, now) != nil {
		t.Error("our own computer's lock is not another's")
	}
	computerNameFn = func() string { return "PC-TWO" }
	if l := otherLiveLock(root, time.Now()); l == nil || l.Computer != "PC-ONE" {
		t.Errorf("the other PC's fresh lock: %+v", l)
	}
	if otherLiveLock(root, time.Now().Add(4*time.Minute)) != nil {
		t.Error("a lock without a heartbeat for 3 minutes is stale")
	}
	computerNameFn = func() string { return "PC-ONE" }
	stop()
	if _, err := os.Stat(filepath.Join(root, lockFileName)); !os.IsNotExist(err) {
		t.Error("lock not deleted on exit")
	}
	// Someone else's lock is never deleted by us.
	writeJSONAtomicAlways(filepath.Join(root, lockFileName), FolderLock{Computer: "PC-TWO", PID: 1, Heartbeat: time.Now()})
	releaseFolderLock(root)
	if readFolderLock(root) == nil {
		t.Error("deleted another PC's lock")
	}
}

func TestReadOnlyMode(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app, srv := newProfileApp(t)
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-3"})
	waitIdle(t, srv)
	app.sc().Wait()
	app.bg.Wait()
	app.lockOther = &FolderLock{Computer: "PC-TWO", Started: time.Now(), Heartbeat: time.Now()}
	readOnlyMode.Store(true)
	defer readOnlyMode.Store(false)
	snapshot := func() map[string]time.Time {
		m := map[string]time.Time{}
		filepath.Walk(app.rootDir, func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				m[p] = fi.ModTime()
			}
			return nil
		})
		return m
	}
	before := snapshot()
	_, info := call(t, srv, "GET", "/api/info", "secret-token", nil)
	if info["readOnly"] != true || info["lockAsk"] != true || info["lockOther"].(map[string]any)["computer"] != "PC-TWO" {
		t.Fatalf("info %v %v %v", info["readOnly"], info["lockAsk"], info["lockOther"])
	}
	time.Sleep(20 * time.Millisecond)
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-3"})
	waitIdle(t, srv)
	app.sc().Wait()
	app.bg.Wait()
	if c, j := call(t, srv, "POST", "/api/device/meta", "secret-token", map[string]string{"ip": "192.0.2.1", "name": "x"}); c != 400 || !strings.Contains(j["error"].(string), "Read-only") {
		t.Errorf("meta in read-only: %d %v", c, j)
	}
	if c, _ := call(t, srv, "POST", "/api/settings", "secret-token", map[string]any{"showOffline": false}); c != 200 {
		t.Errorf("settings in read-only must work for the session: %d", c)
	}
	app.logEvent(Event{Kind: "test", Text: "session only"})
	app.monitor.tick(time.Now())
	after := snapshot()
	for p, t0 := range after {
		if b, ok := before[p]; !ok || !b.Equal(t0) {
			t.Errorf("written in read-only mode: %s", p)
		}
	}
	found := false
	for _, e := range app.events().recent(20) {
		if e.Text == "session only" {
			found = true
		}
	}
	if !found {
		t.Error("events of the session are lost")
	}
	if c, _ := call(t, srv, "POST", "/api/lock", "secret-token", map[string]string{"action": "readonly"}); c != 200 {
		t.Error("answer")
	}
	if _, info = call(t, srv, "GET", "/api/info", "secret-token", nil); info["lockAsk"] != false {
		t.Error("still asking after the answer")
	}
	if c, _ := call(t, srv, "POST", "/api/lock", "secret-token", map[string]string{"action": "x"}); c != 400 {
		t.Error("bad action")
	}
}

func TestSyncServiceOf(t *testing.T) {
	for dir, want := range map[string]string{
		`C:\Users\x\Dropbox\Tools\IP Scanner`: "Dropbox",
		`C:\Users\x\Dropbox (Firma)\Tools`:    "Dropbox",
		`C:\Users\x\OneDrive - Company\Apps`:  "OneDrive",
		`G:\My Drive\Tools`:                   "Google Drive",
		`C:\Users\x\Google Drive\Tools`:       "Google Drive",
		"/home/x/Dropbox/tools":               "Dropbox",
		`C:\Tools\IP Scanner`:                 "",
	} {
		if got := syncServiceOf(strings.ReplaceAll(dir, `\`, string(filepath.Separator))); got != want && filepath.Separator == '\\' {
			t.Errorf("%s: %q want %q", dir, got, want)
		} else if filepath.Separator == '/' && !strings.Contains(dir, `\`) && got != want {
			t.Errorf("%s: %q want %q", dir, got, want)
		}
	}
	// Markers in a parent folder.
	root := t.TempDir()
	sub := filepath.Join(root, "Synced", "Tools", "IPScanner")
	os.MkdirAll(sub, 0o755)
	if syncServiceOf(sub) != "" {
		t.Fatal("no marker yet")
	}
	os.WriteFile(filepath.Join(root, "Synced", "desktop.ini"), []byte("[.ShellClassInfo]\r\nIconResource=C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe,0\r\n"), 0o644)
	if got := syncServiceOf(sub); got != "OneDrive" {
		t.Errorf("desktop.ini marker: %q", got)
	}
	os.Mkdir(filepath.Join(root, "Synced", "Tools", ".dropbox"), 0o755)
	if got := syncServiceOf(sub); got != "Dropbox" {
		t.Errorf(".dropbox marker: %q", got)
	}
}

// ---- audit P0: a damaged file is kept, never overwritten; a failed save keeps the old file

func TestCorruptFilesAreKept(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		knownFile:        `{"version":4,"devices":{"mac:00:11:22:00:00:01":{"customName":"Office NAS"`,
		learnedFile:      `{"version":2,"rules":[{"key"`,
		iperfHistoryFile: `{"version":1,"entries":[{"t":`,
		settingsFile:     `{"range":"192.168.1.1 - 192.168.1.254",`,
	}
	for name, body := range cases {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	k := loadKnown(dir)
	k.add([]*Host{{IP: "192.168.1.5", MAC: "00:11:22:00:00:05", Up: true}}, false)
	if err := k.save(); err != nil {
		t.Fatal(err)
	}
	loadLearned(dir)
	loadIperfHistory(dir)
	loadSettings(dir)
	for name, body := range cases {
		m, _ := filepath.Glob(filepath.Join(dir, name+".corrupt-*"))
		if len(m) != 1 {
			t.Errorf("%s: damaged file not kept: %v", name, m)
			continue
		}
		if b, _ := os.ReadFile(m[0]); string(b) != body {
			t.Errorf("%s: kept copy differs", name)
		}
	}
	// A save that fails half-way leaves the old file untouched and no temp file behind.
	p := filepath.Join(dir, "x.json")
	if err := writeJSONAtomic(p, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	old := syncFileFn
	syncFileFn = func(*os.File) error { return os.ErrClosed }
	err := writeJSONAtomic(p, map[string]int{"a": 2})
	syncFileFn = old
	if err == nil {
		t.Fatal("failed save reported success")
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), `"a": 1`) {
		t.Errorf("old file damaged: %s", b)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
	// Many saves of one file at once: always a complete file.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			writeJSONAtomic(p, map[string]any{"i": i, "pad": strings.Repeat("x", 5000*i)})
		}(i)
	}
	wg.Wait()
	var v map[string]any
	if b, _ := os.ReadFile(p); json.Unmarshal(b, &v) != nil {
		t.Error("concurrent saves left a broken file")
	}
}

func TestCorruptProfilesListRebuilt(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"home", "office", "cafe-2"} {
		os.MkdirAll(profileDir(root, id), 0o755)
	}
	os.WriteFile(filepath.Join(root, profilesFile), []byte(`{"active":"office","profiles":[{"id":"home"`), 0o644)
	pf, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.Profiles) != 3 || pf.find("office") == nil || pf.find("cafe-2") == nil || pf.Active != "home" {
		t.Errorf("rebuilt %+v", pf)
	}
	if m, _ := filepath.Glob(filepath.Join(root, profilesFile+".corrupt-*")); len(m) != 1 {
		t.Error("damaged profile list not kept")
	}
}

// ---- audit P1: a stopped or incomplete check never says Good

func TestStoppedCheckNeverGood(t *testing.T) {
	r := newReport()
	r.item("conn").Status = stPass
	r.Stopped = true
	r.finish()
	if r.Verdict != "incomplete" || r.VerdictText != "Incomplete" || r.NotRun != len(checkSteps)-1 || !strings.Contains(r.countsText(), "not run") {
		t.Errorf("stopped after one step: %s %s %d %q", r.Verdict, r.VerdictText, r.NotRun, r.countsText())
	}
	if !strings.Contains(r.Summary, "Result: Incomplete") {
		t.Errorf("summary %q", r.Summary)
	}
	page, _ := reportHTML(r)
	if !strings.Contains(string(page), "v-incomplete") || strings.Contains(string(page), ">Good<") {
		t.Error("report page")
	}
	// Stopped before anything ran.
	e := newReport()
	e.Stopped = true
	e.finish()
	if e.Verdict != "incomplete" {
		t.Errorf("nothing ran: %s", e.Verdict)
	}
	// A problem found before stopping is still a problem.
	p := newReport()
	p.item("conn").Status = stFail
	p.finish()
	if p.Verdict != "problems" {
		t.Errorf("problem then stop: %s", p.Verdict)
	}
	// Steps the check decided to skip (no Wi-Fi adapter) are not "not run".
	g := newReport()
	for _, it := range g.Items {
		it.Status = stPass
	}
	g.item("wifi").Status = stSkip
	g.finish()
	if g.Verdict != "good" || g.NotRun != 0 {
		t.Errorf("legit skip: %s %d", g.Verdict, g.NotRun)
	}
}

// FuzzNameMatch: any device name: normalising and judging it never panics, and the result is
// stable (normalising twice gives the same).
func FuzzNameMatch(f *testing.F) {
	for _, s := range []string{"Martas-Tablet.local", "iPhone", "android-3f2a9c1d7e6b5a40", "", ".", "a.b.c.fritz.box", "ÄÖÜ-PC", "\x00\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := normName(s)
		if normName(n) != n && !strings.Contains(n, ".") {
			t.Fatalf("not stable: %q -> %q -> %q", s, n, normName(n))
		}
		_ = nameIsGeneric(n)
		_ = distinctiveName(&Host{MAC: "06:00:00:00:00:01", Names: []NameEntry{{"mdns", s}}})
	})
}

// FuzzStoredFiles: whatever bytes are in a stored file (Dropbox conflicts, truncation, another
// version), loading never panics and never leaves an unusable structure.
func FuzzStoredFiles(f *testing.F) {
	f.Add([]byte(`{"version":4,"devices":{"mac:00:11:22:00:00:01":{"ip":"1.2.3.4"}}}`))
	f.Add([]byte(`{"version":1,"rules":[{"key":"00:11:22|80","oui":"00:11:22","ports":"80","type":"camera"}]}`))
	f.Add([]byte(`{"active":"x","profiles":[{"id":"home","name":"Home"}]}`))
	f.Add([]byte(`{"computer":"PC","pid":1,"heartbeat":"2026-12-15T10:00:00Z"}`))
	f.Add([]byte(`{"version":1,"rules":null}`))
	// RV9: null entries anywhere a pointer is stored.
	f.Add([]byte(`{"version":4,"devices":{"mac:00:11:22:00:00:01":null,"ip:192.0.2.9":null}}`))
	f.Add([]byte(`{"version":2,"entries":{"mac:00:11:22:00:00:01":null}}`))
	f.Add([]byte(`{"version":1,"rules":[null,{"key":null}]}`))
	f.Add([]byte(`{"hosts":[null]}`))
	f.Add([]byte(`{"active":"home","profiles":[null,{"id":"home","name":"Home","gateways":null}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		dir := t.TempDir()
		for _, name := range []string{knownFile, learnedFile, profilesFile, lockFileName, settingsFile, iperfHistoryFile, lastFile, deviceCacheFile} {
			os.WriteFile(filepath.Join(dir, name), b, 0o644)
		}
		if k := loadKnown(dir); k.Devices == nil {
			t.Fatal("nil devices")
		}
		k := loadKnown(dir)
		k.watchedAbsent(nil, time.Now())
		l := loadLearned(dir)
		if l.Rules == nil {
			t.Fatal("nil rules")
		}
		l.views()
		if pf, err := loadProfiles(dir); err == nil && (pf == nil || pf.active() == nil) {
			t.Fatal("no active profile")
		}
		readFolderLock(dir)
		loadSettings(dir)
		loadIperfHistory(dir)
		loadLast(dir)
		c := loadDeviceCache(dir)
		for k := range c.Entries {
			if c.Entries[k] == nil {
				t.Fatal("nil cache entry kept")
			}
		}
		c.get("00:11:22:00:00:01", "192.0.2.9")
		c.mu.Lock()
		c.trimLocked()
		c.mu.Unlock()
	})
}

// ---- audit P1: a monitor tick that spans a profile switch writes nothing into the new profile

func TestMonitorTickDuringProfileSwitch(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { time.Sleep(300 * time.Millisecond); return -1, false }
	done := make(chan struct{})
	go func() { app.monitor.tick(time.Now()); close(done) }()
	time.Sleep(100 * time.Millisecond)
	app.switchProfile("office", "")
	<-done
	if m, _ := filepath.Glob(filepath.Join(profileDir(app.rootDir, "office"), monitorDir, "*")); len(m) != 0 {
		t.Errorf("home's sample written into office: %v", m)
	}
	for _, e := range app.events().recent(20) {
		if e.Kind == "gw-down" || e.Kind == "offline" {
			t.Errorf("home's event in office: %+v", e)
		}
	}
	// The next tick in office works normally.
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { return 1, true }
	app.monitor.tick(time.Now())
	if m, _ := filepath.Glob(filepath.Join(profileDir(app.rootDir, "office"), monitorDir, "*")); len(m) != 1 {
		t.Errorf("office's own sample missing: %v", m)
	}
}
