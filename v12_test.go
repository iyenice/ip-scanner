package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- profiles ----------

func TestProfilesMigration(t *testing.T) {
	root := t.TempDir()
	// 1.1 files next to the exe.
	s := defaultSettings()
	s.Range, s.Watch, s.PublicIP = "192.168.2.1-254", true, false
	if err := saveSettings(root, s); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, lastFile), []byte(`{"hosts":[]}`), 0o644)
	os.WriteFile(filepath.Join(root, knownFile), []byte(`{"devices":{}}`), 0o644)
	os.MkdirAll(filepath.Join(root, historyDir), 0o755)
	os.WriteFile(filepath.Join(root, historyDir, "scan-20261201-100000.json"), []byte(`{}`), 0o644)

	pf, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.Profiles) != 1 || pf.Active != "home" || pf.Profiles[0].Name != "Home" {
		t.Fatalf("%+v", pf)
	}
	if !pf.Global.Watch || pf.Global.PublicIP {
		t.Errorf("global prefs not taken over: %+v", pf.Global)
	}
	home := profileDir(root, "home")
	for _, f := range []string{settingsFile, lastFile, knownFile, filepath.Join(historyDir, "scan-20261201-100000.json")} {
		if _, err := os.Stat(filepath.Join(home, f)); err != nil {
			t.Errorf("%s not moved: %v", f, err)
		}
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Errorf("%s still next to the exe", f)
		}
	}
	if got := loadSettings(home); got.Range != "192.168.2.1-254" {
		t.Errorf("settings lost: %+v", got)
	}
	// Second start reads the file instead of migrating again.
	pf2, err := loadProfiles(root)
	if err != nil || pf2.Active != "home" || len(pf2.Profiles) != 1 {
		t.Errorf("%+v %v", pf2, err)
	}
	if id := profileID("Office 2. floor!", []Profile{{ID: "office-2-floor"}}); id != "office-2-floor-2" {
		t.Error(id)
	}
	if profileID("ÇŞ", nil) != "network" {
		t.Error("non-ASCII name")
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 41), "a\nb"} {
		if _, err := validProfileName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// newProfileApp is a test app with profiles enabled.
func newProfileApp(t *testing.T) (*App, *httptest.Server) {
	app, srv := newTestApp(t)
	root := t.TempDir()
	pf, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	app.rootDir, app.profiles = root, pf
	app.dataDir = profileDir(root, "home")
	app.scanner = app.newScannerFor(app.dataDir)
	app.monitor = newMonitor(app)
	app.monitor.setDir(app.dataDir)
	return app, srv
}

func TestProfilesAPIAndAutoSwitch(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.10"}}
	}
	app, srv := newProfileApp(t)
	// A scan learns the gateway MAC for "home".
	c, _ := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-10", ScanPorts: false})
	if c != 200 {
		t.Fatal(c)
	}
	waitIdle(t, srv)
	app.sc().Wait()
	if app.profiles.find("home").GatewayMAC != "74:AC:B9:00:00:01" {
		t.Fatalf("gateway not learned: %+v", app.profiles.Profiles)
	}
	// Add "Office": becomes active, own folder, empty results.
	c, r := call(t, srv, "POST", "/api/profiles", "secret-token", map[string]any{"name": "Office"})
	if c != 200 || r["active"] != "office" {
		t.Fatalf("%d %v", c, r)
	}
	if _, err := os.Stat(profileDir(app.rootDir, "office")); err != nil {
		t.Error("office folder")
	}
	_, st := call(t, srv, "GET", "/api/state", "secret-token", nil)
	if hs, _ := st["hosts"].([]any); len(hs) != 0 {
		t.Errorf("office should start empty, has %d", len(hs))
	}
	if c, _ := call(t, srv, "POST", "/api/profiles", "secret-token", map[string]any{"name": "office"}); c != 400 {
		t.Error("duplicate name accepted")
	}
	// The PC is still on the home network: autoSwitch goes back to "home".
	app.autoSwitch()
	if app.profiles.Active != "home" || !strings.HasSuffix(app.dir(), "home") {
		t.Errorf("auto switch: active %s dir %s", app.profiles.Active, app.dir())
	}
	evs := app.events().recent(10)
	if len(evs) == 0 || !strings.Contains(evs[0].Text, "Switched to profile Home") {
		t.Errorf("events %+v", evs)
	}
	_, st = call(t, srv, "GET", "/api/state", "secret-token", nil)
	if hs, _ := st["hosts"].([]any); len(hs) == 0 {
		t.Error("home results not restored")
	}
	if c, _ := call(t, srv, "POST", "/api/profiles/switch", "secret-token", map[string]any{"id": "../x"}); c != 400 {
		t.Error("bad id accepted")
	}
	// Global settings stay global across profiles.
	call(t, srv, "POST", "/api/settings", "secret-token", map[string]any{"monitorInternet": true})
	call(t, srv, "POST", "/api/profiles/switch", "secret-token", map[string]any{"id": "office"})
	_, info := call(t, srv, "GET", "/api/info", "secret-token", nil)
	if info["settings"].(map[string]any)["monitorInternet"] != true {
		t.Error("monitorInternet not app-wide")
	}
}

// ---------- events, monitor, health ----------

func TestEventsAndDurations(t *testing.T) {
	l := newEventLog(t.TempDir())
	for i := 0; i < eventsKeep+150; i++ {
		l.add(Event{Kind: "online", Text: "e" + strconv.Itoa(i)})
	}
	r := l.recent(3)
	if len(r) != 3 || r[0].Text != "e"+strconv.Itoa(eventsKeep+149) {
		t.Errorf("%+v", r)
	}
	l.mu.Lock()
	n := len(l.readLocked())
	l.mu.Unlock()
	if n > eventsKeep+100 {
		t.Errorf("log not trimmed: %d", n)
	}
	cases := map[time.Duration]string{30 * time.Second: "30 s", 6 * time.Minute: "6 min", 125 * time.Minute: "2 h 05 min", 50 * time.Hour: "2 days 2 h"}
	for d, want := range cases {
		if got := fmtDuration(d); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
	if (Event{Kind: "conflict"}).Level() != "bad" || (Event{Kind: "new"}).Level() != "warn" || (Event{Kind: "inet-up"}).Level() != "good" {
		t.Error("levels")
	}
}

func TestMonitorTick(t *testing.T) {
	var mu sync.Mutex
	up := map[string]bool{"192.0.2.1": true, "192.0.2.20": true}
	fakeNet(t, nil)
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		return 3, up[dst.String()]
	}
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	ou := udpAskFn
	t.Cleanup(func() { udpAskFn = ou })
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		if addr == "192.0.2.1:53" {
			r := append([]byte{}, req...)
			r[2] |= 0x80
			return r, check(r)
		}
		return nil, false
	}
	app, _ := newProfileApp(t)
	app.settings.MonitorInternet = true
	sc := app.sc()
	sc.mu.Lock()
	nas := &Host{IP: "192.0.2.20", Up: true, MAC: "00:11:32:7A:44:C2", Vendor: "Synology", Custom: "DS716", Ports: []Port{}}
	nas.finalize()
	sc.applyMeta(nas)
	nas.Custom = "DS716"
	sc.hosts[nas.IP] = nas
	sc.mu.Unlock()
	if !nas.Watched {
		t.Fatal("NAS should be watched by default")
	}
	m := app.monitor
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.Local)
	m.tick(t0)
	mu.Lock()
	up["192.0.2.20"] = false
	mu.Unlock()
	m.tick(t0.Add(time.Minute))
	m.tick(t0.Add(2 * time.Minute))
	mu.Lock()
	up["192.0.2.20"] = true
	mu.Unlock()
	m.tick(t0.Add(9 * time.Minute))
	smp := readSamples(app.dir(), t0.Add(-time.Hour), t0.Add(time.Hour))
	if len(smp) != 4 {
		t.Fatalf("%d samples", len(smp))
	}
	k := deviceKey(nas)
	if smp[0].S[keyGateway] != 3 || smp[1].S[k] != -1 || smp[0].S[keyInternet] != -1 || smp[0].DNS <= 0 {
		t.Errorf("samples %+v", smp)
	}
	evs := app.events().recent(10)
	var texts []string
	for _, e := range evs {
		texts = append(texts, e.Text)
	}
	all := strings.Join(texts, " | ")
	if !strings.Contains(all, "DS716 offline") || !strings.Contains(all, "DS716 back online after 8 min") {
		t.Errorf("events: %s", all)
	}
	pct, outages, ok := uptimeStats(smp, k)
	if ok || outages != 1 {
		t.Errorf("too little data should not give an uptime: %v %v %v", pct, outages, ok)
	}
	// Prune keeps 30 days.
	old := t0.AddDate(0, 0, -40)
	writeSample(app.dir(), old, &Sample{T: old.Unix(), S: map[string]int{"gateway": 1}})
	pruneMonitor(app.dir(), t0)
	if _, err := os.Stat(dayFile(app.dir(), old)); err == nil {
		t.Error("old day file kept")
	}
}

func TestTimelineAndDiagnosis(t *testing.T) {
	now := time.Date(2026, 12, 12, 14, 30, 0, 0, time.Local)
	start := laneStart(now)
	var smp []Sample
	for m := 0; m < 24*60; m++ {
		ts := start.Add(time.Duration(m) * time.Minute)
		if ts.After(now) {
			break
		}
		s := Sample{T: ts.Unix(), S: map[string]int{keyGateway: 1, keyInternet: 18, "dev": 2}}
		h := ts.Hour()
		if h == 3 && ts.Minute() < 6 { // internet out at 03:00, gateway fine
			s.S[keyInternet] = -1
			s.S["dev"] = -1
		}
		if h == 9 && ts.Minute() < 20 {
			s.S[keyInternet] = 400 // slow
		}
		smp = append(smp, s)
	}
	lanes := buildLanes(smp, now, []Lane{{Key: keyInternet, Label: "Internet"}, {Key: keyGateway, Label: "Gateway"}, {Key: "dev", Label: "Office AP"}, {Key: "never", Label: "Off"}})
	seg := func(l Lane, hour int) string { return l.Segs[(hour-start.Hour()+24)%24] }
	if seg(lanes[0], 3) != segDown || seg(lanes[0], 9) != segSlow || seg(lanes[0], 12) != segUp || seg(lanes[1], 3) != segUp {
		t.Errorf("segments: %v", lanes[0].Segs)
	}
	if lanes[3].Uptime != -1 || lanes[3].Segs[0] != segNone {
		t.Error("unwatched lane")
	}
	if lanes[1].Uptime != 100 || lanes[0].Uptime >= 100 {
		t.Errorf("uptime %v %v", lanes[1].Uptime, lanes[0].Uptime)
	}
	d := diagnose(lanes, now)
	if !strings.Contains(d, "03:00") || !strings.Contains(d, "internet side") || !strings.Contains(d, "Office AP") {
		t.Errorf("diagnosis %q", d)
	}
	// Gateway down too: local problem.
	for i := range lanes[1].Segs {
		lanes[1].Segs[i] = lanes[0].Segs[i]
	}
	if d := diagnose(lanes, now); !strings.Contains(d, "router or local network") {
		t.Errorf("local diagnosis %q", d)
	}
	pct, outages, ok := uptimeStats(smp, "dev")
	if !ok || outages != 1 || pct < 99 || pct >= 100 {
		t.Errorf("uptime %v %v %v", pct, outages, ok)
	}
}

func TestHealthAndFlagsAPI(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.20": "00:11:32:7A:44:C2"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.30"}}
	}
	app, srv := newProfileApp(t)
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-30", ScanPorts: false})
	waitIdle(t, srv)
	// Trust and watch.
	if c, _ := call(t, srv, "POST", "/api/device/flags", "secret-token", map[string]any{"ip": "192.0.2.20", "trusted": true, "watch": false}); c != 200 {
		t.Fatal(c)
	}
	h := app.sc().host("192.0.2.20")
	if !h.Trusted || h.Watched {
		t.Errorf("flags %+v", h)
	}
	if c, _ := call(t, srv, "POST", "/api/device/flags", "secret-token", map[string]any{"ip": "10.9.9.9", "trusted": true}); c != 400 {
		t.Error("unknown device")
	}
	// Persisted in known-devices.json.
	if m := loadKnown(app.dir()).metaAll(h); !m.Trusted || m.Watch == nil || *m.Watch {
		t.Errorf("not saved %+v", m)
	}
	app.monitor.tick(time.Now())
	c, r := call(t, srv, "GET", "/api/health", "secret-token", nil)
	if c != 200 {
		t.Fatal(c)
	}
	tiles := r["tiles"].(map[string]any)
	if tiles["gatewayIP"] != "192.0.2.1" || tiles["monitorInternet"] != false || int(tiles["devicesTotal"].(float64)) < 2 || tiles["devicesOnline"] != tiles["devicesTotal"] {
		t.Errorf("tiles %v", tiles)
	}
	lanes := r["lanes"].([]any)
	if lanes[0].(map[string]any)["watched"] != false || lanes[1].(map[string]any)["key"] != keyGateway {
		t.Errorf("lanes %v", lanes)
	}
	// On-demand internet check (stubbed ping).
	called := false
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) { called = true; return 20, dst.String() == "1.1.1.1" }
	if c, r := call(t, srv, "POST", "/api/health/checkinternet", "secret-token", map[string]any{}); c != 200 || r["up"] != true || !called {
		t.Errorf("check %v", r)
	}
	// Device history card.
	c, r = call(t, srv, "GET", "/api/device/history?ip=192.0.2.20", "secret-token", nil)
	if c != 200 || r["online"] != true || r["enough"] != false {
		t.Errorf("history %v", r)
	}
	// Events endpoint answers.
	if c, r := call(t, srv, "GET", "/api/events?limit=5", "secret-token", nil); c != 200 || r["events"] == nil {
		t.Error("events")
	}
	// Ping endpoint: gateway allowed, 1.1.1.1 allowed (added by the user), others not.
	for ip, want := range map[string]int{"192.0.2.1": 200, "1.1.1.1": 200, "9.9.9.9": 400} {
		if c, _ := call(t, srv, "GET", "/api/ping?ip="+ip, "secret-token", nil); c != want {
			t.Errorf("ping %s: %d", ip, c)
		}
	}
}

func TestIPConflicts(t *testing.T) {
	h := &Host{IP: "192.168.2.40", MAC: "D8:BB:C1:52:0F:6A", Up: true}
	s := newScanner(nil)
	var mu sync.Mutex
	var evs []Event
	s.logEvent = func(e Event) { mu.Lock(); evs = append(evs, e); mu.Unlock() }
	s.noteMAC(h, "3C:2A:F4:90:B8:15", "netbios", "BRN-PRINTER")
	s.noteMAC(h, "3c:2a:f4:90:b8:15", "netbios", "again")   // same MAC: once
	s.noteMAC(h, "00:15:5D:01:02:03", "netbios", "Hyper-V") // virtual: ignored
	s.noteMAC(h, "F2:00:00:00:00:01", "netbios", "random")  // private: ignored
	s.noteMAC(h, "D8:BB:C1:52:0F:6A", "netbios", "self")    // same as ARP: ignored
	if len(h.Conflicts) != 1 || h.Conflicts[0].Vendor != "Brother" {
		t.Fatalf("%+v", h.Conflicts)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(evs) != 1 || evs[0].Kind != "conflict" {
		t.Errorf("events %+v", evs)
	}
	mu.Unlock()
	// Flipping between scans (history): A, B, A.
	dir := t.TempDir()
	for i, mac := range []string{"D8:BB:C1:52:0F:6A", "3C:2A:F4:90:B8:15"} {
		e := &HistEntry{Time: time.Now().Add(time.Duration(i-5) * time.Minute), Range: "r", Hosts: []HistHost{{Key: "mac:" + mac, IP: "192.168.2.40", MAC: mac, Name: "dev" + strconv.Itoa(i)}}}
		saveHistory(dir, e)
	}
	sc := newScanner(nil)
	sc.histDir = dir
	sc.known = &KnownDB{Devices: map[string]*KnownDevice{"x": {}}}
	sc.hosts["192.168.2.40"] = &Host{IP: "192.168.2.40", MAC: "D8:BB:C1:52:0F:6A", Up: true, Ports: []Port{}}
	sc.st = Status{Running: true, Range: "r", Started: time.Now()}
	sc.finish(context.Background(), false)
	if hh := sc.host("192.168.2.40"); len(hh.Conflicts) != 1 || hh.Conflicts[0].Source != "history" {
		t.Errorf("flip not detected: %+v", hh.Conflicts)
	}
}

// ---------- recognition ----------

func TestRecognize(t *testing.T) {
	web := func(ps ...int) []Port {
		var out []Port
		for _, p := range ps {
			sv := serviceFor(p)
			out = append(out, Port{Port: p, Label: sv.Label, Action: sv.Action})
		}
		return out
	}
	field := func(k *KindCard, label string) string {
		for _, f := range k.Fields {
			if f[0] == label {
				return f[1]
			}
		}
		return ""
	}
	syn := &Host{IP: "192.168.2.253", Vendor: "Synology", Type: typeNAS, Ports: web(445, 5000, 5001, 32400), PortsScanned: true,
		Facts: map[string]string{"mdns:_http._tcp:vendor": "Synology", "mdns:_http._tcp:model": "DS716+II", "mdns:_http._tcp:version_major": "7", "mdns:_http._tcp:version_minor": "2", "mdns:_http._tcp:version_build": "64570"}}
	k := recognize(syn)
	if k == nil || k.Kind != "Synology NAS" || field(k, "DSM") != "7.2 (build 64570)" || k.LinkLabel != "Open DSM" || k.LinkPort != 5000 || !strings.Contains(field(k, "Services"), "Plex") {
		t.Errorf("synology %+v", k)
	}
	sonos := &Host{IP: "192.168.2.247", Vendor: "Sonos", Type: typeSpeaker, Name: "Living Room · Play:5",
		Facts: map[string]string{"upnp.room": "Living Room", "upnp.display": "Play:5", "upnp.software": "15.9", "upnp.manufacturer": "Sonos, Inc."}}
	if k := recognize(sonos); k == nil || k.Kind != "Sonos" || field(k, "Room") != "Living Room" || field(k, "Software") != "15.9" || k.LinkPort != 0 {
		t.Errorf("sonos %+v", k)
	}
	pr := &Host{IP: "192.168.2.57", Vendor: "Brother", Type: typePrinter, Ports: web(80, 631, 9100),
		Facts: map[string]string{"mdns:_ipp._tcp:ty": "Brother HL-L3270CDW series"}}
	if k := recognize(pr); k == nil || field(k, "Model") != "Brother HL-L3270CDW series" || field(k, "Prints via") != "IPP 631, raw 9100" || k.LinkPort != 80 {
		t.Errorf("printer %+v", k)
	}
	cam := &Host{IP: "192.168.2.64", Vendor: "Hikvision", Type: typeCamera, Ports: append(web(80), Port{Port: 554, Label: "RTSP"}),
		Facts: map[string]string{"onvif.hardware": "DS-2CD2143G2-I", "onvif.maker": "HIKVISION"}}
	if k := recognize(cam); k == nil || field(k, "Maker · model") != "HIKVISION DS-2CD2143G2-I" || field(k, "Video") != "RTSP on 554" {
		t.Errorf("camera %+v", k)
	}
	ha := &Host{IP: "192.168.2.70", Type: typeIoT, Ports: web(8123), Facts: map[string]string{"mdns:_home-assistant._tcp:version": "2026.12.1", "mdns:_home-assistant._tcp:base_url": "http://homeassistant.local:8123"}}
	if k := recognize(ha); k == nil || k.Kind != "Home Assistant" || field(k, "Version") != "2026.12.1" || k.LinkPort != 8123 {
		t.Errorf("ha %+v", k)
	}
	iphone := &Host{IP: "192.168.2.103", MAC: "06:05:48:00:00:22", Vendor: "Private address", Type: typePhone, Services: []string{"Apple device"},
		Facts: map[string]string{"mdns:_device-info._tcp:model": "iPhone16,2"}}
	if k := recognize(iphone); k == nil || k.Kind != "Apple" || field(k, "Model") != "iPhone 15 Pro Max (iPhone16,2)" || k.Note == "" {
		t.Errorf("apple %+v", k)
	}
	win := &Host{IP: "192.168.2.40", Type: typePC, Ports: web(135, 445, 3389), PortsScanned: true, Facts: map[string]string{"netbios.name": "OFFICE-PC", "netbios.group": "WORKGROUP"}}
	if k := recognize(win); k == nil || field(k, "Computer") != "OFFICE-PC · WORKGROUP" || field(k, "Remote Desktop") != "On (port 3389)" || k.LinkLabel != "Browse shares" {
		t.Errorf("windows %+v", k)
	}
	ap := &Host{IP: "192.168.2.250", Vendor: "Ubiquiti", Type: typeAP, Facts: map[string]string{"ubnt.model": "U6-Lite", "ubnt.firmware": "BZ.mt7621.v6.6.77.15402.240119.1440"}}
	if k := recognize(ap); k == nil || k.Kind != "UniFi access point" || field(k, "Firmware") != "6.6.77" || field(k, "Found by") != "UniFi discovery" {
		t.Errorf("unifi %+v", k)
	}
	mt := &Host{IP: "192.168.88.1", Type: typeRouter, Facts: map[string]string{"mndp.identity": "MikroTik-hAP", "mndp.board": "RB952Ui-5ac2nD", "mndp.version": "7.16.1 (stable)"}}
	if k := recognize(mt); k == nil || k.Kind != "MikroTik" || field(k, "RouterOS") != "7.16.1 (stable)" {
		t.Errorf("mikrotik %+v", k)
	}
	if recognize(&Host{IP: "1.2.3.4", Type: typeUnknown}) != nil {
		t.Error("nothing known should give no card")
	}
	if appleModelName("iPhone99,9") != "iPhone" || appleModelName("AudioAccessory5,1") != "HomePod mini" || appleModelName("Foo") != "" {
		t.Error("apple names")
	}
}

const probeMatchXML = `<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:wsadis="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<env:Header><wsadis:MessageID>urn:uuid:1</wsadis:MessageID><wsadis:RelatesTo>uuid:2</wsadis:RelatesTo>
<wsadis:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsadis:Action></env:Header>
<env:Body><d:ProbeMatches><d:ProbeMatch><wsadis:EndpointReference><wsadis:Address>urn:uuid:54575455-4153-8001-8000-bcad286e03d9</wsadis:Address></wsadis:EndpointReference>
<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/MAC/bc:ad:28:6e:03:d9 onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/name/HIKVISION%20Camera-Garden onvif://www.onvif.org/location/city/hangzhou</d:Scopes>
<d:XAddrs>http://192.168.2.64/onvif/device_service http://[fe80::bead:28ff:fe6e:3d9]/onvif/device_service</d:XAddrs>
<d:MetadataVersion>10</d:MetadataVersion></d:ProbeMatch></d:ProbeMatches></env:Body></env:Envelope>`

func TestONVIF(t *testing.T) {
	info, err := parseProbeMatch([]byte(probeMatchXML))
	if err != nil {
		t.Fatal(err)
	}
	if info.Hardware != "DS-2CD2143G2-I" || info.Name != "HIKVISION Camera-Garden" || info.xaddrHost() != "192.168.2.64" {
		t.Errorf("%+v", info)
	}
	p := string(buildWSProbe())
	if !strings.Contains(p, "NetworkVideoTransmitter") || !strings.Contains(p, "/discovery/Probe<") {
		t.Error("probe")
	}
	if _, err := parseProbeMatch([]byte("<a>no</a>")); err == nil {
		t.Error("non-match accepted")
	}
	ps := newPassiveSet()
	ps.applyONVIF("192.168.2.64", info)
	if pi := ps.snapshot("192.168.2.64"); pi.Facts["onvif.hardware"] != "DS-2CD2143G2-I" || pi.Model == "" {
		t.Errorf("%+v", pi)
	}
}

func FuzzONVIF(f *testing.F) {
	f.Add([]byte(`<d:ProbeMatch><d:Scopes>onvif://www.onvif.org/name/x%20y</d:Scopes><d:XAddrs>http://10.0.0.1/</d:XAddrs></d:ProbeMatch>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if info, err := parseProbeMatch(b); err == nil {
			_ = info.xaddrHost()
		}
	})
}

func mndpPacket(fields map[uint16][]byte, order []uint16) []byte {
	b := []byte{0, 0, 0, 1}
	for _, t := range order {
		v := fields[t]
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	return b
}

func TestMNDP(t *testing.T) {
	up := make([]byte, 4)
	binary.LittleEndian.PutUint32(up, 3600)
	pkt := mndpPacket(map[uint16][]byte{1: {0x48, 0x8F, 0x5A, 0, 0, 1}, 5: []byte("MikroTik-hAP"), 7: []byte("7.16.1 (stable)"), 8: []byte("MikroTik"),
		10: up, 12: []byte("RB952Ui-5ac2nD"), 16: []byte("bridge"), 17: {192, 168, 88, 1}}, []uint16{1, 5, 7, 8, 10, 12, 16, 17})
	m, err := parseMNDP(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if m.Identity != "MikroTik-hAP" || m.Board != "RB952Ui-5ac2nD" || m.IPv4 != "192.168.88.1" || m.Uptime != 3600 || m.MAC != "48:8F:5A:00:00:01" {
		t.Errorf("%+v", m)
	}
	if _, err := parseMNDP([]byte{0, 0, 0, 0}); err == nil {
		t.Error("request accepted as announcement")
	}
	if _, err := parseMNDP(mndpPacket(map[uint16][]byte{8: []byte("Ubiquiti")}, []uint16{8})); err == nil {
		t.Error("non-MikroTik accepted")
	}
	ps := newPassiveSet()
	ps.applyMNDP("192.168.88.1", m)
	if pi := ps.snapshot("192.168.88.1"); pi.Facts["mndp.board"] != "RB952Ui-5ac2nD" || pi.Names[0].Name != "MikroTik-hAP" {
		t.Errorf("%+v", pi)
	}
}

func FuzzMNDP(f *testing.F) {
	f.Add(mndpPacket(map[uint16][]byte{5: []byte("x")}, []uint16{5}))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseMNDP(b) })
}

// ---------- tools ----------

func TestSubnetCalculator(t *testing.T) {
	s, err := calcSubnet("192.168.2.0/24", 26)
	if err != nil || s.Mask != "255.255.255.0" || s.Wildcard != "0.0.0.255" || s.Broadcast != "192.168.2.255" || s.First != "192.168.2.1" ||
		s.Last != "192.168.2.254" || s.Usable != 254 || !s.Private || s.SplitN != 4 || s.Split[3] != "192.168.2.192/26" {
		t.Errorf("%+v %v", s, err)
	}
	s, _ = calcSubnet("10.20.1.77 255.255.252.0", 0)
	if s.CIDR != "10.20.0.0/22" || s.Usable != 1022 || s.Broadcast != "10.20.3.255" {
		t.Errorf("mask form %+v", s)
	}
	s, _ = calcSubnet("10.0.0.5 - 10.0.0.20", 0)
	if strings.Join(s.Ranges, ",") != "10.0.0.5/32,10.0.0.6/31,10.0.0.8/29,10.0.0.16/30,10.0.0.20/32" || s.CIDR != "10.0.0.0/27" {
		t.Errorf("range %+v", s)
	}
	s, _ = calcSubnet("8.8.8.8", 0)
	if s.CIDR != "8.8.8.0/24" || s.Private || s.Note == "" {
		t.Errorf("single %+v", s)
	}
	s, _ = calcSubnet("10.0.0.4/31", 0)
	if s.Usable != 2 || s.First != "10.0.0.4" {
		t.Errorf("/31 %+v", s)
	}
	s, _ = calcSubnet("10.0.0.4/32", 0)
	if s.Usable != 1 {
		t.Error("/32")
	}
	s, _ = calcSubnet("0.0.0.0/0", 0)
	if s.Total != 1<<32 {
		t.Error("/0")
	}
	for _, bad := range []string{"", "abc", "1.2.3.4/33", "1.2.3.4 255.0.255.0", "10.0.0.9 - 10.0.0.1", "fe80::/64"} {
		if _, err := calcSubnet(bad, 0); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := calcSubnet("192.168.2.0/24", 20); err == nil {
		t.Error("split bigger than network")
	}
	if got := rangeToCIDRs(0, 0xFFFFFFFF); len(got) != 1 || got[0] != "0.0.0.0/0" {
		t.Error(got)
	}
}

func FuzzSubnet(f *testing.F) {
	for _, s := range []string{"192.168.2.0/24", "10.0.0.5 - 10.0.0.20", "1.2.3.4 255.255.255.0", "8.8.8.8"} {
		f.Add(s, 26)
	}
	f.Fuzz(func(t *testing.T, q string, split int) {
		s, err := calcSubnet(q, split%40)
		if err == nil && (s.Total == 0 || s.Usable > s.Total || len(s.Split) > 256 || len(s.Ranges) > 65) {
			t.Fatalf("%q: %+v", q, s)
		}
		_, _ = macLookup(q)
	})
}

func TestMACLookup(t *testing.T) {
	m, err := macLookup("00-11-32-00-02-53")
	if err != nil || m.MAC != "00:11:32:00:02:53" || m.Vendor != "Synology" || m.Private || m.Multicast {
		t.Errorf("%+v %v", m, err)
	}
	if m, _ := macLookup("F2:5D:8A:11:C4:3E"); !m.Private || m.Vendor != "" || m.Note == "" {
		t.Errorf("private %+v", m)
	}
	if m, _ := macLookup("01:00:5e:00:00:fb"); !m.Multicast {
		t.Error("multicast")
	}
	if m, _ := macLookup("44D9E7"); m.Vendor != "Ubiquiti" || m.MAC != "44:D9:E7" {
		t.Errorf("oui only %+v", m)
	}
	for _, bad := range []string{"", "xyz", "00:11:32:58:C7", "00:11:32:00:02:53:FF"} {
		if _, err := macLookup(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func dnsReply(q []byte, rcode int, answers [][]byte) []byte {
	r := append([]byte{}, q...)
	r[2] |= 0x80
	r[3] = byte(rcode)
	binary.BigEndian.PutUint16(r[6:], uint16(len(answers)))
	for _, a := range answers {
		r = append(r, a...)
	}
	return r
}

func rr(typ uint16, ttl uint32, data []byte) []byte {
	b := []byte{0xC0, 12}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func TestDNSLookupTool(t *testing.T) {
	q := buildDNSQuery(0x4242, []dnsQuestion{{"plex.tv", 1}}, false)
	soa := append(appendDNSName(nil, "ns1.plex.tv"), appendDNSName(nil, "hostmaster.plex.tv")...)
	soa = binary.BigEndian.AppendUint32(soa, 2026121201)
	soa = append(soa, make([]byte, 16)...)
	mx := append([]byte{0, 10}, appendDNSName(nil, "mx.plex.tv")...)
	answers := [][]byte{
		rr(1, 60, []byte{52, 17, 214, 3}),
		rr(28, 60, netip.MustParseAddr("2a05:d018::1").AsSlice()),
		rr(15, 300, mx),
		rr(16, 300, txt("v=spf1 -all")),
		rr(5, 300, appendDNSName(nil, "edge.plex.tv")),
		rr(6, 300, soa),
	}
	rc, recs, err := parseDNSAnswers(dnsReply(q, 0, answers), 0x4242)
	if err != nil || rc != 0 || len(recs) != 6 {
		t.Fatalf("%v %v %+v", rc, err, recs)
	}
	want := []string{"A 52.17.214.3", "AAAA 2a05:d018::1", "MX 10 mx.plex.tv", "TXT v=spf1 -all", "CNAME edge.plex.tv", "SOA ns1.plex.tv hostmaster.plex.tv serial 2026121201"}
	for i, w := range want {
		if recs[i].Type+" "+recs[i].Value != w {
			t.Errorf("%d: %q want %q", i, recs[i].Type+" "+recs[i].Value, w)
		}
	}
	if _, _, err := parseDNSAnswers(dnsReply(q, 0, nil), 0x4343); err == nil {
		t.Error("wrong id accepted")
	}
	if qn, _ := queryName("192.168.2.1", 12); qn != "1.2.168.192.in-addr.arpa" {
		t.Error(qn)
	}
	if _, err := queryName("bad name!", 1); err == nil {
		t.Error("bad name accepted")
	}
	// Through the lookup with a fake server per address.
	ou := udpAskFn
	t.Cleanup(func() { udpAskFn = ou })
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		if req[2]&0x01 == 0 {
			t.Error("lookups must ask for recursion")
		}
		ip := map[string]byte{"192.0.2.1:53": 3, "1.1.1.1:53": 3, "8.8.8.8:53": 4}[addr]
		r := dnsReply(req, 0, [][]byte{rr(1, 60, []byte{52, 17, 214, ip})})
		return r, check(r)
	}
	a := dnsLookup(context.Background(), "192.0.2.1", "Router", "plex.tv", 1)
	b := dnsLookup(context.Background(), "1.1.1.1", "1.1.1.1", "plex.tv", 1)
	c := dnsLookup(context.Background(), "8.8.8.8", "8.8.8.8", "plex.tv", 1)
	if a.Error != "" || a.Rcode != "OK" || a.Records[0].Value != "52.17.214.3" || !dnsAgree([]DNSServerResult{a, b}) || dnsAgree([]DNSServerResult{a, b, c}) {
		t.Errorf("%+v %+v", a, c)
	}
}

func FuzzDNSAnswers(f *testing.F) {
	q := buildDNSQuery(7, []dnsQuestion{{"a.b", 1}}, false)
	f.Add(dnsReply(q, 0, [][]byte{rr(1, 1, []byte{1, 2, 3, 4}), rr(6, 1, []byte{0xC0, 12, 0xC0, 12})}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 2 {
			_, _, _ = parseDNSAnswers(b, binary.BigEndian.Uint16(b))
		}
	})
}

func TestTraceAndExplain(t *testing.T) {
	ot := icmpTTLFn
	t.Cleanup(func() { icmpTTLFn = ot })
	dst := netip.MustParseAddr("54.155.178.5")
	var mu sync.Mutex
	calls := map[int]int{}
	icmpTTLFn = func(d netip.Addr, ttl int, to time.Duration) (netip.Addr, int, bool, bool) {
		mu.Lock()
		calls[ttl]++
		n := calls[ttl]
		mu.Unlock()
		switch ttl {
		case 1:
			return netip.MustParseAddr("192.168.2.1"), 1, false, true
		case 2:
			return netip.MustParseAddr("85.105.0.1"), 6, false, true
		case 3:
			if n%2 == 0 { // a router that drops half the probes to itself
				return netip.Addr{}, -1, false, false
			}
			return netip.MustParseAddr("212.156.0.122"), 31, false, true
		}
		return d, 43, true, true
	}
	olk := lookupIPFn
	t.Cleanup(func() { lookupIPFn = olk })
	lookupIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) { return []netip.Addr{dst}, nil }
	jm := newJobManager()
	j := jm.start("trace", func(ctx context.Context, j *Job) (any, error) {
		return runTrace(ctx, j, "netflix.com", false, map[string]bool{"192.168.2.1": true})
	})
	<-j.done
	res := j.view()["result"].(*TraceResult)
	if !res.Reached || len(res.Hops) != 4 || res.Rounds != 3 || !res.Hops[0].Gateway || res.Hops[2].Loss <= 0 || res.Hops[3].Loss != 0 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Explain, "Hop 3 drops") || !strings.Contains(res.Explain, "Your connection is fine") {
		t.Error(res.Explain)
	}
	// Loss to the end.
	hops := []Hop{{TTL: 1, Sent: 10, Recv: 10}, {TTL: 2, Sent: 10, Recv: 7, Loss: 30}, {TTL: 3, Sent: 10, Recv: 8, Loss: 20}}
	if e := explainTrace(hops, true); !strings.Contains(e, "Loss starts at hop 2") {
		t.Error(e)
	}
	if e := explainTrace([]Hop{{TTL: 1, Sent: 3, Recv: 3}, {TTL: 2, Sent: 3}}, false); !strings.Contains(e, "stops after hop 1") {
		t.Error(e)
	}
	if e := explainTrace([]Hop{{TTL: 1, Sent: 3}}, false); !strings.Contains(e, "No hop answered") {
		t.Error(e)
	}
	// MTR mode keeps going until stopped.
	j2 := jm.start("trace", func(ctx context.Context, j *Job) (any, error) {
		return runTrace(ctx, j, "netflix.com", true, nil)
	})
	time.Sleep(2500 * time.Millisecond)
	j2.cancel()
	<-j2.done
	if r := j2.view()["result"].(*TraceResult); r.Rounds < 2 || j2.view()["running"] != false {
		t.Errorf("mtr rounds %d", r.Rounds)
	}
}

func TestResolveAndPortScanTool(t *testing.T) {
	olk := lookupIPFn
	t.Cleanup(func() { lookupIPFn = olk })
	lookupIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "nas.local" {
			return []netip.Addr{netip.MustParseAddr("192.168.2.253")}, nil
		}
		return nil, fmt.Errorf("no such host")
	}
	for in, want := range map[string]string{"192.168.2.1": "192.168.2.1", "nas.local": "192.168.2.253"} {
		if a, err := resolveHost(context.Background(), in); err != nil || a.String() != want {
			t.Errorf("%s: %v %v", in, a, err)
		}
	}
	for _, bad := range []string{"", "a b", "x;rm -rf", "::1", "-bad-.com", "unknown.example"} {
		if _, err := resolveHost(context.Background(), bad); err == nil {
			t.Errorf("%q resolved", bad)
		}
	}
	fakeNet(t, nil)
	otcp := tcpOpenFn
	t.Cleanup(func() { tcpOpenFn = otcp })
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		return ip == "192.168.2.253" && (port == 22 || port == 445 || port == 5000), false
	}
	_, srv := newTestApp(t)
	c, r := call(t, srv, "POST", "/api/tools/portscan", "secret-token", map[string]any{"host": "nas.local", "ports": "1-1000,5000"})
	if c != 200 {
		t.Fatalf("%d %v", c, r)
	}
	id := r["id"].(string)
	var res map[string]any
	for i := 0; i < 100; i++ {
		_, j := call(t, srv, "GET", "/api/tools/job?id="+id, "secret-token", nil)
		if j["running"] == false {
			res = j["result"].(map[string]any)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if res == nil || len(res["open"].([]any)) != 3 || int(res["checked"].(float64)) != 1001 {
		t.Fatalf("%v", res)
	}
	if c, _ := call(t, srv, "POST", "/api/tools/portscan", "secret-token", map[string]any{"host": "nas.local", "ports": "0-5"}); c != 400 {
		t.Error("bad ports accepted")
	}
	if c, _ := call(t, srv, "GET", "/api/tools/job?id=nope", "secret-token", nil); c != 404 {
		t.Error("unknown job")
	}
	// Subnet, MAC, wake endpoints.
	if c, r := call(t, srv, "GET", "/api/tools/subnet?q=10.0.0.0/30", "secret-token", nil); c != 200 || r["usable"].(float64) != 2 {
		t.Errorf("subnet %v", r)
	}
	if c, _ := call(t, srv, "GET", "/api/tools/mac?q=zz", "secret-token", nil); c != 400 {
		t.Error("mac validation")
	}
}

func TestWakeTool(t *testing.T) {
	fakeNet(t, nil)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.168.2.42", Bits: 24, Prefix: "192.168.2.0/24"}}
	}
	ow := sendWakeToFn
	t.Cleanup(func() { sendWakeToFn = ow })
	var sent []string
	sendWakeToFn = func(mac string, local, bcast netip.Addr, port int) error {
		sent = append(sent, mac+"@"+bcast.String()+":"+itoa(port))
		return nil
	}
	_, srv := newTestApp(t)
	cases := []struct {
		body map[string]any
		code int
		want string
	}{
		{map[string]any{"mac": "00-11-32-00-02-53"}, 200, "00:11:32:00:02:53@192.168.2.255:9"},
		{map[string]any{"mac": "00:11:32:00:02:53", "broadcast": "255.255.255.255", "port": 7}, 200, "00:11:32:00:02:53@255.255.255.255:7"},
		{map[string]any{"mac": "00:11:32:00:02:53", "broadcast": "8.8.8.255"}, 400, ""},
		{map[string]any{"mac": "00:11:32:00:02:53", "broadcast": "192.168.2.255"}, 200, "00:11:32:00:02:53@192.168.2.255:9"},
		{map[string]any{"mac": "nope"}, 400, ""},
		{map[string]any{"mac": "00:11:32:00:02:53", "port": 70000}, 400, ""},
	}
	for i, c := range cases {
		n := len(sent)
		code, _ := call(t, srv, "POST", "/api/tools/wake", "secret-token", c.body)
		if code != c.code || (c.want != "" && (len(sent) != n+1 || sent[n] != c.want)) {
			t.Errorf("case %d: %d %v", i, code, sent)
		}
	}
}

// ---------- internet speed (against a local fake of the Cloudflare endpoints) ----------

func TestSpeedTest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/__down", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		w.Header().Set("Server-Timing", "cfRequestDuration;dur=0.5")
		w.Header().Set("Cf-Meta-Colo", "IST")
		buf := make([]byte, 32<<10)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	mux.HandleFunc("/__up", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	old := speedBaseURL
	speedBaseURL = srv.URL
	t.Cleanup(func() { speedBaseURL = old })
	cfg := speedCfg{Pings: 4, Streams: 2, DownSecs: 600 * time.Millisecond, UpSecs: 600 * time.Millisecond, DownChunk: 2_000_000, UpChunk: 1_000_000}
	jm := newJobManager()
	j := jm.start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, cfg) })
	<-j.done
	v := j.view()
	r, ok := v["result"].(*SpeedResult)
	if !ok || v["error"] != "" || r.DownMbps <= 0 || r.UpMbps <= 0 || r.BytesDown == 0 || r.BytesUp == 0 || r.ServerColo != "IST" || r.Phase != "Done" {
		t.Fatalf("%+v %v", r, v["error"])
	}
	if median([]float64{3, 1, 2}) != 2 || jitter([]float64{10, 12, 11}) != 1.5 {
		t.Error("median/jitter")
	}
	speedBaseURL = "http://127.0.0.1:1"
	j2 := jm.start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, cfg) })
	<-j2.done
	if j2.view()["error"] == "" {
		t.Error("unreachable server should fail clearly")
	}
}

// ---------- Wi-Fi ----------

func bssEntry(ssid string, bssid []byte, rssi int32, khz uint32, capab uint16, ies []byte) []byte {
	e := make([]byte, bssEntrySize)
	binary.LittleEndian.PutUint32(e, uint32(len(ssid)))
	copy(e[4:], ssid)
	copy(e[40:], bssid)
	binary.LittleEndian.PutUint32(e[56:], uint32(rssi))
	binary.LittleEndian.PutUint16(e[88:], capab)
	binary.LittleEndian.PutUint32(e[92:], khz)
	if len(ies) > 0 {
		binary.LittleEndian.PutUint32(e[352:], bssEntrySize)
		binary.LittleEndian.PutUint32(e[356:], uint32(len(ies)))
		e = append(e, ies...)
		for len(e)%8 != 0 {
			e = append(e, 0)
		}
	}
	return e
}

func rsnIE(akms ...uint32) []byte {
	v := []byte{1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4}
	v = binary.LittleEndian.AppendUint16(v, uint16(len(akms)))
	for _, a := range akms {
		v = binary.BigEndian.AppendUint32(v, a)
	}
	v = append(v, 0, 0)
	return append([]byte{48, byte(len(v))}, v...)
}

func TestWifiParsing(t *testing.T) {
	vht80 := []byte{192, 5, 1, 42, 0, 0, 0}
	entries := [][]byte{
		bssEntry("Yenice-Home", []byte{0xF4, 0xE2, 0xC6, 0x11, 0x20, 0x31}, -52, 5180000, 0x11, append(rsnIE(0x000FAC08, 0x000FAC02), vht80...)),
		bssEntry("Yenice-Home", []byte{0xF4, 0xE2, 0xC6, 0x44, 0x09, 0xA2}, -67, 5180000, 0x11, rsnIE(0x000FAC08)),
		bssEntry("Komsu", []byte{0xA0, 0x4F, 0xD4, 0x12, 0x9C, 0x77}, -78, 5180000, 0x11, rsnIE(0x000FAC02)),
		bssEntry("Misafir", []byte{0xA0, 0x4F, 0xD4, 0x12, 0x9C, 0x78}, -74, 2412000, 0x01, nil),
		bssEntry("Old", []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, -88, 2437000, 0x11, []byte{221, 4, 0x00, 0x50, 0xF2, 1}),
		bssEntry("Corp", []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x56}, -60, 5955000, 0x11, rsnIE(0x000FAC01)),
	}
	b := make([]byte, 8)
	for _, e := range entries {
		b = append(b, e...)
	}
	binary.LittleEndian.PutUint32(b[4:], uint32(len(entries)))
	// Entries with IEs are longer than 360 bytes: rebuild with fixed entries and IEs at the end.
	// (Real lists place IEs after each entry using ulIeOffset; parseBssList follows the offset.)
	nets := parseBssListFlexible(entries)
	if len(nets) != 6 {
		t.Fatalf("%d networks", len(nets))
	}
	want := []struct {
		band   string
		ch     int
		sec    string
		width  int
		vendor string
	}{{"5 GHz", 36, "WPA2/WPA3", 80, "Ubiquiti"}, {"5 GHz", 36, "WPA3", 20, "Ubiquiti"}, {"5 GHz", 36, "WPA2", 20, ""},
		{"2.4 GHz", 1, "Open", 20, ""}, {"2.4 GHz", 6, "WPA", 20, ""}, {"6 GHz", 1, "WPA2-Enterprise", 20, ""}}
	for i, w := range want {
		n := nets[i]
		if n.Band != w.band || n.Channel != w.ch || n.Security != w.sec || n.Width != w.width || (w.vendor != "" && n.Vendor != w.vendor) {
			t.Errorf("%d: %+v", i, n)
		}
	}
	if nets[0].RSSI != -52 || nets[0].BSSID != "F4:E2:C6:11:20:31" || nets[0].SSID != "Yenice-Home" {
		t.Errorf("%+v", nets[0])
	}
	// Connection attributes.
	ca := make([]byte, connAttrSize)
	for i, r := range "Yenice-Home" {
		binary.LittleEndian.PutUint16(ca[8+2*i:], uint16(r))
	}
	binary.LittleEndian.PutUint32(ca[520:], 11)
	copy(ca[524:], "Yenice-Home")
	copy(ca[560:], []byte{0xF4, 0xE2, 0xC6, 0x11, 0x20, 0x31})
	binary.LittleEndian.PutUint32(ca[568:], 10)
	binary.LittleEndian.PutUint32(ca[576:], 96)
	binary.LittleEndian.PutUint32(ca[580:], 866000)
	binary.LittleEndian.PutUint32(ca[584:], 866000)
	binary.LittleEndian.PutUint32(ca[596:], 9)
	c, err := parseConnAttrs(ca)
	if err != nil || c.SSID != "Yenice-Home" || c.Profile != "Yenice-Home" || c.RxMbps != 866 || c.Security != "WPA3-Personal" || c.PhyType != "Wi-Fi 6 (802.11ax)" || c.Quality != 96 {
		t.Fatalf("%+v %v", c, err)
	}
	info := WifiInfo{Available: true, Current: c, Networks: nets}
	combineWifi(&info)
	if info.Current.RSSI != -52 || info.Current.Channel != 36 || info.Current.Width != 80 || !info.Networks[0].Own || !info.Networks[0].Current {
		t.Errorf("combined %+v", info.Current)
	}
	if !strings.Contains(info.Suggestion, "Channel 36 (5 GHz) is shared with one neighbour and another of your access points") || !strings.Contains(info.Suggestion, "Channels 40 and 44 are free") {
		t.Errorf("suggestion %q", info.Suggestion)
	}
	if _, err := parseConnAttrs(ca[:100]); err == nil {
		t.Error("short attributes accepted")
	}
	for f, want := range map[int]string{2412: "2.4 GHz/1", 2484: "2.4 GHz/14", 5745: "5 GHz/149", 5955: "6 GHz/1", 6115: "6 GHz/33", 900: "/0"} {
		b, c := freqToChannel(f)
		if b+"/"+itoa(c) != want {
			t.Errorf("%d: %s/%d", f, b, c)
		}
	}
}

// parseBssListFlexible lays entries out as Windows does (each entry 360 bytes, IEs after all
// entries with offsets relative to the entry) and parses them with parseBssList.
func parseBssListFlexible(entries [][]byte) []WifiBSS {
	n := len(entries)
	b := make([]byte, 8+n*bssEntrySize)
	binary.LittleEndian.PutUint32(b[4:], uint32(n))
	for i, e := range entries {
		off := 8 + i*bssEntrySize
		copy(b[off:off+bssEntrySize], e[:bssEntrySize])
		if len(e) > bssEntrySize {
			ies := e[bssEntrySize:]
			ieLen := binary.LittleEndian.Uint32(e[356:])
			ieOff := len(b) - off
			binary.LittleEndian.PutUint32(b[off+352:], uint32(ieOff))
			b = append(b, ies[:ieLen]...)
		}
	}
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return parseBssList(b)
}

func TestChannelSuggestionQuiet(t *testing.T) {
	// No own AP on a shared channel: nothing to say.
	nets := []WifiBSS{{BSSID: "A", Band: "5 GHz", Channel: 36, RSSI: -50, Own: true}, {BSSID: "B", Band: "5 GHz", Channel: 44, RSSI: -70}}
	if s := channelSuggestion(nets, nil); s != "" {
		t.Errorf("%q", s)
	}
	// Shared, but every channel is busy: nothing to suggest.
	var all []WifiBSS
	for i, ch := range channels5 {
		all = append(all, WifiBSS{BSSID: "N" + itoa(i), Band: "5 GHz", Channel: ch, RSSI: -80})
	}
	all = append(all, WifiBSS{BSSID: "MINE", Band: "5 GHz", Channel: 36, RSSI: -50, Own: true})
	if s := channelSuggestion(all, nil); s != "" {
		t.Errorf("%q", s)
	}
	// 2.4 GHz: neighbour on 3 overlaps channel 1; channel 11 free.
	n24 := []WifiBSS{{BSSID: "MINE", Band: "2.4 GHz", Channel: 1, RSSI: -45, Own: true}, {BSSID: "X", Band: "2.4 GHz", Channel: 3, RSSI: -60}, {BSSID: "Y", Band: "2.4 GHz", Channel: 6, RSSI: -60}}
	if s := channelSuggestion(n24, map[string]string{"MINE": "Hallway AP"}); !strings.Contains(s, "Channel 11 is free") || !strings.Contains(s, "Moving Hallway AP there") {
		t.Errorf("%q", s)
	}
}

func FuzzWifi(f *testing.F) {
	f.Add(rsnIE(0x000FAC08), true)
	f.Add([]byte{192, 3, 1, 42, 50}, false)
	f.Fuzz(func(t *testing.T, b []byte, priv bool) {
		_, _ = parseIEs(b, priv)
		_ = parseBssList(b)
		_, _ = parseConnAttrs(b)
	})
}

func TestWifiAPI(t *testing.T) {
	fakeNet(t, nil)
	ow, oa, oo := wifiFn, wifiAvailableFn, openSettingsFn
	t.Cleanup(func() { wifiFn, wifiAvailableFn, openSettingsFn = ow, oa, oo })
	scanned := false
	wifiFn = func(scan bool) WifiInfo {
		scanned = scan
		return WifiInfo{Available: true, LocationBlocked: true, Networks: nil}
	}
	wifiAvailableFn = func() bool { return true }
	opened := ""
	openSettingsFn = func(u string) error { opened = u; return nil }
	_, srv := newTestApp(t)
	_, info := call(t, srv, "GET", "/api/info", "secret-token", nil)
	if info["wifi"] != true {
		t.Error("wifi available not reported")
	}
	c, r := call(t, srv, "GET", "/api/wifi?scan=1", "secret-token", nil)
	if c != 200 || r["locationBlocked"] != true || !scanned || r["networks"] == nil {
		t.Errorf("%d %v", c, r)
	}
	if c, _ := call(t, srv, "POST", "/api/wifi/location", "secret-token", map[string]any{}); c != 200 || opened != "ms-settings:privacy-location" {
		t.Errorf("location settings %q", opened)
	}
}

func TestHostLabel(t *testing.T) {
	cases := []struct {
		h    Host
		want string
	}{
		{Host{IP: "192.168.2.250", Type: typeAP}, "Access point (.250)"},
		{Host{IP: "192.168.2.12", Name: "Living-Room", Type: typeSpeaker}, "Living-Room"},
		{Host{IP: "192.168.2.12", Name: "x", Custom: "Kitchen", Type: typeSpeaker}, "Kitchen"},
		{Host{IP: "192.168.2.18", Type: typeUnknown}, "192.168.2.18"},
	}
	for _, c := range cases {
		h := c.h
		if got := hostLabel(&h); got != c.want {
			t.Errorf("hostLabel(%+v) = %q, want %q", c.h, got, c.want)
		}
	}
	if firstSampleTime(nil) != nil {
		t.Error("firstSampleTime(nil) should be nil")
	}
	if ft := firstSampleTime([]Sample{{T: 200}, {T: 100}}); ft == nil || ft.Unix() != 100 {
		t.Errorf("firstSampleTime = %v", ft)
	}
}

func TestClientLog(t *testing.T) {
	d := t.TempDir()
	writeClientLog(d, "TypeError: x is undefined", "Edg/131", time.Unix(1700000000, 0))
	writeClientLog(d, "second", "", time.Unix(1700000001, 0))
	b, err := os.ReadFile(filepath.Join(d, clientLogName))
	if err != nil || !strings.Contains(string(b), "TypeError: x is undefined") || !strings.Contains(string(b), "second") {
		t.Fatalf("log = %q, %v", b, err)
	}
	big := strings.Repeat("y", 5000)
	for i := 0; i < 200; i++ {
		writeClientLog(d, big, "", time.Now())
	}
	fi, _ := os.Stat(filepath.Join(d, clientLogName))
	if fi.Size() > clientLogMax+10000 {
		t.Fatalf("log not capped: %d", fi.Size())
	}
	writeClientLog("", "ignored", "", time.Now()) // no folder: no panic
}

// Regression (1.2.3): a recognition card without fields was cloned to a nil
// slice, sent as "fields":null, and the page threw on every click.
func TestKindFieldsNeverNull(t *testing.T) {
	h := &Host{IP: "192.168.2.2", Kind: &KindCard{Kind: "UniFi access point", Title: "x"}}
	b, err := json.Marshal(h.clone())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"fields":[]`) {
		t.Fatalf("clone JSON: %s", b)
	}
}

func TestRedactToken(t *testing.T) {
	in := "at subtitle (http://127.0.0.1:14264/?t=cd0e19c2d04e8767de0de2eb49c6c0b26a8c59639dd16989:567:29)"
	out := redactToken(in)
	if strings.Contains(out, "cd0e19c2") || !strings.Contains(out, ":567:29") {
		t.Fatalf("redactToken = %q", out)
	}
}
