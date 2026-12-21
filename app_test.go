package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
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

func TestClassify(t *testing.T) {
	cases := []struct {
		h    Host
		want string
	}{
		{Host{Gateway: true, Vendor: "TP-Link"}, typeRouter},
		{Host{Vendor: "Synology", Ports: []Port{{Port: 5000}, {Port: 5001}}}, typeNAS},
		{Host{Names: []NameEntry{{"netbios", "DISKSTATION"}}}, typeNAS},
		{Host{Names: []NameEntry{{"netbios", "JONAS-PC"}}, Vendor: "Micro-Star"}, typePC}, // "jonas" is not "nas"
		{Host{Vendor: "Micro-Star", Ports: []Port{{Port: 135}, {Port: 445}, {Port: 3389}}}, typePC},
		{Host{Names: []NameEntry{{"mdns", "Ilkers-MacBook-Pro.local"}}, Vendor: "Apple"}, typeLaptop},
		{Host{Model: "MacBookPro18,1", Services: []string{"AirPlay"}}, typeLaptop},
		{Host{Names: []NameEntry{{"mdns", "Sample-iPhone.local"}}, Vendor: "Private address"}, typePhone},
		{Host{Vendor: "Private address"}, typePhone},
		{Host{Ports: []Port{{Port: 62078}}}, typePhone},
		{Host{Vendor: "Hikvision", Ports: []Port{{Port: 23}, {Port: 554}}}, typeCamera},
		{Host{Vendor: "Brother", Ports: []Port{{Port: 631}, {Port: 9100}}}, typePrinter},
		{Host{Services: []string{"Printer (IPP)"}}, typePrinter},
		{Host{Vendor: "Samsung", Ports: []Port{{Port: 8001}, {Port: 8009}}}, typeTV},
		{Host{Services: []string{"Google Cast"}}, typeTV},
		{Host{Vendor: "Espressif"}, typeIoT},
		{Host{Names: []NameEntry{{"mdns", "shelly-plug-s.local"}}}, typeIoT},
		{Host{Ports: []Port{{Port: 8123}}}, typeIoT},
		{Host{Self: true}, typePC},
		{Host{}, typeUnknown},
	}
	for i, c := range cases {
		if got := classify(&c.h); got != c.want {
			t.Errorf("case %d (%+v): got %s want %s", i, c.h, got, c.want)
		}
	}
	for _, ty := range []string{typeRouter, typeNAS, typePC, typeLaptop, typePhone, typeTV, typeCamera, typePrinter, typeIoT, typeUnknown} {
		if typeLabels[ty] == "" {
			t.Errorf("no label for %s", ty)
		}
	}
}

func TestMergeHost(t *testing.T) {
	old := &Host{IP: "192.168.1.20", Up: true, MAC: "00:11:32:7A:44:C2", Vendor: "Synology", PingMs: 1,
		Names: []NameEntry{{"netbios", "NAS"}}, PortsScanned: true,
		Ports: []Port{{Port: 22, Detail: "OpenSSH 8.2"}, {Port: 445}, {Port: 5000}, {Port: 32400}}}
	old.pickName()
	// Rescan of the common ports: 445 is now closed, 443 newly open, 32400 not in the scanned set.
	nu := &Host{IP: "192.168.1.20", Up: true, PingMs: 3, Ports: []Port{{Port: 22}, {Port: 443}, {Port: 5000}}, PortsChecked: 3}
	m := mergeHost(old, nu, []int{22, 443, 445, 5000})
	var got []string
	for _, p := range m.Ports {
		got = append(got, strconv.Itoa(p.Port))
	}
	if strings.Join(got, ",") != "22,443,5000,32400" {
		t.Errorf("ports %v", got)
	}
	if m.Ports[0].Detail != "OpenSSH 8.2" {
		t.Error("banner lost")
	}
	if m.MAC != old.MAC || m.Name != "NAS" || m.PingMs != 3 {
		t.Errorf("merged %+v", m)
	}
	if old.Ports[1].Port != 445 {
		t.Error("merge changed the old host")
	}
	// Device gone: down, ports outside the scan kept.
	m2 := mergeHost(old, &Host{IP: old.IP, Up: false, PingMs: -1}, nil)
	if m2.Up || len(m2.Ports) != 4 || m2.PingMs != -1 {
		t.Errorf("down merge %+v", m2)
	}
	if mergeHost(nil, nu, nil).IP != nu.IP {
		t.Error("nil old")
	}
}

func TestKnownDevices(t *testing.T) {
	dir := t.TempDir()
	k := loadKnown(dir)
	a := &Host{IP: "192.168.1.20", Up: true, MAC: "00:11:32:7A:44:C2", Name: "NAS"}
	b := &Host{IP: "192.168.1.50", Up: true} // no MAC: keyed by IP
	me := &Host{IP: "192.168.1.42", Up: true, Self: true, MAC: "8C:16:45:3D:21:F7"}
	if !k.empty() || k.isNew(a) {
		t.Fatal("first-ever scan: nothing is new")
	}
	k.add([]*Host{a, me}, false)
	if err := k.save(); err != nil {
		t.Fatal(err)
	}
	k2 := loadKnown(dir)
	if k2.empty() || k2.isNew(a) || !k2.isNew(b) || k2.isNew(me) {
		t.Error("reloaded list wrong")
	}
	if keys := newKeys(k2.Devices, []*Host{a, b, me, {IP: "1.1.1.1", Up: false}}); strings.Join(keys, ",") != "ip:192.168.1.50" {
		t.Errorf("newKeys %v", keys)
	}
	// Known by IP first, MAC found later: still known.
	k2.add([]*Host{b}, false)
	b2 := &Host{IP: "192.168.1.50", Up: true, MAC: "AA:BB:CC:00:00:01"}
	if k2.isNew(b2) {
		t.Error("MAC upgrade counted as new")
	}
	// onlyKnown does not add strangers.
	c := &Host{IP: "192.168.1.77", Up: true, MAC: "AA:BB:CC:00:00:77"}
	k2.add([]*Host{c}, true)
	if !k2.isNew(c) {
		t.Error("onlyKnown added a new device")
	}
}

func TestPlanAction(t *testing.T) {
	h := &Host{IP: "192.168.1.20", Up: true}
	for _, p := range []int{22, 80, 139, 445, 2222, 3389, 5001, 8009, 32400} {
		sv := serviceFor(p)
		h.setPort(Port{Port: p, Label: sv.Label, Action: sv.Action})
	}
	want := map[int][2]string{
		22:    {"", "ssh 192.168.1.20"},
		2222:  {"", "192.168.1.20:2222"},
		80:    {"http://192.168.1.20/", ""},
		5001:  {"https://192.168.1.20:5001/", ""},
		445:   {`\\192.168.1.20`, ""},
		139:   {`\\192.168.1.20`, ""},
		3389:  {"192.168.1.20", ""},
		8009:  {"", "192.168.1.20:8009"},
		32400: {"http://192.168.1.20:32400/web", ""},
	}
	for p, w := range want {
		r, err := planAction(h, "192.168.1.20", p, "")
		if err != nil || r.Opened != w[0] || r.Copy != w[1] {
			t.Errorf("port %d: %+v %v", p, r, err)
		}
	}
	h.setPort(Port{Port: 2222, Action: actCopySSH})
	if r, _ := planAction(h, "192.168.1.20", 2222, ""); r.Copy != "ssh -p 2222 192.168.1.20" {
		t.Error(r.Copy)
	}
	for _, bad := range []struct {
		ip   string
		port int
	}{{"192.168.1.20", 21}, {"192.168.1.21", 80}, {"192.168.1.20 & calc", 80}, {"::1", 80}, {"192.168.1.20", 0}, {"192.168.1.20", 70000}} {
		if _, err := planAction(h, bad.ip, bad.port, ""); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := planAction(nil, "192.168.1.20", 80, ""); err == nil {
		t.Error("unknown device accepted")
	}
}

// fakeNet replaces the Windows hooks: ARP/ping answer for the given addresses.
func fakeNet(t *testing.T, alive map[string]string) {
	oa, oi, oad, osh, ordp, omndp := arpFn, icmpFn, adaptersFn, shellOpenFn, rdpFn, discoverMNDPFn
	t.Cleanup(func() { arpFn, icmpFn, adaptersFn, shellOpenFn, rdpFn, discoverMNDPFn = oa, oi, oad, osh, ordp, omndp })
	discoverMNDPFn = func(context.Context, time.Duration, *passiveSet, func(string) bool) {}
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		m, ok := alive[dst.String()]
		return m, ok && m != ""
	}
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) {
		_, ok := alive[dst.String()]
		return 2, ok
	}
	adaptersFn = func() []Adapter { return nil }
}

func newTestApp(t *testing.T) (*App, *httptest.Server) {
	dir := t.TempDir()
	app := &App{token: "secret-token", dataDir: dir, nextToExe: true, settings: defaultSettings()}
	app.scanner = newScanner(loadKnown(dir))
	app.scanner.saveFn = func() {
		st, _, hosts := app.scanner.snapshot(-1)
		_ = writeJSONAtomic(filepath.Join(dir, lastFile), LastResult{Status: st, Hosts: hosts})
	}
	checkIGDFn = func(context.Context, []netip.Addr, map[string]bool) IGDResult {
		return IGDResult{Checked: time.Now(), Mappings: []PortMapping{}}
	}
	fetchPublicIPFn = func(context.Context) (string, error) { return "203.0.113.7", nil }
	srv := httptest.NewServer(app.handler())
	app.hostPort = strings.TrimPrefix(srv.URL, "http://")
	t.Cleanup(func() {
		srv.Close()
		app.scanner.Stop()
		app.scanner.Wait()
		app.bg.Wait()
	})
	return app, srv
}

func call(t *testing.T, srv *httptest.Server, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, srv.URL+path, rd)
	if token != "" {
		req.Header.Set("X-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestAPIToken(t *testing.T) {
	fakeNet(t, nil)
	_, srv := newTestApp(t)
	if c, _ := call(t, srv, "GET", "/api/info", "", nil); c != 403 {
		t.Errorf("no token: %d", c)
	}
	if c, _ := call(t, srv, "GET", "/api/info", "wrong", nil); c != 403 {
		t.Errorf("bad token: %d", c)
	}
	if c, _ := call(t, srv, "GET", "/api/info?t=secret-token", "", nil); c != 403 {
		t.Errorf("token in query must not work for the API: %d", c)
	}
	if c, _ := call(t, srv, "GET", "/api/info", "secret-token", nil); c != 200 {
		t.Errorf("good token: %d", c)
	}
	if c, _ := call(t, srv, "GET", "/api/scan", "secret-token", nil); c != 405 {
		t.Errorf("wrong method: %d", c)
	}
	// Page needs the token in the URL.
	r, _ := http.Get(srv.URL + "/")
	if r.StatusCode != 403 {
		t.Errorf("page without token: %d", r.StatusCode)
	}
	r, _ = http.Get(srv.URL + "/?t=secret-token")
	if r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("page: %d", r.StatusCode)
	}
	// Wrong Host header (DNS rebinding) and foreign Origin are refused.
	req, _ := http.NewRequest("GET", srv.URL+"/api/info", nil)
	req.Host = "evil.example:80"
	req.Header.Set("X-Token", "secret-token")
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 403 {
		t.Errorf("rebinding host: %d", r.StatusCode)
	}
	req, _ = http.NewRequest("POST", srv.URL+"/api/stop", nil)
	req.Header.Set("X-Token", "secret-token")
	req.Header.Set("Origin", "http://evil.example")
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 403 {
		t.Errorf("foreign origin: %d", r.StatusCode)
	}
}

// listen opens n TCP listeners on 127.0.0.1 and returns their ports.
func listen(t *testing.T, n int) []int {
	var ports []int
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func waitIdle(t *testing.T, srv *httptest.Server) map[string]any {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		_, st := call(t, srv, "GET", "/api/state", "secret-token", nil)
		if s, _ := st["status"].(map[string]any); s != nil && s["running"] == false {
			return st
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
	return nil
}

func TestScanLocalhostThroughAPI(t *testing.T) {
	fakeNet(t, nil) // nothing answers ARP/ping: 127.0.0.1 is found by the TCP fallback
	app, srv := newTestApp(t)
	ports := listen(t, 3)
	custom := ""
	for _, p := range ports {
		custom += strconv.Itoa(p) + ","
	}
	custom += "1"
	c, m := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "127.0.0.1", Preset: "custom", Custom: custom, ScanPorts: true, TimeoutMs: 300})
	if c != 200 {
		t.Fatalf("scan: %d %v", c, m)
	}
	st := waitIdle(t, srv)
	hosts, _ := st["hosts"].([]any)
	if len(hosts) != 1 {
		t.Fatalf("hosts: %v", st)
	}
	h := hosts[0].(map[string]any)
	got := map[int]bool{}
	for _, p := range h["ports"].([]any) {
		if p.(map[string]any)["proto"] == nil {
			got[int(p.(map[string]any)["port"].(float64))] = true
		}
	}
	for _, p := range ports {
		if !got[p] {
			t.Errorf("port %d not found: %v", p, got)
		}
	}
	if got[1] {
		t.Error("port 1 reported open")
	}
	if h["portsScanned"] != true {
		t.Error("portsScanned not set")
	}
	// Result and settings saved next to the "exe".
	app.scanner.Wait() // saving finishes just after the status turns idle
	if _, err := os.Stat(filepath.Join(app.dataDir, lastFile)); err != nil {
		t.Error("last result not saved")
	}
	if s := loadSettings(app.dataDir); s.Preset != "custom" || !s.ScanPorts {
		t.Errorf("settings not saved: %+v", s)
	}
	// First-ever scan: no NEW badge, and the device is now known.
	if h["new"] == true || loadKnown(app.dataDir).empty() {
		t.Error("first scan baseline wrong")
	}
	// Actions: open port ok (copy), closed port refused, foreign IP refused.
	if c, r := call(t, srv, "POST", "/api/action", "secret-token", map[string]any{"ip": "127.0.0.1", "port": ports[0]}); c != 200 || r["copy"] != "127.0.0.1:"+strconv.Itoa(ports[0]) {
		t.Errorf("action: %d %v", c, r)
	}
	if c, _ := call(t, srv, "POST", "/api/action", "secret-token", map[string]any{"ip": "127.0.0.1", "port": 1}); c != 400 {
		t.Errorf("closed port action: %d", c)
	}
	if c, _ := call(t, srv, "POST", "/api/action", "secret-token", map[string]any{"ip": "10.9.9.9", "port": ports[0]}); c != 400 {
		t.Errorf("foreign ip action: %d", c)
	}
	// Rescan one device with a port closed in between.
	var opened []string
	shellOpenFn = func(s string) error { opened = append(opened, s); return nil }
	if c, r := call(t, srv, "POST", "/api/rescan", "secret-token", map[string]any{"ip": "127.0.0.1", "mode": "same"}); c != 200 {
		t.Fatalf("rescan %d %v", c, r)
	}
	st = waitIdle(t, srv)
	h = st["hosts"].([]any)[0].(map[string]any)
	tcpN := 0
	for _, p := range h["ports"].([]any) {
		if p.(map[string]any)["proto"] == nil {
			tcpN++
		}
	}
	if tcpN != 3 {
		t.Errorf("after rescan %d TCP ports", tcpN)
	}
	if c, _ := call(t, srv, "POST", "/api/rescan", "secret-token", map[string]any{"ip": "10.0.0.1"}); c != 400 {
		t.Error("rescan of an unknown device accepted")
	}
	// Mark all known.
	if c, _ := call(t, srv, "POST", "/api/known/markall", "secret-token", map[string]any{}); c != 200 {
		t.Error("markall")
	}
	// Discovery-only scan: ports are not scanned.
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "127.0.0.1", Preset: "common", ScanPorts: false})
	st = waitIdle(t, srv)
	h = st["hosts"].([]any)[0].(map[string]any)
	if h["portsScanned"] != false || len(h["ports"].([]any)) != 0 {
		t.Errorf("discovery-only scan scanned ports: %v", h)
	}
	if s := st["status"].(map[string]any); s["scanPorts"] != false || s["portCount"].(float64) != 0 {
		t.Errorf("status %v", s)
	}
	// Bad range gives a readable error.
	c, m = call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "10.0.0.0/8", Preset: "common", ScanPorts: true})
	if c != 400 || !strings.Contains(m["error"].(string), "4096") {
		t.Errorf("cap: %d %v", c, m)
	}
}

func TestScanFindsFakeDevicesAndStop(t *testing.T) {
	alive := map[string]string{"192.0.2.1": "A4:2B:B0:1C:9E:10", "192.0.2.20": "00:11:32:7A:44:C2", "192.0.2.103": "F2:5D:8A:11:C4:3E"}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", MAC: "8C:16:45:3D:21:F7", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.254"}}
	}
	var mu sync.Mutex
	dials := 0
	otcp := tcpOpenFn
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		mu.Lock()
		dials++
		mu.Unlock()
		return ip == "192.0.2.20" && (port == 445 || port == 5000), false
	}
	t.Cleanup(func() { tcpOpenFn = otcp })
	_, srv := newTestApp(t)
	c, _ := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.0/24", Adapters: []string{"Ethernet"}, Preset: "common", ScanPorts: true})
	if c != 200 {
		t.Fatal(c)
	}
	st := waitIdle(t, srv)
	hosts := st["hosts"].([]any)
	byIP := map[string]map[string]any{}
	for _, x := range hosts {
		h := x.(map[string]any)
		byIP[h["ip"].(string)] = h
	}
	if len(byIP) != 4 { // 3 fake devices + this PC
		t.Fatalf("found %d: %v", len(byIP), byIP)
	}
	if g := byIP["192.0.2.1"]; g["gateway"] != true || g["type"] != typeRouter || g["vendor"] != "TP-Link" {
		t.Errorf("gateway %v", g)
	}
	if me := byIP["192.0.2.42"]; me["self"] != true || me["name"] != "This PC" {
		t.Errorf("self %v", me)
	}
	if nas := byIP["192.0.2.20"]; len(nas["ports"].([]any)) != 2 || nas["type"] != typeNAS {
		t.Errorf("nas %v", nas)
	}
	if ph := byIP["192.0.2.103"]; ph["vendor"] != "Private address" || ph["type"] != typePhone {
		t.Errorf("phone %v", ph)
	}
	s := st["status"].(map[string]any)
	if s["total"].(float64) != 254 || s["phase"] != "finished" {
		t.Errorf("status %v", s)
	}

	// Second scan with a new device: it gets the NEW badge.
	alive["192.0.2.77"] = "B8:27:EB:00:00:01"
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.0/24", Adapters: []string{"Ethernet"}, ScanPorts: false})
	st = waitIdle(t, srv)
	newN := 0
	for _, x := range st["hosts"].([]any) {
		h := x.(map[string]any)
		if h["new"] == true {
			newN++
			if h["ip"] != "192.0.2.77" {
				t.Errorf("wrong new device %v", h["ip"])
			}
		}
	}
	if newN != 1 {
		t.Errorf("%d new devices", newN)
	}

	// Stop: a slow all-ports scan ends quickly when stopped.
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Millisecond):
		}
		return false, false
	}
	call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.0/24", Adapters: []string{"Ethernet"}, Preset: "all", ScanPorts: true})
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	call(t, srv, "POST", "/api/stop", "secret-token", map[string]any{})
	st = waitIdle(t, srv)
	if time.Since(t0) > 5*time.Second || st["status"].(map[string]any)["phase"] != "stopped" {
		t.Errorf("stop took %v, phase %v", time.Since(t0), st["status"].(map[string]any)["phase"])
	}
}

func TestSettingsAndLastResult(t *testing.T) {
	dir := t.TempDir()
	s := loadSettings(dir)
	if !s.ScanPorts || !s.PublicIP || s.TimeoutMs != 400 || s.Preset != "common" {
		t.Errorf("defaults %+v", s)
	}
	s.TimeoutMs = 99999
	s.Preset = "bogus"
	s.ScanPorts = false
	s.clamp()
	if s.TimeoutMs != 5000 || s.Preset != "common" {
		t.Errorf("clamp %+v", s)
	}
	if err := saveSettings(dir, s); err != nil {
		t.Fatal(err)
	}
	if l := loadSettings(dir); l.ScanPorts {
		t.Error("ScanPorts=false not kept")
	}
	// Last result round trip.
	lr := LastResult{Status: Status{Phase: "finished", Total: 254}, Hosts: []*Host{{IP: "192.168.1.1", Up: true}}}
	if err := writeJSONAtomic(filepath.Join(dir, lastFile), lr); err != nil {
		t.Fatal(err)
	}
	got, err := loadLast(dir)
	if err != nil || len(got.Hosts) != 1 || got.Hosts[0].Ports == nil {
		t.Fatalf("%+v %v", got, err)
	}
	sc := newScanner(nil)
	sc.load(got)
	st, _, hs := sc.snapshot(-1)
	if st.Phase != "loaded" || len(hs) != 1 {
		t.Error("load")
	}
	os.WriteFile(filepath.Join(dir, lastFile), []byte(`{"hosts":[{"ip":"not-an-ip"}]}`), 0o644)
	if _, err := loadLast(dir); err == nil {
		t.Error("bad last result accepted")
	}
}

func TestLifecycle(t *testing.T) {
	t0 := time.Now()
	l := newLifecycle(t0)
	sec := 0
	// at checks once a second up to second n, as main does (a jump would mean the PC slept).
	at := func(n int) bool {
		out := false
		for ; sec < n; sec++ {
			out = l.shouldExit(t0.Add(time.Duration(sec+1) * time.Second))
		}
		return out
	}
	if at(60) {
		t.Error("exit before the page had a chance to load")
	}
	if !at(91) {
		t.Error("page never loaded")
	}
	l, sec = newLifecycle(t0), 0
	l.beatAt("beat", "w", false, t0.Add(time.Second))
	if at(10) {
		t.Error("exit while beating")
	}
	// A minimised window's timers slow to one a minute (1.2.4): silence is not closing.
	if at(120) {
		t.Error("exit after 2 minutes of silence")
	}
	at(152) // 150 s of silence: grace starts
	if !at(156) {
		t.Error("no exit after heartbeats stopped")
	}
	// Bye, then a reload (new page id) within the grace time.
	l = newLifecycle(t0)
	l.beatAt("beat", "a", false, t0)
	l.beatAt("bye", "a", false, t0.Add(2*time.Second))
	if l.shouldExit(t0.Add(3 * time.Second)) {
		t.Error("exit right after bye")
	}
	l.beatAt("beat", "b", false, t0.Add(4*time.Second))
	if l.shouldExit(t0.Add(8 * time.Second)) {
		t.Error("exit after reload")
	}
	l.beatAt("bye", "b", false, t0.Add(9*time.Second))
	l.shouldExit(t0.Add(9 * time.Second))
	if !l.shouldExit(t0.Add(13 * time.Second)) {
		t.Error("no exit after the last bye")
	}
}

// Two pages (the app window and a second browser tab): closing one keeps the exe running.
func TestLifecycleTwoPages(t *testing.T) {
	t0 := time.Now()
	l := newLifecycle(t0)
	for s := 0; s <= 60; s += 2 {
		now := t0.Add(time.Duration(s) * time.Second)
		l.beatAt("beat", "tab", false, now)
		if s <= 10 {
			l.beatAt("beat", "window", false, now)
		}
		if s == 10 {
			l.beatAt("bye", "window", false, now)
		}
		if l.shouldExit(now) {
			t.Fatalf("exited at %d s while the tab was open", s)
		}
	}
	// The tab goes to the background: its timers slow down to once a minute.
	l.beatAt("beat", "tab", true, t0.Add(62*time.Second))
	for s := 63; s < 120; s++ {
		if l.shouldExit(t0.Add(time.Duration(s) * time.Second)) {
			t.Fatalf("exited at %d s while a hidden tab was open", s)
		}
	}
	// Edge closed without a bye: the process exit ends the window's pages, not other tabs.
	l = newLifecycle(t0)
	l.beatAt("beat", "w-1", false, t0)
	l.beatAt("beat", "p-2", false, t0)
	l.windowClosed()
	l.shouldExit(t0.Add(1 * time.Second))
	if l.shouldExit(t0.Add(6 * time.Second)) {
		t.Error("exit while a browser tab is open")
	}
	l = newLifecycle(t0)
	l.beatAt("beat", "w-1", false, t0)
	l.windowClosed()
	l.shouldExit(t0.Add(1 * time.Second))
	if !l.shouldExit(t0.Add(6 * time.Second)) {
		t.Error("no exit after the app window closed")
	}
	if !wantsBrowser([]string{"--browser"}) || !wantsBrowser([]string{"browser"}) || !wantsBrowser([]string{"/Browser"}) || wantsBrowser([]string{"--version"}) || wantsBrowser(nil) {
		t.Error("browser flag")
	}
}

func TestEdgeArgs(t *testing.T) {
	args := strings.Join(edgeArgs("http://127.0.0.1:1/?t=x", `C:\T\P`), " ")
	for _, want := range []string{"--app=http://127.0.0.1:1/?t=x", "--user-data-dir=C:\\T\\P", "--disable-extensions", "--disable-sync", "--disable-default-apps", "--no-first-run"} {
		if !strings.Contains(args, want) {
			t.Errorf("edge args lack %s", want)
		}
	}
}

func TestAdapters(t *testing.T) {
	ifs := []net.Interface{
		{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "Wi-Fi", Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x8c, 0x16, 0x45, 1, 2, 3}},
		{Index: 3, Name: "Ethernet", Flags: net.FlagUp},
		{Index: 4, Name: "vEthernet (WSL)", Flags: net.FlagUp},
		{Index: 5, Name: "Ethernet 2", Flags: 0},
	}
	addrs := map[int][]net.Addr{
		1: {&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}},
		2: {&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}, &net.IPNet{IP: net.IPv4(192, 168, 50, 10), Mask: net.CIDRMask(24, 32)}},
		3: {&net.IPNet{IP: net.IPv4(192, 168, 1, 42), Mask: net.CIDRMask(24, 32)}},
		4: {&net.IPNet{IP: net.IPv4(172, 20, 0, 1), Mask: net.CIDRMask(20, 32)}},
		5: {&net.IPNet{IP: net.IPv4(10, 0, 0, 1), Mask: net.CIDRMask(24, 32)}},
	}
	extra := map[int]adapterExtra{2: {Gateway: "192.168.50.1", Kind: "Wi-Fi"}, 3: {Gateway: "192.168.1.1", Kind: "Ethernet"}, 4: {Kind: "Other"}}
	ads := buildAdapters(ifs, func(i net.Interface) []net.Addr { return addrs[i.Index] }, extra)
	if len(ads) != 3 || ads[0].ID != "Ethernet" || ads[1].ID != "Wi-Fi" || ads[2].ID != "vEthernet (WSL)" {
		t.Fatalf("%+v", ads)
	}
	if ads[0].Prefix != "192.168.1.0/24" || ads[0].Range != "192.168.1.1 - 192.168.1.254" || ads[1].MAC != "8C:16:45:01:02:03" {
		t.Errorf("%+v", ads[0])
	}
	both := selectAdapters(ads, []string{"Ethernet", "Wi-Fi"})
	r := combinedRange(both)
	if r != "192.168.1.1 - 192.168.1.254, 192.168.50.1 - 192.168.50.254" {
		t.Error(r)
	}
	if ips, err := parseRange(r); err != nil || len(ips) != 508 {
		t.Errorf("combined range: %d %v", len(ips), err)
	}
	if len(selectAdapters(ads, []string{"*"})) != 3 || len(selectAdapters(ads, nil)) != 3 {
		t.Error("all networks")
	}
	if a := adapterFor(ads, netip.MustParseAddr("192.168.50.77")); a == nil || a.ID != "Wi-Fi" {
		t.Error("adapterFor")
	}
}

func TestPublicIPSetting(t *testing.T) {
	fakeNet(t, nil)
	app, srv := newTestApp(t)
	app.refreshPublicIP()
	_, st := call(t, srv, "GET", "/api/state", "secret-token", nil)
	if st["publicIP"] != "203.0.113.7" {
		t.Errorf("public ip %v", st["publicIP"])
	}
	called := false
	fetchPublicIPFn = func(context.Context) (string, error) { called = true; return "1.2.3.4", nil }
	call(t, srv, "POST", "/api/settings", "secret-token", map[string]any{"publicIP": false})
	app.refreshPublicIP()
	if called {
		t.Error("public IP fetched while turned off")
	}
	_, st = call(t, srv, "GET", "/api/state", "secret-token", nil)
	if st["publicIP"] != "" {
		t.Error("public IP still shown when off")
	}
}
