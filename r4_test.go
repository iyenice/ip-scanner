package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The network changed while the window was open and monitoring was off: the minute loop and the
// next scan must see the adapters the PC has now, not the ones it had at start-up.
func TestR4NetworkChangeSeenWithoutMonitoring(t *testing.T) {
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"}
	fakeNet(t, alive)
	ads := []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.30"}}
	old := adaptersFn
	t.Cleanup(func() { adaptersFn = old })
	adaptersFn = func() []Adapter { return ads }
	app, srv := newProfileApp(t)
	app.autoSwitch() // Home learns its router
	_, st := call(t, srv, "GET", "/api/state?rev=0", "secret-token", nil)
	seq0 := st["adapterSeq"]

	delete(alive, "192.0.2.1")
	alive["198.51.100.1"] = "00:11:32:00:00:99"
	ads = []Adapter{{ID: "Wi-Fi", Kind: "Wi-Fi", IP: "198.51.100.7", Bits: 24, Prefix: "198.51.100.0/24", Gateway: "198.51.100.1", Range: "198.51.100.1 - 198.51.100.254"}}
	app.autoSwitch()
	app.mu.Lock()
	n, banner := len(app.profiles.Profiles), app.netBanner
	app.mu.Unlock()
	if n != 2 || banner == nil {
		t.Fatalf("the new network was not noticed: %d profiles, banner %v", n, banner)
	}
	_, st = call(t, srv, "GET", "/api/state?rev=0", "secret-token", nil)
	if st["adapterSeq"] == seq0 || st["adapterSeq"] == nil {
		t.Errorf("the page is not told that the adapters changed: %v -> %v", seq0, st["adapterSeq"])
	}
}

// The PC had no network at start-up; a scan started later uses the adapter it has now.
func TestR4ScanReadsAdaptersAgain(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	old := adaptersFn
	t.Cleanup(func() { adaptersFn = old })
	adaptersFn = func() []Adapter { return []Adapter{} }
	app, srv := newTestApp(t)
	app.currentAdapters(false)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-2", Adapters: []string{"Ethernet"}}); c != 200 {
		t.Fatal(c, j)
	}
	waitIdle(t, srv)
	if h := app.sc().host("192.0.2.1"); h == nil || !h.Gateway || h.Network != "Ethernet" {
		t.Fatalf("scanned with the adapters from start-up: %+v", h)
	}
}

// Rescanning one device must not send the monitor back to the result before the last scan.
func TestR4MonitorTargetsDuringDeviceRescan(t *testing.T) {
	s := newScanner(nil)
	s.prev = map[string]*Host{}
	s.hosts = map[string]*Host{"192.0.2.9": {IP: "192.0.2.9", Up: true, Watched: true}}
	s.st = Status{Running: true, Kind: "host", Target: "192.0.2.9"}
	if got := s.watchHosts(); len(got) != 1 {
		t.Fatalf("%d devices while one is rescanned, want 1", len(got))
	}
	s.st.Kind = "range"
	if got := s.watchHosts(); len(got) != 0 {
		t.Fatalf("a range scan uses the previous result, got %d", len(got))
	}
}

// After sleep a minimised window's heartbeat (one a minute) is hours old: that is no closed window.
func TestR4SleepDoesNotEndTheApp(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)
	l := newLifecycle(t0)
	l.beatAt("beat", "w-a", true, t0)
	for i := 1; i <= 60; i++ {
		if l.shouldExit(t0.Add(time.Duration(i) * time.Second)) {
			t.Fatal("ended while awake")
		}
	}
	wake := t0.Add(8 * time.Hour)
	for i := 0; i < 60; i++ { // the window's next beat may take up to a minute
		if l.shouldExit(wake.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("ended %d s after waking up", i)
		}
	}
	// A window that really is gone still ends the program after waking.
	end := false
	for i := 60; i < 200; i++ {
		end = end || l.shouldExit(wake.Add(time.Duration(i)*time.Second))
	}
	if !end {
		t.Error("never ended without a page")
	}
}

// Stopping the very first scan must not turn every other device into a NEW one next time.
func TestR4StoppedFirstScanIsNoBaseline(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.2": "74:AC:B9:00:00:02"})
	s := newScanner(nil)
	s.hosts["192.0.2.1"] = &Host{IP: "192.0.2.1", MAC: "74:AC:B9:00:00:01", Up: true, Ports: []Port{}}
	ctx, cancel := contextWithCancel()
	cancel()
	s.finish(ctx, false)
	if err := s.StartRange(ScanRequest{Range: "192.0.2.1-2"}, scanEnv{timeout: 50 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if h := s.host("192.0.2.2"); h == nil || h.New {
		t.Fatalf("NEW after a stopped first scan: %+v", h)
	}
	if s.known.empty() {
		t.Error("the finished scan must become the baseline")
	}
}

func TestR4TextCutOnCharacterBoundary(t *testing.T) {
	k := &KnownDB{Devices: map[string]*KnownDevice{}}
	h := &Host{IP: "192.0.2.5", MAC: "74:AC:B9:00:00:05"}
	k.setMeta(h, "x"+strings.Repeat("ş", 60), "x"+strings.Repeat("ğ", 1500))
	d := k.Devices[deviceKey(h)]
	if !utf8.ValidString(d.Custom) || !utf8.ValidString(d.Notes) || len(d.Custom) > 80 || len(d.Notes) > 2000 {
		t.Errorf("cut inside a character: %q", d.Custom)
	}
	if l := firstLine("x" + strings.Repeat("ü", 60)); !utf8.ValidString(l) {
		t.Errorf("firstLine: %q", l)
	}
}

// A file that became unreadable (or readable again) while the window is open reaches the page.
func TestR4StorageErrorsInState(t *testing.T) {
	fakeNet(t, nil)
	_, srv := newTestApp(t)
	_, st := call(t, srv, "GET", "/api/state?rev=0", "secret-token", nil)
	if _, ok := st["storageErrors"].([]any); !ok {
		t.Errorf("no storageErrors list in the state: %v", st["storageErrors"])
	}
}

// Finishing a big scan holds the results lock; it must not take time quadratic in the devices.
func TestR4NameMatchScales(t *testing.T) {
	s := newScanner(nil)
	for i := 0; i < 1000; i++ {
		h := &Host{IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String(), MAC: fmt.Sprintf("02:11:32:00:%02X:%02X", i>>8, i&255), Up: true, Ports: []Port{}}
		h.addName("mdns", fmt.Sprintf("Marta-Ruiz-Slate-%dq.local", i))
		s.hosts[h.IP] = h
	}
	s.known.Devices["mac:00:11:32:00:00:01"] = &KnownDevice{IP: "10.9.9.9", MAC: "00:11:32:00:00:01"}
	t0 := time.Now()
	for _, h := range s.hosts {
		s.applyMeta(h)
	}
	if d := time.Since(t0); d > 700*time.Millisecond { // was about 3 s; now about 30 ms
		t.Errorf("1000 devices took %v", d)
	}
}

func contextWithCancel() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

func TestR4WokeUp(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)
	if wokeUp(t0, t0.Add(75*time.Second)) || !wokeUp(t0, t0.Add(2*time.Hour)) {
		t.Error("a normal minute is no sleep; two hours are")
	}
}
