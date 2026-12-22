package main

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// The destination answers in rounds 1 and 2 but misses round 3: the table still ends there.
func TestR10TraceMissedLastReply(t *testing.T) {
	old := icmpTTLFn
	t.Cleanup(func() { icmpTTLFn = old })
	dst := netip.MustParseAddr("192.0.2.99")
	seen := make(chan struct{}, 200)
	icmpTTLFn = func(d netip.Addr, ttl int, _ time.Duration) (netip.Addr, int, bool, bool) {
		seen <- struct{}{}
		n := (len(seen) - 1) / 30
		if ttl < 4 {
			return netip.AddrFrom4([4]byte{10, 0, 0, byte(ttl)}), 5, false, true
		}
		if n >= 2 {
			return netip.Addr{}, 0, false, false
		}
		return dst, 9, true, true
	}
	app := &App{}
	j := app.jobm().start("trace", func(ctx context.Context, j *Job) (any, error) {
		return runTrace(ctx, j, "192.0.2.99", false, nil)
	})
	<-j.done
	j.mu.Lock()
	defer j.mu.Unlock()
	r := j.Result.(*TraceResult)
	if len(r.Hops) != 4 || !r.Reached || r.Hops[3].Sent != 3 || r.Hops[3].Recv != 2 {
		t.Errorf("%d hops, last %+v: %s", len(r.Hops), r.Hops[len(r.Hops)-1], r.Explain)
	}
}

// Ports scanned, then a scan without ports (or a network check), then ports again: the port that
// opened in between is still noticed.
func TestR10NewPortAfterScanWithoutPorts(t *testing.T) {
	alive := map[string]string{"192.0.2.3": "00:11:32:00:00:03"}
	fakeNet(t, alive)
	open := []int{139}
	otcp, oudp, osmb := tcpOpenFn, udpAskFn, checkSMB1Fn
	t.Cleanup(func() { tcpOpenFn, udpAskFn, checkSMB1Fn = otcp, oudp, osmb })
	tcpOpenFn = func(_ context.Context, ip string, p int, _ time.Duration) (bool, bool) {
		return ip == "192.0.2.3" && slices.Contains(open, p), alive[ip] != ""
	}
	udpAskFn = func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool) {
		return nil, false
	}
	checkSMB1Fn = func(context.Context, string, int) (bool, error) { return false, nil }
	dir := t.TempDir()
	a := &App{rootDir: dir, dataDir: dir}
	s := a.newScannerWith(dir, defaultSettings())
	scan := func(ports bool) {
		if err := s.StartRange(ScanRequest{Range: "192.0.2.3", Preset: "custom", Custom: "139,3389", ScanPorts: ports, TimeoutMs: 50}, scanEnv{timeout: 5 * time.Millisecond}); err != nil {
			t.Fatal(err)
		}
		s.Wait()
	}
	scan(true)
	scan(false)
	open = []int{139, 3389}
	scan(true)
	if c := s.st.Changes; c == nil || len(c.NewPorts) != 1 || c.NewPorts[0].Port != "3389" {
		t.Errorf("the new port was missed: %+v", c)
	}
}

// "Check my network" without ports leaves the open ports on the Devices tab, and the next check
// still has port data to look at.
func TestR10NetworkCheckKeepsPorts(t *testing.T) {
	f := &checkFakes{internet: true}
	app, s := setupCheck(t, f)
	otcp, osmb := tcpOpenFn, checkSMB1Fn
	t.Cleanup(func() { tcpOpenFn, checkSMB1Fn = otcp, osmb })
	tcpOpenFn = func(_ context.Context, ip string, p int, _ time.Duration) (bool, bool) {
		return ip == "192.0.2.20" && p == 23, ip == "192.0.2.20"
	}
	if c, m := s.call(t, "POST", "/api/scan", map[string]any{"range": "192.0.2.1-50", "preset": "custom", "custom": "23", "scanPorts": true, "timeoutMs": 50}); c != 200 {
		t.Fatal(c, m)
	}
	app.sc().Wait()
	if h := app.sc().host("192.0.2.20"); h == nil || h.hasOpen(23) == nil || len(h.Weak) == 0 {
		t.Fatalf("setup: %+v", h)
	}
	for i := 1; i <= 2; i++ {
		_, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
		j = waitJob(t, s, j["id"].(string))
		st := statusesOf(j["result"].(map[string]any))
		if st["weak"] != stWarn {
			t.Errorf("check %d: weak spots %s", i, st["weak"])
		}
		h := app.sc().host("192.0.2.20")
		if h == nil || !h.PortsScanned || h.hasOpen(23) == nil || len(h.Weak) == 0 {
			t.Errorf("check %d: the open ports are gone: %+v", i, h)
		}
		if h := app.sc().host("192.0.2.40"); h == nil || !h.PortsScanned || h.hasOpen(23) != nil {
			t.Errorf("check %d: a device without open ports: %+v", i, h)
		}
	}
	if h := app.sc().host("192.0.2.20"); h.PortsAt == nil || h.PortsAt.IsZero() {
		t.Error("it does not say when the ports were checked")
	}
	// Another device got the address: it must not inherit the ports.
	arpFn = func(d, _ netip.Addr) (string, bool) {
		if d.String() == "192.0.2.20" {
			return "00:11:32:FF:FF:FF", true
		}
		return "", false
	}
	_, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	waitJob(t, s, j["id"].(string))
	if h := app.sc().host("192.0.2.20"); h == nil || h.PortsScanned || len(h.Ports) != 0 {
		t.Errorf("a stranger shows the old device's ports: %+v", h)
	}
}

// Stop ends the check at once, also while it waits for a scan that was already running.
func TestR10StopCheckWhileWaiting(t *testing.T) {
	f := &checkFakes{internet: true}
	app, s := setupCheck(t, f)
	hold := make(chan struct{})
	otcp := tcpOpenFn
	tcpOpenFn = func(ctx context.Context, ip string, p int, _ time.Duration) (bool, bool) {
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return false, false
	}
	t.Cleanup(func() { tcpOpenFn = otcp })
	if c, _ := s.call(t, "POST", "/api/scan", map[string]any{"range": "192.0.2.1-50", "preset": "custom", "custom": "23", "scanPorts": true, "timeoutMs": 50}); c != 200 {
		t.Fatal(c)
	}
	_, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	id := j["id"].(string)
	for i := 0; i < 200; i++ {
		_, j = s.call(t, "GET", "/api/tools/job?id="+id, nil)
		if j["phase"] == "Devices on the network" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.call(t, "POST", "/api/tools/stop", map[string]any{"id": id})
	t0 := time.Now()
	for time.Since(t0) < 4*time.Second {
		if _, j = s.call(t, "GET", "/api/tools/job?id="+id, nil); j["running"] == false {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if j["running"] != false {
		t.Error("Stop had no effect while the check waited for the scan")
	}
	if !app.sc().snapshotRunning() {
		t.Error("the user's own scan was stopped too")
	}
	close(hold)
	app.sc().Wait()
	waitJob(t, s, id)
}

// A watched device is away and another one has its address: the answer there is not its own.
func TestR10MonitorAddressTakenOver(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.15": "00:11:32:00:00:02"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	app, _ := newProfileApp(t)
	yes := true
	app.sc().known.Devices["mac:00:11:32:00:00:01"] = &KnownDevice{IP: "192.0.2.15", MAC: "00:11:32:00:00:01", Custom: "NAS", Watch: &yes, LastSeen: time.Now()}
	has := func() bool {
		for _, x := range app.monitor.targets() {
			if x.Key == "mac:00:11:32:00:00:01" {
				return true
			}
		}
		return false
	}
	if !has() {
		t.Fatal("an absent watched device is not looked for")
	}
	app.sc().hosts["192.0.2.15"] = &Host{IP: "192.0.2.15", MAC: "00:11:32:00:00:02", Up: true, Ports: []Port{}}
	if has() {
		t.Error("the NAS counts as online because another device has its address")
	}
}

// A stranger announced at an address the list still shows for an older device replaces it there.
func TestR10AnnouncedStrangerIsListed(t *testing.T) {
	s := newScanner(loadKnown(t.TempDir()))
	s.hosts["192.0.2.7"] = &Host{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Up: true, Ports: []Port{}}
	s.inject([]*Host{{IP: "192.0.2.7", MAC: "00:11:32:EE:00:01", Up: true, New: true, Ports: []Port{}}})
	if h := s.host("192.0.2.7"); h.MAC != "00:11:32:EE:00:01" {
		t.Errorf("the list still shows %s", h.MAC)
	}
}
