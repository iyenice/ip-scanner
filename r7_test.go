package main

import (
	"context"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Gaps found by planting faults in the code: each of these went unnoticed before.

// 1.1.1.1 blocked, 8.8.8.8 answering is no outage; and only the internet has that second chance.
func TestR7InternetFallback(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	icmpFn = func(d netip.Addr, _ time.Duration) (int, bool) { return 9, d.String() == "8.8.8.8" }
	app.mu.Lock()
	app.settings.MonitorInternet = true
	app.mu.Unlock()
	app.currentAdapters(true)
	app.monitor.tick(time.Now())
	app.monitor.mu.Lock()
	defer app.monitor.mu.Unlock()
	if s := app.monitor.last; s == nil || s.S[keyInternet] != 9 || s.S[keyGateway] != -1 {
		t.Fatalf("%+v", s)
	}
}

func TestR7LoadedLatency(t *testing.T) {
	speedServer(t, 200, 200)
	old := speedBaseURL
	defer func() { speedBaseURL = old }()
	j := newJobManager().start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, r5SpeedCfg) })
	<-j.done
	if r := j.view()["result"].(*SpeedResult); r.LoadedMs <= 0 {
		t.Fatalf("no latency measured during the download: %+v", r)
	}
	// Nothing gets through although the first pings did: an error, not 0 Mbit/s.
	cfg := r5SpeedCfg
	cfg.DownSecs = 300 * time.Millisecond
	speedBaseURL = "http://127.0.0.1:1"
	j = newJobManager().start("speed", func(ctx context.Context, j *Job) (any, error) {
		return runSpeedTest(ctx, &Job{}, speedCfg{Pings: -1, Streams: 2, DownSecs: cfg.DownSecs, UpSecs: cfg.UpSecs, DownChunk: 1000, UpChunk: 1000})
	})
	<-j.done
	if e, _ := j.view()["error"].(string); !strings.Contains(e, "did not get through") {
		t.Fatalf("error %q", e)
	}
}

func TestR7ScanProgress(t *testing.T) {
	s := newScanner(nil)
	s.st = Status{Running: true, Kind: "range", Total: 100}
	s.discDone.Store(50)
	if p := s.progressLocked(); p < 0.4 || p > 0.6 {
		t.Errorf("half way: %v", p)
	}
	s.st.Total = 0
	if p := s.progressLocked(); p != 0 {
		t.Errorf("nothing to do: %v", p)
	}
}

// A device chooses its own NetBIOS name: control characters never reach the window or the CSV.
func TestR7NetBIOSControlCharacters(t *testing.T) {
	b := []byte{0, 7, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 25, 1}
	b = append(b, "A\x01B\x7fC\xffD        "[:15]...)
	b = append(b, 0, 4, 0, 0, 0, 0, 0, 0, 0)
	st, err := parseNBStatResponse(b, 7)
	if host, _ := st.Host(); err != nil || host != "ABCD" {
		t.Fatalf("%q %v", host, err)
	}
}

// The oldest saved scan counts too.
func TestR7OldestHistory(t *testing.T) {
	dir := t.TempDir()
	if _, err := saveHistory(dir, &HistEntry{Time: time.Now(), Range: "192.0.2.1-9", Hosts: []HistHost{}}); err != nil {
		t.Fatal(err)
	}
	if len(lastHistoriesFor(dir, "192.0.2.1-9", 2)) != 1 || lastHistoryFor(dir, "192.0.2.1-9", "") == nil {
		t.Fatal("the only saved scan was not found")
	}
}

func TestR7JudgeEdges(t *testing.T) {
	if r := judgeCaptive(300, "", nil, true); r.Status != stFail {
		t.Errorf("a redirect (300) is a sign-in page: %s", r.Status)
	}
	lanes := []Lane{{Key: keyInternet, Segs: make([]string, 24)}, {Key: keyGateway, Segs: make([]string, 24)}}
	lanes[0].Segs[0] = segDown // the oldest hour shown
	if d := diagnose(lanes, time.Now()); !strings.Contains(d, "internet dropped") {
		t.Errorf("an outage in the first hour of the timeline is not explained: %q", d)
	}
	lanes[0].Segs[0], lanes[1].Segs[0] = segUp, segDown
	if d := diagnose(lanes, time.Now()); !strings.Contains(d, "gateway stopped") {
		t.Errorf("a router outage in the first hour: %q", d)
	}
}

// A phone that takes a laptop's name is not that laptop.
func TestR7NameOfAnotherKindOfDevice(t *testing.T) {
	k := &KnownDB{Devices: map[string]*KnownDevice{"mac:06:00:00:00:00:01": {MAC: "06:00:00:00:00:01", NameKey: "mdns:marta-work", LastType: typeLaptop}}}
	for typ, want := range map[string]bool{typePhone: false, typeLaptop: true, typeUnknown: true} {
		_, d := k.byNameLocked("mdns:marta-work", nil, &Host{MAC: "06:00:00:00:00:02", Type: typ})
		if (d != nil) != want {
			t.Errorf("a %s with that name: match %v", typ, d != nil)
		}
	}
}

// Something learned while the cache is being written is saved by the next save.
func TestR7CacheChangedWhileSaving(t *testing.T) {
	c := loadDeviceCache(t.TempDir())
	c.put(&Host{IP: "192.0.2.1", Up: true}, false, time.Now())
	old := syncFileFn
	t.Cleanup(func() { syncFileFn = old })
	syncFileFn = func(f *os.File) error {
		c.put(&Host{IP: "192.0.2.2", Up: true}, false, time.Now())
		return old(f)
	}
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	syncFileFn = old
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.path)
	if !strings.Contains(string(b), "192.0.2.2") {
		t.Fatal("the second device was never written")
	}
}

// A sample taken while the profile changed is not written into the other network's records.
func TestR7TickDuringProfileSwitch(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	app.currentAdapters(true)
	home := app.dir()
	entered, goOn := make(chan struct{}, 4), make(chan struct{})
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { entered <- struct{}{}; <-goOn; return 1, true }
	done := make(chan struct{})
	go func() { app.monitor.tick(time.Now()); close(done) }()
	<-entered
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	close(goOn)
	<-done
	now := time.Now()
	for _, dir := range []string{home, app.dir()} {
		if n := len(readSamples(dir, now.Add(-time.Hour), now)); n != 0 {
			t.Errorf("%d samples in %s", n, dir)
		}
	}
	if app.monitor.last != nil {
		t.Error("the other network's sample is shown as this one's latest")
	}
}

// Two guards keep a watch scan's devices out of another profile; each is tested alone.
func TestR7WatchScanAndProfileSwitch(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app.currentAdapters(true)
	app.sc().known.add([]*Host{{IP: "192.0.2.1", MAC: "74:AC:B9:00:00:01", Up: true}}, false)
	arpFn = func(d, _ netip.Addr) (string, bool) { return "10:20:30:40:50:60", d.String() == "192.0.2.3" }
	w := newWatcher(app)
	app.watcher = w

	// 1. The profile changed without the scan being stopped: nothing is added.
	icmpFn = func(netip.Addr, time.Duration) (int, bool) {
		app.mu.Lock()
		app.profGen++
		app.mu.Unlock()
		return -1, false
	}
	w.scanNow()
	if app.sc().host("192.0.2.3") != nil {
		t.Error("a device found on the other network was added")
	}
	// 2. A switch stops the running scan.
	entered, goOn := make(chan struct{}, 9), make(chan struct{})
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { entered <- struct{}{}; <-goOn; return -1, false }
	done := make(chan struct{})
	go func() { w.scanNow(); close(done) }()
	<-entered
	w.mu.Lock()
	cur := w.cur
	w.mu.Unlock()
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	close(goOn)
	<-done
	if st, _, _ := cur.snapshot(-1); st.Phase != "stopped" {
		t.Errorf("the watch scan of the old profile went on: %s", st.Phase)
	}
}

// The known-devices file cannot be read; one device was named meanwhile: the others are not NEW.
func TestR7UnreadableListWithOneEntry(t *testing.T) {
	k := &KnownDB{unavail: true, retriedAt: time.Now(), Devices: map[string]*KnownDevice{"mac:00:11:32:00:00:01": {}}}
	if k.isNew(&Host{IP: "192.0.2.2", MAC: "00:11:32:00:00:02", Up: true}) {
		t.Fatal("NEW although the list is unknown")
	}
}

// While a scan is still finding devices, the owner of a name may simply not have been found yet.
func TestR7NoNameMatchWhileScanning(t *testing.T) {
	k := &KnownDB{Devices: map[string]*KnownDevice{"mac:06:00:00:00:00:01": {MAC: "06:00:00:00:00:01", NameKey: "netbios:marta-work"}}}
	s := newScanner(k)
	h := &Host{IP: "192.0.2.2", MAC: "06:00:00:00:00:02", Up: true, Names: []NameEntry{{Source: "netbios", Name: "MARTA-WORK"}}}
	s.hosts[h.IP] = h
	s.st.Running = true
	if key, _ := s.nameMatch(h); key != "" {
		t.Error("matched in the middle of a scan")
	}
	s.listDone = true
	if key, _ := s.nameMatch(h); key == "" {
		t.Error("not matched once the list is complete")
	}
}

// A Stop that still waits for its own run does not wait for the server started after it.
func TestR7IperfStopThenStart(t *testing.T) {
	app, port := startOurServer(t)
	s := app.iperfSrv()
	s.mu.Lock()
	first := s.wg
	s.mu.Unlock()
	first.Add(1) // something of the first run is still busy
	stopped := make(chan struct{})
	go func() { s.stop(""); close(stopped) }()
	for s.status()["running"] == true {
		time.Sleep(5 * time.Millisecond)
	}
	if err := s.start(port, true); err != nil {
		t.Fatal(err)
	}
	first.Done()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop waits for the server that was started after it")
	}
}

// Every router sends vendor elements; only Microsoft's type 1 means WPA.
func TestR7OpenNetworkWithVendorElement(t *testing.T) {
	if sec, _ := parseIEs([]byte{221, 4, 0x00, 0x50, 0xF2, 0x04}, false); sec != "Open" {
		t.Errorf("WPS element: %s", sec)
	}
	if sec, _ := parseIEs([]byte{221, 5, 0x18, 0xFD, 0x06, 1, 0}, false); sec != "Open" {
		t.Errorf("Wi-Fi element of another maker: %s", sec)
	}
	if sec, _ := parseIEs([]byte{221, 4, 0x00, 0x50, 0xF2, 0x01}, true); sec != "WPA" {
		t.Errorf("WPA element: %s", sec)
	}
}

// "Rescan this device" is a fresh look: the next scan shows what it found.
func TestR7RescanUpdatesTheCache(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.9": "00:11:32:00:00:09"})
	s := newScanner(nil)
	s.cache = loadDeviceCache("")
	s.hosts["192.0.2.9"] = &Host{IP: "192.0.2.9", MAC: "00:11:32:00:00:09", Up: true, Ports: []Port{}}
	if err := s.StartHost("192.0.2.9", nil, scanEnv{timeout: 50 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if s.cache.size() != 1 {
		t.Fatal("not remembered")
	}
}

// A Windows laptop gets the Windows card; a phone with the same ports does not.
func TestR7WindowsCard(t *testing.T) {
	for typ, want := range map[string]bool{typeLaptop: true, typePC: true, typePhone: false} {
		if got := isWindows(&Host{Type: typ, Ports: []Port{{Port: 3389}}}); got != want {
			t.Errorf("%s: %v", typ, got)
		}
	}
}

// A speed test that runs across a profile switch is recorded in the profile it started in.
func TestR7SpeedTestAcrossProfileSwitch(t *testing.T) {
	_, port := startOurServer(t)
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	home := app.dir()
	j := newJobManager().start("iperf", func(ctx context.Context, j *Job) (any, error) {
		return app.runIperfTest(ctx, j, IperfRequest{Host: "127.0.0.1", Port: port, Seconds: 1, Direction: "send", Protocol: "tcp", Parallel: 1})
	})
	time.Sleep(300 * time.Millisecond)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	<-j.done
	if a, b := len(loadIperfHistory(home)), len(loadIperfHistory(app.dir())); a != 1 || b != 0 {
		t.Fatalf("home %d, office %d (error %v)", a, b, j.view()["error"])
	}
}

// Saving a result can take a second (antivirus or Dropbox holding the file). The next client is
// not turned away as "busy" meanwhile.
func TestR7IperfServerFreeWhileSaving(t *testing.T) {
	app, port := startOurServer(t)
	old := syncFileFn
	release := make(chan struct{})
	syncFileFn = func(f *os.File) error { <-release; return old(f) }
	t.Cleanup(func() {
		close(release)
		app.stopIperfServer() // waits for the saves
		syncFileFn = old
	})
	for i := 0; i < 2; i++ {
		if _, err := iperfRunOnce(context.Background(), "127.0.0.1:"+strconv.Itoa(port), iperfParams{Time: 1, Parallel: 1, Len: 1024}, nil); err != nil {
			t.Fatalf("test %d: %v", i+1, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}
