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
	"sync/atomic"
	"testing"
	"time"
)

// slowSyncFor delays the fsync of the first save whose temp name contains match.
func slowSyncFor(t *testing.T, match string, d time.Duration) *atomic.Int32 {
	old := syncFileFn
	t.Cleanup(func() { syncFileFn = old })
	var n atomic.Int32
	syncFileFn = func(f *os.File) error {
		if strings.Contains(filepath.Base(f.Name()), match) && n.Add(1) == 1 {
			time.Sleep(d)
		}
		return f.Sync()
	}
	return &n
}

func rvNet(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
}

// RV1: two profile switches at once are not serialised: the monitor ends up writing into a
// different profile than the one the app shows.
func TestRV1ConcurrentSwitchMonitorDir(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	for _, n := range []string{"Office", "Lab"} {
		if _, err := app.createProfile(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	slowSyncFor(t, profilesFile, 400*time.Millisecond)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = app.switchProfile("office", "") }()
	time.Sleep(100 * time.Millisecond)
	go func() { defer wg.Done(); _ = app.switchProfile("lab", "") }()
	wg.Wait()
	app.monitor.mu.Lock()
	mdir := app.monitor.dir
	app.monitor.mu.Unlock()
	if mdir != app.dir() {
		t.Errorf("app is in %s but the monitor writes into %s", filepath.Base(app.dir()), filepath.Base(mdir))
	}
	// And the file on disk names the other profile as active than memory.
	b, _ := os.ReadFile(filepath.Join(app.rootDir, profilesFile))
	var pf ProfilesFile
	_ = json.Unmarshal(b, &pf)
	if pf.Active != app.profiles.Active {
		t.Errorf("profiles file active=%s, memory active=%s", pf.Active, app.profiles.Active)
	}
}

// RV2: a monitor tick that starts after switchProfile swapped scanner/settings/events but
// before monitor.setDir (while the profile list is being saved) passes the generation check
// and writes into the old profile's folder, with events into the new profile.
func TestRV2TickInSwitchWindow(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	app.monitor.tick(time.Now()) // home: gateway up, state recorded
	homeMon := filepath.Join(profileDir(app.rootDir, "home"), monitorDir)
	before, _ := filepath.Glob(filepath.Join(homeMon, "*"))
	lines := func() int {
		n := 0
		for _, f := range before {
			b, _ := os.ReadFile(f)
			n += strings.Count(string(b), "\n")
		}
		return n
	}
	n0 := lines()
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { return -1, false } // now the gateway does not answer
	slowSyncFor(t, profilesFile, 500*time.Millisecond)
	done := make(chan struct{})
	go func() { _ = app.switchProfile("office", ""); close(done) }()
	time.Sleep(150 * time.Millisecond) // inside saveProfiles, before setDir
	if !strings.HasSuffix(app.dir(), "office") {
		t.Fatal("switch not in the window yet")
	}
	app.monitor.tick(time.Now())
	<-done
	if n1 := lines(); n1 != n0 {
		t.Errorf("a tick taken while the app was in office wrote into home's monitor folder (%d -> %d lines)", n0, n1)
	}
	for _, e := range app.events().recent(20) {
		if e.Kind == "gw-down" {
			t.Errorf("home's monitor state produced an event in office's log: %+v", e)
		}
	}
}

// RV3: settings saves snapshot under the lock and write after it, unserialised: an older
// snapshot can land on disk last (Monitor=true is lost on disk although on in memory).
func TestRV3SettingsLostUpdateOnDisk(t *testing.T) {
	rvNet(t)
	app, srv := newProfileApp(t)
	slowSyncFor(t, settingsFile, 400*time.Millisecond)
	done := make(chan struct{})
	go func() {
		call(t, srv, "POST", "/api/settings", "secret-token", map[string]any{"showOffline": false})
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	if err := app.setMonitoring(true); err != nil {
		t.Fatal(err)
	}
	<-done
	if !app.currentSettings().Monitor {
		t.Log("in-memory Monitor lost as well")
	}
	disk := loadSettings(app.dir())
	if !disk.Monitor {
		t.Errorf("Monitor=true lost on disk (memory says %v); restart turns monitoring off", app.currentSettings().Monitor)
	}
}

// RV4: shallow copies of the profile list are marshalled outside the lock while other paths
// mutate the shared backing array (race detector).
func TestRV4ProfilesShallowCopyRace(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = app.renameProfile("office", "Office "+itoa(i))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			app.storeGlobal(app.currentSettings())
		}
	}()
	wg.Wait()
}

// RV5: a zero-length profile list (the typical crash/sync-truncation result) is not rebuilt
// from the folders: the other profiles disappear from the list and the file is overwritten.
func TestRV5EmptyProfilesFile(t *testing.T) {
	root := t.TempDir()
	pf, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	pf.Profiles = append(pf.Profiles, Profile{ID: "office", Name: "Office"})
	if err := saveProfiles(root, pf); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(profileDir(root, "office"), 0o755)
	_ = os.WriteFile(filepath.Join(profileDir(root, "office"), knownFile), []byte(`{"devices":{"mac:AA":{"ip":"1.2.3.4","customName":"NAS"}}}`), 0o644)
	if err := os.WriteFile(filepath.Join(root, profilesFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if got.find("office") == nil {
		t.Errorf("office dropped from the list after a 0-byte profiles file: %+v", got.Profiles)
	}
	if m, _ := filepath.Glob(filepath.Join(root, profilesFile+".corrupt-*")); len(m) == 0 {
		t.Log("no corrupt copy kept either (nothing to keep, but the list was not rebuilt)")
	}
}

// RV6: a watch-mode scan is not stopped by a profile switch: its new devices are injected
// into the other profile's results.
func TestRV6WatchScanInjectsIntoOtherProfile(t *testing.T) {
	var mu sync.Mutex
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"}
	fakeNet(t, nil)
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		m, ok := alive[dst.String()]
		return m, ok
	}
	slow := atomic.Bool{}
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) {
		if slow.Load() {
			time.Sleep(300 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		_, ok := alive[dst.String()]
		return 2, ok
	}
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app, srv := newProfileApp(t)
	if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-3"}); c != 200 {
		t.Fatal(c, j)
	}
	waitIdle(t, srv)
	app.sc().Wait()
	app.bg.Wait()
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	alive["192.0.2.3"] = "10:20:30:40:50:60" // a new device on home's network
	mu.Unlock()
	slow.Store(true)
	w := newWatcher(app)
	app.watcher = w
	done := make(chan struct{})
	go func() { w.scanNow(); close(done) }()
	time.Sleep(150 * time.Millisecond)
	if err := app.switchProfile("office", ""); err != nil {
		t.Fatal(err)
	}
	<-done
	if h := app.sc().host("192.0.2.3"); h != nil {
		t.Errorf("home's watch-scan device injected into office's results: %+v", h.IP)
	}
}

// RV7: the stale-lock takeover / simultaneous start leaves both copies writing: the
// heartbeat sees another computer's lock and only skips its own write.
func TestRV7LockLostStaysReadWrite(t *testing.T) {
	root := t.TempDir()
	oldName := computerNameFn
	t.Cleanup(func() { computerNameFn = oldName; readOnlyMode.Store(false) })
	computerNameFn = func() string { return "PC-A" }
	// Adjusted: the reviewer's test looked before any heartbeat could run. The heartbeat is what
	// notices the lost lock, so it runs every 20 ms here and the check waits for one.
	oldBeat, oldLost := lockBeat, lockLostFn
	lockBeat = 20 * time.Millisecond
	lockLostFn = func(*FolderLock) { readOnlyMode.Store(true) }
	t.Cleanup(func() { lockBeat, lockLostFn = oldBeat, oldLost })
	stop := startFolderLock(root)
	// PC-B starts at the same moment (Dropbox had not synced A's lock yet) and writes its own.
	computerNameFn = func() string { return "PC-B" }
	_ = writeFolderLock(root, time.Now(), time.Now())
	computerNameFn = func() string { return "PC-A" }
	// A's next heartbeat: it sees B's lock and leaves it; A remains read-write.
	if l := readFolderLock(root); l == nil || l.Computer != "PC-B" {
		t.Fatal("setup")
	}
	time.Sleep(150 * time.Millisecond)
	if writesAllowed() {
		t.Errorf("PC-A lost the folder lock to PC-B but is still read-write (nothing ever sets readOnlyMode after start)")
	}
	stop()
}

// RV8: Stop then Start while a connection is still being read (5 s cookie deadline): the
// WaitGroup is reused while stop() is in Wait, so stop() waits for the NEW server too.
func TestRV8IperfStopStartWaitGroupReuse(t *testing.T) {
	app, _ := newTestApp(t)
	s := app.iperfSrv()
	port := freePortUDP(t)
	if err := s.start(port, false); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(100 * time.Millisecond) // handleConn now waits up to 5 s for the cookie
	stopped := make(chan struct{})
	go func() { s.stop("Stopped."); close(stopped) }()
	time.Sleep(100 * time.Millisecond)
	if err := s.start(port, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(8 * time.Second):
		t.Errorf("stop() still blocked 8 s later: it is waiting for the restarted server's goroutines")
	}
	s.stop("cleanup")
}

// RV9: a known-devices file with a null entry loads as valid and then crashes the monitor
// target list / name matching (nil dereference).
func TestRV9NullKnownEntry(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, knownFile), []byte(`{"devices":{"mac:02:00:00:00:00:01":null}}`), 0o644)
	k := loadKnown(dir)
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("panic: %v", r)
		}
	}()
	k.watchedAbsent(nil, time.Now())
}

// RV10: any device with a private MAC that announces a known trusted device's host name while
// that device is offline inherits its entry: name, Trusted, watch, type; it is not New and no
// "Unknown device joined" is raised. Names come from the device itself (mDNS/NetBIOS/LLMNR).
func TestRV10NameSpoofInheritsTrust(t *testing.T) {
	dir := t.TempDir()
	k := loadKnown(dir)
	a := &Host{IP: "192.0.2.10", MAC: "02:11:11:11:11:11", Up: true}
	a.addName("mdns", "Ilkers-MacBook-Air.local")
	k.add([]*Host{a}, false)
	tr := true
	k.setFlags(a, &tr, nil)
	k.setMeta(a, "Ilker laptop", "")
	// A different machine: private MAC, the same mDNS name, the laptop is away.
	x := &Host{IP: "192.0.2.77", MAC: "06:99:99:99:99:99", Up: true}
	x.addName("netbios", "ILKERS-MACBOOK-AIR")
	if !k.isNew(x) {
		t.Fatal("setup")
	}
	k.add([]*Host{x}, true) // a normal (not first) scan: only known devices are recorded
	m := k.metaAll(x)
	if m.Trusted && !newDevice(k.Devices, x) {
		t.Errorf("look-alike device merged: trusted=%v name=%q, not new", m.Trusted, m.Custom)
	}
}

// RV11: two damaged loads of the same file within one second keep only the second copy.
func TestRV11CorruptCopyOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, knownFile)
	os.WriteFile(p, []byte(`{"devices":{"mac:AA":{"customName":"FIRST`), 0o644)
	loadKnown(dir)
	os.WriteFile(p, []byte(`{"devices":{"mac:BB":{"customName":"SECOND`), 0o644)
	loadKnown(dir)
	m, _ := filepath.Glob(p + ".corrupt-*")
	found := false
	for _, f := range m {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "FIRST") {
			found = true
		}
	}
	if !found {
		t.Errorf("first damaged copy overwritten (copies: %v)", m)
	}
}

// RV12: "Use <previous> instead" deletes the auto-created profile folder when it has no known
// devices and no last result, even if it holds iPerf3 history and monitor data.
func TestRV12UseInsteadDeletesData(t *testing.T) {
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
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { return 1, true }
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: gw, Range: "192.0.2.1 - 192.0.2.5"}}
	}
	app, srv := newProfileApp(t)
	app.autoSwitch()
	mu.Lock()
	gwMAC = "00:11:32:00:00:99"
	mu.Unlock()
	app.autoSwitch()
	np := app.profiles.active()
	if np.ID == "home" {
		t.Fatal("no new profile")
	}
	// Work done in the new profile: an iPerf3 test and monitor samples.
	app.recordIperf(IperfEntry{T: time.Now(), Role: "client", PeerIP: "192.0.2.20", Seconds: 10, AvgMbps: 940})
	app.monitor.tick(time.Now())
	dir := profileDir(app.rootDir, np.ID)
	if _, err := os.Stat(filepath.Join(dir, iperfHistoryFile)); err != nil {
		t.Fatal("setup: no iperf history")
	}
	if c, _ := call(t, srv, "POST", "/api/netbanner", "secret-token", map[string]string{"action": "use"}); c != 200 {
		t.Fatal("use", c)
	}
	// Adjusted: the folder with data is kept, renamed to
	// removed-<time>-<id> inside IPScanner-profiles and taken off the list, so the reviewer's
	// check of the original path is replaced by a check of the kept folder.
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "removed-*-"+np.ID, iperfHistoryFile))
	mon, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "removed-*-"+np.ID, monitorDir, "*"))
	if len(m) != 1 || len(mon) == 0 {
		t.Errorf("iPerf3 history and monitor data of %q deleted by 'Use Home instead' (%v %v)", np.Name, m, mon)
	}
	if app.profiles.find(np.ID) != nil {
		t.Error("the profile is still listed")
	}
	if pf, _ := loadProfiles(app.rootDir); pf.find(np.ID) != nil {
		t.Error("the kept folder came back as a profile")
	}
}

// RV13: lost update on known-devices.json. A watch-mode scan keeps the KnownDB of the profile
// it started in; after A -> B -> A the profile has a second KnownDB loaded from disk. A rename
// saved through the new one is overwritten when the watch scan saves the old one.
func TestRV13WatchScanLostRename(t *testing.T) {
	var mu sync.Mutex
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.2": "10:20:30:40:50:61"}
	fakeNet(t, nil)
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		m, ok := alive[dst.String()]
		return m, ok
	}
	slow := atomic.Bool{}
	icmpFn = func(dst netip.Addr, _ time.Duration) (int, bool) {
		if slow.Load() {
			time.Sleep(400 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		_, ok := alive[dst.String()]
		return 2, ok
	}
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app, srv := newProfileApp(t)
	if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.1-3"}); c != 200 {
		t.Fatal(c, j)
	}
	waitIdle(t, srv)
	app.sc().Wait()
	app.bg.Wait()
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	slow.Store(true)
	w := newWatcher(app)
	app.watcher = w
	done := make(chan struct{})
	go func() { w.scanNow(); close(done) }()
	time.Sleep(100 * time.Millisecond)
	_ = app.switchProfile("office", "")
	_ = app.switchProfile("home", "")
	if err := app.sc().SetMeta("192.0.2.2", "Printer upstairs", ""); err != nil {
		t.Fatal(err)
	}
	<-done
	k := loadKnown(app.dir())
	if c, _ := k.meta(&Host{IP: "192.0.2.2", MAC: "10:20:30:40:50:61"}); c != "Printer upstairs" {
		t.Errorf("rename lost on disk: name now %q (in memory: %+v)", c, app.sc().host("192.0.2.2").Custom)
	}
}

// RV14: /api/scan switches profile first (known router of another profile), then stores the
// page's (previous profile's) range and adapters into the new profile's settings and scans it.
func TestRV14ScanAfterAutoSwitchUsesOldRange(t *testing.T) {
	var mu sync.Mutex
	gwMAC := "74:AC:B9:00:00:01"
	fakeNet(t, nil)
	arpFn = func(dst, _ netip.Addr) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if dst.String() == "192.0.2.1" {
			return gwMAC, true
		}
		return "", false
	}
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
	}
	app, srv := newProfileApp(t)
	app.autoSwitch() // home learns 74:AC:..
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	app.profiles.find("office").GatewayMAC = "00:11:32:00:00:99"
	app.mu.Unlock()
	_ = saveSettings(profileDir(app.rootDir, "office"), Settings{Range: "198.51.100.1-3", Preset: "common", TimeoutMs: 400, WatchMinutes: 15})
	_ = app.switchProfile("home", "")
	// The PC is now on the office network; the page still shows home and starts a scan.
	mu.Lock()
	gwMAC = "00:11:32:00:00:99"
	mu.Unlock()
	// Adjusted: the scan is refused with 409 "profile changed" and the page reloads;
	// the reviewer's test expected 200 because it predates the requested fix.
	if c, j := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "203.0.113.1-3"}); c != 409 || j["profileChanged"] != true {
		t.Fatal(c, j)
	}
	app.sc().Wait()
	app.bg.Wait()
	if app.profiles.Active != "office" {
		t.Fatal("no switch")
	}
	if r := loadSettings(profileDir(app.rootDir, "office")).Range; r != "198.51.100.1-3" {
		t.Errorf("office's saved range overwritten by the page's home range: %q", r)
	}
}
