package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---- A1: iPerf3 server exposure

func TestIperfExposureKinds(t *testing.T) {
	cases := []struct {
		a      Adapter
		kind   string
		public bool
	}{
		{Adapter{ID: "Ethernet", Kind: "Ethernet", Desc: "Intel(R) Ethernet Connection I219-V", IP: "192.168.2.40"}, "Ethernet", false},
		{Adapter{ID: "Wi-Fi", Kind: "Wi-Fi", Desc: "Intel(R) Wi-Fi 6 AX201", IP: "10.0.0.5"}, "Wi-Fi", false},
		{Adapter{ID: "vEthernet (WSL)", Kind: "Ethernet", Desc: "Hyper-V Virtual Ethernet Adapter", IP: "172.20.0.1"}, "virtual", false},
		{Adapter{ID: "VMware Network Adapter VMnet8", Kind: "Ethernet", IP: "192.168.80.1"}, "virtual", false},
		{Adapter{ID: "Tailscale", Kind: "Other", Desc: "Tailscale Tunnel", IP: "100.101.102.103"}, "VPN/tunnel", false},
		{Adapter{ID: "OpenVPN Wintun", Kind: "Other", IP: "10.8.0.2"}, "VPN/tunnel", false},
		{Adapter{ID: "Ethernet 3", Kind: "Ethernet", Desc: "WireGuard Tunnel", IP: "10.6.0.2"}, "VPN/tunnel", false},
		{Adapter{ID: "Ethernet 2", Kind: "Ethernet", Desc: "Realtek USB GbE", IP: "203.0.113.9"}, "Ethernet", true},
		{Adapter{ID: "Mobile", Kind: "Other", IP: "198.51.100.7"}, "other", true},
	}
	var ads []Adapter
	for _, c := range cases {
		if k := exposureKind(c.a); k != c.kind {
			t.Errorf("%s: kind %q want %q", c.a.ID, k, c.kind)
		}
		if p := isPublicIPv4(c.a.IP); p != c.public {
			t.Errorf("%s: public %v", c.a.IP, p)
		}
		ads = append(ads, c.a)
	}
	for _, ip := range []string{"100.64.0.1", "169.254.1.1", "127.0.0.1", "198.18.0.1", "x"} {
		if isPublicIPv4(ip) {
			t.Errorf("%s counted as public", ip)
		}
	}
	all := iperfInterfaces(ads)
	w := exposureWarning(all)
	for _, want := range []string{"public address (203.0.113.9, 198.51.100.7)", "VPN/tunnel (Tailscale, OpenVPN Wintun, Ethernet 3)", "virtual switch or adapter (vEthernet (WSL), VMware Network Adapter VMnet8)"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning lacks %q: %s", want, w)
		}
	}
	if exposureWarning(all[:2]) != "" {
		t.Error("plain LAN adapters need no warning")
	}
}

func TestIperfServerListenOn(t *testing.T) {
	fakeNet(t, nil)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Loop", Kind: "Ethernet", IP: "127.0.0.1"}, {ID: "Tailscale", Kind: "Other", Desc: "Tailscale Tunnel", IP: "100.100.1.1"}}
	}
	app, srv := newTestApp(t)
	s := app.iperfSrv()
	port := freePortUDP(t)
	// Not running: interfaces are listed, nothing is exposed, it does not start by itself.
	_, st := call(t, srv, "GET", "/api/iperf/server", "secret-token", nil)
	if st["running"] != false || len(st["interfaces"].([]any)) != 2 || len(st["addrs"].([]any)) != 0 {
		t.Fatalf("idle status %v", st)
	}
	if c, j := call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "start", "port": port, "bind": "10.9.9.9"}); c != 400 || !strings.Contains(j["error"].(string), "no network adapter") {
		t.Errorf("foreign bind address: %d %v", c, j)
	}
	if c, j := call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "start", "port": port, "bind": "127.0.0.1"}); c != 200 {
		t.Fatalf("start on one adapter: %d %v", c, j)
	}
	_, st = call(t, srv, "GET", "/api/iperf/server", "secret-token", nil)
	ad := st["addrs"].([]any)
	if st["bind"] != "127.0.0.1" || len(ad) != 1 || ad[0].(map[string]any)["ip"] != "127.0.0.1" || st["exposureWarning"] != "" {
		t.Errorf("bound status %v", st)
	}
	s.mu.Lock()
	la := s.ln.Addr().String()
	s.mu.Unlock()
	if la != "127.0.0.1:"+strconv.Itoa(port) {
		t.Errorf("TCP bound to %s", la)
	}
	call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "stop"})
	// All interfaces: the VPN is exposed and the warning says so.
	if c, _ := call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "start", "port": port}); c != 200 {
		t.Fatal("start all")
	}
	_, st = call(t, srv, "GET", "/api/iperf/server", "secret-token", nil)
	if len(st["addrs"].([]any)) != 2 || !strings.Contains(st["exposureWarning"].(string), "VPN/tunnel (Tailscale)") {
		t.Errorf("all-interfaces status %v", st)
	}
	s.mu.Lock()
	la = s.ln.Addr().String()
	s.mu.Unlock()
	if !strings.HasPrefix(la, "0.0.0.0:") {
		t.Errorf("default must stay all interfaces: %s", la)
	}
	s.stop("test")
}

// ---- A2: cached TLS results carry their age

func TestCachedTLSAge(t *testing.T) {
	dir := t.TempDir()
	c := loadDeviceCache(dir)
	seen := time.Now().Add(-72 * time.Hour)
	h := &Host{IP: "192.168.1.20", MAC: "00:11:32:00:00:20", Vendor: "Synology", Up: true, PortsScanned: true,
		Ports: []Port{{Port: 443, TLS: &TLSInfo{Oldest: "TLS 1.0", Newest: "TLS 1.2", SelfSigned: true, Issuer: "nas", Expires: time.Now().Add(-time.Hour), CheckedAt: seen}}}}
	c.put(h, true, seen)
	// A repeat scan: port 443 open, TLS not checked this time; the cache fills it in.
	n := &Host{IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Up: true, PortsScanned: true, Ports: []Port{{Port: 443}}}
	c.get(n.MAC, n.IP).applyPorts(n)
	tl := n.Ports[0].TLS
	if tl == nil || !tl.Cached || !tl.CheckedAt.Equal(seen) {
		t.Fatalf("cached TLS %+v", tl)
	}
	if h.Ports[0].TLS.Cached {
		t.Error("the cache's own copy must not be changed")
	}
	if a := tlsAge(tl, time.Now()); a != "checked 3 days ago" {
		t.Errorf("age %q", a)
	}
	n.finalize()
	found := 0
	for _, w := range n.Weak {
		if strings.HasPrefix(w.Kind, "tls") || strings.HasPrefix(w.Kind, "cert") {
			found++
			if !strings.Contains(w.Text, "checked 3 days ago") {
				t.Errorf("weak spot from cached data without its age: %q", w.Text)
			}
		}
	}
	if found != 3 {
		t.Errorf("tls/cert weak spots %d", found)
	}
	// A fresh result from this scan has no age note.
	f := &Host{IP: "192.168.1.21", Up: true, Ports: []Port{{Port: 443, TLS: &TLSInfo{Oldest: "TLS 1.0", Newest: "TLS 1.2", CheckedAt: time.Now()}}}}
	f.finalize()
	if len(f.Weak) == 0 || strings.Contains(f.Weak[0].Text, "checked") {
		t.Errorf("fresh weak spot %+v", f.Weak)
	}
	// An old cache entry without a check time uses when the entry was refreshed.
	old := &TLSInfo{Oldest: "TLS 1.2", Newest: "TLS 1.3"}
	c.Entries[cacheKey(h.MAC, h.IP)].Ports[0].TLS = old
	m := &Host{IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Ports: []Port{{Port: 443}}}
	c.get(m.MAC, m.IP).applyPorts(m)
	if !m.Ports[0].TLS.CheckedAt.Equal(seen) {
		t.Errorf("fallback check time %v", m.Ports[0].TLS.CheckedAt)
	}
	for d, want := range map[time.Duration]string{30 * time.Second: "1 minute", 5 * time.Minute: "5 minutes", 90 * time.Minute: "1 hour", 30 * time.Hour: "30 hours", 49 * time.Hour: "2 days"} {
		if got := ageText(d); got != want {
			t.Errorf("ageText(%v) = %q want %q", d, got, want)
		}
	}
}

// ---- A3: stale temp files

func TestSweepTemps(t *testing.T) {
	root := t.TempDir()
	prof := profileDir(root, "home")
	os.MkdirAll(prof, 0o755)
	old := time.Now().Add(-time.Hour)
	mk := func(dir, name string, age time.Time) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("x"), 0o644)
		os.Chtimes(p, age, age)
		return p
	}
	gone := []string{
		mk(root, profilesFile+".0123456789ab.tmp", old),
		mk(prof, knownFile+".a1b2c3d4e5f6.tmp", old),
		mk(prof, deviceCacheFile+".ffffffffffff.tmp", old),
	}
	kept := []string{
		mk(prof, knownFile+".a1b2c3d4e5f6.tmp.bak", old), // other suffix
		mk(prof, knownFile+".a1b2c3d4e5f.tmp", old),      // 11 hex
		mk(prof, knownFile+".a1b2c3d4e5f60.tmp", old),    // 13 hex
		mk(prof, knownFile+".A9B9C9D9E9F9.tmp", old),     // upper case: not ours
		mk(prof, knownFile+".a1b2c3d4e5fg.tmp", old),     // not hex
		mk(prof, "notes.json.a1b2c3d4e5f6.tmp", old),     // another base name
		mk(prof, "a1b2c3d4e5f6.tmp", old),                // no base name
		mk(prof, knownFile+".tmp", old),                  // the old fixed name
		mk(prof, knownFile+".a1b2c3d4e5f6.tmp.corrupt", old),
		mk(prof, lastFile+".abcdefabcdef.tmp", time.Now()), // a save may be running
	}
	other := filepath.Join(root, "Other")
	os.MkdirAll(other, 0o755)
	kept = append(kept, mk(other, knownFile+".a1b2c3d4e5f6.tmp", old)) // not an app folder
	// A link with our pattern, pointing at a file that must survive.
	target := mk(other, "precious.txt", old)
	link := filepath.Join(prof, settingsFile+".abcabcabcabc.tmp")
	if err := os.Symlink(target, link); err == nil {
		kept = append(kept, link, target)
	}
	// A folder with our pattern.
	os.Mkdir(filepath.Join(prof, learnedFile+".abcabcabcabc.tmp"), 0o755)
	kept = append(kept, filepath.Join(prof, learnedFile+".abcabcabcabc.tmp"))
	removed := sweepTemps(root, time.Now())
	if len(removed) != len(gone) {
		t.Errorf("removed %v", removed)
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("not removed: %s", p)
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("removed although not ours: %s", p)
		}
	}
	readOnlyMode.Store(true)
	mk(prof, knownFile+".0000000000aa.tmp", old)
	if len(sweepTemps(root, time.Now())) != 0 {
		t.Error("read-only mode must not delete")
	}
	readOnlyMode.Store(false)
	// Every name replaceFile makes is recognised.
	p := filepath.Join(prof, knownFile)
	syncFileFn = func(f *os.File) error {
		if !isOwnTemp(filepath.Base(f.Name())) {
			t.Errorf("replaceFile temp %q not recognised", f.Name())
		}
		return f.Sync()
	}
	defer func() { syncFileFn = func(f *os.File) error { return f.Sync() } }()
	if err := replaceFile(p, []byte("{}")); err != nil {
		t.Fatal(err)
	}
}

// FuzzIsOwnTemp: the matcher accepts only "<known name>.<12 lower hex>.tmp".
func FuzzIsOwnTemp(f *testing.F) {
	f.Add(knownFile + ".a1b2c3d4e5f6.tmp")
	f.Add("x.tmp")
	f.Add(".tmp")
	f.Add(knownFile + "..tmp")
	f.Fuzz(func(t *testing.T, name string) {
		if !isOwnTemp(name) {
			return
		}
		rest := strings.TrimSuffix(name, ".tmp")
		i := strings.LastIndexByte(rest, '.')
		if !replacedFiles[rest[:i]] || len(rest)-i-1 != 12 || strings.ContainsAny(name, `/\`) {
			t.Fatalf("accepted %q", name)
		}
	})
}

// ---- A4: replacing a file that is briefly open elsewhere

func TestReplaceFileRetry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, knownFile)
	if err := replaceFile(p, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	oldRename, oldTries, oldGap, oldErr := renameFn, renameTries, renameRetryGap, saveErrorFn
	defer func() { renameFn, renameTries, renameRetryGap, saveErrorFn = oldRename, oldTries, oldGap, oldErr }()
	renameRetryGap = time.Millisecond
	busy := &os.LinkError{Op: "rename", Err: os.ErrPermission}
	// Busy twice, then free: the save succeeds.
	n := 0
	renameFn = func(a, b string) error {
		n++
		if n <= 2 {
			return busy
		}
		return os.Rename(a, b)
	}
	if err := replaceFile(p, []byte(`{"v":2}`)); err != nil || n != 3 {
		t.Fatalf("retry: %v after %d tries", err, n)
	}
	if b, _ := os.ReadFile(p); string(b) != `{"v":2}` {
		t.Errorf("content %s", b)
	}
	// Busy for good: bounded tries, old file intact, temp removed, error reported and logged.
	n = 0
	renameFn = func(a, b string) error { n++; return busy }
	var logged error
	saveErrorFn = func(_ string, err error) { logged = err }
	t0 := time.Now()
	err := writeJSONAtomic(p, map[string]int{"v": 3})
	if err == nil || n != renameTries || !errors.Is(err, os.ErrPermission) || logged == nil {
		t.Fatalf("give up: err %v tries %d logged %v", err, n, logged)
	}
	if time.Since(t0) > 2*time.Second {
		t.Error("not bounded")
	}
	if b, _ := os.ReadFile(p); string(b) != `{"v":2}` {
		t.Errorf("old file changed: %s", b)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(m) != 0 {
		t.Errorf("temp left: %v", m)
	}
	// Other errors are not retried.
	n = 0
	renameFn = func(a, b string) error { n++; return &os.LinkError{Op: "rename", Err: syscall.ENOENT} }
	if replaceFile(p, []byte("x")) == nil || n != 1 {
		t.Errorf("non-retryable error tried %d times", n)
	}
	// The default timing stays about a second.
	if time.Duration(oldTries-1)*oldGap > 1500*time.Millisecond || oldTries < 3 {
		t.Errorf("retry window %d x %v", oldTries, oldGap)
	}
}

// ---- found while building the Windows kit: two copies starting at once both became the writer

func TestFolderLockAtomicAcquire(t *testing.T) {
	old := lockConfirm
	lockConfirm = time.Millisecond
	defer func() { lockConfirm = old }()
	for round := 0; round < 50; round++ {
		root := t.TempDir()
		var wg sync.WaitGroup
		var mu sync.Mutex
		writers, readers := 0, 0
		var stops []func()
		start := make(chan struct{})
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				other, stop := acquireFolderLockAs(root, "PC-"+strconv.Itoa(i), time.Now())
				mu.Lock()
				defer mu.Unlock()
				if other != nil {
					readers++
				} else {
					writers++
					stops = append(stops, stop)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if writers != 1 || readers != 3 {
			t.Fatalf("round %d: %d writers, %d read-only", round, writers, readers)
		}
		for _, s := range stops {
			s()
		}
		if _, err := os.Stat(filepath.Join(root, lockFileName)); !os.IsNotExist(err) {
			t.Fatalf("round %d: lock not removed on clean exit", round)
		}
	}
	// A stale lock is taken over; a damaged one too.
	root := t.TempDir()
	writeFolderLockAs(root, "PC-OLD", time.Now().Add(-time.Hour), time.Now().Add(-10*time.Minute))
	if other, stop := acquireFolderLockAs(root, "PC-NEW", time.Now()); other != nil {
		t.Fatal("stale lock not taken over")
	} else {
		if l := readFolderLock(root); l == nil || l.Computer != "PC-NEW" {
			t.Errorf("lock after takeover %+v", l)
		}
		stop()
	}
	os.WriteFile(filepath.Join(root, lockFileName), []byte("{"), 0o644)
	if other, stop := acquireFolderLockAs(root, "PC-NEW", time.Now()); other != nil {
		t.Fatal("damaged lock")
	} else {
		stop()
	}
}

// ---- found while building the Windows kit: a second damaged copy within the same second
// replaced the first .corrupt copy

func TestCorruptCopiesNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, knownFile)
	for i := 0; i < 3; i++ {
		os.WriteFile(p, []byte(`{"version":5,"devices":{"broken `+strconv.Itoa(i)), 0o644)
		loadKnown(dir)
	}
	m, _ := filepath.Glob(p + ".corrupt-*")
	if len(m) != 3 {
		t.Fatalf("copies %v", m)
	}
	seen := map[string]bool{}
	for _, f := range m {
		b, _ := os.ReadFile(f)
		seen[string(b)] = true
	}
	if len(seen) != 3 {
		t.Error("a copy was overwritten")
	}
}

// ---- review RV-read: a file that exists but cannot be read is never saved over

func TestUnreadableFileNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, knownFile)
	os.WriteFile(p, []byte(`{"version":5,"devices":{"mac:00:11:22:00:00:01":{"ip":"10.0.0.1","customName":"NAS"}}}`), 0o644)
	old, oldErr := readFileFn, saveErrorFn
	defer func() { readFileFn, saveErrorFn = old, oldErr; unreadable.Delete(filepath.Clean(p)) }()
	busy := &os.PathError{Op: "open", Path: p, Err: syscall.Errno(32)} // a sharing violation
	readFileFn = func(name string) ([]byte, error) {
		if filepath.Clean(name) == filepath.Clean(p) {
			return nil, busy
		}
		return os.ReadFile(name)
	}
	var logged []string
	saveErrorFn = func(path string, err error) { logged = append(logged, filepath.Base(path)+": "+err.Error()) }
	k := loadKnown(dir)
	if len(k.Devices) != 0 {
		t.Fatal("setup")
	}
	k.add([]*Host{{IP: "10.0.0.9", MAC: "00:11:22:00:00:09", Up: true}}, false)
	if err := k.save(); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("save over an unreadable file: %v", err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), `"NAS"`) {
		t.Errorf("file overwritten: %s", b)
	}
	if m, _ := filepath.Glob(p + ".corrupt-*"); len(m) != 0 {
		t.Error("an unreadable file is not damaged: no corrupt copy")
	}
	if len(logged) != 1 || !strings.Contains(logged[0], knownFile) {
		t.Errorf("logged %v", logged)
	}
	if f := unreadableFiles(); len(f) != 1 || !strings.HasPrefix(f[0], knownFile) {
		t.Errorf("listed %v", f)
	}
	// A file that does not exist is the normal "no file yet".
	readFileFn = old
	q := filepath.Join(dir, learnedFile)
	l := loadLearned(dir)
	if err := l.save(); err != nil || unreadableErr(q) != nil {
		t.Errorf("missing file must be saveable: %v", err)
	}
}

// ---- review RV-tls: the observation time survives later looks; expiry judged from the date

func TestTLSCheckedAtSurvivesRelook(t *testing.T) {
	dir := t.TempDir()
	c := loadDeviceCache(dir)
	seen := time.Now().Add(-5 * 24 * time.Hour)
	h := &Host{IP: "192.168.1.20", MAC: "00:11:32:00:00:20", Up: true, PortsScanned: true,
		Ports: []Port{{Port: 443, TLS: &TLSInfo{Oldest: "TLS 1.2", Newest: "TLS 1.3", Expires: time.Now().Add(-time.Minute), CheckedAt: seen}}}}
	c.put(h, true, seen)
	// Two later looks that did not read TLS again: the cache fills it in and stores it back.
	for i := 0; i < 2; i++ {
		n := &Host{IP: h.IP, MAC: h.MAC, Up: true, PortsScanned: true, Ports: []Port{{Port: 443}}}
		c.get(n.MAC, n.IP).applyPorts(n)
		c.put(n, true, time.Now())
	}
	n := &Host{IP: h.IP, MAC: h.MAC, Up: true, PortsScanned: true, Ports: []Port{{Port: 443}}}
	c.get(n.MAC, n.IP).applyPorts(n)
	if got := tlsAge(n.Ports[0].TLS, time.Now()); got != "checked 5 days ago" {
		t.Errorf("age after two re-looks %q", got)
	}
	n.finalize()
	found := false
	for _, w := range n.Weak {
		if w.Kind == "cert-expired" && strings.Contains(w.Text, "checked 5 days ago") {
			found = true
		}
	}
	if !found {
		t.Errorf("expired by date (not by the stored flag): %+v", n.Weak)
	}
	// A legacy entry without a check time keeps the time it was first stored, not each re-look.
	legacy := &Host{IP: "192.168.1.30", MAC: "00:11:32:00:00:30", Up: true, PortsScanned: true, Ports: []Port{{Port: 443, TLS: &TLSInfo{Oldest: "TLS 1.2"}}}}
	c.put(legacy, true, seen)
	l2 := &Host{IP: legacy.IP, MAC: legacy.MAC, Up: true, PortsScanned: true, Ports: []Port{{Port: 443}}}
	c.get(l2.MAC, l2.IP).applyPorts(l2)
	c.put(l2, true, time.Now())
	l3 := &Host{IP: legacy.IP, MAC: legacy.MAC, Up: true, PortsScanned: true, Ports: []Port{{Port: 443}}}
	c.get(l3.MAC, l3.IP).applyPorts(l3)
	if !l3.Ports[0].TLS.CheckedAt.Equal(seen) {
		t.Errorf("legacy check time re-stamped: %v", l3.Ports[0].TLS.CheckedAt)
	}
}
