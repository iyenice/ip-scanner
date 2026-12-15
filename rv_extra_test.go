package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// Regression tests for the reviewer findings that have no repro test of their own.

// captureSaveErrors records what saveErrorFn would log.
func captureSaveErrors(t *testing.T) func() []string {
	var mu sync.Mutex
	var got []string
	old := saveErrorFn
	saveErrorFn = func(p string, err error) {
		mu.Lock()
		got = append(got, filepath.Base(p)+": "+err.Error())
		mu.Unlock()
	}
	t.Cleanup(func() { saveErrorFn = old })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func failRenames(t *testing.T) {
	oldR, oldT, oldG := renameFn, renameTries, renameRetryGap
	renameFn = func(string, string) error { return os.ErrPermission }
	renameTries, renameRetryGap = 2, time.Millisecond
	t.Cleanup(func() { renameFn, renameTries, renameRetryGap = oldR, oldT, oldG })
}

// RV-good: a step that could not be done never reads as Good.
func TestRVGoodNotRunIsIncomplete(t *testing.T) {
	if r := judgeWifi(true, nil); r.Status == stPass || !r.NotRun {
		t.Errorf("on Wi-Fi without information: %+v", r)
	}
	if r := judgeWifi(true, &WifiInfo{}); !r.NotRun {
		t.Errorf("unavailable Wi-Fi information: %+v", r)
	}
	if r := judgeWifi(false, nil); r.NotRun {
		t.Errorf("on a cable Wi-Fi is not a missing step: %+v", r)
	}
	if r := judgeUPnP(&IGDResult{}); r.Status != stInfo {
		t.Errorf("UPnP without an answer: %+v", r)
	}
	if r := judgeWeak(nil, time.Time{}); !r.NotRun || r.Status == stPass {
		t.Errorf("weak spots without port data: %+v", r)
	}
	rep := &NetReport{Items: []*CheckItem{{ID: "gateway", Status: stPass, Details: []CheckDetail{}}, {ID: "wifi", Status: stPending, Details: []CheckDetail{}}}}
	res := judgeWifi(true, nil)
	rep.Items[1].Status, rep.Items[1].NotRun = res.Status, res.NotRun // what netCheckRun.set copies
	rep.finish()
	if rep.Verdict != "incomplete" || rep.NotRun != 1 {
		t.Errorf("verdict %s notRun %d", rep.Verdict, rep.NotRun)
	}
}

// RV-cache: a failed cache save keeps the cache dirty, so the next save writes it.
func TestRVCacheSaveFailureStaysDirty(t *testing.T) {
	dir := t.TempDir()
	logged := captureSaveErrors(t)
	c := loadDeviceCache(dir)
	c.put(&Host{IP: "192.0.2.20", MAC: "00:11:22:00:00:20", Name: "nas", Up: true}, false, time.Now())
	failRenames(t)
	if err := c.save(); err == nil {
		t.Fatal("save should fail")
	}
	renameFn = os.Rename
	if !c.dirty {
		t.Fatal("a failed save cleared dirty: the entry would never be written")
	}
	if len(logged()) == 0 {
		t.Error("failed cache save not logged")
	}
	if err := c.save(); err != nil || c.dirty {
		t.Fatalf("second save: %v dirty=%v", err, c.dirty)
	}
	if loadDeviceCache(dir).get("00:11:22:00:00:20", "192.0.2.20") == nil {
		t.Error("entry not on disk")
	}
	// Concurrent saves and puts: never a torn or older file, and the last put is on disk.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _ = c.save() }()
		go func(i int) {
			defer wg.Done()
			c.put(&Host{IP: "192.0.2.30", MAC: "00:11:22:00:00:30", Name: "dev" + string(rune('a'+i)), Up: true}, false, time.Now())
		}(i)
	}
	wg.Wait()
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	if loadDeviceCache(dir).get("00:11:22:00:00:30", "192.0.2.30") == nil {
		t.Error("last put lost")
	}
}

// RV-ev: trimming the event log goes through replaceFile: a failed replace keeps the old log,
// leaves no temp file and is logged.
func TestRVEventTrimSafeReplace(t *testing.T) {
	dir := t.TempDir()
	logged := captureSaveErrors(t)
	p := filepath.Join(dir, eventsFile)
	var b strings.Builder
	for i := 0; i < eventsKeep+50; i++ {
		x, _ := json.Marshal(Event{T: time.Unix(int64(1700000000+i), 0), Kind: "new", IP: "192.0.2.5", Text: "event"})
		b.Write(append(x, '\n'))
	}
	os.WriteFile(p, []byte(b.String()), 0o644)
	before, _ := os.ReadFile(p)
	l := newEventLog(dir)
	failRenames(t)
	l.mu.Lock()
	l.trimLocked()
	l.mu.Unlock()
	after, _ := os.ReadFile(p)
	if string(after) != string(before) {
		t.Error("a failed trim changed the log")
	}
	if m, _ := filepath.Glob(p + ".*"); len(m) != 0 {
		t.Errorf("temp left behind: %v", m)
	}
	if len(logged()) == 0 {
		t.Error("failed trim not logged")
	}
	renameFn = os.Rename
	l.mu.Lock()
	l.trimLocked()
	l.mu.Unlock()
	if n := len(l.recent(eventsKeep + 100)); n != eventsKeep {
		t.Errorf("after trim %d events, want %d", n, eventsKeep)
	}
	if !isOwnTemp(eventsFile + ".0123456789ab.tmp") {
		t.Error("events temp files are not swept")
	}
}

// RV-errs: background saves that fail are logged, never silent.
func TestRVBackgroundSaveErrorsLogged(t *testing.T) {
	dir := t.TempDir()
	logged := captureSaveErrors(t)
	// The monitor folder is a file: the sample cannot be written.
	os.WriteFile(filepath.Join(dir, monitorDir), []byte("x"), 0o644)
	writeSample(dir, time.Now(), &Sample{})
	// The events file is a folder: the event cannot be appended.
	os.Mkdir(filepath.Join(dir, eventsFile), 0o755)
	newEventLog(dir).add(Event{Kind: "new", Text: "x"})
	// The history folder is a file.
	os.WriteFile(filepath.Join(dir, historyDir), []byte("x"), 0o644)
	if _, err := saveHistory(dir, &HistEntry{Time: time.Now()}); err == nil {
		t.Error("history save should fail")
	}
	got := strings.Join(logged(), "\n")
	for _, want := range []string{eventsFile, historyDir} {
		if !strings.Contains(got, want) {
			t.Errorf("%s failure not logged: %q", want, got)
		}
	}
	if !strings.Contains(got, ".jsonl") && !strings.Contains(got, monitorDir) {
		t.Errorf("monitor sample failure not logged: %q", got)
	}
}

// RV-misc1: an iPerf3 result is recorded in the profile folder the test started in.
func TestRVIperfRecordedWhereStarted(t *testing.T) {
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	started := app.dir() // createProfile switched to Office
	if err := app.switchProfile("home", ""); err != nil {
		t.Fatal(err)
	}
	app.recordIperfIn(started, IperfEntry{T: time.Now(), Role: "client", PeerIP: "192.0.2.20", Seconds: 10, AvgMbps: 900})
	if n := len(loadIperfHistory(started)); n != 1 {
		t.Errorf("start profile has %d results", n)
	}
	if n := len(loadIperfHistory(app.dir())); n != 0 {
		t.Errorf("new profile got %d results", n)
	}
}

// RV-ssid: the Wi-Fi name is cleaned before it becomes a profile name.
func TestRVSSIDProfileName(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"Home WiFi", "Home WiFi", true},
		{"  Cafe\x00\x07 Guest\n", "Cafe Guest", true},
		{"evil\u202egnp.exe", "evilgnp.exe", true},
		{"a\u2066b\u2069c\u200fd\ufeff", "abcd", true},
		{"\x1b[31m", "[31m", true},
		{"\u202e\u202d", "", false},
		{"", "", false},
		{strings.Repeat("ü", 30), strings.Repeat("ü", 20), true},
		{"bad\xffutf8", "badutf8", true},
	}
	for _, c := range cases {
		got, ok := ssidProfileName(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: %q %v, want %q %v", c.in, got, ok, c.want, c.ok)
		}
		if ok {
			if _, err := validProfileName(got); err != nil {
				t.Errorf("%q: %v", got, err)
			}
		}
	}
}

// RV7: a lock written by another PC between our write and the confirm read wins: read-only.
func TestRVLockConfirmAfterWrite(t *testing.T) {
	root := t.TempDir()
	old := lockConfirm
	lockConfirm = 150 * time.Millisecond
	t.Cleanup(func() { lockConfirm = old })
	go func() {
		time.Sleep(50 * time.Millisecond)
		b, _ := json.Marshal(FolderLock{Computer: "OTHER-PC", PID: 7, Started: time.Now(), Heartbeat: time.Now()})
		os.WriteFile(filepath.Join(root, lockFileName), b, 0o644) // a sync tool put the other copy's lock in
	}()
	other, stop := acquireFolderLockAs(root, "THIS-PC", time.Now())
	if stop != nil {
		stop()
	}
	if other == nil || other.Computer != "OTHER-PC" {
		t.Fatalf("lock overwritten during confirm not noticed: %+v", other)
	}
}

// RV-ro: read-only mode notices when the other copy's lock goes away.
func TestRVWatchOtherLockGone(t *testing.T) {
	root := t.TempDir()
	oldB, oldN := lockBeat, computerNameFn
	lockBeat = 10 * time.Millisecond
	computerNameFn = func() string { return "THIS-PC" }
	t.Cleanup(func() { lockBeat, computerNameFn = oldB, oldN })
	if err := writeFolderLockAs(root, "OTHER-PC", time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	quit := make(chan struct{})
	defer close(quit)
	go watchOtherLock(root, quit, func() { close(gone) })
	select {
	case <-gone:
		t.Fatal("gone while the other lock is live")
	case <-time.After(60 * time.Millisecond):
	}
	releaseFolderLockAs(root, "OTHER-PC")
	select {
	case <-gone:
	case <-time.After(2 * time.Second):
		t.Fatal("lock removal not noticed")
	}
}

// RV-mon: with no link (no gateway) the monitor writes no sample and no offline event.
func TestRVMonitorNoLinkNoSample(t *testing.T) {
	fakeNet(t, map[string]string{})
	adaptersFn = func() []Adapter { return nil }
	app, _ := newProfileApp(t)
	app.monitor.tick(time.Now())
	app.monitor.tick(time.Now().Add(time.Minute))
	if m, _ := filepath.Glob(filepath.Join(app.dir(), monitorDir, "*")); len(m) != 0 {
		t.Errorf("samples written without a link: %v", m)
	}
	for _, e := range app.events().recent(10) {
		t.Errorf("event without a link: %+v", e)
	}
}

// RV-ipexp: the iPerf3 server status re-reads the adapters, so a VPN that comes up later is
// listed and flagged.
func TestRVIperfStatusRefreshesAdapters(t *testing.T) {
	fakeNet(t, map[string]string{})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	old := iperfAdapterRefresh
	iperfAdapterRefresh = 0
	t.Cleanup(func() { iperfAdapterRefresh = old })
	app, _ := newTestApp(t)
	s := app.iperfSrv()
	if ifs, _ := s.status()["interfaces"].([]IperfIface); len(ifs) != 1 {
		t.Errorf("interfaces %+v", ifs)
	}
	adaptersFn = func() []Adapter {
		return []Adapter{
			{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"},
			{ID: "WireGuard Tunnel", Desc: "WireGuard Tunnel", Kind: "Other", IP: "10.64.0.2", Bits: 32, Prefix: "10.64.0.2/32"},
		}
	}
	st := s.status()
	ifs, _ := st["interfaces"].([]IperfIface)
	found := false
	for _, f := range ifs {
		if f.IP == "10.64.0.2" && f.Kind == "VPN/tunnel" {
			found = true
		}
	}
	if !found {
		t.Errorf("new VPN adapter not listed: %+v", ifs)
	}
	if w := exposureWarning(ifs); w == "" {
		t.Error("no warning for the VPN adapter")
	}
}

func FuzzSSIDProfileName(f *testing.F) {
	for _, s := range []string{"Home", "evil‮gnp", "\x00\x1b", strings.Repeat("ü", 40), "bad\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, ok := ssidProfileName(s)
		if !ok {
			return
		}
		if len(n) > 40 || !utf8.ValidString(n) || strings.ContainsFunc(n, func(r rune) bool {
			return r < 32 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f
		}) {
			t.Fatalf("%q -> %q", s, n)
		}
		if _, err := validProfileName(n); err != nil {
			t.Fatal(err)
		}
	})
}
