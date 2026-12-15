package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for the re-review (R2) findings without a repro test of their own.

// R2-1: a read that fails only for a moment is retried and never marks the file.
func TestR2ReadRetried(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, settingsFile)
	os.WriteFile(p, []byte(`{}`), 0o644)
	var n atomic.Int32
	old, oldGap := readFileFn, readRetryGap
	readRetryGap = time.Millisecond
	t.Cleanup(func() { readFileFn, readRetryGap = old, oldGap; unreadable.Delete(filepath.Clean(p)) })
	readFileFn = func(name string) ([]byte, error) {
		if name == p && n.Add(1) <= 2 {
			return nil, errors.New("sharing violation")
		}
		return os.ReadFile(name)
	}
	if _, err := readStore(p); err != nil || unreadableErr(p) != nil {
		t.Fatalf("two short failures: %v / %v", err, unreadableErr(p))
	}
	n.Store(-100) // fails every time now
	if _, err := readStore(p); err == nil || unreadableErr(p) == nil {
		t.Fatal("a file that stays unreadable must be marked")
	}
	if strings.Contains(unreadableErr(p).Error(), "started") {
		t.Errorf("error text: %v", unreadableErr(p))
	}
}

// R2-1b: an unreadable known-devices file makes nothing NEW (no alerts), and the list is read
// again once the file can be read.
func TestR2UnreadableKnownNoNewBadges(t *testing.T) {
	dir := t.TempDir()
	k0 := loadKnown(dir)
	known := &Host{IP: "192.0.2.5", MAC: "00:11:22:00:00:05", Up: true}
	k0.add([]*Host{known}, false)
	if err := k0.save(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, knownFile)
	var fail atomic.Bool
	fail.Store(true)
	old, oldGap, oldK := readFileFn, readRetryGap, knownRetryGap
	readRetryGap, knownRetryGap = time.Millisecond, 0
	t.Cleanup(func() {
		readFileFn, readRetryGap, knownRetryGap = old, oldGap, oldK
		unreadable.Delete(filepath.Clean(p))
	})
	readFileFn = func(name string) ([]byte, error) {
		if fail.Load() && name == p {
			return nil, errors.New("sharing violation")
		}
		return os.ReadFile(name)
	}
	k := loadKnown(dir)
	stranger := &Host{IP: "192.0.2.6", MAC: "00:11:22:00:00:06", Up: true}
	if k.isNew(known) || k.isNew(stranger) || !k.unavailable() {
		t.Fatal("while the list cannot be read nothing may be NEW")
	}
	fail.Store(false)
	if k.unavailable() {
		t.Fatal("list not read again")
	}
	if k.isNew(known) || !k.isNew(stranger) {
		t.Error("after the re-read: the known device is known and the stranger new")
	}
}

// R2-2: a new profile never takes over a folder that still exists (unlisted).
func TestR2ProfileIDNotReused(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	os.MkdirAll(profileDir(app.rootDir, "office"), 0o755) // left behind, not in the list
	p, err := app.createProfile("Office")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == "office" {
		t.Error("new profile reused the id of an existing folder")
	}
}

// R2-3: when the removed profile's folder cannot be put aside, the profile stays listed and
// the error is reported.
func TestR2RemovedRenameFails(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Cafe"); err != nil {
		t.Fatal(err)
	}
	dir := profileDir(app.rootDir, "cafe")
	os.WriteFile(filepath.Join(dir, iperfHistoryFile), []byte(`{"version":1,"entries":[]}`), 0o644) // not untouched
	old := renameDirFn
	renameDirFn = func(string, string) error { return errors.New("in use") }
	t.Cleanup(func() { renameDirFn = old })
	err := app.useProfileFor(&NetBanner{MAC: "00:11:32:00:00:99", Profile: "cafe", Previous: "home"})
	if err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("error not reported: %v", err)
	}
	if app.profiles.find("cafe") == nil {
		t.Error("profile taken off the list although its folder could not be put aside")
	}
	renameDirFn = old
	if err := app.useProfileFor(&NetBanner{MAC: "00:11:32:00:00:99", Profile: "cafe", Previous: "home"}); err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "removed-*-*-cafe"))
	if len(m) != 1 || app.profiles.find("cafe") != nil {
		t.Errorf("rename with a random part: %v", m)
	}
}

// R2-4/R2-5: "Same device" confirms (and gives back a withheld trust); "Not the same device"
// undoes the merge and the MAC is never matched to that device again.
func TestR2ConfirmMatch(t *testing.T) {
	mk := func(ip, mac string) *Host {
		h := &Host{IP: ip, MAC: mac, Up: true}
		h.addName("mdns", "Martas-Tablet.local")
		return h
	}
	for _, same := range []bool{true, false} {
		k := loadKnown(t.TempDir())
		a := mk("192.0.2.10", "02:11:11:11:11:11")
		k.add([]*Host{a}, false)
		k.setMeta(a, "Marta's tablet", "")
		tr := true
		k.setFlags(a, &tr, nil)
		x := mk("192.0.2.77", "06:99:99:99:99:99")
		k.add([]*Host{x}, true) // merged by name, not confirmed
		if !k.isNew(x) {
			t.Fatal("unconfirmed name match must be NEW")
		}
		if err := k.confirmMatch(x, same); err != nil {
			t.Fatal(err)
		}
		m := k.metaAll(x)
		if same {
			if k.isNew(x) || !m.Trusted || m.Custom != "Marta's tablet" {
				t.Errorf("same device: new=%v %+v", k.isNew(x), m)
			}
			continue
		}
		if m.Found || !k.isNew(x) {
			t.Errorf("not the same device: still merged %+v", m)
		}
		if old := k.metaAll(a); old.Custom != "Marta's tablet" || !old.Trusted {
			t.Errorf("old device not restored: %+v", old)
		}
		k.add([]*Host{x}, true) // the next scan
		if k.metaAll(x).Found {
			t.Error("matched again by name after Not the same device")
		}
	}
}

// R2-6: a network without a gateway still samples watched devices on its subnet; no link at
// all samples nothing.
func TestR2MonitorLinkTargets(t *testing.T) {
	lan := []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24"}}
	ts := []monTarget{{"mac:1", "192.0.2.20", "NAS"}, {"mac:2", "198.51.100.7", "far"}, {keyInternet, internetTargets[0], "Internet"}}
	got := linkTargets(ts, lan)
	if len(got) != 1 || got[0].IP != "192.0.2.20" {
		t.Errorf("no gateway: %+v", got)
	}
	if got := linkTargets(ts, nil); len(got) != 0 {
		t.Errorf("no link: %+v", got)
	}
	if got := linkTargets(append(ts, monTarget{keyGateway, "192.0.2.1", "Gateway"}), lan); len(got) != 4 {
		t.Errorf("with a gateway everything is measured: %+v", got)
	}
	ll := []Adapter{{ID: "Ethernet", IP: "169.254.3.4", Bits: 16, Prefix: "169.254.0.0/16"}}
	if got := linkTargets([]monTarget{{"mac:3", "169.254.9.9", "x"}}, ll); len(got) != 0 {
		t.Errorf("a link-local address is no link: %+v", got)
	}
}

func TestR2MonitorRefreshesAdapters(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	var reads atomic.Int32
	up := atomic.Bool{}
	up.Store(true)
	adaptersFn = func() []Adapter {
		reads.Add(1)
		if !up.Load() {
			return nil // cable pulled
		}
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	app, _ := newProfileApp(t)
	now := time.Now()
	app.monitor.tick(now)
	up.Store(false)
	n := reads.Load()
	app.monitor.tick(now.Add(10 * time.Second)) // within 30 s and the gateway answered: no re-read
	if reads.Load() != n {
		t.Error("adapters re-read too often")
	}
	app.monitor.tick(now.Add(40 * time.Second))
	if reads.Load() == n {
		t.Error("adapters not re-read after 30 s")
	}
	m, _ := filepath.Glob(filepath.Join(app.dir(), monitorDir, "*"))
	b, _ := os.ReadFile(m[0])
	if c := strings.Count(string(b), "\n"); c != 2 {
		t.Errorf("samples %d, want 2 (none after the link went away)", c)
	}
}

// R2-8: a lock file that exists but cannot be read means read-only, with the reason.
func TestR2LockUnreadable(t *testing.T) {
	root := t.TempDir()
	writeFolderLockAs(root, "OTHER-PC", time.Now(), time.Now())
	old := readLockFn
	readLockFn = func(string) ([]byte, error) { return nil, errors.New("sharing violation") }
	t.Cleanup(func() { readLockFn = old })
	other, stop := acquireFolderLockAs(root, "THIS-PC", time.Now())
	if stop != nil {
		stop()
	}
	if other == nil || !strings.Contains(other.Unreadable, "sharing violation") {
		t.Fatalf("unreadable lock: %+v", other)
	}
}

// R2-9: Windows tunnel/PPP interfaces and more VPN clients count as VPN.
func TestR2VPNDetection(t *testing.T) {
	for _, a := range []Adapter{
		{ID: "Ethernet 3", Kind: "Other", Tunnel: true},
		{ID: "Ethernet 4", Kind: "Ethernet", Desc: "Zscaler Network Adapter 1.0.2.0"},
		{ID: "Ethernet 5", Kind: "Ethernet", Desc: "Citrix Virtual Adapter"},
		{ID: "CloudflareWARP", Kind: "Other"},
		{ID: "Ethernet 6", Kind: "Ethernet", Desc: "PANGP Virtual Ethernet Adapter Secure"},
		{ID: "NordLynx", Kind: "Other"},
	} {
		if k := exposureKind(a); k != "VPN/tunnel" {
			t.Errorf("%s %q: %s", a.ID, a.Desc, k)
		}
	}
	if w := exposureWarning([]IperfIface{{Adapter: "vEthernet (External)", Kind: "virtual"}}); !strings.Contains(w, "virtual switch") || !strings.Contains(w, "may carry your LAN") {
		t.Errorf("virtual wording: %q", w)
	}
	_ = netip.Addr{}
}

// R3-2: "Same / Not the same device" only answers an unconfirmed name match; a confirmed or
// ordinary device is never taken apart or deleted (the API answers 400).
func TestR3ConfirmMatchNeedsPending(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, srv := newTestApp(t)
	h := &Host{IP: "192.0.2.40", MAC: "00:11:22:00:00:40", Up: true}
	sc := app.sc()
	sc.known.add([]*Host{h}, false)
	sc.known.setMeta(h, "Printer", "")
	sc.mu.Lock()
	sc.hosts[h.IP] = h
	sc.mu.Unlock()
	for _, m := range []string{"same", "notSame"} {
		if c, _ := call(t, srv, "POST", "/api/device/flags", "secret-token", map[string]string{"ip": h.IP, "match": m}); c != 400 {
			t.Errorf("%s on a device without a pending match: %d, want 400", m, c)
		}
	}
	if c, _ := sc.known.meta(h); c != "Printer" {
		t.Errorf("confirmed device changed: %q", c)
	}
	// A merged match that was confirmed (Mark all as known) cannot be undone either.
	mk := func(ip, mac string) *Host {
		x := &Host{IP: ip, MAC: mac, Up: true}
		x.addName("mdns", "Martas-Tablet.local")
		return x
	}
	k := loadKnown(t.TempDir())
	a := mk("192.0.2.10", "02:11:11:11:11:11")
	k.add([]*Host{a}, false)
	x := mk("192.0.2.77", "06:99:99:99:99:99")
	k.add([]*Host{x}, true)
	k.add([]*Host{x}, false) // Mark all as known
	if err := k.confirmMatch(x, false); err == nil || !k.metaAll(x).Found {
		t.Errorf("a confirmed device was taken apart: %v", err)
	}
}
