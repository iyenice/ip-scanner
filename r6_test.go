package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Devices seen only over IPv6 are part of the results; they must not make the whole saved
// result unreadable at the next start.
func TestR6IPv6OnlyDeviceKeepsLastResult(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	old := neighbors6Fn
	t.Cleanup(func() { neighbors6Fn = old })
	neighbors6Fn = func() []Neighbor {
		return []Neighbor{{IP: netip.MustParseAddr("fe80::1234%7"), MAC: "00:11:32:00:00:66", IfIndex: 7}}
	}
	app, _ := newProfileApp(t)
	sc := app.sc()
	env := scanEnv{adapters: []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Index: 7}}, timeout: 50 * time.Millisecond}
	env.all = env.adapters
	if err := sc.StartRange(ScanRequest{Range: "192.0.2.1-2"}, env); err != nil {
		t.Fatal(err)
	}
	sc.Wait()
	_, _, hs := sc.snapshot(-1)
	if sc.host("fe80::1234%7") == nil {
		t.Fatalf("set-up: %d devices, the IPv6-only one is not there", len(hs))
	}
	lr, err := loadLast(app.dir())
	if err != nil || len(lr.Hosts) != len(hs) {
		t.Fatalf("after a restart the device list is gone: %v", err)
	}
}

// Closed while cached devices were still being looked at again: that work is not going on
// after the next start.
func TestR6RefreshingIsNotRestored(t *testing.T) {
	s := newScanner(nil)
	s.load(&LastResult{Status: Status{Phase: "finished", Refreshing: true, RefreshLeft: 9}, Hosts: []*Host{}})
	if st, _, _ := s.snapshot(-1); st.Refreshing || st.RefreshLeft != 0 {
		t.Fatalf("%+v", st)
	}
}

// vncServer offers the given security type (1 = no password, 2 = password).
func vncServer(t *testing.T, sec *byte) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("RFB 003.008\n"))
			_, _ = io.ReadFull(c, make([]byte, 12))
			_, _ = c.Write([]byte{1, *sec})
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// The user sets a VNC password: the warning goes away at the next look.
func TestR6VNCWarningClears(t *testing.T) {
	sec := byte(1)
	port := vncServer(t, &sec)
	if none, ok := checkVNCNoAuth(context.Background(), "127.0.0.1", port); !none || !ok {
		t.Fatal("set-up", none, ok)
	}
	sec = 2
	if none, ok := checkVNCNoAuth(context.Background(), "127.0.0.1", port); none || !ok {
		t.Fatal("password set", none, ok)
	}
	if none, ok := checkVNCNoAuth(context.Background(), "127.0.0.1", 1); none || ok {
		t.Fatal("nothing there", none, ok)
	}
	oldLook := vncNoAuthFn
	t.Cleanup(func() { vncNoAuthFn = oldLook })
	s := newScanner(nil)
	h := &Host{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Up: true, Ports: []Port{{Port: 5900, Label: serviceFor(5900).Label, NoAuth: true}}}
	h.finalize()
	s.hosts[h.IP] = h
	vncNoAuthFn = func(context.Context, string, int) (bool, bool) { return false, false } // no answer: unknown
	s.grabBanners(context.Background(), h.IP, []int{5900})
	if !s.host(h.IP).Ports[0].NoAuth {
		t.Error("an unanswered check is no proof of a password")
	}
	vncNoAuthFn = func(context.Context, string, int) (bool, bool) { return false, true }
	s.grabBanners(context.Background(), h.IP, []int{5900})
	if s.host(h.IP).Ports[0].NoAuth {
		t.Error("the password is set, but the port still counts as open to anyone")
	}
}

// SNMP was turned off or its community changed: a rescan with ports clears the warning.
func TestR6SNMPWarningClearsOnRescan(t *testing.T) {
	old := &Host{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Up: true, SNMP: &SNMPInfo{Public: true}, Ports: []Port{{Port: 161, Proto: "udp"}}}
	nu := &Host{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Up: true, Ports: []Port{}}
	if m := mergeHost(old, nu, []int{80}); m.SNMP != nil || len(m.Weak) != 0 {
		t.Fatalf("%+v %+v", m.SNMP, m.Weak)
	}
	if m := mergeHost(old, nu, nil); m.SNMP == nil {
		t.Fatal("a look without a port scan did not ask")
	}
}

// A renamed device shows its new name, although the device cache remembers the old one.
func TestR6RenamedDevice(t *testing.T) {
	e := &CacheEntry{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Names: []NameEntry{{Source: "netbios", Name: "OLDNAME"}, {Source: "mdns", Name: "Living Room"}, {Source: "mdns", Name: "oldname.local"}, {Source: "http", Name: "My page"}}}
	h := &Host{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Up: true}
	e.applyIdentity(h)
	if h.Name != "OLDNAME" {
		t.Fatal(h.Name)
	}
	h.addName("mdns", "newname.local")
	if len(h.Names) != 4 { // only the old host name goes: the friendly name was not contradicted
		t.Fatalf("%+v", h.Names)
	}
	h.addName("netbios", "NEWNAME")
	if h.Name != "NEWNAME" {
		t.Fatalf("still called %s: %+v", h.Name, h.Names)
	}
	// A cache that already collected both names is put right by the next answer.
	e.Names = []NameEntry{{Source: "netbios", Name: "OLDNAME"}, {Source: "netbios", Name: "NEWNAME"}}
	h = &Host{IP: "192.0.2.8", MAC: "00:11:32:00:00:08", Up: true}
	e.applyIdentity(h)
	h.addName("netbios", "NEWNAME")
	if h.Name != "NEWNAME" || len(h.Names) != 1 {
		t.Fatalf("both names remembered: %+v", h.Names)
	}
	// "Rescan this device" on a device that was looked at in this session.
	s := newScanner(nil)
	d := &Host{IP: "192.0.2.9", MAC: "00:11:32:00:00:09", Up: true, Ports: []Port{}}
	d.addName("netbios", "OLDNAME")
	s.hosts[d.IP] = d
	fakeNet(t, map[string]string{"192.0.2.9": "00:11:32:00:00:09"})
	oldNB := queryNetBIOSFn
	t.Cleanup(func() { queryNetBIOSFn = oldNB })
	queryNetBIOSFn = func(context.Context, string, time.Duration) (nbStatus, error) {
		return nbStatus{Names: []nbName{{Name: "NEWNAME"}}}, nil
	}
	if err := s.StartHost(d.IP, nil, scanEnv{timeout: 50 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if n := s.host(d.IP).Name; n != "NEWNAME" {
		t.Fatalf("after a rescan still called %s", n)
	}
}

// First seen without a MAC, named by the user, then seen with its MAC: one device, one entry.
func TestR6DeviceFirstKnownByIP(t *testing.T) {
	k := &KnownDB{Devices: map[string]*KnownDevice{}}
	noMAC := &Host{IP: "192.0.2.50", Up: true}
	k.add([]*Host{noMAC}, false)
	k.setMeta(noMAC, "Boiler", "in the cellar")
	yes := true
	k.setFlags(noMAC, &yes, nil)
	withMAC := &Host{IP: "192.0.2.50", MAC: "00:11:32:00:00:50", Up: true}
	k.add([]*Host{withMAC}, true) // an ordinary scan
	k.add([]*Host{withMAC}, false)
	if m := k.metaAll(withMAC); m.Custom != "Boiler" || !m.Trusted {
		t.Errorf("name and trust lost: %+v", m)
	}
	if len(k.Devices) != 1 {
		t.Errorf("%d entries for one device", len(k.Devices))
	}
	// Later another device gets that address: it is new, and it is not the boiler.
	other := &Host{IP: "192.0.2.50", MAC: "00:11:32:00:00:51", Up: true}
	if m := k.metaAll(other); !k.isNew(other) || m.Custom != "" || m.Trusted {
		t.Errorf("a stranger on the old address: new %v, %+v", k.isNew(other), m)
	}
}

// Two different unknown devices that get the same address one after the other are two events.
func TestR6UnknownDeviceEvents(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	for _, mac := range []string{"00:11:32:00:00:01", "00:11:32:00:00:01", "00:11:32:00:00:02"} {
		app.logEvent(newDeviceEvent(&Host{IP: "192.0.2.77", MAC: mac, Vendor: "X"}))
	}
	n := 0
	for _, e := range app.events().recent(50) {
		if e.Kind == "new" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d events, want 2", n)
	}
}

// The profile list was deleted (a sync conflict, a clean-up): the profile folders are still there.
func TestR6MissingProfileListIsRebuilt(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"home", "office"} {
		if err := os.MkdirAll(profileDir(root, id), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pf, err := loadProfiles(root)
	if err != nil || len(pf.Profiles) != 2 || pf.Active != "home" {
		b, _ := json.Marshal(pf)
		t.Fatalf("%v %s", err, b)
	}
	if _, err := os.Stat(filepath.Join(root, profilesFile)); err != nil {
		t.Error("the list was not saved")
	}
}

// A router check that ends after a profile switch belongs to the other network.
func TestR6RouterCheckOfAnotherNetwork(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	home := app.profiles.Active
	oldIGD := checkIGDFn
	t.Cleanup(func() { checkIGDFn = oldIGD })
	entered, goOn := make(chan struct{}), make(chan struct{})
	checkIGDFn = func(context.Context, []netip.Addr, map[string]bool) IGDResult {
		close(entered)
		<-goOn
		return IGDResult{Found: true, Router: "192.0.2.1"}
	}
	done := make(chan struct{})
	go func() { app.refreshIGD(); close(done) }()
	<-entered
	if _, err := app.createProfile("Office " + strconv.Itoa(1)); err != nil {
		t.Fatal(err)
	}
	close(goOn)
	<-done
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.igd != nil || app.igdBusy || app.profiles.Active == home {
		t.Fatalf("the other network's router shown here: %+v", app.igd)
	}
}

// Mail and service records live under names with underscores.
func TestR6DNSUnderscoreNames(t *testing.T) {
	for _, n := range []string{"_dmarc.example.com", "_sip._tcp.example.com", "sel1._domainkey.example.com"} {
		if got, err := queryName(n, 16); err != nil || got != n {
			t.Errorf("%s: %q %v", n, got, err)
		}
	}
	for _, n := range []string{"", "a b", "a/b", "-a.example", "a..b"} {
		if _, err := queryName(n, 16); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

// The answer for the old network comes in after the PC has moved to another one.
func TestR6LatePublicIPOfTheOldNetwork(t *testing.T) {
	fakeNet(t, map[string]string{})
	app, _ := newProfileApp(t)
	app.settings.PublicIP = true
	old := fetchPublicIPFn
	t.Cleanup(func() { fetchPublicIPFn = old })
	set := func(gw string) {
		app.mu.Lock()
		app.adapters = []Adapter{{ID: "Wi-Fi", Prefix: "192.0.2.0/24", Gateway: gw}}
		app.mu.Unlock()
	}
	set("192.0.2.1")
	fetchPublicIPFn = func(context.Context) (string, error) {
		fetchPublicIPFn = func(context.Context) (string, error) { return "203.0.113.2", nil }
		set("192.0.2.254")
		app.refreshPublicIP() // the new network answers first
		return "203.0.113.1", nil
	}
	app.refreshPublicIP()
	if app.publicIP != "203.0.113.2" {
		t.Fatalf("shows %s, the address of the network it left", app.publicIP)
	}
}
