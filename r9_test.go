package main

import (
	"net/netip"
	"testing"
	"time"
)

// Two addresses on one network card (a NAS or router with an alias): an unchanged network has
// no changes, and one address going away is noticed.
func TestR9DiffTwoAddressesOneCard(t *testing.T) {
	two := func() *HistEntry {
		return &HistEntry{ScanPorts: true, Hosts: []HistHost{
			{Key: "mac:00:11:32:00:00:01", IP: "192.0.2.10", Ports: []string{"80", "445"}},
			{Key: "mac:00:11:32:00:00:01", IP: "192.0.2.11", Ports: []string{"22"}}}}
	}
	c := diffScans(two(), two())
	if len(c.NewPorts)+len(c.ClosedPorts)+len(c.Appeared)+len(c.Disappeared) != 0 {
		t.Errorf("nothing changed, but: %+v", c)
	}
	one := two()
	one.Hosts = one.Hosts[:1]
	if c := diffScans(two(), one); len(c.Disappeared) != 1 || c.Disappeared[0] != "192.0.2.11" || len(c.ClosedPorts) != 0 {
		t.Errorf("one address left: %+v", c)
	}
	if c := diffScans(one, two()); len(c.Appeared) != 1 || c.Appeared[0] != "192.0.2.11" {
		t.Errorf("one address joined: %+v", c)
	}
	// A plain address change (DHCP) stays the same device.
	a := &HistEntry{ScanPorts: true, Hosts: []HistHost{{Key: "mac:x", IP: "192.0.2.5", Ports: []string{"80"}}}}
	b := &HistEntry{ScanPorts: true, Hosts: []HistHost{{Key: "mac:x", IP: "192.0.2.9", Ports: []string{"80", "443"}}}}
	if c := diffScans(a, b); len(c.Appeared)+len(c.Disappeared) != 0 || len(c.NewPorts) != 1 {
		t.Errorf("address change: %+v", c)
	}
}

// The address history only grows when an address really changes.
func TestR9AddressHistoryTwoAddresses(t *testing.T) {
	k := loadKnown(t.TempDir())
	a := &Host{IP: "192.0.2.10", MAC: "00:11:32:00:00:01", Up: true, Name: "nas", Type: typeNAS}
	b := &Host{IP: "192.0.2.11", MAC: "00:11:32:00:00:01", Up: true, Name: "alias", Type: typeUnknown}
	k.add([]*Host{a}, false)
	for i := 0; i < 6; i++ {
		k.add([]*Host{b, a}, true)
		k.add([]*Host{a, b}, true)
	}
	d := k.Devices["mac:00:11:32:00:00:01"]
	if len(d.IPs) != 1 || d.IP != "192.0.2.10" || d.Name != "nas" || d.LastType != typeNAS {
		t.Errorf("address history %v, ip %s, name %s, type %s", d.IPs, d.IP, d.Name, d.LastType)
	}
	k.add([]*Host{b}, true) // the first address is really gone
	if d.IP != "192.0.2.11" || len(d.IPs) != 2 {
		t.Errorf("a real change was missed: %s %v", d.IP, d.IPs)
	}
}

// Devices behind a Wi-Fi extender share its MAC: one must not get the other's cached identity.
func TestR9CacheSharedMAC(t *testing.T) {
	const mac = "00:11:32:00:00:01"
	c := loadDeviceCache("")
	now := time.Now()
	mk := func(ip, name string) *Host {
		h := &Host{IP: ip, MAC: mac, Up: true, Ports: []Port{}}
		h.addName("netbios", name)
		return h
	}
	c.put(mk("192.0.2.20", "TV"), true, now)
	c.put(mk("192.0.2.21", "LAPTOP"), true, now)
	s := newScanner(loadKnown(t.TempDir()))
	s.cache = c
	s.load(&LastResult{Hosts: []*Host{mk("192.0.2.20", "TV"), mk("192.0.2.21", "LAPTOP")}})
	s.prev, s.hosts = s.hosts, map[string]*Host{}
	s.addHost(&Host{IP: "192.0.2.20", MAC: mac, Up: true, Ports: []Port{}})
	if due := s.examineCached(t.Context(), "192.0.2.20", nil, scanEnv{}, make(chan struct{}, 8), false); due != nil {
		if h := s.host("192.0.2.20"); h.Name != "TV" {
			t.Errorf("192.0.2.20 is shown as %q", h.Name)
		}
	}
	// A device that is alone on its MAC keeps its cache entry when its address changes.
	s2 := newScanner(loadKnown(t.TempDir()))
	s2.cache = loadDeviceCache("")
	s2.cache.put(mk("192.0.2.30", "PRINTER"), true, now)
	s2.addHost(&Host{IP: "192.0.2.31", MAC: mac, Up: true, Ports: []Port{}})
	if s2.examineCached(t.Context(), "192.0.2.31", nil, scanEnv{}, make(chan struct{}, 8), false) == nil || s2.host("192.0.2.31").Name != "PRINTER" {
		t.Error("an address change lost the cached identity")
	}
}

// A device that answers only over Bonjour is online on a repeat scan too, not "offline", and an
// unknown one is announced.
func TestR9BonjourOnlyDeviceStaysOnline(t *testing.T) {
	fakeNet(t, nil)
	k := loadKnown(t.TempDir())
	s := newScanner(k)
	s.hosts["192.0.2.7"] = &Host{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Up: false, Offline: true, PingMs: -1, Ports: []Port{}}
	k.Devices["mac:00:11:32:00:00:07"] = &KnownDevice{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Custom: "Phone"}
	s.st.Changes = &ScanChanges{Disappeared: []string{"192.0.2.7", "192.0.2.50"}}
	s.st.Changes.Details.Disappeared = []DiffItem{{IP: "192.0.2.7"}, {IP: "192.0.2.50"}}
	var events []Event
	var fresh []*Host
	s.logEvent = func(e Event) { events = append(events, e) }
	s.onNew = func(hs []*Host) { fresh = append(fresh, hs...) }
	arpFn = func(d, _ netip.Addr) (string, bool) { return "00:11:32:00:00:0" + d.String()[8:], true }
	ps := newPassiveSet()
	ps.get("192.0.2.7").Via = "mdns"
	ps.get("192.0.2.8").Via = "mdns"
	done := make(chan struct{})
	close(done)
	env := scanEnv{adapters: []Adapter{{ID: "Ethernet", IP: "192.0.2.2", Prefix: "192.0.2.0/24", Bits: 24}}, timeout: 50 * time.Millisecond}
	s.refreshPhase(t.Context(), &refreshWork{passive: ps, passiveDone: done, deferPassive: true, scope: map[string]bool{"192.0.2.7": true, "192.0.2.8": true}}, nil, env)
	if h := s.host("192.0.2.7"); h == nil || h.Offline || !h.Up || h.Custom != "Phone" {
		t.Errorf("the phone: %+v", h)
	}
	if c := s.st.Changes; len(c.Disappeared) != 1 || len(c.Details.Disappeared) != 1 {
		t.Errorf("still listed as gone: %+v", c)
	}
	if len(events) != 1 || events[0].IP != "192.0.2.8" || len(fresh) != 1 {
		t.Errorf("the unknown device was not announced once: %+v %d", events, len(fresh))
	}
	if k.Devices["mac:00:11:32:00:00:07"].LastSeen.IsZero() {
		t.Error("last seen not refreshed")
	}
}

// Two rows with one MAC are measured under two keys.
func TestR9MonitorKeysSharedMAC(t *testing.T) {
	hs := []*Host{{IP: "192.0.2.11", MAC: "00:11:32:00:00:01"}, {IP: "192.0.2.9", MAC: "00:11:32:00:00:01"}, {IP: "192.0.2.5", MAC: "00:11:32:00:00:05"}}
	k := monitorKeys(hs)
	if k["192.0.2.9"] != "mac:00:11:32:00:00:01" || k["192.0.2.11"] != "mac:00:11:32:00:00:01@192.0.2.11" || k["192.0.2.5"] != "mac:00:11:32:00:00:05" {
		t.Errorf("%v", k)
	}
}

// A mistyped range is refused and does not replace the saved one (background scans use it).
func TestR9BadRangeIsNotSaved(t *testing.T) {
	fakeNet(t, nil)
	app, srv := newTestApp(t)
	app.settings.Range = "192.0.2.0/29"
	if c, _ := call(t, srv, "POST", "/api/scan", "secret-token", map[string]any{"range": "192.0.2.x", "preset": "common"}); c != 400 {
		t.Errorf("status %d", c)
	}
	if app.currentSettings().Range != "192.0.2.0/29" {
		t.Errorf("saved range is now %q", app.currentSettings().Range)
	}
}

// Heard over Bonjour but silent on ARP: the same name at the same address is the same device;
// another name there is not, and never gets its name or trust.
func TestR9BonjourWithoutMAC(t *testing.T) {
	fakeNet(t, nil)
	for _, same := range []bool{true, false} {
		k := loadKnown(t.TempDir())
		k.Devices["mac:00:11:32:00:00:07"] = &KnownDevice{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Name: "annas-ipad", Custom: "Anna", Trusted: true}
		s := newScanner(k)
		s.hosts["192.0.2.7"] = &Host{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Offline: true, PingMs: -1, Ports: []Port{}}
		ps := newPassiveSet()
		pi := ps.get("192.0.2.7")
		pi.Via = "mdns"
		name := "Annas-iPad.local"
		if !same {
			name = "Stranger-Box.local"
		}
		pi.Names = []NameEntry{{Source: "mdns", Name: name}}
		done := make(chan struct{})
		close(done)
		s.refreshPhase(t.Context(), &refreshWork{passive: ps, passiveDone: done, deferPassive: true, scope: map[string]bool{"192.0.2.7": true}}, nil, scanEnv{timeout: 50 * time.Millisecond})
		h := s.host("192.0.2.7")
		if h == nil || h.Offline || (h.Custom == "Anna") != same || h.Trusted != same || h.New == same {
			t.Errorf("same=%v: %+v", same, h)
		}
	}
}
