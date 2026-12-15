package main

import "testing"

// R2-3: same-family look-alike of a trusted device: trust is withheld (good), but MarkAllKnown
// does not clear the pending state, so it shows NEW again on every later scan; and a look-alike
// of a known *untrusted* device is merged silently (no NEW, no alert).
func TestR2TrustPendingSemantics(t *testing.T) {
	dir := t.TempDir()
	k := loadKnown(dir)
	a := &Host{IP: "192.0.2.10", MAC: "02:11:11:11:11:11", Up: true}
	a.addName("mdns", "Ilkers-MacBook-Air.local")
	b := &Host{IP: "192.0.2.11", MAC: "02:22:22:22:22:22", Up: true}
	b.addName("mdns", "Martas-Tablet.local")
	k.add([]*Host{a, b}, false)
	tr := true
	k.setFlags(a, &tr, nil)
	x := &Host{IP: "192.0.2.77", MAC: "06:99:99:99:99:99", Up: true}
	x.addName("mdns", "Ilkers-MacBook-Air.local")
	k.add([]*Host{x}, true)
	if m := k.metaAll(x); m.Trusted || !newDevice(k.Devices, x) {
		t.Errorf("trusted look-alike: trusted=%v new=%v", m.Trusted, newDevice(k.Devices, x))
	}
	k.add([]*Host{x}, false) // what "Mark all as known" does
	if newDevice(k.Devices, x) {
		t.Errorf("after Mark all known the look-alike is still NEW (TrustPending never cleared except by ticking Trusted)")
	}
	y := &Host{IP: "192.0.2.78", MAC: "06:88:88:88:88:88", Up: true}
	y.addName("mdns", "Martas-Tablet.local")
	k.add([]*Host{y}, true)
	// R2-5 (decided): every name match stays NEW until the user confirms it. The reviewer's
	// "Hallway-Tablet" is generic since R2-10, so a distinctive name is used, and the Logf
	// became an assertion.
	if !newDevice(k.Devices, y) {
		t.Errorf("look-alike of an untrusted known device merged silently: not NEW, no 'Unknown device joined'")
	}
}
