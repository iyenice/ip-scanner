package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// famMAC: a sample address in the first block of a fingerprint family (n = last byte).
func famMAC(t testing.TB, key string, n int) string {
	t.Helper()
	ps := strings.Fields(fpOUIs[key])
	if len(ps) == 0 {
		t.Fatalf("no blocks for %s", key)
	}
	p := ps[0]
	return fmt.Sprintf("%s:%s:%s:00:00:%02X", p[0:2], p[2:4], p[4:6], n)
}

func tports(ps ...int) []Port {
	out := []Port{}
	for _, p := range ps {
		out = append(out, Port{Port: p})
	}
	return out
}

func tnames(ns ...string) []NameEntry {
	out := []NameEntry{}
	for _, n := range ns {
		out = append(out, NameEntry{Source: "mdns", Name: n})
	}
	return out
}

// Every family from the 1.2.0 list, with near misses. conf is the confidence expected.
func TestClassifierFamilies(t *testing.T) {
	mac := func(key string) string { return famMAC(t, key, 1) }
	withMAC := func(key string, h Host) *Host { h.MAC = mac(key); h.Vendor = vendorFor(h.MAC); return &h }
	cast := func(md string) map[string]string { return map[string]string{"mdns:_googlecast._tcp:md": md} }
	cases := []struct {
		name    string
		h       *Host
		typ     string
		conf    string
		product string
	}{
		// consoles
		{"PlayStation by block", withMAC("sony-interactive", Host{}), typeConsole, confCertain, "PlayStation"},
		{"Sony TV is not a PlayStation", &Host{Vendor: "Sony", Facts: map[string]string{"upnp.model": "BRAVIA 4K GB"}}, typeTV, confCertain, "Sony BRAVIA"},
		{"Sony maker alone: TV guess", &Host{Vendor: "Sony"}, typeTV, confGuess, ""},
		{"Nintendo by block", withMAC("nintendo", Host{}), typeConsole, confCertain, "Nintendo"},
		{"Xbox by name", &Host{Vendor: "Microsoft", Names: tnames("XboxOne")}, typeConsole, confLikely, "Xbox"},
		{"Xbox by UPnP", &Host{Vendor: "Microsoft", Facts: map[string]string{"upnp.model": "Xbox Series X"}}, typeConsole, confCertain, "Xbox"},
		{"Microsoft alone is not a console", &Host{Vendor: "Microsoft"}, typeUnknown, confGuess, ""},
		{"Surface by name", &Host{Vendor: "Microsoft", Names: tnames("Office-Surface")}, typeLaptop, confLikely, "Surface"},
		{"Steam Deck by name", &Host{Names: tnames("steamdeck")}, typeConsole, confLikely, "Steam Deck"},
		{"Valve block", withMAC("valve", Host{}), typeConsole, confLikely, "Steam Deck"},
		// Apple
		{"Apple TV by model", &Host{Vendor: "Apple", Model: "AppleTV11,1"}, typeTV, confCertain, "Apple TV"},
		{"iPhone by model", &Host{Vendor: "Apple", Model: "iPhone14,2"}, typePhone, confCertain, "iPhone"},
		{"Apple TV by remote service", &Host{Vendor: "Apple", Services: []string{"AirPlay", "Apple TV remote"}}, typeTV, confLikely, "Apple TV"},
		{"iPhone by name", &Host{Vendor: "Private address", MAC: "06:05:48:00:00:22", Names: tnames("Sample-iPhone")}, typePhone, confLikely, "iPhone"},
		{"HomePod", &Host{Vendor: "Apple", Model: "AudioAccessory5,1"}, typeSpeaker, confCertain, "HomePod"},
		{"MacBook", &Host{Vendor: "Apple", Model: "MacBookPro18,1"}, typeLaptop, confCertain, "MacBook"},
		{"Mac mini", &Host{Vendor: "Apple", Model: "Macmini9,1"}, typePC, confCertain, "Mac"},
		{"Apple alone says nothing", &Host{Vendor: "Apple", MAC: "3C:22:FB:00:00:01"}, typeUnknown, confGuess, ""},
		// Amazon
		{"Fire TV by service", &Host{Vendor: "Amazon", Services: []string{"Amazon Fire TV"}}, typeTV, confCertain, "Amazon Fire TV"},
		{"Echo by service", &Host{Vendor: "Amazon", Services: []string{"Amazon Echo"}}, typeSpeaker, confCertain, "Amazon Echo"},
		{"Echo by name", &Host{Vendor: "Amazon", Names: tnames("Echo-Dot-Kitchen")}, typeSpeaker, confLikely, "Amazon Echo"},
		{"Kindle by name", &Host{Vendor: "Amazon", Names: tnames("Kindle-Paperwhite")}, typePhone, confLikely, "Kindle"},
		{"Amazon alone: IoT guess", &Host{Vendor: "Amazon"}, typeIoT, confGuess, ""},
		{"Ring block", withMAC("ring", Host{}), typeCamera, confCertain, "Ring"},
		// Google
		{"Chromecast by cast md", &Host{Vendor: "Google", Facts: cast("Chromecast"), Services: []string{"Google Cast"}}, typeTV, confCertain, "Chromecast"},
		{"Nest Mini by cast md", &Host{Vendor: "Google", Facts: cast("Google Nest Mini"), Services: []string{"Google Cast"}}, typeSpeaker, confCertain, "Google Nest speaker"},
		{"Nest Hub by cast md", &Host{Vendor: "Google", Facts: cast("Google Nest Hub"), Services: []string{"Google Cast"}}, typeSpeaker, confCertain, "Google Nest Hub"},
		{"Nest Labs block", withMAC("nest", Host{}), typeIoT, confCertain, "Google Nest"},
		{"Roku block", withMAC("roku", Host{Ports: tports(8060)}), typeTV, confCertain, "Roku"},
		// smart home
		{"Hue bridge by block", withMAC("signify", Host{Ports: tports(80, 443)}), typeIoT, confCertain, "Philips Hue"},
		{"Hue by service", &Host{Services: []string{"Philips Hue"}}, typeIoT, confCertain, "Philips Hue"},
		{"IKEA block", withMAC("ikea", Host{}), typeIoT, confCertain, "IKEA smart home"},
		{"Dirigera by name", &Host{Names: tnames("DIRIGERA-hub")}, typeIoT, confLikely, "IKEA smart home"},
		{"Shelly by service", &Host{Services: []string{"Shelly"}}, typeIoT, confCertain, "Shelly"},
		{"Shelly by name", &Host{Names: tnames("shellyplus1pm-a8032a")}, typeIoT, confLikely, "Shelly"},
		{"Espressif alone: IoT guess", withMAC("espressif", Host{}), typeIoT, confGuess, "ESP-based smart device"},
		{"Tuya block", withMAC("tuya", Host{}), typeIoT, confCertain, "Tuya smart device"},
		// TP-Link: router vs plugs vs cameras
		{"TP-Link alone: access point guess", &Host{Vendor: "TP-Link"}, typeAP, confGuess, ""},
		{"TP-Link gateway", &Host{Vendor: "TP-Link", Gateway: true}, typeRouter, confCertain, ""},
		{"Tapo plug by name", &Host{Vendor: "TP-Link", Names: tnames("Tapo_Plug_P110")}, typeIoT, confLikely, "TP-Link Kasa / Tapo smart device"},
		{"Tapo camera by name", &Host{Vendor: "TP-Link", Names: tnames("Tapo_C200_1A2B")}, typeCamera, confLikely, "TP-Link Tapo camera"},
		{"Tapo camera by ports", &Host{Vendor: "TP-Link", Ports: tports(554, 2020, 8800)}, typeCamera, confLikely, "TP-Link Tapo camera"},
		{"Kasa by port", &Host{Vendor: "TP-Link", Ports: tports(9999)}, typeIoT, confLikely, "TP-Link Kasa smart device"},
		// vacuums and appliances
		{"Roborock block", withMAC("roborock", Host{}), typeIoT, confCertain, "Roborock vacuum"},
		{"Xiaomi vacuum by name", &Host{Vendor: "Xiaomi", Names: tnames("roborock-vacuum-s5")}, typeIoT, confLikely, "Robot vacuum"},
		{"iRobot block", withMAC("irobot", Host{}), typeIoT, confCertain, "iRobot Roomba"},
		{"Dyson block", withMAC("dyson", Host{}), typeIoT, confCertain, "Dyson"},
		// audio
		{"Sonos block", withMAC("sonos", Host{Ports: tports(1400)}), typeSpeaker, confCertain, "Sonos"},
		{"Bose block", withMAC("bose", Host{}), typeSpeaker, confCertain, "Bose"},
		{"Denon block", withMAC("dm-holdings", Host{}), typeTV, confCertain, "Denon / Marantz"},
		{"Yamaha MusicCast by name", &Host{Vendor: "Yamaha", Names: tnames("RX-V685 Living")}, typeTV, confLikely, "Yamaha MusicCast"},
		// Samsung / LG: TV vs phone vs appliance
		{"Samsung TV by ports", &Host{Vendor: "Samsung", Ports: tports(8001, 8002, 9197)}, typeTV, confLikely, "Samsung TV"},
		{"Samsung TV by UPnP", &Host{Vendor: "Samsung", Facts: map[string]string{"upnp.model": "QE55Q80T Tizen"}}, typeTV, confCertain, "Samsung TV"},
		{"Galaxy phone", &Host{Vendor: "Samsung", Names: tnames("Galaxy-S23")}, typePhone, confLikely, "Samsung Galaxy"},
		{"Samsung fridge", &Host{Vendor: "Samsung", Names: tnames("[Refrigerator] Family Hub")}, typeIoT, confLikely, "Samsung appliance"},
		{"Samsung alone: TV guess", &Host{Vendor: "Samsung"}, typeTV, confGuess, ""},
		{"LG webOS TV by ports", &Host{Vendor: "LG", Ports: tports(3000, 3001)}, typeTV, confLikely, "LG webOS TV"},
		{"LG washer", &Host{Vendor: "LG", Names: tnames("LG-Washer-ThinQ")}, typeIoT, confLikely, "LG appliance"},
		// printers
		{"HP printer by port", &Host{Vendor: "HP", Ports: tports(80, 9100)}, typePrinter, confLikely, "HP printer"},
		{"HP alone is a PC guess", &Host{Vendor: "HP"}, typePC, confGuess, ""},
		{"Xerox block", withMAC("xerox", Host{}), typePrinter, confCertain, "Xerox"},
		{"Brother block", withMAC("brother", Host{}), typePrinter, confLikely, "Brother"},
		{"Canon printer by port", &Host{Vendor: "Canon", Ports: tports(631)}, typePrinter, confLikely, "Canon printer"},
		// cameras
		{"Hikvision block", withMAC("hikvision", Host{Ports: tports(554)}), typeCamera, confCertain, "Hikvision"},
		{"Dahua block", withMAC("dahua", Host{}), typeCamera, confCertain, "Dahua"},
		{"Axis block", withMAC("axis", Host{}), typeCamera, confCertain, "Axis"},
		{"Reolink block", withMAC("reolink", Host{}), typeCamera, confCertain, "Reolink"},
		{"UniFi Protect camera by name", &Host{Vendor: "Ubiquiti", Names: tnames("UVC-G4-Bullet")}, typeCamera, confLikely, ""},
		// NAS
		{"Synology block", withMAC("synology", Host{Ports: tports(5000, 5001)}), typeNAS, confCertain, "Synology"},
		{"QNAP block", withMAC("qnap", Host{}), typeNAS, confCertain, "QNAP"},
		{"TrueNAS by name", &Host{Names: tnames("truenas")}, typeNAS, confLikely, "TrueNAS"},
		{"WD My Cloud by name", &Host{Vendor: "Western Digital", Names: tnames("WDMyCloud")}, typeNAS, confLikely, ""},
		// small computers, VoIP, energy
		{"Raspberry Pi block", withMAC("raspberry-pi", Host{Ports: tports(22)}), typeBoard, confCertain, "Raspberry Pi"},
		{"Yealink block", withMAC("yealink", Host{}), typeVoIP, confCertain, "Yealink"},
		{"Snom block", withMAC("snom", Host{}), typeVoIP, confCertain, "Snom"},
		{"Grandstream phone by SIP port", &Host{Vendor: "Grandstream", Ports: tports(80, 5060)}, typeVoIP, confLikely, "Grandstream phone"},
		{"Grandstream alone stays an access point guess", &Host{Vendor: "Grandstream"}, typeAP, confGuess, ""},
		{"SMA inverter block", withMAC("sma", Host{}), typeIoT, confCertain, "SMA solar inverter"},
		{"Fronius block", withMAC("fronius", Host{}), typeIoT, confCertain, "Fronius inverter"},
		{"Enphase block", withMAC("enphase", Host{}), typeIoT, confCertain, "Enphase solar"},
		{"Victron block", withMAC("victron", Host{}), typeIoT, confCertain, "Victron energy system"},
		{"EV charger by name", &Host{Names: tnames("Easee-Home-EH123")}, typeIoT, confLikely, "EV charger"},
		{"EVBox block", withMAC("evbox", Host{}), typeIoT, confCertain, "EV charger"},
		// virtual machines and PCs
		{"VMware VM", &Host{MAC: "00:50:56:00:00:01", Vendor: "VMware", Names: tnames("ubuntu-server")}, typePC, confLikely, "Virtual machine (VMware)"},
		{"QEMU VM is not a phone", &Host{MAC: "52:54:00:12:34:56", Vendor: "Private address"}, typePC, confLikely, "Virtual machine (QEMU/KVM)"},
		{"Hyper-V VM", &Host{MAC: "00:15:5D:00:00:01", Vendor: "Microsoft"}, typePC, confLikely, "Virtual machine (Hyper-V)"},
		{"TrueNAS VM stays a NAS", &Host{MAC: "00:50:56:00:00:02", Vendor: "VMware", Facts: map[string]string{"mdns:_http._tcp:product": "TrueNAS SCALE"}}, typeNAS, confCertain, "TrueNAS"},
		{"Windows PC", &Host{Vendor: "Micro-Star", Ports: tports(135, 445, 3389)}, typePC, confGuess, "Windows"},
		{"Linux PC", &Host{Vendor: "Intel", Names: tnames("ubuntu-desktop")}, typePC, confLikely, "Linux"},
		// gateway and this PC
		{"Gateway whatever the block", withMAC("synology", Host{Gateway: true}), typeRouter, confCertain, ""},
		{"This PC", &Host{Self: true}, typePC, confCertain, ""},
		{"Nothing at all", &Host{}, typeUnknown, confGuess, ""},
	}
	for _, c := range cases {
		r := classifyFull(c.h)
		if r.Type != c.typ || r.Confidence != c.conf || (c.product != "" && r.Label != c.product) {
			t.Errorf("%s: got %s/%s %q, want %s/%s %q; evidence %q", c.name, r.Type, r.Confidence, r.Label, c.typ, c.conf, c.product, r.Evidence)
		}
		if len(r.Evidence) == 0 {
			t.Errorf("%s: no evidence", c.name)
		}
	}
	// The evidence reads as plain words.
	r := classifyFull(withMAC("sony-interactive", Host{}))
	if r.Evidence[0] != "Address block belongs to Sony Interactive Entertainment (PlayStation)" {
		t.Errorf("evidence %q", r.Evidence)
	}
	r = classifyFull(&Host{Vendor: "Google", Facts: cast("Chromecast")})
	if !strings.Contains(strings.Join(r.Evidence, "|"), "Announces itself as “Chromecast” over Bonjour") {
		t.Errorf("cast evidence %q", r.Evidence)
	}
	for _, ty := range []string{typeBoard, typeVoIP} {
		if typeLabels[ty] == "" {
			t.Errorf("no label for %s", ty)
		}
	}
}

func TestFingerprintRulesSane(t *testing.T) {
	for i, r := range fpRules {
		if typeLabels[r.Type] == "" || confRank(r.Conf) == 0 || r.Label == "" {
			t.Errorf("rule %d (%s): bad type/conf/label", i, r.Label)
		}
		if len(r.Say)+len(r.Self)+len(r.Svc)+len(r.Ports)+len(r.Any) == 0 {
			t.Errorf("rule %d (%s): needs evidence besides the maker", i, r.Label)
		}
		for _, w := range append(append(append([]string{}, r.Say...), r.Self...), append(r.Svc, r.Vendor...)...) {
			if w != strings.ToLower(w) {
				t.Errorf("rule %d: keyword %q must be lower case", i, w)
			}
		}
	}
	for _, f := range ouiFamilies {
		if f.Type != "" && typeLabels[f.Type] == "" || confRank(f.Conf) == 0 || f.Label == "" || f.Company == "" {
			t.Errorf("family %s incomplete", f.Key)
		}
	}
}

// learnedScanner: a scanner with known devices and learned rules in a temporary profile folder.
func learnedScanner(t *testing.T, dir string, hs ...*Host) *Scanner {
	s := newScanner(loadKnown(dir))
	s.learned = loadLearned(dir)
	for _, h := range hs {
		h.Up, h.PortsScanned = true, true
		h.finalize()
		s.applyMeta(h)
		s.hosts[h.IP] = h
	}
	return s
}

func TestLearnedTypes(t *testing.T) {
	dir := t.TempDir()
	// Two unknown devices of the same maker with the same open ports, one of another port set,
	// a certain device and the gateway in the same address block, and a phone with a private MAC.
	mk := func(ip, mac string, ps ...int) *Host {
		return &Host{IP: ip, MAC: mac, Vendor: "Acme", Ports: tports(ps...)}
	}
	a := mk("192.168.1.10", "00:11:22:00:00:0A", 80, 8080)
	b := mk("192.168.1.11", "00:11:22:00:00:0B", 80, 8080)
	other := mk("192.168.1.12", "00:11:22:00:00:0C", 80)
	sure := mk("192.168.1.13", "00:11:22:00:00:0D", 80, 8080)
	sure.Model = "iPhone14,2" // the device says what it is: certain
	gw := mk("192.168.1.1", "00:11:22:00:00:01", 80, 8080)
	gw.Gateway = true
	priv := mk("192.168.1.20", "06:11:22:00:00:20", 62078)
	priv2 := mk("192.168.1.21", "06:11:22:00:00:21", 62078)
	s := learnedScanner(t, dir, a, b, other, sure, gw, priv, priv2)
	if b.Type != typeUnknown || b.Confidence != confGuess {
		t.Fatalf("b starts as %s/%s", b.Type, b.Confidence)
	}
	if err := s.SetType(a.IP, typeCamera); err != nil {
		t.Fatal(err)
	}
	if a.Type != typeCamera || a.TypeSource != "user" || a.Confidence != confCertain || a.Evidence[0] != "Set by you" {
		t.Errorf("a: %s %s %s %q", a.Type, a.TypeSource, a.Confidence, a.Evidence)
	}
	if b.Type != typeCamera || b.TypeSource != "learned" || b.Confidence != confLikely || !strings.Contains(b.Evidence[0], "Learned from") {
		t.Errorf("b not learned: %s %s %q", b.Type, b.TypeSource, b.Evidence)
	}
	if other.Type == typeCamera {
		t.Error("a different port set must not match")
	}
	if sure.Type != typePhone {
		t.Errorf("a certain type was overridden: %s", sure.Type)
	}
	if gw.Type != typeRouter {
		t.Errorf("gateway changed: %s", gw.Type)
	}
	// Private MACs never teach a rule.
	if err := s.SetType(priv.IP, typeIoT); err != nil {
		t.Fatal(err)
	}
	if priv2.TypeSource == "learned" || s.learned.count() != 1 {
		t.Errorf("private MAC generalised: %s, %d rules", priv2.TypeSource, s.learned.count())
	}
	// The rule and the hand-set type survive a restart.
	s2 := learnedScanner(t, dir, mk("192.168.1.10", "00:11:22:00:00:0A", 80, 8080), mk("192.168.1.11", "00:11:22:00:00:0B", 80, 8080))
	if h := s2.hosts["192.168.1.10"]; h.Type != typeCamera || h.TypeSource != "user" {
		t.Errorf("hand-set type lost: %s %s", h.Type, h.TypeSource)
	}
	if h := s2.hosts["192.168.1.11"]; h.TypeSource != "learned" {
		t.Errorf("rule lost: %s", h.TypeSource)
	}
	// Setting b by hand to the same type keeps the rule; to another type makes it ambiguous.
	if err := s.SetType(b.IP, typeCamera); err != nil {
		t.Fatal(err)
	}
	if s.learned.count() != 1 {
		t.Errorf("agreeing correction: %d rules", s.learned.count())
	}
	third := mk("192.168.1.14", "00:11:22:00:00:0E", 80, 8080)
	third.Up, third.PortsScanned = true, true
	third.finalize()
	s.mu.Lock()
	s.hosts[third.IP] = third
	s.mu.Unlock()
	if err := s.SetType(b.IP, typeNAS); err != nil {
		t.Fatal(err)
	}
	if third.TypeSource == "learned" || s.learned.count() != 0 {
		t.Errorf("ambiguous rule kept: third %s/%s, %d rules", third.Type, third.TypeSource, s.learned.count())
	}
	if b.Type != typeNAS || a.Type != typeCamera {
		t.Errorf("hand-set types must stay: a %s b %s", a.Type, b.Type)
	}
	// The same device corrected again: newest wins.
	if err := s.SetType(b.IP, typeCamera); err != nil {
		t.Fatal(err)
	}
	if third.Type != typeCamera || third.TypeSource != "learned" {
		t.Errorf("rule not back after agreeing again: %s %s", third.Type, third.TypeSource)
	}
	// Automatic clears the hand-set type and the device's part in the rule.
	if err := s.SetType(a.IP, ""); err != nil {
		t.Fatal(err)
	}
	if a.TypeSource == "user" {
		t.Error("Automatic did not clear")
	}
	if a.TypeSource != "learned" || a.Type != typeCamera { // b still teaches the same rule
		t.Errorf("a after automatic: %s %s", a.Type, a.TypeSource)
	}
	if err := s.SetType(b.IP, ""); err != nil {
		t.Fatal(err)
	}
	if s.learned.count() != 0 || a.Type != typeUnknown || a.TypeSource != "" {
		t.Errorf("all cleared: %d rules, a %s %s", s.learned.count(), a.Type, a.TypeSource)
	}
	if err := s.SetType(a.IP, "toaster"); err == nil {
		t.Error("unknown type accepted")
	}
	if err := s.SetType("10.9.9.9", typePC); err == nil {
		t.Error("device not in results accepted")
	}
}

func TestLearnedCapAndFile(t *testing.T) {
	dir := t.TempDir()
	l := loadLearned(dir)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < learnedMax+15; i++ {
		h := &Host{IP: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), MAC: fmt.Sprintf("00:%02X:%02X:00:00:01", i/256, i%256), PortsScanned: true, Ports: tports(80)}
		l.correct(h, typeIoT, "dev", t0.Add(time.Duration(i)*time.Minute))
	}
	if l.count() != learnedMax {
		t.Fatalf("cap: %d", l.count())
	}
	if l.Rules["00:00:00|80"] != nil || l.Rules[fmt.Sprintf("00:%02X:%02X|80", (learnedMax+14)/256, (learnedMax+14)%256)] == nil {
		t.Error("the oldest rules must go first")
	}
	if err := l.save(); err != nil {
		t.Fatal(err)
	}
	if loadLearned(dir).count() != learnedMax {
		t.Error("reload")
	}
	// A broken or hand-edited file: bad entries are dropped, the rest loads.
	bad := `{"version":1,"rules":[{"key":"00:11:22|80","oui":"00:11:22","type":"camera","from":"x","sources":null},` +
		`{"key":"06:11:22|80","oui":"06:11:22","type":"camera"},{"key":"00:11:23|","oui":"00:11:23","type":"toaster"},null]}`
	os.WriteFile(filepath.Join(dir, learnedFile), []byte(bad), 0o644)
	l2 := loadLearned(dir)
	if l2.count() != 1 || l2.Rules["00:11:22|80"].Sources == nil {
		t.Errorf("bad file: %d rules", l2.count())
	}
	os.WriteFile(filepath.Join(dir, learnedFile), []byte("{"), 0o644)
	if loadLearned(dir).count() != 0 {
		t.Error("broken file")
	}
	// Not learned from: unscanned ports, this PC.
	l3 := loadLearned("")
	l3.correct(&Host{IP: "10.0.0.1", MAC: "00:11:22:00:00:01"}, typePC, "x", t0)
	l3.correct(&Host{IP: "10.0.0.2", MAC: "00:11:22:00:00:02", PortsScanned: true, Self: true}, typePC, "x", t0)
	if l3.count() != 0 {
		t.Errorf("learned from unscanned or self: %d", l3.count())
	}
}

func TestKnownDevicesV4Migration(t *testing.T) {
	dir := t.TempDir()
	v3 := `{"app":"IP Scanner","version":3,"devices":{"mac:00:11:22:00:00:0A":{"name":"Cam","ip":"192.168.1.10","mac":"00:11:22:00:00:0A","firstSeen":"2026-12-01T10:00:00Z","lastSeen":"2026-12-01T10:00:00Z","trusted":true}}}`
	os.WriteFile(filepath.Join(dir, knownFile), []byte(v3), 0o644)
	k := loadKnown(dir)
	h := &Host{IP: "192.168.1.10", MAC: "00:11:22:00:00:0A"}
	if m := k.metaAll(h); !m.Trusted || m.Type != "" {
		t.Fatalf("v3 load: %+v", m)
	}
	k.setType(h, typeCamera)
	if err := k.save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, knownFile))
	var f struct {
		Version int                     `json:"version"`
		Devices map[string]*KnownDevice `json:"devices"`
	}
	if json.Unmarshal(b, &f) != nil || f.Version != knownFileVersion || f.Devices["mac:00:11:22:00:00:0A"].Type != typeCamera || !f.Devices["mac:00:11:22:00:00:0A"].Trusted {
		t.Errorf("v4 file: %s", b)
	}
	k.setType(h, "")
	if d := k.Devices["mac:00:11:22:00:00:0A"]; d.Type != "" || d.TypeSet != nil {
		t.Error("automatic did not clear")
	}
	// Automatic on an unknown device does not add it.
	k.setType(&Host{IP: "192.168.1.99"}, "")
	if k.Devices["ip:192.168.1.99"] != nil {
		t.Error("automatic made a device known")
	}
}

func TestDeviceCacheV2(t *testing.T) {
	dir := t.TempDir()
	v1 := `{"version":1,"entries":{"mac:00:11:32:00:00:01":{"ip":"192.168.1.20","mac":"00:11:32:00:00:01","vendor":"Synology","model":"DS716+","refreshed":"2026-12-01T10:00:00Z"}}}`
	os.WriteFile(filepath.Join(dir, deviceCacheFile), []byte(v1), 0o644)
	c := loadDeviceCache(dir)
	if c.size() != 1 {
		t.Fatalf("v1 cache not read: %d", c.size())
	}
	h := &Host{IP: "192.168.1.30", MAC: famMAC(t, "synology", 1), Vendor: "Synology", Up: true, Ports: tports(5000)}
	h.finalize()
	c.put(h, true, time.Now())
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, deviceCacheFile))
	if !strings.Contains(string(b), `"version": 2`) && !strings.Contains(string(b), `"version":2`) {
		t.Errorf("not saved as version 2: %.80s", b)
	}
	e := loadDeviceCache(dir).get(h.MAC, h.IP)
	if e == nil || e.Type != typeNAS || e.Confidence != confCertain || len(e.Evidence) == 0 {
		t.Errorf("type/confidence/evidence not kept: %+v", e)
	}
	os.WriteFile(filepath.Join(dir, deviceCacheFile), []byte(`{"version":9,"entries":{}}`), 0o644)
	if loadDeviceCache(dir).size() != 0 {
		t.Error("unknown version must start over")
	}
}

func TestJudgeGuessed(t *testing.T) {
	hs := []*Host{{IP: "1", Vendor: "Samsung"}, {IP: "2", Vendor: "Private address"}, {IP: "3", Self: true}, {IP: "4", Model: "iPhone14,2"}}
	for _, h := range hs {
		h.finalize()
	}
	r := judgeGuessed(hs)
	if r.Status != stInfo || !strings.HasPrefix(r.Text, "2 devices are only guessed") || len(r.Details) != 2 {
		t.Errorf("%+v", r)
	}
	if r := judgeGuessed(hs[3:]); r.Status != stPass {
		t.Errorf("none guessed: %+v", r)
	}
}

func TestDeviceTypeAPI(t *testing.T) {
	app, srv := newTestApp(t)
	app.scanner.learned = loadLearned(app.dataDir)
	a := &Host{IP: "192.168.1.10", MAC: "00:11:22:00:00:0A", Vendor: "Acme", Up: true, PortsScanned: true, Ports: tports(80, 8080)}
	b := &Host{IP: "192.168.1.11", MAC: "00:11:22:00:00:0B", Vendor: "Acme", Up: true, PortsScanned: true, Ports: tports(80, 8080)}
	for _, h := range []*Host{a, b} {
		h.finalize()
		app.scanner.hosts[h.IP] = h
	}
	tok := app.token
	if code, j := call(t, srv, "GET", "/api/learned", tok, nil); code != 200 || j["rules"] == nil {
		t.Fatalf("empty list: %d %v", code, j)
	}
	if code, _ := call(t, srv, "POST", "/api/device/type", tok, map[string]string{"ip": a.IP, "type": "toaster"}); code != 400 {
		t.Errorf("bad type: %d", code)
	}
	if code, _ := call(t, srv, "POST", "/api/device/type", tok, map[string]string{"ip": a.IP, "type": typeCamera}); code != 200 {
		t.Fatalf("set type: %d", code)
	}
	code, j := call(t, srv, "GET", "/api/learned", tok, nil)
	rules, _ := j["rules"].([]any)
	if code != 200 || len(rules) != 1 {
		t.Fatalf("learned: %v", j)
	}
	r := rules[0].(map[string]any)
	if r["typeLabel"] != "Camera" || r["from"] == "" || r["ports"] != "80,8080" {
		t.Errorf("rule view %v", r)
	}
	// The state the page gets: confidence, evidence, source.
	code, st := call(t, srv, "GET", "/api/state?rev=-1", tok, nil)
	found := 0
	for _, x := range st["hosts"].([]any) {
		h := x.(map[string]any)
		ev, _ := h["evidence"].([]any)
		if h["ip"] == b.IP && h["typeSource"] == "learned" && h["confidence"] == confLikely && len(ev) > 0 {
			found++
		}
		if h["ip"] == a.IP && h["typeSource"] == "user" && h["autoType"] == typeUnknown {
			found++
		}
	}
	if code != 200 || found != 2 {
		t.Errorf("state: found %d", found)
	}
	if code, _ := call(t, srv, "POST", "/api/learned", tok, map[string]string{"action": "remove", "key": "nope"}); code != 400 {
		t.Errorf("remove unknown: %d", code)
	}
	if code, j := call(t, srv, "POST", "/api/learned", tok, map[string]string{"action": "remove", "key": r["key"].(string)}); code != 200 || len(j["rules"].([]any)) != 0 {
		t.Errorf("remove: %d %v", code, j)
	}
	if app.scanner.host(b.IP).TypeSource != "" {
		t.Error("removing the rule did not reach the device")
	}
	if code, _ := call(t, srv, "POST", "/api/learned", tok, map[string]string{"action": "clear"}); code != 200 {
		t.Errorf("clear: %d", code)
	}
	if code, _ := call(t, srv, "POST", "/api/learned", tok, map[string]string{"action": "boom"}); code != 400 {
		t.Errorf("bad action: %d", code)
	}
}

// FuzzFingerprint: whatever a device announces, the classifier answers a known type with a
// valid confidence and a list of evidence, and never panics.
func FuzzFingerprint(f *testing.F) {
	f.Add("00:04:1F:00:00:01", "Sony", "PS5-123", "", "", "", 0)
	f.Add("52:54:00:12:34:56", "Private address", "", "AppleTV11,1", "mdns:_googlecast._tcp:md", "Chromecast", 8009)
	f.Add("", "Samsung", "[Refrigerator] Family Hub", "Tizen", "upnp.model", "QE55", 8001)
	f.Add("zz", "TP-Link", "Tapo_C200", "", "ubnt.model", "UAP", 2020)
	f.Fuzz(func(t *testing.T, mac, vendor, name, model, fk, fv string, port int) {
		h := &Host{MAC: mac, Vendor: vendor, Model: model, Names: []NameEntry{{Source: "mdns", Name: name}},
			Facts: map[string]string{fk: fv}, Services: []string{name, fv}, Ports: []Port{{Port: port}}, SNMP: &SNMPInfo{Descr: fv}}
		r := classifyFull(h)
		if typeLabels[r.Type] == "" || confRank(r.Confidence) == 0 || r.Evidence == nil {
			t.Fatalf("%+v", r)
		}
		h.UserType = r.Type
		h.resolveType()
		if h.Confidence != confCertain || h.TypeSource != "user" {
			t.Fatal("hand-set type lost")
		}
	})
}
