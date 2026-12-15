package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// The user's real devices (December 2026) and a few more of the same families.
func TestClassifyV112(t *testing.T) {
	ports := func(ps ...int) []Port {
		var out []Port
		for _, p := range ps {
			out = append(out, Port{Port: p})
		}
		return out
	}
	udp := func(ps ...int) []Port {
		var out []Port
		for _, p := range ps {
			out = append(out, Port{Port: p, Proto: "udp"})
		}
		return out
	}
	mk := func(mac string, names []string, ps []Port) *Host {
		h := &Host{IP: "192.168.2.10", MAC: mac, Vendor: vendorFor(mac), Ports: ps, PingMs: 1}
		for _, n := range names {
			h.addName("mdns", n)
		}
		return h
	}
	cases := []struct {
		name string
		h    *Host
		want string
	}{
		{"UniFi AP .250, nothing open", mk("44:D9:E7:00:02:50", nil, nil), typeAP},
		{"UniFi AP .251, nothing open", mk("44:D9:E7:00:02:52", nil, nil), typeAP},
		{"UniFi CloudKey", mk("F0:9F:C2:00:02:45", []string{"UniFi-CloudKey"}, append(ports(22, 80, 443, 8080, 8443), udp(1900, 5353)...)), typeController},
		{"TP-Link .254, nothing open", mk("84:D8:1B:00:02:54", nil, nil), typeAP},
		{"Synology DS716+", mk("00:11:32:7A:44:C2", []string{"Synology (DS716+)"}, ports(5000, 5001)), typeNAS},
		{"Sonos", mk("5C:AA:FD:00:02:47", []string{"Living Room · Play:5"}, ports(1400)), typeSpeaker},
		{"Sonos by vendor only", mk("5C:AA:FD:04:0F:73", nil, nil), typeSpeaker},
		{"Sample-iPhone", mk("06:05:48:00:00:22", []string{"Sample-iPhone"}, ports(62078)), typePhone},
		{"UniFi switch by name", mk("44:D9:E7:00:00:01", []string{"USW-Lite-8-PoE"}, nil), typeSwitch},
		{"UniFi AP by Ubiquiti model", &Host{MAC: "44:D9:E7:00:00:02", Vendor: "Ubiquiti", Model: "UAP-AC-Pro-Gen2 (firmware 6.5.62)"}, typeAP},
		{"U6 Lite name", mk("44:D9:E7:00:00:03", []string{"U6-Lite-Office"}, ports(22)), typeAP},
		{"UDM not gateway", mk("44:D9:E7:00:00:04", []string{"UDM-Pro"}, ports(443)), typeController},
		{"Nintendo Switch is not a network switch", mk("98:B6:E9:00:00:01", []string{"Nintendo Switch"}, nil), typeConsole},
		{"TP-Link Deco node", mk("84:D8:1B:00:00:09", []string{"Deco X20"}, ports(80)), typeAP},
		{"Managed switch via SNMP", &Host{Vendor: "TP-Link", SNMP: &SNMPInfo{Descr: "JetStream 8-Port Gigabit Smart Switch"}}, typeSwitch},
		{"HomePod", &Host{Model: "AudioAccessory5,1"}, typeSpeaker},
	}
	for _, c := range cases {
		if got := classify(c.h); got != c.want {
			t.Errorf("%s: got %s want %s (vendor %q)", c.name, got, c.want, c.h.Vendor)
		}
	}
	// Whatever its maker, the default gateway is the router.
	for _, mac := range []string{"44:D9:E7:00:02:50", "84:D8:1B:00:02:54", "00:11:32:00:00:01"} {
		g := mk(mac, []string{"UDM-Pro"}, nil)
		g.Gateway = true
		if classify(g) != typeRouter {
			t.Errorf("gateway %s not a router", mac)
		}
	}
	for _, ty := range []string{typeAP, typeSwitch, typeController, typeSpeaker} {
		if typeLabels[ty] == "" {
			t.Errorf("no label for %s", ty)
		}
	}
}

// ubntReply builds a version 1 discovery answer like a UniFi AP sends.
func ubntReply(fields map[byte][]byte, order []byte) []byte {
	var body []byte
	for _, t := range order {
		v := fields[t]
		body = append(body, t, byte(len(v)>>8), byte(len(v)))
		body = append(body, v...)
	}
	return append([]byte{0x01, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestUbiquitiDiscovery(t *testing.T) {
	mac := []byte{0x44, 0xD9, 0xE7, 0x00, 0x02, 0x50}
	r := ubntReply(map[byte][]byte{
		0x02: append(append([]byte{}, mac...), 192, 168, 2, 250),
		0x01: mac,
		0x0A: {0, 0, 1, 0},
		0x0B: []byte("AP-Living"),
		0x0C: []byte("U7PG2"),
		0x03: []byte("BZ.qca956x.v6.5.62.14789.231128.1556"),
		0x0D: []byte("HomeWiFi"),
		0x14: []byte("UAP-AC-Pro-Gen2"),
		0x55: []byte("unknown field"),
	}, []byte{0x02, 0x01, 0x0A, 0x0B, 0x0C, 0x03, 0x0D, 0x14, 0x55})
	u, err := parseUbntReply(r)
	if err != nil {
		t.Fatal(err)
	}
	if u.Hostname != "AP-Living" || u.Model != "UAP-AC-Pro-Gen2" || u.Short != "U7PG2" || u.MAC != "44:D9:E7:00:02:50" || u.IP != "192.168.2.250" || u.ESSID != "HomeWiFi" {
		t.Errorf("%+v", u)
	}
	if ubntFirmwareShort(u.Firmware) != "6.5.62" {
		t.Error(ubntFirmwareShort(u.Firmware))
	}
	// Only the short model: used as model.
	u2, _ := parseUbntReply(ubntReply(map[byte][]byte{0x0C: []byte("UCK")}, []byte{0x0C}))
	if u2.Model != "UCK" {
		t.Error(u2.Model)
	}
	for _, bad := range [][]byte{nil, {1, 0, 0}, {1, 0, 0, 0}, {3, 0, 0, 1, 0}, {1, 0, 0, 50, 0x0B, 0, 3, 'a'}, ubntRequest} {
		if _, err := parseUbntReply(bad); err == nil {
			t.Errorf("accepted % x", bad)
		}
	}
	// Truncated field: earlier fields still read, no panic.
	tr := r[:len(r)-5]
	tr[2], tr[3] = byte((len(tr)-4)>>8), byte(len(tr)-4)
	if u3, err := parseUbntReply(tr); err != nil || u3.Hostname != "AP-Living" {
		t.Errorf("truncated: %+v %v", u3, err)
	}
}

func FuzzUbiquiti(f *testing.F) {
	f.Add(ubntReply(map[byte][]byte{0x0B: []byte("ap")}, []byte{0x0B}))
	f.Add([]byte{2, 6, 0, 3, 0x0B, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if u, err := parseUbntReply(b); err == nil && u.Model == "" && u.Short != "" {
			t.Fatal("model fallback")
		}
	})
}

// A Sonos device_description.xml as served on port 1400 (shortened, real structure).
const sonosXML = `<?xml version="1.0" encoding="utf-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
    <friendlyName>192.168.2.247 - Sonos Play:5 - RINCON_5CAAFD00024701400</friendlyName>
    <manufacturer>Sonos, Inc.</manufacturer>
    <manufacturerURL>http://www.sonos.com</manufacturerURL>
    <modelNumber>S6</modelNumber>
    <modelDescription>Sonos Play:5</modelDescription>
    <modelName>Sonos Play:5</modelName>
    <modelURL>http://www.sonos.com/products/zoneplayers/S6</modelURL>
    <softwareVersion>76.2-49040</softwareVersion>
    <swGen>2</swGen>
    <hardwareVersion>1.16.4.1-2.0</hardwareVersion>
    <serialNum>5C-AA-FD-00-02-47:7</serialNum>
    <MACAddress>5C:AA:FD:00:02:47</MACAddress>
    <UDN>uuid:RINCON_5CAAFD00024701400</UDN>
    <iconList><icon><id>0</id><mimetype>image/png</mimetype><width>48</width><height>48</height><depth>24</depth><url>/img/icon-S6.png</url></icon></iconList>
    <minCompatibleVersion>75.0-00000</minCompatibleVersion>
    <displayVersion>15.9</displayVersion>
    <extraVersion></extraVersion>
    <roomName>Living Room</roomName>
    <displayName>Play:5</displayName>
    <zoneType>5</zoneType>
    <feature1>0x00000000</feature1>
    <internalSpeakerSize>5</internalSpeakerSize>
    <serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:AlarmClock:1</serviceType><serviceId>urn:upnp-org:serviceId:AlarmClock</serviceId><controlURL>/AlarmClock/Control</controlURL><eventSubURL>/AlarmClock/Event</eventSubURL><SCPDURL>/xml/AlarmClock1.xml</SCPDURL></service>
    </serviceList>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
        <friendlyName>192.168.2.247 - Sonos Play:5 Media Server - RINCON_5CAAFD00024701400</friendlyName>
        <manufacturer>Sonos, Inc.</manufacturer>
        <modelName>Sonos Play:5</modelName>
        <UDN>uuid:RINCON_5CAAFD00024701400_MS</UDN>
      </device>
      <device>
        <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
        <friendlyName>Living Room - Sonos Play:5 Media Renderer - RINCON_5CAAFD00024701400</friendlyName>
        <manufacturer>Sonos, Inc.</manufacturer>
        <modelName>Sonos Play:5</modelName>
        <UDN>uuid:RINCON_5CAAFD00024701400_MR</UDN>
      </device>
    </deviceList>
  </device>
</root>`

func TestSonosRoomName(t *testing.T) {
	root, err := parseDeviceXML([]byte(sonosXML))
	if err != nil {
		t.Fatal(err)
	}
	if got := roomDisplayName(root.Device); got != "Living Room · Play:5" {
		t.Errorf("got %q", got)
	}
	d := root.Device
	d.DisplayName = ""
	if got := roomDisplayName(d); got != "Living Room · Play:5" { // model name minus the maker
		t.Errorf("without displayName: %q", got)
	}
	d.RoomName = ""
	if roomDisplayName(d) != "" {
		t.Error("no room, no room name")
	}
	h := &Host{IP: "192.168.2.247", MAC: "5C:AA:FD:00:02:47", Vendor: vendorFor("5C:AA:FD:00:02:47")}
	h.addName("upnp", roomDisplayName(root.Device))
	h.finalize()
	if h.Name != "Living Room · Play:5" || h.Type != typeSpeaker {
		t.Errorf("%q %s", h.Name, h.Type)
	}
}

func FuzzDeviceXML(f *testing.F) {
	// A small seed: the Go fuzzer stalls on multi-kilobyte seeds here; the full file is in TestSonosRoomName.
	f.Add([]byte(`<root><device><deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType><friendlyName>1.2.3.4 - Sonos Play:5 - RINCON_1</friendlyName><manufacturer>Sonos, Inc.</manufacturer><modelName>Sonos Play:5</modelName><roomName>Living Room</roomName><displayName>Play:5</displayName></device></root>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if root, err := parseDeviceXML(b); err == nil {
			_ = roomDisplayName(root.Device)
			_ = cleanUPnPName(root.Device.FriendlyName, "1.2.3.4")
		}
	})
}

// ptrAnswer builds a reply to q with one PTR record.
func ptrAnswer(q []byte, target string) []byte {
	name, _, _ := readDNSName(q, 12)
	r := dnsResponse([]testRR{{name, dnsTypePTR, appendDNSName(nil, target)}})
	copy(r[:2], q[:2])
	return r
}

func TestPTRQueries(t *testing.T) {
	ip := netip.MustParseAddr("192.168.2.103")
	q := buildPTRQuery(0x1234, ip, true, false)
	if q[2]&0x01 == 0 || binary.BigEndian.Uint16(q[len(q)-2:])&0x8000 != 0 {
		t.Error("router query: RD set, no QU")
	}
	q2 := buildPTRQuery(1, ip, false, true)
	if q2[2]&0x01 != 0 || binary.BigEndian.Uint16(q2[len(q2)-2:])&0x8000 == 0 {
		t.Error("mDNS query: no RD, QU set")
	}
	if n, _, _ := readDNSName(q, 12); n != "103.2.168.192.in-addr.arpa" {
		t.Error(n)
	}
	if n, err := parsePTRReply(ptrAnswer(q, "Sample-iPhone.lan."), 0x1234, true); err != nil || n != "Sample-iPhone.lan" {
		t.Errorf("%q %v", n, err)
	}
	if _, err := parsePTRReply(ptrAnswer(q, "Sample-iPhone.lan."), 0x9999, true); err == nil {
		t.Error("id mismatch accepted")
	}
	if n, err := parsePTRReply(ptrAnswer(q, "x."), 0, false); err != nil || n != "x" {
		t.Error("mDNS answers may carry id 0")
	}
	for _, junk := range []string{"103.2.168.192.in-addr.arpa", "192.168.2.103", ""} {
		if _, err := parsePTRReply(ptrAnswer(q, junk), 0x1234, true); err == nil {
			t.Errorf("useless target %q accepted", junk)
		}
	}
	// pickName strips the router's domain suffixes.
	h := &Host{IP: "192.168.2.103"}
	h.addName("dns-router", "Sample-iPhone.localdomain")
	if h.Name != "Sample-iPhone" {
		t.Error(h.Name)
	}
	if !usefulTitle("Home Assistant") || usefulTitle("Router") || usefulTitle("Welcome to nginx!") || usefulTitle("Index of /") || usefulTitle("UniFi OS") {
		t.Error("usefulTitle")
	}
}

func FuzzPTR(f *testing.F) {
	q := buildPTRQuery(7, netip.MustParseAddr("10.0.0.1"), true, false)
	f.Add(ptrAnswer(q, "pc.lan"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parsePTRReply(b, 7, true)
		_, _ = parsePTRReply(b, 0, false)
	})
}

// A real loopback round trip: a tiny DNS server answering PTR questions.
func TestAskPTRLoopback(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(ptrAnswer(buf[:n], "office-pc.lan."), from)
		}
	}()
	n := askPTR(context.Background(), pc.LocalAddr().String(), netip.MustParseAddr("192.168.2.31"), true, false, true, time.Second)
	if n != "office-pc.lan" {
		t.Errorf("got %q", n)
	}
}

// Name sources and UniFi discovery through a whole scan, with every UDP question answered by a fake.
func TestNamesThroughScan(t *testing.T) {
	alive := map[string]string{
		"192.168.2.1":   "44:D9:E7:00:00:01", // UniFi gateway
		"192.168.2.250": "44:D9:E7:00:02:50", // UniFi AP
		"192.168.2.31":  "D8:BB:C1:52:0F:6A", // Windows PC (LLMNR)
		"192.168.2.103": "06:05:48:00:00:22", // iPhone with private MAC (mDNS)
		"192.168.2.60":  "B8:27:EB:00:00:60", // known only to the router's DNS
	}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.168.2.42", Bits: 24, Prefix: "192.168.2.0/24", Gateway: "192.168.2.1", Range: "192.168.2.1 - 192.168.2.254", Index: 4}}
	}
	ou, otcp, o6, op6 := udpAskFn, tcpOpenFn, neighbors6Fn, ping6MulticastFn
	t.Cleanup(func() { udpAskFn, tcpOpenFn, neighbors6Fn, ping6MulticastFn = ou, otcp, o6, op6 })
	neighbors6Fn = func() []Neighbor { return nil }
	ping6MulticastFn = func(int) {}
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) { return false, false }
	var mu sync.Mutex
	asked := map[string]bool{}
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		mu.Lock()
		asked[addr] = true
		mu.Unlock()
		host, port, _ := net.SplitHostPort(addr)
		var r []byte
		switch {
		case port == "10001" && host == "192.168.2.250":
			r = ubntReply(map[byte][]byte{0x0B: []byte("AP-Living"), 0x14: []byte("UAP-AC-Pro-Gen2"), 0x03: []byte("BZ.qca956x.v6.5.62.1")}, []byte{0x0B, 0x14, 0x03})
		case port == "5355" && host == "192.168.2.31":
			r = ptrAnswer(req, "OFFICE-PC")
		case port == "5353" && host == "192.168.2.103":
			r = ptrAnswer(req, "Sample-iPhone.local.")
			r[0], r[1] = 0, 0 // mDNS responders may zero the id
		case port == "53" && host == "192.168.2.1":
			name, _, _ := readDNSName(req, 12)
			if strings.HasPrefix(name, "60.") {
				r = ptrAnswer(req, "raspberrypi.localdomain.")
			}
		}
		if r == nil || !check(r) {
			return nil, false
		}
		return r, true
	}
	_, srv := newTestApp(t)
	c, m := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.168.2.1-254", Adapters: []string{"Ethernet"}, ScanPorts: false})
	if c != 200 {
		t.Fatalf("%d %v", c, m)
	}
	st := waitIdle(t, srv)
	by := map[string]map[string]any{}
	for _, x := range st["hosts"].([]any) {
		h := x.(map[string]any)
		by[h["ip"].(string)] = h
	}
	check := func(ip, name, typ, source string) {
		h := by[ip]
		if h == nil {
			t.Errorf("%s missing", ip)
			return
		}
		if h["name"] != name || (typ != "" && h["type"] != typ) {
			t.Errorf("%s: name %v type %v, want %q %q", ip, h["name"], h["type"], name, typ)
		}
		found := false
		for _, n := range h["names"].([]any) {
			if n.(map[string]any)["source"] == source {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no name from %s: %v", ip, source, h["names"])
		}
	}
	check("192.168.2.250", "AP-Living", typeAP, "ubiquiti")
	check("192.168.2.31", "OFFICE-PC", "", "llmnr")
	check("192.168.2.103", "Sample-iPhone", typePhone, "mdns")
	check("192.168.2.60", "raspberrypi", "", "dns-router")
	if !strings.Contains(by["192.168.2.250"]["model"].(string), "UAP-AC-Pro-Gen2 (firmware 6.5.62)") {
		t.Errorf("model %v", by["192.168.2.250"]["model"])
	}
	if by["192.168.2.1"]["type"] != typeRouter {
		t.Error("gateway type")
	}
	mu.Lock()
	defer mu.Unlock()
	if asked["192.168.2.31:10001"] {
		t.Error("Ubiquiti discovery sent to a non-Ubiquiti device")
	}
	if !asked["192.168.2.1:53"] {
		t.Error("router DNS not asked")
	}
}
