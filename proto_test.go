package main

import (
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestVendor(t *testing.T) {
	cases := map[string]string{
		"00:11:32:7A:44:C2": "Synology",
		"00-11-32-7a-44-c2": "Synology",
		"A4:2B:B0:1C:9E:10": "TP-Link",
		"3C:2A:F4:90:B8:15": "Brother",
		"BC:AD:28:6E:03:D9": "Hikvision",
		"B8:27:EB:00:00:01": "Raspberry Pi",
		"F2:5D:8A:11:C4:3E": "Private address", // locally administered bit set
		"01:00:5E:00:00:FB": "",                // multicast
		"nonsense":          "",
	}
	for mac, want := range cases {
		if got := vendorFor(mac); got != want {
			t.Errorf("%s: got %q want %q", mac, got, want)
		}
	}
	if !isPrivateMAC("da:a1:19:00:00:01") || isPrivateMAC("00:11:32:00:00:01") {
		t.Error("isPrivateMAC wrong")
	}
	if normalizeMAC("aa-bb-cc-dd-ee-ff") != "AA:BB:CC:DD:EE:FF" || normalizeMAC("x") != "" {
		t.Error("normalizeMAC")
	}
	ouiOnce.Do(loadOUI)
	if len(ouiTab.prefixes) < 30000 {
		t.Errorf("OUI table has only %d entries", len(ouiTab.prefixes))
	}
}

// nbReply builds a NetBIOS node status answer like Windows sends.
func nbReply(id uint16, names []nbName, mac []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
	req := buildNBStatRequest(id)
	b = append(b, req[12:12+34]...) // same encoded name
	b = append(b, 0, 0x21, 0, 1, 0, 0, 0, 0)
	rd := []byte{byte(len(names))}
	for _, n := range names {
		raw := []byte(n.Name + strings.Repeat(" ", 15-len(n.Name)))
		rd = append(rd, raw...)
		rd = append(rd, n.Suffix)
		fl := uint16(0x0400)
		if n.Group {
			fl |= 0x8000
		}
		rd = binary.BigEndian.AppendUint16(rd, fl)
	}
	rd = append(rd, mac...)
	rd = append(rd, make([]byte, 40)...) // statistics
	b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
	return append(b, rd...)
}

func TestNetBIOS(t *testing.T) {
	req := buildNBStatRequest(0x1234)
	if len(req) != 50 || req[12] != 0x20 || string(req[13:15]) != "CK" || req[13+32] != 0 {
		t.Fatalf("request layout wrong: % x", req)
	}
	if binary.BigEndian.Uint16(req[46:]) != 0x21 {
		t.Error("type must be NBSTAT")
	}
	names := []nbName{{"WORKGROUP", 0x00, true}, {"OFFICE-PC", 0x00, false}, {"OFFICE-PC", 0x20, false}}
	st, err := parseNBStatResponse(nbReply(0x1234, names, []byte{0xD8, 0xBB, 0xC1, 0x52, 0x0F, 0x6A}), 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	host, group := st.Host()
	if host != "OFFICE-PC" || group != "WORKGROUP" || st.MAC != "D8:BB:C1:52:0F:6A" {
		t.Errorf("got %q %q %q", host, group, st.MAC)
	}
	// Samba sends a zero MAC; it must be ignored.
	st, _ = parseNBStatResponse(nbReply(7, []nbName{{"NAS", 0x20, false}}, make([]byte, 6)), 7)
	if h, _ := st.Host(); h != "NAS" || st.MAC != "" {
		t.Errorf("samba: %q %q", h, st.MAC)
	}
	if _, err := parseNBStatResponse(nbReply(1, names, nil), 2); err == nil {
		t.Error("id mismatch accepted")
	}
	if _, err := parseNBStatResponse([]byte{1, 2, 3}, 1); err == nil {
		t.Error("short accepted")
	}
}

func FuzzNetBIOS(f *testing.F) {
	f.Add(nbReply(1, []nbName{{"PC", 0, false}}, []byte{1, 2, 3, 4, 5, 6}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 2 {
			_, _ = parseNBStatResponse(b, binary.BigEndian.Uint16(b))
		}
	})
}

// dnsAnswer builds an mDNS response with the given records.
type testRR struct {
	name string
	typ  uint16
	data []byte
}

func dnsResponse(rrs []testRR) []byte {
	b := make([]byte, 12)
	b[2] = 0x84
	binary.BigEndian.PutUint16(b[6:], uint16(len(rrs)))
	for _, r := range rrs {
		b = appendDNSName(b, r.name)
		b = binary.BigEndian.AppendUint16(b, r.typ)
		b = binary.BigEndian.AppendUint16(b, 0x8001)
		b = binary.BigEndian.AppendUint32(b, 120)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)))
		b = append(b, r.data...)
	}
	return b
}

func txt(kv ...string) []byte {
	var b []byte
	for _, s := range kv {
		b = append(b, byte(len(s)))
		b = append(b, s...)
	}
	return b
}

func TestDNSAndMDNS(t *testing.T) {
	q := buildDNSQuery(0, []dnsQuestion{{"_googlecast._tcp.local", dnsTypePTR}}, true)
	if binary.BigEndian.Uint16(q[4:]) != 1 || q[len(q)-2]&0x80 == 0 {
		t.Fatal("query should have one question with the QU bit")
	}
	name, n, err := readDNSName(q, 12)
	if err != nil || name != "_googlecast._tcp.local" || n != len(q)-4 {
		t.Fatalf("name %q %d %v", name, n, err)
	}
	srv := append([]byte{0, 0, 0, 0, 0x1F, 0x49}, appendDNSName(nil, "Chromecast-abc.local")...)
	msg := dnsResponse([]testRR{
		{"_googlecast._tcp.local", dnsTypePTR, appendDNSName(nil, "Chromecast-abc._googlecast._tcp.local")},
		{"Chromecast-abc._googlecast._tcp.local", dnsTypeTXT, txt("id=abc", "md=Chromecast Ultra", "fn=Living Room TV")},
		{"Chromecast-abc._googlecast._tcp.local", dnsTypeSRV, srv},
		{"Chromecast-abc.local", dnsTypeA, []byte{192, 168, 1, 80}},
		{"_services._dns-sd._udp.local", dnsTypePTR, appendDNSName(nil, "_spotify-connect._tcp.local")},
	})
	rrs, err := parseDNSResponse(msg)
	if err != nil || len(rrs) != 5 {
		t.Fatalf("%d records, %v", len(rrs), err)
	}
	if rrs[2].Port != 8009 || rrs[2].Target != "Chromecast-abc.local" || rrs[3].A != netip.MustParseAddr("192.168.1.80") {
		t.Errorf("records: %+v", rrs)
	}
	ps := newPassiveSet()
	learned := ps.applyMDNS("192.168.1.80", rrs)
	if len(learned) != 1 || learned[0] != "_spotify-connect._tcp" {
		t.Errorf("learned %v", learned)
	}
	pi := ps.snapshot("192.168.1.80")
	if pi == nil || pi.Model != "Chromecast Ultra" || len(pi.Names) == 0 || pi.Names[0].Name != "Living Room TV" {
		t.Fatalf("passive info %+v", pi)
	}
	if !strings.Contains(strings.Join(pi.Services, ","), "Google Cast") {
		t.Errorf("services %v", pi.Services)
	}
	h := &Host{IP: "192.168.1.80", Model: pi.Model, Services: pi.Services, Names: pi.Names}
	if classify(h) != typeTV {
		t.Errorf("chromecast classified as %s", classify(h))
	}

	// Compression pointer loop must not hang.
	bad := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12}
	if _, err := parseDNSResponse(bad); err == nil {
		t.Error("pointer loop accepted")
	}
	if inst, typ := serviceTypeOf("Ilker's MacBook._companion-link._tcp.local."); inst != "Ilker's MacBook" || typ != "_companion-link._tcp" {
		t.Errorf("serviceTypeOf: %q %q", inst, typ)
	}
	if reverseName(netip.MustParseAddr("192.168.1.103")) != "103.1.168.192.in-addr.arpa" {
		t.Error("reverseName")
	}
	if cleanInstance("A1B2C3D4E5F6@Kitchen") != "Kitchen" {
		t.Error("cleanInstance")
	}
}

func FuzzDNS(f *testing.F) {
	f.Add(dnsResponse([]testRR{{"a.local", dnsTypeA, []byte{1, 2, 3, 4}}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		rrs, _ := parseDNSResponse(b)
		newPassiveSet().applyMDNS("10.0.0.1", rrs)
	})
}

const deviceXML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>Archer AX55</friendlyName>
  <manufacturer>TP-Link</manufacturer>
  <modelName>Archer AX55</modelName>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList><service>
     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <controlURL>/ipc</controlURL>
    </service></serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>`

func TestSSDPAndDescription(t *testing.T) {
	m := string(buildMSearch("ssdp:all", 2))
	if !strings.HasPrefix(m, "M-SEARCH * HTTP/1.1\r\n") || !strings.Contains(m, "MAN: \"ssdp:discover\"") || !strings.HasSuffix(m, "\r\n\r\n") {
		t.Errorf("M-SEARCH: %q", m)
	}
	r, err := parseSSDPReply([]byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\nSERVER: Linux UPnP/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n"))
	if err != nil || r.Location != "http://192.168.1.1:1900/igd.xml" || r.ST != "upnp:rootdevice" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := parseSSDPReply([]byte("M-SEARCH * HTTP/1.1\r\n\r\n")); err == nil {
		t.Error("a search request is not a reply")
	}
	scope := func(ip string) bool { return ip == "192.168.1.1" }
	if _, ok := locationAllowed("http://192.168.1.1:1900/igd.xml", "192.168.1.1", scope); !ok {
		t.Error("own location refused")
	}
	for _, bad := range []string{"http://8.8.8.8/x.xml", "https://192.168.1.1/x", "http://192.168.1.1:99999/", "http://router.local/x", "file:///c:/x"} {
		if _, ok := locationAllowed(bad, "192.168.1.1", scope); ok {
			t.Errorf("%s allowed", bad)
		}
	}
	if _, ok := locationAllowed("http://192.168.1.2/x.xml", "192.168.1.1", nil); ok {
		t.Error("a location on another host must be refused")
	}
	root, err := parseDeviceXML([]byte(deviceXML))
	if err != nil || root.Device.FriendlyName != "Archer AX55" {
		t.Fatalf("%+v %v", root, err)
	}
	ctl, ok := findWANService(root, "http://192.168.1.1:1900/igd.xml")
	if !ok || ctl.URL != "http://192.168.1.1:1900/ipc" || !strings.Contains(ctl.ServiceType, "WANIPConnection:1") {
		t.Errorf("control %+v", ctl)
	}
	// A control URL on another host is ignored.
	evil := strings.Replace(deviceXML, "/ipc", "http://203.0.113.9/ipc", 1)
	root2, _ := parseDeviceXML([]byte(evil))
	if _, ok := findWANService(root2, "http://192.168.1.1:1900/igd.xml"); ok {
		t.Error("foreign control URL accepted")
	}
	if upnpLabel("urn:schemas-upnp-org:device:MediaRenderer:1") != "Media renderer (UPnP)" {
		t.Error("upnpLabel")
	}
}

func TestIGDSOAP(t *testing.T) {
	body := soapBody("urn:schemas-upnp-org:service:WANIPConnection:1", "GetGenericPortMappingEntry", "<NewPortMappingIndex>0</NewPortMappingIndex>")
	if !strings.Contains(body, `<u:GetGenericPortMappingEntry xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">`) {
		t.Error(body)
	}
	resp := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>32400</NewExternalPort><NewProtocol>TCP</NewProtocol>
<NewInternalPort>32400</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled>
<NewPortMappingDescription>Plex Media Server</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`
	v, code, err := parseSOAP([]byte(resp))
	if err != nil || code != "" {
		t.Fatal(err)
	}
	m := mappingFromSOAP(v)
	if m.External != 32400 || m.Protocol != "TCP" || m.Client != "192.168.1.20" || !m.Enabled || m.Description != "Plex Media Server" {
		t.Errorf("%+v", m)
	}
	fault := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>
<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
	_, code, err = parseSOAP([]byte(fault))
	if err == nil || code != "713" {
		t.Errorf("fault: %q %v", code, err)
	}
}

func FuzzSOAP(f *testing.F) {
	f.Add([]byte("<a><b>1</b></a>"))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, _, err := parseSOAP(b)
		if err == nil {
			_ = mappingFromSOAP(v)
		}
		_, _ = parseSSDPReply(b)
		_, _ = parseDeviceXML(b)
	})
}

func TestBanners(t *testing.T) {
	if s := prettySSH("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"); s != "OpenSSH 8.2p1" {
		t.Error(s)
	}
	if prettySSH("HTTP/1.1 400") != "" {
		t.Error("not ssh")
	}
	if s := extractTitle([]byte("<html><head><TITLE>\n Synology &amp; DiskStation </TITLE>")); s != "Synology & DiskStation" {
		t.Error(s)
	}
	if usefulTitle("Login") || usefulTitle("Index of /") || !usefulTitle("DiskStation") {
		t.Error("usefulTitle")
	}
}

func TestReadIGDFromFakeRouter(t *testing.T) {
	var actions []string
	mux := http.NewServeMux()
	mux.HandleFunc("/igd.xml", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(deviceXML)) })
	mux.HandleFunc("/ipc", func(w http.ResponseWriter, r *http.Request) {
		sa := r.Header.Get("SOAPAction")
		actions = append(actions, sa)
		b, _ := io.ReadAll(r.Body)
		env := func(inner string) string {
			return `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` + inner + `</s:Body></s:Envelope>`
		}
		switch {
		case strings.HasSuffix(sa, `#GetExternalIPAddress"`):
			w.Write([]byte(env(`<u:GetExternalIPAddressResponse><NewExternalIPAddress>198.51.100.4</NewExternalIPAddress></u:GetExternalIPAddressResponse>`)))
		case strings.Contains(string(b), "<NewPortMappingIndex>0<"):
			w.Write([]byte(env(`<u:R><NewExternalPort>32400</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>32400</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Plex</NewPortMappingDescription></u:R>`)))
		case strings.Contains(string(b), "<NewPortMappingIndex>1<"):
			w.Write([]byte(env(`<u:R><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.1.66</NewInternalClient><NewEnabled>0</NewEnabled><NewPortMappingDescription>Xbox</NewPortMappingDescription></u:R>`)))
		default:
			w.WriteHeader(500)
			w.Write([]byte(env(`<s:Fault><detail><UPnPError><errorCode>713</errorCode></UPnPError></detail></s:Fault>`)))
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, ok := readIGD(context.Background(), srv.URL+"/igd.xml", "127.0.0.1")
	if !ok || !res.Found || res.ExternalIP != "198.51.100.4" || res.RouterName != "Archer AX55" || res.Error != "" {
		t.Fatalf("%+v", res)
	}
	if len(res.Mappings) != 2 || res.Mappings[0].External != 32400 || res.Mappings[1].Protocol != "UDP" || res.Mappings[1].Enabled {
		t.Errorf("%+v", res.Mappings)
	}
	for _, a := range actions {
		if !strings.Contains(a, "#GetGenericPortMappingEntry") && !strings.Contains(a, "#GetExternalIPAddress") {
			t.Errorf("unexpected (non read-only) action %s", a)
		}
	}
}

func TestCleanUPnPName(t *testing.T) {
	cases := map[[2]string]string{
		{"192.168.2.247 - Sonos Play:5 - RINCON_5CAAFD00024701400", "192.168.2.247"}: "Sonos Play:5",
		{"192.168.2.248 - Sonos Play:1 - RINCON_5CAAFD00024801400", "192.168.2.248"}: "Sonos Play:1",
		{"Archer AX55", "192.168.0.1"}:          "Archer AX55",
		{"Living Room - Sonos One", "10.0.0.5"}: "Living Room - Sonos One",
		{"10.0.0.5", "10.0.0.5"}:                "10.0.0.5",
		{"  [TV] Samsung Q80 ", "10.0.0.9"}:     "[TV] Samsung Q80",
	}
	for in, want := range cases {
		if got := cleanUPnPName(in[0], in[1]); got != want {
			t.Errorf("cleanUPnPName(%q,%q)=%q want %q", in[0], in[1], got, want)
		}
	}
}
