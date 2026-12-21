package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// ---- SNMP ----

// snmpReply builds a GetResponse like an agent sends.
func snmpReply(reqID int32, vals map[string][]byte) []byte {
	var vbs []byte
	for _, oid := range snmpSystemOIDs {
		v, ok := vals[oid]
		if !ok {
			continue
		}
		enc, _ := encodeOID(oid)
		vbs = append(vbs, berTLV(0x30, append(enc, v...))...)
	}
	pdu := append(berInt(int64(reqID)), berInt(0)...)
	pdu = append(pdu, berInt(0)...)
	pdu = append(pdu, berTLV(0x30, vbs)...)
	msg := append(berInt(1), berTLV(0x04, []byte("public"))...)
	msg = append(msg, berTLV(0xA2, pdu)...)
	return berTLV(0x30, msg)
}

func TestSNMP(t *testing.T) {
	for _, oid := range []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.6574.1", "1.3.6.1.4.1.311.1.1.3.1.2", "1.3.6.1.4.1.4294967295"} {
		enc, err := encodeOID(oid)
		if err != nil || decodeOID(enc[2:]) != oid {
			t.Errorf("OID %s round trip: %v %q", oid, err, decodeOID(enc[2:]))
		}
	}
	req, err := buildSNMPGet(77, "public", snmpSystemOIDs)
	if err != nil || req[0] != 0x30 || !strings.Contains(string(req), "public") {
		t.Fatalf("request: %v % x", err, req)
	}
	// The request must be a GetRequest (0xA0), never a SetRequest (0xA3).
	_, msg, _, _ := readTLV(req, 0)
	_, _, off, _ := readTLV(msg, 0)
	_, _, off, _ = readTLV(msg, off)
	if msg[off] != 0xA0 {
		t.Fatalf("PDU type %x", msg[off])
	}
	oidV, _ := encodeOID("1.3.6.1.4.1.6574.1")
	reply := snmpReply(77, map[string][]byte{
		oidSysDescr:    berTLV(0x04, []byte("Linux DiskStation 4.4.302+ #69057 SMP x86_64")),
		oidSysObjectID: oidV,
		oidSysUpTime:   berTLV(0x43, []byte{0x01, 0x00, 0x00, 0x00}), // 16777216 ticks
		oidSysName:     berTLV(0x04, []byte("DiskStation")),
		oidSysLocation: berTLV(0x04, []byte("Office")),
	})
	v, err := parseSNMPResponse(reply, 77)
	if err != nil {
		t.Fatal(err)
	}
	info := snmpInfoFrom(v)
	if info.Name != "DiskStation" || info.Enterprise != "Synology" || info.UpTime != 167772 || !info.Public || info.Location != "Office" {
		t.Errorf("%+v", info)
	}
	if _, err := parseSNMPResponse(reply, 78); err == nil {
		t.Error("wrong request id accepted")
	}
	h := &Host{IP: "192.168.1.20", SNMP: info}
	if classify(h) != typeNAS {
		t.Errorf("sysDescr DiskStation classified as %s", classify(h))
	}
	w := computeWeak(h)
	if len(w) != 1 || w[0].Kind != "snmp-public" || w[0].Port != 161 || w[0].Proto != "udp" {
		t.Errorf("weak %+v", w)
	}
}

func FuzzSNMP(f *testing.F) {
	f.Add(snmpReply(1, map[string][]byte{oidSysName: berTLV(0x04, []byte("x"))}))
	f.Add([]byte{0x30, 0x82, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, err := parseSNMPAny(b); err == nil {
			_ = snmpInfoFrom(v)
		}
	})
}

// ---- UDP probes ----

func TestUDPProbeValidators(t *testing.T) {
	// DNS
	req, check := probeDNS()
	if req[2]&0x01 != 0 {
		t.Error("DNS probe must not ask for recursion")
	}
	resp := append([]byte{}, req...)
	resp[2] |= 0x80
	if !check(resp) || check(req) {
		t.Error("DNS check")
	}
	// NTP
	req, check = probeNTP()
	r := make([]byte, 48)
	r[0] = 0x24
	copy(r[24:32], req[40:48])
	if !check(r) {
		t.Error("NTP reply refused")
	}
	r[25] ^= 1
	if check(r) {
		t.Error("NTP reply with wrong originate accepted")
	}
	// STUN
	req, check = probeSTUN()
	r = append([]byte{0x01, 0x01, 0, 0}, req[4:20]...)
	if !check(r) || check(req) {
		t.Error("STUN check")
	}
	// CoAP: ACK with same message id
	req, check = probeCoAP()
	if !check([]byte{0x60, 0x45, req[2], req[3]}) || check([]byte{0x60, 0x45, req[2] ^ 1, req[3]}) || check(req) {
		t.Error("CoAP check")
	}
	// BACnet I-Am
	_, check = probeBACnet()
	if !check([]byte{0x81, 0x0B, 0x00, 0x06, 0x01, 0x00}) || check([]byte{0x82, 0, 0, 4}) {
		t.Error("BACnet check")
	}
	// IKE: header with our SPI, response flag
	req, check = probeIKE()
	if binary.BigEndian.Uint32(req[24:]) != uint32(len(req)) || req[18] != 34 {
		t.Fatal("IKE request header")
	}
	r = append([]byte{}, req[:28]...)
	r[19] = 0x20
	if !check(r) || check(req) {
		t.Error("IKE check")
	}
	// SNMP
	req, check = probeSNMP()
	_, msg, _, _ := readTLV(req, 0)
	_, _, off, _ := readTLV(msg, 0)
	_, _, off, _ = readTLV(msg, off)
	_, pdu, _, _ := readTLV(msg, off)
	_, idb, _, _ := readTLV(pdu, 0)
	if !check(snmpReply(int32(berToInt(idb)), map[string][]byte{oidSysName: berTLV(0x04, []byte("sw1"))})) {
		t.Error("SNMP reply refused")
	}
	// NetBIOS, SSDP, mDNS
	req, check = probeNetBIOS()
	if !check(nbReply(binary.BigEndian.Uint16(req), []nbName{{"PC", 0, false}}, make([]byte, 6))) {
		t.Error("NetBIOS reply refused")
	}
	_, check = probeSSDP()
	if !check([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")) || check([]byte("garbage")) {
		t.Error("SSDP check")
	}
	req, check = probeMDNS()
	resp = append([]byte{}, req...)
	resp[2] |= 0x84
	if !check(resp) {
		t.Error("mDNS check")
	}
	if len(udpProbes) != 10 {
		t.Errorf("%d UDP probes", len(udpProbes))
	}
	for _, p := range udpProbes {
		if p.Port == 67 || p.Port == 68 {
			t.Error("DHCP must not be probed")
		}
		if udpServices[p.Port].Label == "" {
			t.Errorf("no label for UDP %d", p.Port)
		}
	}
}

func FuzzUDPChecks(f *testing.F) {
	f.Add([]byte{0x81, 0x0B, 0x00, 0x04})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range udpProbes {
			_, check := p.Build()
			_ = check(b)
		}
	})
}

// A real UDP round trip on loopback: an NTP-like server and a silent port.
func TestUDPAskLoopback(t *testing.T) {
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
			if n >= 48 {
				r := make([]byte, 48)
				r[0] = 0x24
				copy(r[24:32], buf[40:48])
				pc.WriteTo([]byte("junk"), from) // ignored: fails the check
				pc.WriteTo(r, from)
			}
		}
	}()
	req, check := probeNTP()
	if _, ok := udpAsk(context.Background(), pc.LocalAddr().String(), req, check, time.Second); !ok {
		t.Error("NTP answer not seen")
	}
	silent, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer silent.Close()
	t0 := time.Now()
	if _, ok := udpAsk(context.Background(), silent.LocalAddr().String(), req, check, 600*time.Millisecond); ok {
		t.Error("silent port counted as open")
	}
	if time.Since(t0) > 2*time.Second {
		t.Error("udpAsk too slow")
	}
}

// ---- SMBv1, VNC, TLS ----

func TestSMB1(t *testing.T) {
	req := buildSMB1Negotiate()
	if int(binary.BigEndian.Uint32(req)) != len(req)-4 || string(req[5:8]) != "SMB" || req[8] != 0x72 || !strings.Contains(string(req), "NT LM 0.12") {
		t.Fatalf("% x", req)
	}
	mk := func(status uint32, wc byte, idx uint16) []byte {
		p := make([]byte, 32)
		copy(p, []byte{0xFF, 'S', 'M', 'B', 0x72})
		binary.LittleEndian.PutUint32(p[5:], status)
		p = append(p, wc)
		p = binary.LittleEndian.AppendUint16(p, idx)
		p = append(p, make([]byte, 40)...)
		h := []byte{0, 0, 0, 0}
		binary.BigEndian.PutUint32(h, uint32(len(p)))
		return append(h, p...)
	}
	if v1, err := parseSMBNegotiateReply(mk(0, 17, 0)); !v1 || err != nil {
		t.Error("accepted dialect not detected")
	}
	if v1, _ := parseSMBNegotiateReply(mk(0, 1, 0xFFFF)); v1 {
		t.Error("no dialect counted as SMB1")
	}
	if v1, _ := parseSMBNegotiateReply(mk(0xC0000022, 0, 0)); v1 {
		t.Error("error status counted as SMB1")
	}
	smb2 := append([]byte{0, 0, 0, 64, 0xFE, 'S', 'M', 'B'}, make([]byte, 60)...)
	if v1, err := parseSMBNegotiateReply(smb2); v1 || err != nil {
		t.Error("SMB2 reply")
	}
	// Fake server on loopback answering in SMB1.
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		c.Read(buf)
		c.Write(mk(0, 17, 0))
	}()
	v1, err := checkSMB1(context.Background(), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	if err != nil || !v1 {
		t.Errorf("fake SMB1 server: %v %v", v1, err)
	}
}

func FuzzSMBReply(f *testing.F) {
	f.Add([]byte{0, 0, 0, 40, 0xFF, 'S', 'M', 'B', 0x72})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseSMBNegotiateReply(b)
		_, _ = parseRFBSecurity(3, b)
		_, _ = parseRFBSecurity(8, b)
	})
}

func FuzzIPNetTable2(f *testing.F) {
	f.Add(append([]byte{1, 0, 0, 0, 0, 0, 0, 0}, ipnetRow(netip.MustParseAddr("fe80::1"), 3, []byte{0, 1, 2, 3, 4, 5}, nlnsReachable)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, n := range parseIPNetTable2(b) {
			if n.MAC == "" || !n.IP.Is6() {
				t.Fatal("bad neighbour")
			}
		}
	})
}

func fakeVNC(t *testing.T, types []byte) int {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("RFB 003.008\n"))
		buf := make([]byte, 12)
		c.Read(buf)
		c.Write(append([]byte{byte(len(types))}, types...))
		c.Read(buf) // wait for the client to hang up
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestVNC(t *testing.T) {
	if none, _ := checkVNCNoAuth(context.Background(), "127.0.0.1", fakeVNC(t, []byte{2, 1})); !none {
		t.Error("None not detected")
	}
	if none, _ := checkVNCNoAuth(context.Background(), "127.0.0.1", fakeVNC(t, []byte{2})); none {
		t.Error("password-only server flagged")
	}
	if n, _ := parseRFBSecurity(3, []byte{0, 0, 0, 1}); !n {
		t.Error("RFB 3.3 None")
	}
	h := &Host{Ports: []Port{{Port: 5900, Label: "Screen sharing (VNC)", Risk: "x", NoAuth: true}}}
	if w := computeWeak(h); len(w) != 1 || w[0].Kind != "vnc-noauth" {
		t.Errorf("%+v", w)
	}
}

func TestTLSCheck(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	info := checkTLS(context.Background(), "127.0.0.1", port)
	if info == nil || info.Newest != "TLS 1.3" || info.Oldest != "TLS 1.0" || !info.SelfSigned {
		t.Fatalf("%+v", info)
	}
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv2.Close()
	info2 := checkTLS(context.Background(), "127.0.0.1", srv2.Listener.Addr().(*net.TCPAddr).Port)
	if info2 == nil || info2.Oldest != "TLS 1.2" {
		t.Errorf("modern server: %+v", info2)
	}
	// Expired, self-signed certificate.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "camera.local"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	var ti TLSInfo
	fillCertInfo(&ti, cert, time.Now())
	if !ti.Expired || !ti.SelfSigned || ti.Issuer != "camera.local" {
		t.Errorf("%+v", ti)
	}
	ti.Oldest = "TLS 1.1"
	w := computeWeak(&Host{Ports: []Port{{Port: 443, TLS: &ti}}})
	kinds := []string{}
	for _, x := range w {
		kinds = append(kinds, x.Kind)
	}
	if strings.Join(kinds, ",") != "tls-old,cert-expired,cert-self" {
		t.Errorf("weak kinds %v", kinds)
	}
	for _, x := range w {
		if !strings.HasSuffix(x.Text, ".") || !strings.Contains(x.Text, "443") {
			t.Errorf("weak text should be a sentence naming the port: %q", x.Text)
		}
	}
}

// ---- IPv6, WoL, shares, names ----

func ipnetRow(addr netip.Addr, idx int, mac []byte, state uint32) []byte {
	r := make([]byte, ipnetRowSize)
	binary.LittleEndian.PutUint16(r, afInet6Windows)
	a := addr.As16()
	copy(r[8:24], a[:])
	binary.LittleEndian.PutUint32(r[28:], uint32(idx))
	copy(r[40:], mac)
	binary.LittleEndian.PutUint32(r[72:], uint32(len(mac)))
	binary.LittleEndian.PutUint32(r[76:], state)
	return r
}

func TestIPNetTable2(t *testing.T) {
	mac := []byte{0x00, 0x11, 0x32, 0x7A, 0x44, 0xC2}
	rows := [][]byte{
		ipnetRow(netip.MustParseAddr("fe80::211:32ff:fe7a:44c2"), 12, mac, nlnsReachable),
		ipnetRow(netip.MustParseAddr("2a02:1:2::20"), 12, mac, nlnsStale),
		ipnetRow(netip.MustParseAddr("ff02::1"), 12, []byte{0x33, 0x33, 0, 0, 0, 1}, nlnsPermanent), // multicast
		ipnetRow(netip.MustParseAddr("fe80::9"), 12, mac, 1),                                        // incomplete
		ipnetRow(netip.MustParseAddr("fe80::a"), 12, make([]byte, 6), nlnsReachable),                // zero MAC
	}
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b, uint32(len(rows)))
	for _, r := range rows {
		b = append(b, r...)
	}
	ns := parseIPNetTable2(b)
	if len(ns) != 2 || ns[0].MAC != "00:11:32:7A:44:C2" || ns[0].IP.Zone() != "12" || ns[1].IP.String() != "2a02:1:2::20" {
		t.Fatalf("%+v", ns)
	}
	if bestIPv6([]netip.Addr{ns[0].IP, ns[1].IP}).String() != "2a02:1:2::20" {
		t.Error("bestIPv6 should prefer global")
	}
	// truncated table must not panic
	_ = parseIPNetTable2(b[:100])
}

func TestWakeAndShares(t *testing.T) {
	p, err := buildMagicPacket("00:11:32:7a:44:c2")
	if err != nil || len(p) != 102 || p[0] != 0xFF || p[6] != 0x00 || p[11] != 0xC2 || p[101] != 0xC2 {
		t.Fatalf("% x %v", p, err)
	}
	if _, err := buildMagicPacket("nope"); err == nil {
		t.Error("bad MAC accepted")
	}
	if b := subnetBroadcast(netip.MustParsePrefix("192.168.1.0/24")); b.String() != "192.168.1.255" {
		t.Error(b)
	}
	if b := subnetBroadcast(netip.MustParsePrefix("10.0.0.0/20")); b.String() != "10.0.15.255" {
		t.Error(b)
	}
	for _, ok := range []string{"Media", "home video", "ADMIN$", "Multimedia (Plex)"} {
		if !validShareName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "..", `a\b`, "a/b", "x:y", "a\x00b", strings.Repeat("x", 81)} {
		if validShareName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if uncHost("192.168.1.20") != "192.168.1.20" || uncHost("fe80::1%12") != "fe80-0000-0000-0000-0000-0000-0000-0001s12.ipv6-literal.net" {
		t.Error(uncHost("fe80::1%12"))
	}
}

func TestPlanActionV11(t *testing.T) {
	h := &Host{IP: "192.168.1.20", Up: true}
	h.setPort(Port{Port: 80, Action: actOpenHTTP})
	h.setPort(Port{Port: 161, Proto: "udp", Action: actCopy})
	if r, err := planAction(h, "192.168.1.20", 161, "udp"); err != nil || r.Copy != "192.168.1.20:161/udp" {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := planAction(h, "192.168.1.20", 80, "udp"); err == nil {
		t.Error("UDP 80 is not open")
	}
	if _, err := planAction(h, "192.168.1.20", 80, "sctp"); err == nil {
		t.Error("bad proto accepted")
	}
	v6 := &Host{IP: "2a02:1:2::20", Up: true}
	v6.setPort(Port{Port: 8080, Action: actOpenHTTP})
	v6.setPort(Port{Port: 445, Action: actBrowseSMB})
	if r, _ := planAction(v6, "2a02:1:2::20", 8080, ""); r.Opened != "http://[2a02:1:2::20]:8080" {
		t.Error(r.Opened)
	}
	if r, _ := planAction(v6, "2a02:1:2::20", 445, ""); !strings.HasSuffix(r.Opened, ".ipv6-literal.net") {
		t.Error(r.Opened)
	}
	ll := &Host{IP: "fe80::1%12", Up: true}
	ll.setPort(Port{Port: 80, Action: actOpenHTTP})
	if r, _ := planAction(ll, "fe80::1%12", 80, ""); r.Kind != actCopy || r.Opened != "" {
		t.Errorf("link-local web: %+v", r)
	}
}

// ---- known devices: custom names, migration ----

func TestKnownMetaAndMigration(t *testing.T) {
	dir := t.TempDir()
	v10 := `{"app":"IP Scanner 1.0.0","devices":{"mac:00:11:32:7A:44:C2":{"name":"NAS","ip":"192.168.1.20","mac":"00:11:32:7A:44:C2","firstSeen":"2026-12-12T10:00:00Z","lastSeen":"2026-12-12T10:00:00Z"},"ip:192.168.1.50":{"ip":"192.168.1.50","firstSeen":"2026-12-12T10:00:00Z","lastSeen":"2026-12-12T10:00:00Z"}}}`
	os.WriteFile(filepath.Join(dir, knownFile), []byte(v10), 0o644)
	k := loadKnown(dir)
	nas := &Host{IP: "192.168.1.20", MAC: "00:11:32:7A:44:C2", Up: true}
	if k.isNew(nas) || len(k.Devices) != 2 {
		t.Fatal("1.0 file not read")
	}
	k.setMeta(nas, "  Office NAS ", "Rack, shelf 2")
	// Device known by IP only, MAC learned later: meta still found.
	k.setMeta(&Host{IP: "192.168.1.50"}, "Printer", "")
	if err := k.save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, knownFile))
	var f struct {
		Version int `json:"version"`
	}
	json.Unmarshal(b, &f)
	if f.Version != knownFileVersion || !strings.Contains(string(b), `"customName": "Office NAS"`) {
		t.Errorf("saved: %s", b)
	}
	k2 := loadKnown(dir)
	if c, n := k2.meta(nas); c != "Office NAS" || n != "Rack, shelf 2" {
		t.Errorf("meta %q %q", c, n)
	}
	if c, _ := k2.meta(&Host{IP: "192.168.1.50", MAC: "AA:BB:CC:00:00:50"}); c != "Printer" {
		t.Error("meta by IP fallback")
	}
	// Naming a new device makes it known.
	stranger := &Host{IP: "192.168.1.77", MAC: "AA:BB:CC:00:00:77", Up: true}
	if !k2.isNew(stranger) {
		t.Fatal("stranger should be new")
	}
	k2.setMeta(stranger, "Guest laptop", "")
	if k2.isNew(stranger) {
		t.Error("named device still new")
	}
}

// ---- history ----

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	prev := &HistEntry{Time: time.Now().Add(-time.Hour), Range: "192.168.1.1-254", ScanPorts: true, Hosts: []HistHost{
		{Key: "mac:A", IP: "192.168.1.1", Ports: []string{"53", "80"}},
		{Key: "mac:B", IP: "192.168.1.20", Name: "NAS", Ports: []string{"445"}},
	}}
	cur := &HistEntry{Time: time.Now(), Range: "192.168.1.1-254", ScanPorts: true, Hosts: []HistHost{
		{Key: "mac:A", IP: "192.168.1.1", Ports: []string{"53", "443", "161/udp"}},
		{Key: "mac:C", IP: "192.168.1.77", Name: "New phone"},
	}}
	c := diffScans(prev, cur)
	if strings.Join(c.Appeared, ",") != "192.168.1.77" || strings.Join(c.Disappeared, ",") != "192.168.1.20" ||
		len(c.NewPorts) != 2 || len(c.ClosedPorts) != 1 || c.ClosedPorts[0].Port != "80" || c.Details.Disappeared[0].Name != "NAS" {
		t.Errorf("%+v", c)
	}
	// No port comparison when one scan did not check ports.
	cur.ScanPorts = false
	if c := diffScans(prev, cur); len(c.NewPorts)+len(c.ClosedPorts) != 0 {
		t.Error("ports compared without a port scan")
	}
	// Keep the newest 30.
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	for i := 0; i < 33; i++ {
		e := &HistEntry{Time: base.Add(time.Duration(i) * time.Minute), Range: "r" + strconv.Itoa(i%2), Hosts: []HistHost{}}
		if _, err := saveHistory(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	// Two in the same second get distinct ids.
	id1, _ := saveHistory(dir, &HistEntry{Time: base.Add(time.Hour), Range: "r0"})
	id2, _ := saveHistory(dir, &HistEntry{Time: base.Add(time.Hour), Range: "r1"})
	if id1 == id2 || !historyIDRe.MatchString(id2) {
		t.Errorf("ids %s %s", id1, id2)
	}
	list := listHistory(dir)
	if len(list) != 30 || list[0].ID != id2 || list[1].ID != id1 {
		t.Fatalf("%d entries, first %s", len(list), list[0].ID)
	}
	if e := lastHistoryFor(dir, "r0", ""); e == nil || e.ID != id1 {
		t.Error("lastHistoryFor")
	}
	for _, bad := range []string{"../settings.json", "scan-1.json", "scan-20261201-100000.json/../x", "IPScanner-last.json"} {
		if _, err := loadHistory(dir, bad); err == nil {
			t.Errorf("%q loaded", bad)
		}
	}
}

// ---- tray ABI ----

func TestWindowsStructLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit only")
	}
	var n notifyIconData
	checks := map[string][2]uintptr{
		"size":         {unsafe.Sizeof(n), 976},
		"hIcon":        {unsafe.Offsetof(n.HIcon), 32},
		"szTip":        {unsafe.Offsetof(n.SzTip), 40},
		"szInfo":       {unsafe.Offsetof(n.SzInfo), 304},
		"uVersion":     {unsafe.Offsetof(n.UVersion), 816},
		"szInfoTitle":  {unsafe.Offsetof(n.SzInfoTitle), 820},
		"dwInfoFlags":  {unsafe.Offsetof(n.DwInfoFlags), 948},
		"hBalloonIcon": {unsafe.Offsetof(n.HBalloonIcon), 968},
		"WNDCLASSEXW":  {unsafe.Sizeof(wndClassEx{}), 80},
		"MSG":          {unsafe.Sizeof(winMsg{}), 48},
		"SHARE_INFO_1": {unsafe.Sizeof(shareInfo1{}), 24},
	}
	for k, v := range checks {
		if v[0] != v[1] {
			t.Errorf("%s: %d, want %d", k, v[0], v[1])
		}
	}
	buf := make([]uint16, 5)
	copyUTF16(buf, "abcdefgh")
	if buf[4] != 0 || buf[3] != 'd' {
		t.Error("copyUTF16 must truncate and terminate")
	}
}

// ---- API: meta, wake, shares, ping, history through a scan; watcher ----

func TestAPIv11(t *testing.T) {
	alive := map[string]string{"192.0.2.1": "A4:2B:B0:1C:9E:10", "192.0.2.20": "00:11:32:7A:44:C2"}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", MAC: "8C:16:45:3D:21:F7", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.254", Index: 7}}
	}
	o6, op6, otcp, oudp, osh, owake, otls, osmb := neighbors6Fn, ping6MulticastFn, tcpOpenFn, udpAskFn, sharesFn, sendWakeFn, checkTLSFn, checkSMB1Fn
	t.Cleanup(func() {
		neighbors6Fn, ping6MulticastFn, tcpOpenFn, udpAskFn, sharesFn, sendWakeFn, checkTLSFn, checkSMB1Fn = o6, op6, otcp, oudp, osh, owake, otls, osmb
	})
	ping6MulticastFn = func(int) {}
	neighbors6Fn = func() []Neighbor {
		ns := []Neighbor{
			{IP: netip.MustParseAddr("2a02:1:2::99"), MAC: "AA:BB:CC:DD:EE:99", IfIndex: 7}, // IPv6-only
			{IP: netip.MustParseAddr("2a02:1:2::50"), MAC: "AA:BB:CC:DD:EE:50", IfIndex: 3}, // other adapter
		}
		if alive["192.0.2.20"] != "" { // the NAS, while it is on
			ns = append(ns, Neighbor{IP: netip.MustParseAddr("fe80::211:32ff:fe7a:44c2").WithZone("7"), MAC: "00:11:32:7A:44:C2", IfIndex: 7})
		}
		return ns
	}
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		return ip == "192.0.2.20" && (port == 445 || port == 5001), false
	}
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		if addr == "192.0.2.1:161" {
			id := int32(0)
			_, msg, _, _ := readTLV(req, 0)
			_, _, off, _ := readTLV(msg, 0)
			_, _, off, _ = readTLV(msg, off)
			_, pdu, _, _ := readTLV(msg, off)
			_, idb, _, _ := readTLV(pdu, 0)
			id = int32(berToInt(idb))
			r := snmpReply(id, map[string][]byte{oidSysDescr: berTLV(0x04, []byte("RouterOS RB4011")), oidSysName: berTLV(0x04, []byte("gw"))})
			return r, check(r)
		}
		if addr == "192.0.2.1:53" {
			return []byte{1}, true
		}
		return nil, false
	}
	checkTLSFn = func(ctx context.Context, ip string, port int) *TLSInfo {
		return &TLSInfo{Oldest: "TLS 1.0", Newest: "TLS 1.2", Issuer: "Synology Inc. CA", SelfSigned: true}
	}
	checkSMB1Fn = func(ctx context.Context, ip string, port int) (bool, error) { return true, nil }
	var shareCalls int
	sharesFn = func(ip string) ([]Share, error) {
		shareCalls++
		if shareCalls == 1 {
			return nil, errAccessDenied
		}
		return []Share{{Name: "Media", Disk: true}, {Name: "ADMIN$", Hidden: true}}, nil
	}
	var wakeMu sync.Mutex
	var woke []string
	sendWakeFn = func(mac string, local, bcast netip.Addr) ([]string, error) {
		wakeMu.Lock()
		defer wakeMu.Unlock()
		woke = append(woke, mac+"@"+bcast.String())
		return []string{bcast.String(), "255.255.255.255"}, nil
	}
	app, srv := newTestApp(t)
	app.scanner.histDir = app.dataDir

	scan := func(ports bool) map[string]map[string]any {
		c, m := call(t, srv, "POST", "/api/scan", "secret-token", ScanRequest{Range: "192.0.2.0/24", Adapters: []string{"Ethernet"}, Preset: "common", ScanPorts: ports})
		if c != 200 {
			t.Fatalf("scan %d %v", c, m)
		}
		st := waitIdle(t, srv)
		out := map[string]map[string]any{"_status": st["status"].(map[string]any)}
		for _, x := range st["hosts"].([]any) {
			h := x.(map[string]any)
			out[h["ip"].(string)] = h
		}
		return out
	}
	hs := scan(true)
	nas, gw := hs["192.0.2.20"], hs["192.0.2.1"]
	if nas == nil || gw == nil {
		t.Fatalf("%v", hs)
	}
	if v6 := nas["ipv6"]; v6 == nil || !strings.Contains(v6.([]any)[0].(string), "fe80::") {
		t.Errorf("NAS IPv6 not merged: %v", nas["ipv6"])
	}
	if hs["2a02:1:2::99"] == nil || hs["2a02:1:2::99"]["via"].([]any)[0] != "ndp" {
		t.Errorf("IPv6-only device row missing")
	}
	if hs["2a02:1:2::50"] != nil {
		t.Error("neighbour of an unselected adapter added")
	}
	if nas["smb1"] != true || len(nas["weak"].([]any)) != 3 { // SMBv1, old TLS, self-signed
		t.Errorf("NAS weak: %v", nas["weak"])
	}
	snmp, _ := gw["snmp"].(map[string]any)
	if snmp == nil || snmp["descr"] != "RouterOS RB4011" {
		t.Errorf("gw snmp %v", gw["snmp"])
	}
	udp := 0
	for _, p := range gw["ports"].([]any) {
		if p.(map[string]any)["proto"] == "udp" {
			udp++
		}
	}
	if udp != 2 {
		t.Errorf("gw UDP ports %v", gw["ports"])
	}
	// Custom name and notes.
	if c, _ := call(t, srv, "POST", "/api/device/meta", "secret-token", map[string]any{"ip": "192.0.2.20", "name": "Office NAS", "notes": "shelf"}); c != 200 {
		t.Fatal("meta")
	}
	if c, _ := call(t, srv, "POST", "/api/device/meta", "secret-token", map[string]any{"ip": "10.1.1.1", "name": "x"}); c != 400 {
		t.Error("meta for unknown device accepted")
	}
	_, st := call(t, srv, "GET", "/api/state", "secret-token", nil)
	for _, x := range st["hosts"].([]any) {
		h := x.(map[string]any)
		if h["ip"] == "192.0.2.20" && (h["custom"] != "Office NAS" || h["notes"] != "shelf") {
			t.Errorf("meta not in results: %v", h)
		}
	}
	// Wake.
	if c, r := call(t, srv, "POST", "/api/wake", "secret-token", map[string]any{"ip": "192.0.2.20"}); c != 200 || len(woke) != 1 || woke[0] != "00:11:32:7A:44:C2@192.0.2.255" {
		t.Errorf("wake %d %v %v", c, r, woke)
	}
	if c, _ := call(t, srv, "POST", "/api/wake", "secret-token", map[string]any{"ip": "8.8.8.8"}); c != 400 {
		t.Error("wake for unknown device accepted")
	}
	// Shares: first denied, then listed; Open only for a listed share.
	_, r := call(t, srv, "GET", "/api/shares?ip=192.0.2.20", "secret-token", nil)
	if r["denied"] != true {
		t.Errorf("denied: %v", r)
	}
	if c, _ := call(t, srv, "POST", "/api/openshare", "secret-token", map[string]any{"ip": "192.0.2.20", "share": "Media"}); c != 400 {
		t.Error("open before listing accepted")
	}
	_, r = call(t, srv, "GET", "/api/shares?ip=192.0.2.20", "secret-token", nil)
	if len(r["shares"].([]any)) != 2 {
		t.Errorf("shares %v", r)
	}
	var opened []string
	shellOpenFn = func(s string) error { opened = append(opened, s); return nil }
	if c, _ := call(t, srv, "POST", "/api/openshare", "secret-token", map[string]any{"ip": "192.0.2.20", "share": "Media"}); c != 200 || opened[0] != `\\192.0.2.20\Media` {
		t.Errorf("open share %v", opened)
	}
	for _, bad := range []string{"Media2", `..\C$`, "C$"} {
		if c, _ := call(t, srv, "POST", "/api/openshare", "secret-token", map[string]any{"ip": "192.0.2.20", "share": bad}); c != 400 {
			t.Errorf("share %q accepted", bad)
		}
	}
	if c, _ := call(t, srv, "GET", "/api/shares?ip=192.0.2.1", "secret-token", nil); c != 400 {
		t.Error("shares on a device without 445")
	}
	// Live ping.
	if _, r := call(t, srv, "GET", "/api/ping?ip=192.0.2.20", "secret-token", nil); r["ok"] != true {
		t.Errorf("ping %v", r)
	}
	if c, _ := call(t, srv, "GET", "/api/ping?ip=198.51.100.9", "secret-token", nil); c != 400 {
		t.Error("ping of unknown device")
	}

	// Second scan: the NAS is gone, a new device appeared.
	delete(alive, "192.0.2.20")
	alive["192.0.2.77"] = "B8:27:EB:00:00:77"
	hs = scan(true)
	ch, _ := hs["_status"]["changes"].(map[string]any)
	if ch == nil || len(ch["appeared"].([]any)) != 1 || len(ch["disappeared"].([]any)) != 1 {
		t.Fatalf("changes %v", hs["_status"]["changes"])
	}
	if off := hs["192.0.2.20"]; off == nil || off["offline"] != true || off["custom"] != "Office NAS" {
		t.Errorf("offline row %v", off)
	}
	if hs["192.0.2.77"]["new"] != true {
		t.Error("new device not flagged")
	}
	// History list and compare.
	_, r = call(t, srv, "GET", "/api/history", "secret-token", nil)
	scans := r["scans"].([]any)
	if len(scans) != 2 {
		t.Fatalf("history %v", r)
	}
	a, b := scans[0].(map[string]any)["id"], scans[1].(map[string]any)["id"]
	c, r := call(t, srv, "POST", "/api/history/compare", "secret-token", map[string]any{"a": a, "b": b})
	if c != 200 || len(r["changes"].(map[string]any)["appeared"].([]any)) != 1 {
		t.Errorf("compare %d %v", c, r)
	}
	if c, _ := call(t, srv, "POST", "/api/history/compare", "secret-token", map[string]any{"a": "../IPScanner-settings.json", "b": b}); c != 400 {
		t.Error("path traversal in compare")
	}
	// Wake an offline device (known MAC).
	if c, _ := call(t, srv, "POST", "/api/wake", "secret-token", map[string]any{"ip": "192.0.2.20"}); c != 200 {
		t.Error("wake offline device")
	}
}

func TestWatcher(t *testing.T) {
	alive := map[string]string{"192.0.2.1": "A4:2B:B0:1C:9E:10"}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.30"}}
	}
	ots, otn, otp, otst := trayStartFn, trayNotifyFn, traySetPausedFn, trayStopFn
	t.Cleanup(func() { trayStartFn, trayNotifyFn, traySetPausedFn, trayStopFn = ots, otn, otp, otst })
	var mu sync.Mutex
	var notes []string
	var cmdFn func(cmd, arg string)
	started, stopped := 0, 0
	var paused bool
	trayStartFn = func(f func(cmd, arg string)) error { started++; cmdFn = f; return nil }
	trayNotifyFn = func(title, text, arg string) { mu.Lock(); notes = append(notes, title+"|"+text+"|"+arg); mu.Unlock() }
	traySetPausedFn = func(p bool) { paused = p }
	trayStopFn = func() { stopped++ }
	app, _ := newTestApp(t)
	app.settings.Range = "192.0.2.1 - 192.0.2.30"
	w := newWatcher(app)
	app.watcher = w
	var openedWith []string
	app.openWindow = func(ip string) { openedWith = append(openedWith, ip) }

	s := app.settings
	s.Watch, s.WatchMinutes = true, 15
	if err := w.apply(s); err != nil || started != 1 || !w.active() {
		t.Fatalf("apply: %v started=%d", err, started)
	}
	w.scanNow() // first-ever: baseline, no notification
	if len(notes) != 0 {
		t.Errorf("baseline notified: %v", notes)
	}
	alive["192.0.2.9"] = "B8:27:EB:00:00:09"
	w.scanNow()
	mu.Lock()
	if len(notes) != 1 || !strings.Contains(notes[0], "Unknown device joined|") || !strings.Contains(notes[0], "192.0.2.9") || !strings.HasSuffix(notes[0], "|192.0.2.9") {
		t.Errorf("notes %v", notes)
	}
	mu.Unlock()
	w.scanNow() // same device again: no second notification
	if len(notes) != 1 {
		t.Errorf("notified twice: %v", notes)
	}
	if app.scanner.host("192.0.2.9") == nil {
		t.Error("new device not added to the window's results")
	}
	cmdFn("open", "192.0.2.9")
	if len(openedWith) != 1 || openedWith[0] != "192.0.2.9" {
		t.Error("notification click")
	}
	cmdFn("pause", "")
	if !paused {
		t.Error("pause")
	}
	s.Watch = false
	w.apply(s)
	if stopped != 1 || w.active() {
		t.Error("stop")
	}
	l := &lifecycle{started: time.Now().Add(-time.Hour), beatLimit: time.Second}
	l.suspend()
	if l.shouldExit(time.Now()) {
		t.Error("suspended lifecycle exited")
	}
	l.resume()
	if l.shouldExit(time.Now()) {
		t.Error("just resumed")
	}
}
