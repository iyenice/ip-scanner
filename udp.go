package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"
)

// UDP check: a protocol-specific question to a few well-known UDP services. A port counts as
// open only when a real, matching answer comes back (no "open|filtered" guessing).
// DHCP (67) is left out on purpose: asking a DHCP server needs client port 68 and could hand
// out a lease.

type udpProbe struct {
	Port  int
	Build func() (req []byte, check func(reply []byte) bool)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// probeDNS: non-recursive query for the root NS (RD=0, so a resolver never asks the internet).
func probeDNS() ([]byte, func([]byte) bool) {
	id := binary.BigEndian.Uint16(randBytes(2))
	q := buildDNSQuery(id, []dnsQuestion{{".", 2}}, false)
	return q, func(r []byte) bool {
		return len(r) >= 12 && binary.BigEndian.Uint16(r) == id && r[2]&0x80 != 0
	}
}

// probeNTP: client request (mode 3); the server echoes our transmit time as "originate".
func probeNTP() ([]byte, func([]byte) bool) {
	req := make([]byte, 48)
	req[0] = 0x23 // LI 0, version 4, mode 3
	tx := randBytes(8)
	copy(req[40:], tx)
	return req, func(r []byte) bool {
		return len(r) >= 48 && r[0]&7 == 4 && bytes.Equal(r[24:32], tx)
	}
}

func probeNetBIOS() ([]byte, func([]byte) bool) {
	id := binary.BigEndian.Uint16(randBytes(2))
	return buildNBStatRequest(id), func(r []byte) bool {
		_, err := parseNBStatResponse(r, id)
		return err == nil
	}
}

// probeSNMP: v2c GET of the system group with community "public".
func probeSNMP() ([]byte, func([]byte) bool) {
	id := int32(binary.BigEndian.Uint32(randBytes(4)) & 0x7FFFFFFF)
	req, _ := buildSNMPGet(id, "public", snmpSystemOIDs)
	return req, func(r []byte) bool {
		_, err := parseSNMPResponse(r, id)
		return err == nil
	}
}

// probeIKE: IKEv2 IKE_SA_INIT offer; any IKE reply to our SPI proves a VPN endpoint.
func probeIKE() ([]byte, func([]byte) bool) {
	spi := randBytes(8)
	tr := func(last bool, typ byte, id uint16, attr []byte) []byte {
		more := byte(3)
		if last {
			more = 0
		}
		b := []byte{more, 0, 0, 0, typ, 0, byte(id >> 8), byte(id)}
		b = append(b, attr...)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		return b
	}
	var trs []byte
	trs = append(trs, tr(false, 1, 12, []byte{0x80, 0x0E, 0x00, 0x80})...) // AES-CBC 128
	trs = append(trs, tr(false, 2, 2, nil)...)                             // PRF HMAC-SHA1
	trs = append(trs, tr(false, 3, 2, nil)...)                             // HMAC-SHA1-96
	trs = append(trs, tr(true, 4, 14, nil)...)                             // DH group 14
	prop := append([]byte{0, 0, 0, 0, 1, 1, 0, 4}, trs...)
	binary.BigEndian.PutUint16(prop[2:], uint16(len(prop)))
	sa := append([]byte{34, 0, 0, 0}, prop...) // next: KE
	binary.BigEndian.PutUint16(sa[2:], uint16(len(sa)))
	ke := append([]byte{40, 0, 0, 0, 0, 14, 0, 0}, randBytes(256)...) // next: Nonce
	binary.BigEndian.PutUint16(ke[2:], uint16(len(ke)))
	nonce := append([]byte{0, 0, 0, 0}, randBytes(32)...)
	binary.BigEndian.PutUint16(nonce[2:], uint16(len(nonce)))
	hdr := append(append([]byte{}, spi...), make([]byte, 8)...)
	hdr = append(hdr, 33, 0x20, 34, 0x08, 0, 0, 0, 0, 0, 0, 0, 0) // SA, v2.0, IKE_SA_INIT, initiator
	msg := append(append(append(hdr, sa...), ke...), nonce...)
	binary.BigEndian.PutUint32(msg[24:], uint32(len(msg)))
	return msg, func(r []byte) bool {
		return len(r) >= 28 && bytes.Equal(r[:8], spi) && r[18] == 34 && r[19]&0x20 != 0
	}
}

func probeSSDP() ([]byte, func([]byte) bool) {
	return buildMSearch("ssdp:all", 1), func(r []byte) bool {
		_, err := parseSSDPReply(r)
		return err == nil
	}
}

// probeSTUN: binding request; a STUN server answers with the same transaction id.
func probeSTUN() ([]byte, func([]byte) bool) {
	tid := randBytes(12)
	req := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42}
	req = append(req, tid...)
	return req, func(r []byte) bool {
		return len(r) >= 20 && (r[0] == 0x01 && (r[1] == 0x01 || r[1] == 0x11)) &&
			bytes.Equal(r[4:8], req[4:8]) && bytes.Equal(r[8:20], tid)
	}
}

func probeMDNS() ([]byte, func([]byte) bool) {
	id := binary.BigEndian.Uint16(randBytes(2))
	q := buildDNSQuery(id, []dnsQuestion{{"_services._dns-sd._udp.local", dnsTypePTR}}, false)
	return q, func(r []byte) bool {
		return len(r) >= 12 && binary.BigEndian.Uint16(r) == id && r[2]&0x80 != 0
	}
}

// probeCoAP: confirmable GET /.well-known/core; an ACK or RST with our message id is a CoAP device.
func probeCoAP() ([]byte, func([]byte) bool) {
	mid := randBytes(2)
	req := []byte{0x40, 0x01, mid[0], mid[1], 0xBB}
	req = append(req, ".well-known"...)
	req = append(req, 0x04)
	req = append(req, "core"...)
	return req, func(r []byte) bool {
		return len(r) >= 4 && r[0]>>6 == 1 && (r[0]>>4)&3 >= 2 && r[2] == mid[0] && r[3] == mid[1]
	}
}

// probeBACnet: Who-Is; building controllers answer with I-Am.
func probeBACnet() ([]byte, func([]byte) bool) {
	req := []byte{0x81, 0x0A, 0x00, 0x0C, 0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x08}
	return req, func(r []byte) bool {
		return len(r) >= 4 && r[0] == 0x81 && int(binary.BigEndian.Uint16(r[2:])) == len(r)
	}
}

var udpProbes = []udpProbe{
	{53, probeDNS}, {123, probeNTP}, {137, probeNetBIOS}, {161, probeSNMP}, {500, probeIKE},
	{1900, probeSSDP}, {3478, probeSTUN}, {5353, probeMDNS}, {5683, probeCoAP}, {47808, probeBACnet},
}

// udpAsk sends req to addr and returns the first reply that passes check (one resend).
func udpAsk(ctx context.Context, addr string, req []byte, check func([]byte) bool, timeout time.Duration) ([]byte, bool) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	buf := make([]byte, 4096)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := c.Write(req); err != nil {
			return nil, false
		}
		end := time.Now().Add(timeout / 2)
		for time.Now().Before(end) {
			_ = c.SetReadDeadline(end)
			n, err := c.Read(buf)
			if err != nil {
				break // timeout, or ICMP port unreachable (closed)
			}
			if check(buf[:n]) {
				return append([]byte(nil), buf[:n]...), true
			}
		}
		if ctx.Err() != nil {
			return nil, false
		}
	}
	return nil, false
}

// udpResult is one UDP service that answered.
type udpResult struct {
	Port  int
	Reply []byte
}

// checkUDP asks every UDP service in parallel and returns those that answered.
func checkUDP(ctx context.Context, ip string, timeout time.Duration) []udpResult {
	if timeout < 800*time.Millisecond {
		timeout = 800 * time.Millisecond
	}
	var mu sync.Mutex
	var out []udpResult
	var wg sync.WaitGroup
	for _, pr := range udpProbes {
		wg.Add(1)
		go func(pr udpProbe) {
			defer wg.Done()
			req, check := pr.Build()
			if reply, ok := udpAskFn(ctx, net.JoinHostPort(ip, strconv.Itoa(pr.Port)), req, check, timeout); ok {
				mu.Lock()
				out = append(out, udpResult{pr.Port, reply})
				mu.Unlock()
			}
		}(pr)
	}
	wg.Wait()
	return out
}

var udpAskFn = udpAsk

// udpServices labels the UDP ports (shown as "161/udp").
var udpServices = map[int]service{
	53:    {"DNS server", actCopy, "", ""},
	123:   {"Time server (NTP)", actCopy, "", ""},
	137:   {"NetBIOS names", actCopy, "", ""},
	161:   {"SNMP (device info)", actCopy, "", ""},
	500:   {"VPN (IKE / IPsec)", actCopy, "", ""},
	1900:  {"UPnP discovery (SSDP)", actCopy, "", ""},
	3478:  {"STUN / TURN", actCopy, "", ""},
	5353:  {"Bonjour (mDNS)", actCopy, "", ""},
	5683:  {"CoAP (smart home)", actCopy, "", ""},
	47808: {"BACnet (building control)", actCopy, "", ""},
}

func udpServiceFor(port int) service {
	if s, ok := udpServices[port]; ok {
		return s
	}
	return service{Label: "UDP " + strconv.Itoa(port), Action: actCopy}
}
