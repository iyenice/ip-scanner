package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// More name sources (1.1.2), all LAN-only and with short timeouts:
//   - reverse DNS asked directly of the gateway's DNS server (routers know their DHCP clients),
//   - unicast mDNS reverse query to the device itself (Apple/Android/Linux),
//   - LLMNR reverse query to the device itself (Windows),
//   - Ubiquiti discovery (UDP 10001) for UniFi devices: hostname, model, firmware.
// Every question goes through udpAskFn, so tests can answer them.

// buildPTRQuery makes a DNS-format PTR question for ip's reverse name.
// rd asks a DNS server to recurse; unicastBit sets mDNS's "QU" bit.
func buildPTRQuery(id uint16, ip netip.Addr, rd, unicastBit bool) []byte {
	q := buildDNSQuery(id, []dnsQuestion{{reverseName(ip), dnsTypePTR}}, unicastBit)
	if rd {
		q[2] |= 0x01
	}
	return q
}

// parsePTRReply returns the name in a PTR answer. checkID compares the message id
// (mDNS responders may answer with id 0).
func parsePTRReply(b []byte, id uint16, checkID bool) (string, error) {
	if len(b) < 12 {
		return "", errDNS
	}
	if checkID && binary.BigEndian.Uint16(b) != id {
		return "", errors.New("id mismatch")
	}
	rrs, _ := parseDNSResponse(b)
	for _, rr := range rrs {
		if rr.Type != dnsTypePTR || !strings.HasSuffix(strings.ToLower(rr.Name), ".in-addr.arpa") {
			continue
		}
		t := strings.TrimSuffix(strings.TrimSpace(rr.Target), ".")
		if t == "" || strings.HasSuffix(strings.ToLower(t), ".in-addr.arpa") {
			continue
		}
		if _, err := netip.ParseAddr(t); err == nil {
			continue // a name that is just the address again
		}
		return cleanBanner(t), nil
	}
	return "", errors.New("no PTR answer")
}

// askPTR sends a PTR question to server (ip:port) and returns the name.
func askPTR(ctx context.Context, server string, ip netip.Addr, rd, unicastBit, checkID bool, timeout time.Duration) string {
	id := binary.BigEndian.Uint16(randBytes(2))
	q := buildPTRQuery(id, ip, rd, unicastBit)
	var name string
	check := func(r []byte) bool {
		n, err := parsePTRReply(r, id, checkID)
		if err == nil {
			name = n
		}
		return err == nil
	}
	if _, ok := udpAskFn(ctx, server, q, check, timeout); !ok {
		return ""
	}
	return name
}

// reverseDNSViaRouter asks the gateway's own DNS server for the device's name.
func reverseDNSViaRouter(ctx context.Context, ip, gateway netip.Addr) string {
	if !ip.Is4() || !gateway.Is4() {
		return ""
	}
	return askPTR(ctx, net.JoinHostPort(gateway.String(), "53"), ip, true, false, true, 1500*time.Millisecond)
}

// queryMDNSName asks a device directly (unicast to ip:5353, QU bit) for its own name.
func queryMDNSName(ctx context.Context, ip netip.Addr, timeout time.Duration) string {
	if !ip.Is4() {
		return ""
	}
	return askPTR(ctx, net.JoinHostPort(ip.String(), "5353"), ip, false, true, false, timeout)
}

// queryLLMNRName asks a Windows PC directly (unicast to ip:5355) for its own name.
func queryLLMNRName(ctx context.Context, ip netip.Addr, timeout time.Duration) string {
	if !ip.Is4() {
		return ""
	}
	return askPTR(ctx, net.JoinHostPort(ip.String(), "5355"), ip, false, false, true, timeout)
}

// ---- Ubiquiti discovery (UDP 10001) ----

// UbntInfo is what a UniFi / Ubiquiti device says about itself.
type UbntInfo struct {
	Hostname string
	Model    string // full model ("UAP-AC-Pro-Gen2"), else the short platform ("U7PG2")
	Short    string
	Firmware string
	MAC      string
	IP       string
	ESSID    string
	Pairs    [][2]string // MAC, IP pairs of every interface (type 0x02)
}

// ubntRequest is the version 1 discovery question.
var ubntRequest = []byte{0x01, 0x00, 0x00, 0x00}

// parseUbntReply reads the TLV answer: version, command, length (u16), then
// type (u8), length (u16), value. Types used: 0x01 MAC, 0x02 MAC+IP, 0x03 firmware,
// 0x0B hostname, 0x0C short model, 0x0D ESSID, 0x14 model.
func parseUbntReply(b []byte) (UbntInfo, error) {
	var u UbntInfo
	if len(b) < 4 || (b[0] != 1 && b[0] != 2) {
		return u, errors.New("not a Ubiquiti discovery reply")
	}
	if b[0] == 1 && b[1] != 0 {
		return u, errors.New("not a discovery answer")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	end := 4 + n
	if n == 0 || end > len(b) {
		return u, errors.New("bad length")
	}
	str := func(v []byte) string { return cleanBanner(strings.ToValidUTF8(string(v), "")) }
	found := false
	for off := 4; off+3 <= end; {
		t := b[off]
		l := int(binary.BigEndian.Uint16(b[off+1:]))
		off += 3
		if off+l > end {
			break
		}
		v := b[off : off+l]
		off += l
		switch t {
		case 0x01:
			if l == 6 {
				u.MAC = strings.ToUpper(net.HardwareAddr(v).String())
			}
		case 0x02:
			if l == 10 {
				u.MAC = strings.ToUpper(net.HardwareAddr(v[:6]).String())
				u.IP = netip.AddrFrom4([4]byte(v[6:10])).String()
				if len(u.Pairs) < 16 {
					u.Pairs = append(u.Pairs, [2]string{u.MAC, u.IP})
				}
			}
		case 0x03:
			u.Firmware = str(v)
		case 0x0B:
			u.Hostname = str(v)
		case 0x0C:
			u.Short = str(v)
		case 0x0D:
			u.ESSID = str(v)
		case 0x14:
			u.Model = str(v)
		default:
			continue
		}
		found = true
	}
	if !found {
		return u, errors.New("no fields")
	}
	if u.Model == "" {
		u.Model = u.Short
	}
	return u, nil
}

// queryUbnt asks one device on UDP 10001.
func queryUbnt(ctx context.Context, ip string) (UbntInfo, bool) {
	var info UbntInfo
	check := func(r []byte) bool {
		u, err := parseUbntReply(r)
		if err == nil {
			info = u
		}
		return err == nil
	}
	if _, ok := udpAskFn(ctx, net.JoinHostPort(ip, "10001"), ubntRequest, check, 1200*time.Millisecond); !ok {
		return UbntInfo{}, false
	}
	return info, true
}

// ubntModelShort turns firmware strings like "BZ.qca956x.v6.5.62.14789.231128.1556" into "6.5.62".
func ubntFirmwareShort(fw string) string {
	for _, part := range strings.Split(fw, ".v") {
		if len(part) > 0 && part[0] >= '0' && part[0] <= '9' {
			f := strings.Split(part, ".")
			if len(f) >= 3 {
				return f[0] + "." + f[1] + "." + f[2]
			}
		}
	}
	return fw
}
