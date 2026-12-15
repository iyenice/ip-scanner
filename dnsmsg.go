package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Minimal DNS message handling for mDNS (RFC 1035 / RFC 6762), hand-built, no allocation tricks.

const (
	dnsTypeA   = 1
	dnsTypePTR = 12
	dnsTypeTXT = 16
	dnsTypeSRV = 33
	dnsTypeANY = 255
)

type dnsQuestion struct {
	Name string
	Type uint16
}

type dnsRR struct {
	Name   string
	Type   uint16
	Target string            // PTR target, SRV target
	Port   uint16            // SRV
	A      netip.Addr        // A record
	TXT    map[string]string // TXT key=value (keys lower case)
}

// buildDNSQuery makes a query packet. unicast sets the "QU" bit asking for a unicast reply.
func buildDNSQuery(id uint16, qs []dnsQuestion, unicast bool) []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(qs)))
	for _, q := range qs {
		b = appendDNSName(b, q.Name)
		cls := uint16(1)
		if unicast {
			cls |= 0x8000
		}
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, cls)
	}
	return b
}

func appendDNSName(b []byte, name string) []byte {
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

var errDNS = errors.New("bad DNS message")

// readDNSName reads a possibly compressed name at off; returns the name and the offset after it.
func readDNSName(msg []byte, off int) (string, int, error) {
	var parts []string
	end := -1
	jumps := 0
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, errDNS
		}
		c := int(msg[off])
		switch {
		case c == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.Join(parts, "."), end, nil
		case c&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errDNS
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 20 {
				return "", 0, errDNS
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		case c&0xC0 != 0:
			return "", 0, errDNS
		default:
			if off+1+c > len(msg) {
				return "", 0, errDNS
			}
			total += c + 1
			if total > 255 {
				return "", 0, errDNS
			}
			parts = append(parts, string(msg[off+1:off+1+c]))
			off += 1 + c
		}
	}
}

// parseDNSResponse returns every resource record in the answer, authority and additional sections.
func parseDNSResponse(msg []byte) ([]dnsRR, error) {
	if len(msg) < 12 {
		return nil, errDNS
	}
	if msg[2]&0x80 == 0 {
		return nil, errors.New("not a response")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	rrCount := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readDNSName(msg, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
		if off > len(msg) {
			return nil, errDNS
		}
	}
	var out []dnsRR
	for i := 0; i < rrCount && i < 200; i++ {
		name, n, err := readDNSName(msg, off)
		if err != nil {
			return out, err
		}
		if n+10 > len(msg) {
			return out, errDNS
		}
		rr := dnsRR{Name: name, Type: binary.BigEndian.Uint16(msg[n:])}
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		rd := n + 10
		if rd+rdlen > len(msg) {
			return out, errDNS
		}
		data := msg[rd : rd+rdlen]
		switch rr.Type {
		case dnsTypeA:
			if rdlen == 4 {
				rr.A = netip.AddrFrom4([4]byte(data))
			}
		case dnsTypePTR:
			rr.Target, _, _ = readDNSName(msg, rd)
		case dnsTypeSRV:
			if rdlen >= 7 {
				rr.Port = binary.BigEndian.Uint16(data[4:])
				rr.Target, _, _ = readDNSName(msg, rd+6)
			}
		case dnsTypeTXT:
			rr.TXT = map[string]string{}
			for j := 0; j < len(data); {
				l := int(data[j])
				j++
				if j+l > len(data) {
					break
				}
				kv := string(data[j : j+l])
				j += l
				if k, v, ok := strings.Cut(kv, "="); ok {
					rr.TXT[strings.ToLower(k)] = v
				}
			}
		}
		out = append(out, rr)
		off = rd + rdlen
	}
	return out, nil
}

// reverseName gives "4.3.2.1.in-addr.arpa" for 1.2.3.4.
func reverseName(a netip.Addr) string {
	b := a.As4()
	return itoa(int(b[3])) + "." + itoa(int(b[2])) + "." + itoa(int(b[1])) + "." + itoa(int(b[0])) + ".in-addr.arpa"
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		b[n] = '-'
	}
	return string(b[n:])
}
