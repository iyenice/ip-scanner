package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS servers of this PC, for the network check's connection line and DNS test.

// parseResolvConf returns the IPv4 nameservers of a resolv.conf.
func parseResolvConf(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// FIXED_INFO (GetNetworkParams), 64-bit: HostName[132] at 0, DomainName[132] at 132,
// CurrentDnsServer pointer at 264, DnsServerList (IP_ADDR_STRING, 48 bytes) at 272.
// IP_ADDR_STRING: Next pointer at 0, IpAddress char[16] at 8, IpMask at 24, Context at 40.
const (
	fixedInfoDNSList = 272
	ipAddrStringSize = 48
)

// parseFixedInfo follows the DnsServerList chain inside buf (base = address of buf[0]);
// pointers outside the buffer end the list.
func parseFixedInfo(buf []byte, base uint64) []string {
	var out []string
	seen := map[string]bool{}
	off := uint64(fixedInfoDNSList)
	for i := 0; i < 16; i++ {
		if off+ipAddrStringSize > uint64(len(buf)) {
			break
		}
		e := buf[off : off+ipAddrStringSize]
		ip := string(e[8:24])
		if j := strings.IndexByte(ip, 0); j >= 0 {
			ip = ip[:j]
		}
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() && !a.IsUnspecified() && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
		next := binary.LittleEndian.Uint64(e[0:8])
		if next == 0 || next < base {
			break
		}
		off = next - base
	}
	return out
}
