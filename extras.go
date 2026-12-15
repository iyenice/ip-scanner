package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// ---- IPv6 neighbours ----

// Neighbor is one entry of the IPv6 neighbour table.
type Neighbor struct {
	IP      netip.Addr
	MAC     string
	IfIndex int
}

// Layout of MIB_IPNET_ROW2 (netioapi.h, 64-bit): SOCKADDR_INET at 0 (family u16, port u16,
// flowinfo u32, addr[16] at 8, scope u32 at 24), InterfaceIndex at 28, LUID at 32,
// PhysicalAddress[32] at 40, PhysicalAddressLength at 72, State at 76, Flags at 80; size 88.
// MIB_IPNET_TABLE2: NumEntries u32, padding, rows from offset 8.
const (
	ipnetRowSize   = 88
	afInet6Windows = 23
	nlnsReachable  = 5
	nlnsStale      = 4
	nlnsDelay      = 3
	nlnsProbe      = 2
	nlnsPermanent  = 6
)

// parseIPNetTable2 reads the bytes of a MIB_IPNET_TABLE2 for AF_INET6.
func parseIPNetTable2(b []byte) []Neighbor {
	if len(b) < 8 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	var out []Neighbor
	for i := 0; i < n && i < 100000; i++ {
		off := 8 + i*ipnetRowSize
		if off+ipnetRowSize > len(b) {
			break
		}
		r := b[off : off+ipnetRowSize]
		if binary.LittleEndian.Uint16(r) != afInet6Windows {
			continue
		}
		st := binary.LittleEndian.Uint32(r[76:])
		if st != nlnsReachable && st != nlnsStale && st != nlnsDelay && st != nlnsProbe && st != nlnsPermanent {
			continue
		}
		ml := int(binary.LittleEndian.Uint32(r[72:]))
		if ml != 6 {
			continue
		}
		mac := normalizeMAC(net.HardwareAddr(r[40:46]).String())
		if mac == "" || mac == "00:00:00:00:00:00" || strings.HasPrefix(mac, "33:33:") {
			continue
		}
		ip := netip.AddrFrom16([16]byte(r[8:24]))
		if ip.IsMulticast() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		idx := int(binary.LittleEndian.Uint32(r[28:]))
		if ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(itoa(idx))
		}
		out = append(out, Neighbor{IP: ip, MAC: mac, IfIndex: idx})
	}
	return out
}

// bestIPv6 picks the address to show as a device's main address: global, then ULA, then link-local.
func bestIPv6(addrs []netip.Addr) netip.Addr {
	var best netip.Addr
	rank := func(a netip.Addr) int {
		switch {
		case a.IsLinkLocalUnicast():
			return 3
		case a.IsPrivate():
			return 2
		}
		return 1
	}
	for _, a := range addrs {
		if !best.IsValid() || rank(a) < rank(best) || (rank(a) == rank(best) && a.Less(best)) {
			best = a
		}
	}
	return best
}

// ---- Wake-on-LAN ----

// buildMagicPacket: 6 x FF, then the MAC 16 times.
func buildMagicPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, errors.New("not a MAC address")
	}
	b := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		b = append(b, 0xFF)
	}
	for i := 0; i < 16; i++ {
		b = append(b, hw...)
	}
	return b, nil
}

// subnetBroadcast gives the directed broadcast address of a prefix (192.168.1.255 for /24).
func subnetBroadcast(p netip.Prefix) netip.Addr {
	if !p.Addr().Is4() || p.Bits() >= 31 {
		return netip.Addr{}
	}
	lo := ip4(p.Masked().Addr())
	return fromU32(lo | (uint32(1)<<(32-p.Bits()) - 1))
}

// sendWake sends the magic packet to UDP 9 on the subnet broadcast and 255.255.255.255,
// from the adapter's address when known.
func sendWake(mac string, local netip.Addr, bcast netip.Addr) ([]string, error) {
	pkt, err := buildMagicPacket(mac)
	if err != nil {
		return nil, err
	}
	laddr := &net.UDPAddr{}
	if local.IsValid() {
		laddr.IP = local.AsSlice()
	}
	c, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var sent []string
	var lastErr error
	targets := []netip.Addr{netip.AddrFrom4([4]byte{255, 255, 255, 255})}
	if bcast.IsValid() {
		targets = append([]netip.Addr{bcast}, targets...)
	}
	for _, t := range targets {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.WriteToUDP(pkt, &net.UDPAddr{IP: t.AsSlice(), Port: 9}); err != nil {
			lastErr = err
			continue
		}
		sent = append(sent, t.String())
	}
	if len(sent) == 0 {
		return nil, lastErr
	}
	return sent, nil
}

var sendWakeFn = sendWake

// sendWakeTo sends the magic packet to one broadcast address and UDP port (Wake-on-LAN tool).
func sendWakeTo(mac string, local, bcast netip.Addr, port int) error {
	pkt, err := buildMagicPacket(mac)
	if err != nil {
		return err
	}
	laddr := &net.UDPAddr{}
	if local.IsValid() {
		laddr.IP = local.AsSlice()
	}
	c, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, err = c.WriteToUDP(pkt, &net.UDPAddr{IP: bcast.AsSlice(), Port: port})
	return err
}

// ---- Shared folders ----

// Share is one shared folder listed by NetShareEnum (level 1).
type Share struct {
	Name   string `json:"name"`
	Type   uint32 `json:"type"`
	Remark string `json:"remark,omitempty"`
	Hidden bool   `json:"hidden"` // admin share (name ends with $)
	Disk   bool   `json:"disk"`
}

// errAccessDenied: Windows would not list the shares with the current sign-in.
var errAccessDenied = errors.New("access denied")

// validShareName refuses anything that could change the path we open.
func validShareName(s string) bool {
	if s == "" || len(s) > 80 {
		return false
	}
	return !strings.ContainsAny(s, `\/:*?"<>|`) && !strings.ContainsFunc(s, func(r rune) bool { return r < 32 }) && s != "." && s != ".."
}

// uncHost gives the host part for \\server paths (IPv6 uses the ipv6-literal.net form).
func uncHost(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	s := strings.ReplaceAll(a.WithZone("").StringExpanded(), ":", "-")
	if z := a.Zone(); z != "" {
		s += "s" + z
	}
	return s + ".ipv6-literal.net"
}
