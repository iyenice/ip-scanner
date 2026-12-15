package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// maxHosts is the largest number of addresses one scan may cover.
const maxHosts = 4096

// ip4 converts an IPv4 address to a number (big-endian), so ranges can be walked.
func ip4(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func fromU32(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func parseIPv4(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		if err == nil && a.Is4In6() {
			return a.Unmap(), nil
		}
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}

// parseRange turns the text of the IP range field into a list of addresses.
// Accepted forms, several of them separated by commas:
//
//	192.168.1.1 - 192.168.1.254
//	192.168.1.0/24             (network and broadcast address left out, except /31 and /32)
//	192.168.1.20               (one address)
//	192.168.1.1-254            (short form: last number only)
//
// The result is sorted and free of duplicates. More than maxHosts addresses is an error.
func parseRange(text string) ([]netip.Addr, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("Enter an IP range, for example 192.168.1.1 - 192.168.1.254 or 192.168.1.0/24")
	}
	seen := map[uint32]bool{}
	var out []uint32
	add := func(lo, hi uint32) error {
		if hi < lo {
			return fmt.Errorf("The range %s - %s runs backwards", fromU32(lo), fromU32(hi))
		}
		if uint64(hi-lo)+1+uint64(len(out)) > maxHosts {
			n := uint64(hi-lo) + 1 + uint64(len(out))
			return fmt.Errorf("The range has %d addresses; the limit is %d. Use a smaller range, for example a /24 (254 addresses) or at most a /20", n, maxHosts)
		}
		for v := lo; ; v++ {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
			if v == hi {
				break
			}
		}
		return nil
	}
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		switch {
		case strings.Contains(part, "/"):
			p, err := netip.ParsePrefix(part)
			if err != nil || !p.Addr().Is4() {
				return nil, fmt.Errorf("%q is not a valid IPv4 network (CIDR), for example 192.168.1.0/24", part)
			}
			p = p.Masked()
			bits := p.Bits()
			if bits < 32-12-1 { // bigger than /20 is always over the limit
				size := uint64(1) << (32 - bits)
				return nil, fmt.Errorf("%s has %d addresses; the limit is %d. Use a smaller range, for example a /24 (254 addresses) or at most a /20", part, size, maxHosts)
			}
			lo := ip4(p.Addr())
			hi := lo | (uint32(1)<<(32-bits) - 1)
			if bits <= 30 {
				lo++
				hi--
			}
			if err := add(lo, hi); err != nil {
				return nil, err
			}
		case strings.Contains(part, "-"):
			i := strings.Index(part, "-")
			left, right := strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
			a, err := parseIPv4(left)
			if err != nil {
				return nil, err
			}
			var b netip.Addr
			if n, err2 := strconv.Atoi(right); err2 == nil && !strings.Contains(right, ".") {
				if n < 0 || n > 255 {
					return nil, fmt.Errorf("%q: the last number must be 0-255", part)
				}
				x := a.As4()
				x[3] = byte(n)
				b = netip.AddrFrom4(x)
			} else {
				b, err = parseIPv4(right)
				if err != nil {
					return nil, err
				}
			}
			if err := add(ip4(a), ip4(b)); err != nil {
				return nil, err
			}
		default:
			a, err := parseIPv4(part)
			if err != nil {
				return nil, err
			}
			if err := add(ip4(a), ip4(a)); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("The range contains no addresses")
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	res := make([]netip.Addr, len(out))
	for i, v := range out {
		res[i] = fromU32(v)
	}
	return res, nil
}

// parsePorts reads a port list such as "22, 80, 8000-8100". The result is sorted and unique.
func parsePorts(text string) ([]int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("Enter at least one port, for example 22, 80, 443, 8000-8100")
	}
	var set [65536]bool
	count := 0
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		lo, hi := f, f
		if i := strings.Index(f, "-"); i >= 0 {
			lo, hi = f[:i], f[i+1:]
		}
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, fmt.Errorf("%q is not a port number", f)
		}
		b, err := strconv.Atoi(hi)
		if err != nil {
			return nil, fmt.Errorf("%q is not a port number", f)
		}
		if a < 1 || a > 65535 || b < 1 || b > 65535 {
			return nil, fmt.Errorf("%q: ports go from 1 to 65535", f)
		}
		if b < a {
			return nil, fmt.Errorf("%q runs backwards", f)
		}
		for p := a; p <= b; p++ {
			if !set[p] {
				set[p] = true
				count++
			}
		}
	}
	if count == 0 {
		return nil, errors.New("Enter at least one port")
	}
	out := make([]int, 0, count)
	for p := 1; p <= 65535; p++ {
		if set[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// Port presets offered in the "Ports to check" list.
var commonPorts = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 548, 554, 631, 1883,
	3389, 5000, 5001, 5201, 5900, 8000, 8001, 8008, 8009, 8080, 8081, 8123, 8443, 9100, 32400, 49152, 62078}

var webPorts = []int{80, 81, 443, 591, 3000, 5000, 5001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9443}

type preset struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

var presets = []preset{
	{"common", fmt.Sprintf("Common (%d ports)", len(commonPorts))},
	{"web", "Web only"},
	{"top1000", "Top 1000"},
	{"all", "All 1-65535"},
	{"custom", "Custom list..."},
}

// portsFor returns the port list for a preset id.
func portsFor(id, custom string) ([]int, error) {
	switch id {
	case "common", "":
		return append([]int(nil), commonPorts...), nil
	case "web":
		return append([]int(nil), webPorts...), nil
	case "top1000":
		return append([]int(nil), top1000Ports...), nil
	case "all":
		out := make([]int, 65535)
		for i := range out {
			out[i] = i + 1
		}
		return out, nil
	case "custom":
		return parsePorts(custom)
	}
	return nil, fmt.Errorf("unknown port preset %q", id)
}

// suggestRange gives the range field text for an adapter address and prefix length.
// Networks bigger than the limit fall back to the /24 around the adapter's address.
func suggestRange(ip netip.Addr, bits int) string {
	if !ip.Is4() {
		return ""
	}
	if bits < 20 || bits > 32 {
		bits = 24
	}
	p := netip.PrefixFrom(ip, bits).Masked()
	lo := ip4(p.Addr())
	hi := lo | (uint32(1)<<(32-bits) - 1)
	if bits <= 30 {
		lo++
		hi--
	}
	if lo == hi {
		return fromU32(lo).String()
	}
	return fromU32(lo).String() + " - " + fromU32(hi).String()
}
