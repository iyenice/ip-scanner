package main

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Adapter is one network connection of this PC with an IPv4 address.
type Adapter struct {
	ID      string `json:"id"`   // friendly name, also the key in settings ("Ethernet", "Wi-Fi")
	Kind    string `json:"kind"` // Ethernet, Wi-Fi, Other
	Desc    string `json:"desc,omitempty"`
	IP      string `json:"ip"`
	Bits    int    `json:"bits"`
	Prefix  string `json:"prefix"` // 192.168.1.0/24
	MAC     string `json:"mac,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Range   string `json:"range"` // suggested range field text
	Index   int    `json:"index"`
	Tunnel  bool   `json:"tunnel,omitempty"` // Windows reports a tunnel or PPP interface (a VPN; R2-9)
}

func (a Adapter) addr() netip.Addr { x, _ := netip.ParseAddr(a.IP); return x }

func (a Adapter) prefix() netip.Prefix { p, _ := netip.ParsePrefix(a.Prefix); return p }

// adapterExtra carries what net.Interfaces does not give: gateway, type, description.
type adapterExtra struct {
	Gateway string
	Kind    string
	Desc    string
	Tunnel  bool
}

// buildAdapters turns interfaces into the adapter list: up, not loopback, with IPv4.
// extra is keyed by interface index.
func buildAdapters(ifs []net.Interface, addrsOf func(net.Interface) []net.Addr, extra map[int]adapterExtra) []Adapter {
	var out []Adapter
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		for _, a := range addrsOf(ifc) {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4b := ipn.IP.To4()
			if ip4b == nil {
				continue
			}
			ip := netip.AddrFrom4([4]byte(ip4b))
			if ip.IsLoopback() {
				continue
			}
			bits, _ := ipn.Mask.Size()
			if bits == 0 || bits > 32 {
				bits = 24
			}
			ad := Adapter{
				ID:     ifc.Name,
				IP:     ip.String(),
				Bits:   bits,
				Prefix: netip.PrefixFrom(ip, bits).Masked().String(),
				MAC:    normalizeMAC(ifc.HardwareAddr.String()),
				Range:  suggestRange(ip, bits),
				Index:  ifc.Index,
				Kind:   guessKind(ifc.Name),
			}
			if ex, ok := extra[ifc.Index]; ok {
				ad.Gateway = ex.Gateway
				if ex.Kind != "" {
					ad.Kind = ex.Kind
				}
				ad.Desc = ex.Desc
				ad.Tunnel = ex.Tunnel
			}
			out = append(out, ad)
			break // one address per adapter is enough for scanning
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return adapterRank(out[i]) < adapterRank(out[j]) })
	return out
}

func guessKind(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "wi-fi") || strings.Contains(n, "wifi") || strings.Contains(n, "wlan") || strings.HasPrefix(n, "wl"):
		return "Wi-Fi"
	case strings.Contains(n, "ethernet") || strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "en"):
		return "Ethernet"
	}
	return "Other"
}

// adapterRank puts real LAN connections first: with a gateway, Ethernet, Wi-Fi, then the rest;
// link-local (169.254) and virtual adapters last.
func adapterRank(a Adapter) int {
	r := 0
	if a.Gateway == "" {
		r += 10
	}
	switch a.Kind {
	case "Ethernet":
	case "Wi-Fi":
		r++
	default:
		r += 2
	}
	if strings.HasPrefix(a.IP, "169.254.") {
		r += 100
	}
	d := strings.ToLower(a.ID + " " + a.Desc)
	if strings.Contains(d, "vethernet") || strings.Contains(d, "hyper-v") || strings.Contains(d, "virtualbox") ||
		strings.Contains(d, "vmware") || strings.Contains(d, "docker") || strings.Contains(d, "wsl") || strings.Contains(d, "tailscale") || strings.Contains(d, "zerotier") {
		r += 50
	}
	return r
}

func listAdaptersGeneric(extra map[int]adapterExtra) []Adapter {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	return buildAdapters(ifs, func(i net.Interface) []net.Addr {
		a, _ := i.Addrs()
		return a
	}, extra)
}

// adapterFor returns the adapter whose subnet holds ip.
func adapterFor(ads []Adapter, ip netip.Addr) *Adapter {
	for i := range ads {
		if ads[i].prefix().Contains(ip) {
			return &ads[i]
		}
	}
	return nil
}

// selectAdapters picks adapters by id; "*" or an empty list means all.
func selectAdapters(all []Adapter, ids []string) []Adapter {
	if len(ids) == 0 {
		return all
	}
	want := map[string]bool{}
	for _, id := range ids {
		if id == "*" {
			return all
		}
		want[id] = true
	}
	var out []Adapter
	for _, a := range all {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	// A saved choice that matches nothing now (the PC moved from cable to Wi-Fi,
	// a dock was unplugged, an adapter was renamed) must not look like "no
	// network": use the first-ranked connected adapter that has a gateway (else the
	// first-ranked one), as the window does. Not all of them: that would add Hyper-V,
	// Docker, WSL and VPN adapters.
	if len(out) == 0 && len(all) > 0 {
		return []Adapter{fallbackAdapter(all)}
	}
	return out
}

// fallbackAdapter: the first adapter with a gateway in ranked order, else the first one.
func fallbackAdapter(all []Adapter) Adapter {
	for _, a := range all {
		if a.Gateway != "" {
			return a
		}
	}
	return all[0]
}

// effectiveRange: the saved range if any of its addresses lies in a selected adapter's network,
// else (the PC is on another network now) the selected adapters' own range. changed reports
// the second case. An empty range is filled the same way (not reported as a change).
func effectiveRange(rng string, ads []Adapter) (string, bool) {
	if strings.TrimSpace(rng) == "" {
		return combinedRange(ads), false
	}
	if len(ads) == 0 {
		return rng, false
	}
	ips, err := parseRange(rng)
	if err != nil {
		return rng, false // a bad range is reported when the scan starts
	}
	var pfx []netip.Prefix
	for _, a := range ads {
		if p, err := netip.ParsePrefix(a.Prefix); err == nil {
			pfx = append(pfx, p.Masked())
		}
	}
	if len(pfx) == 0 {
		return rng, false
	}
	for _, ip := range ips {
		for _, p := range pfx {
			if p.Contains(ip) {
				return rng, false
			}
		}
	}
	if r := combinedRange(ads); r != "" {
		return r, true
	}
	return rng, false
}

// combinedRange gives the range field text for several adapters, e.g.
// "192.168.1.1 - 192.168.1.254, 192.168.50.1 - 192.168.50.254".
func combinedRange(ads []Adapter) string {
	seen := map[string]bool{}
	var parts []string
	for _, a := range ads {
		if a.Range != "" && !seen[a.Range] {
			seen[a.Range] = true
			parts = append(parts, a.Range)
		}
	}
	return strings.Join(parts, ", ")
}
