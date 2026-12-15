package main

import (
	"net/netip"
	"strings"
)

// iPerf3 server exposure. The server listens on every IPv4 interface unless one is
// chosen. The Server panel lists each interface with its kind and warns when a VPN/tunnel or
// virtual adapter, or a public address, is among those exposed.

// IperfIface is one interface of this PC as the Server panel shows it.
type IperfIface struct {
	IP      string `json:"ip"`
	Adapter string `json:"adapter"`
	Kind    string `json:"kind"`   // Ethernet | Wi-Fi | VPN/tunnel | virtual | other
	Public  bool   `json:"public"` // a public (internet-routable) IPv4 address
}

var (
	virtualWords = []string{"vethernet", "hyper-v", "virtualbox", "vmware", "docker", "wsl", "vmnet", "virtual", "loopback", "npcap", "bluetooth"}
	vpnWords     = []string{"vpn", "tailscale", "zerotier", "wireguard", "wintun", "openvpn", "tap-windows", "tap-", "tunnel", "anyconnect",
		"globalprotect", "pangp", "fortinet", "forticlient", "nordlynx", "proton", "mullvad", "hamachi", "ppp", "juniper", "pulse secure", "sonicwall", "cisco secure",
		// R2-9: more VPN clients by name.
		"zscaler", "citrix", "netscaler", "f5 networks", "f5 vpn", "big-ip", "cloudflare", "warp", "pulse", "ivanti", "fortissl", "check point", "checkpoint", "expressvpn", "surfshark", "softether"}
)

// exposureKind classifies an adapter by its name and description (the adapter kind from
// Windows says "Ethernet" for most virtual and VPN adapters too).
func exposureKind(a Adapter) string {
	d := strings.ToLower(a.ID + " " + a.Desc)
	switch {
	case a.Tunnel || containsAny(d, vpnWords...): // Windows says tunnel or PPP (R2-9)
		return "VPN/tunnel"
	case containsAny(d, virtualWords...):
		return "virtual"
	case a.Kind == "Ethernet" || a.Kind == "Wi-Fi":
		return a.Kind
	}
	return "other"
}

// isPublicIPv4: not private (10/8, 172.16/12, 192.168/16), not shared CGNAT (100.64/10), not
// link-local, loopback or otherwise special.
func isPublicIPv4(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return false
	}
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	if netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("0.0.0.0/8").Contains(a) || netip.MustParsePrefix("198.18.0.0/15").Contains(a) {
		return false
	}
	return true
}

func iperfInterfaces(ads []Adapter) []IperfIface {
	out := []IperfIface{}
	for _, ad := range ads {
		if ad.IP == "" {
			continue
		}
		out = append(out, IperfIface{IP: ad.IP, Adapter: ad.ID, Kind: exposureKind(ad), Public: isPublicIPv4(ad.IP)})
	}
	return out
}

// exposureWarning: one sentence when the exposed interfaces include a VPN/tunnel, a virtual
// adapter or a public address ("" otherwise).
func exposureWarning(exposed []IperfIface) string {
	var vpn, virt, pub []string
	for _, f := range exposed {
		switch f.Kind {
		case "VPN/tunnel":
			vpn = append(vpn, f.Adapter)
		case "virtual":
			virt = append(virt, f.Adapter)
		}
		if f.Public {
			pub = append(pub, f.IP)
		}
	}
	var parts []string
	if len(pub) > 0 {
		parts = append(parts, "a public address ("+strings.Join(pub, ", ")+"), reachable from the internet unless a firewall blocks it")
	}
	if len(vpn) > 0 {
		parts = append(parts, "a VPN/tunnel ("+strings.Join(vpn, ", ")+"), so other machines on that VPN can reach it")
	}
	if len(virt) > 0 {
		parts = append(parts, "a virtual switch or adapter ("+strings.Join(virt, ", ")+"), which may carry your LAN (a Hyper-V external switch does)")
	}
	if len(parts) == 0 {
		return ""
	}
	return "The server is reachable on " + strings.Join(parts, "; ") + ". Choose one adapter under Listen on to limit it."
}
