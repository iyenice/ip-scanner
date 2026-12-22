package main

import (
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Port is one open TCP port on a device.
type Port struct {
	Port   int      `json:"port"`
	Proto  string   `json:"proto,omitempty"` // "" = TCP, "udp"
	Label  string   `json:"label"`
	Detail string   `json:"detail,omitempty"` // banner: "OpenSSH 8.2", web page title, server header
	Action string   `json:"action"`
	Risk   string   `json:"risk,omitempty"`
	TLS    *TLSInfo `json:"tls,omitempty"`    // HTTPS ports: oldest version, certificate
	NoAuth bool     `json:"noAuth,omitempty"` // VNC: security type None offered
}

// Weak is one weak spot: a plain sentence saying what it is and what to do.
type Weak struct {
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"`
	Kind  string `json:"kind"`
	Text  string `json:"text"`
}

// NameEntry is a name found for a device and where it came from.
type NameEntry struct {
	Source string `json:"source"` // netbios, mdns, dns, upnp, http
	Name   string `json:"name"`
}

// Host is one device in the results. To add a table column, add a field here, fill it in
// scan.go/enrich, and add a column entry in ui.html (COLUMNS).
type Host struct {
	IP      string      `json:"ip"`
	Up      bool        `json:"up"`
	Name    string      `json:"name"`
	Names   []NameEntry `json:"names,omitempty"`
	MAC     string      `json:"mac,omitempty"`
	Vendor  string      `json:"vendor,omitempty"`
	Model   string      `json:"model,omitempty"` // from UPnP/mDNS
	Type    string      `json:"type"`            // see deviceTypes
	PingMs  int         `json:"ping"`            // -1 = no ping answer
	Via     []string    `json:"via,omitempty"`   // arp, icmp, tcp, mdns, ssdp
	Network string      `json:"network,omitempty"`
	Self    bool        `json:"self,omitempty"`
	Gateway bool        `json:"gateway,omitempty"`
	New     bool        `json:"new,omitempty"`
	Offline bool        `json:"offline,omitempty"` // in the previous scan, not in this one
	IPv6    []string    `json:"ipv6,omitempty"`
	Custom  string      `json:"custom,omitempty"` // name given by the user (known-devices.json)
	Notes   string      `json:"notes,omitempty"`
	SNMP    *SNMPInfo   `json:"snmp,omitempty"`
	SMB1    bool        `json:"smb1,omitempty"`
	Weak    []Weak      `json:"weak,omitempty"`
	// 1.2
	Facts     map[string]string `json:"facts,omitempty"`     // what the device announced (UPnP, Bonjour TXT, ONVIF, MNDP, NetBIOS)
	Kind      *KindCard         `json:"kind,omitempty"`      // recognised device card ("Synology NAS", "Sonos", ...)
	Conflicts []ConflictMAC     `json:"conflicts,omitempty"` // other MACs that answered for this IP
	Trusted   bool              `json:"trusted,omitempty"`
	Watched   bool              `json:"watched,omitempty"` // sampled by the monitor
	FirstSeen time.Time         `json:"firstSeen,omitempty"`
	// 1.4: identity taken from the device cache (refreshed in the background when due)
	Cached   bool       `json:"cached,omitempty"`
	CachedAt *time.Time `json:"cachedAt,omitempty"`
	Services []string   `json:"services,omitempty"` // mDNS/UPnP services ("AirPlay", "Google Cast"...)
	Ports    []Port     `json:"ports"`
	// 1.2.0 (public): how sure the type is and why; hand-set and learned types.
	Confidence   string             `json:"confidence,omitempty"` // certain | likely | guess
	Evidence     []string           `json:"evidence,omitempty"`   // plain sentences behind the type
	Product      string             `json:"product,omitempty"`    // product line where it is safe to say ("PlayStation")
	AutoType     string             `json:"autoType,omitempty"`   // what the classifier says (differs when set by hand or learned)
	AutoConf     string             `json:"autoConfidence,omitempty"`
	TypeSource   string             `json:"typeSource,omitempty"` // "" automatic, "user", "learned"
	UserType     string             `json:"-"`                    // from known-devices.json
	LearnedType  string             `json:"-"`                    // from a learned rule (learned-types.json)
	LearnedFrom  string             `json:"-"`
	autoEv       []string           // the classifier's evidence (nil: not classified yet)
	oldNames     map[NameEntry]bool // names from an earlier look, not heard again yet
	identPorts   []int              // open TCP ports from the last port scan, when this one had none (identity only)
	nameMatchKey string             // known entry this private-MAC device matched by name (merged when saved)
	// NameMatched: the earlier address of a private-MAC device recognised by its name.
	NameMatched string `json:"nameMatched,omitempty"`
	// TrustPending: matched by name to a device that was trusted; tick Trusted to confirm (RV10).
	TrustPending bool `json:"trustPending,omitempty"`
	autoLabel    string
	sharedMAC    bool // several addresses answer with this MAC: its cached identity is kept per address
	// PortsScanned: at least one port scan covered this device; PortsChecked: ports in the last one.
	PortsScanned bool `json:"portsScanned"`
	// PortsAt: the last scan did not look at ports; the ones shown are from then.
	PortsAt      *time.Time `json:"portsAt,omitempty"`
	PortsChecked int        `json:"portsChecked"`
	Seen         time.Time  `json:"seen"`
}

func (h *Host) addr() netip.Addr { a, _ := netip.ParseAddr(h.IP); return a }

// is4 reports a device whose main address is IPv4 (IPv6-only devices have a v6 address there).
func (h *Host) is4() bool { return h.addr().Is4() }

func (h *Host) addVia(v string) {
	for _, x := range h.Via {
		if x == v {
			return
		}
	}
	h.Via = append(h.Via, v)
}

func (h *Host) addName(source, name string) {
	name = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" || name == h.IP {
		return
	}
	for _, n := range h.Names {
		if n.Source == source && strings.EqualFold(n.Name, name) {
			if h.oldNames[n] { // still called that: other earlier names of the slot are not it
				delete(h.oldNames, n)
				h.dropOldName(source, name)
				h.pickName()
			}
			return
		}
	}
	h.dropOldName(source, name)
	h.Names = append(h.Names, NameEntry{source, name})
	h.pickName()
}

// nameSlot: names of one slot replace each other when a device is renamed. A device has one
// NetBIOS name, one DNS name and so on. Bonjour has two: the host name (".local") and the
// friendly name. Web page titles differ per port and never replace each other.
func nameSlot(n NameEntry) string {
	switch {
	case n.Source == "http":
		return ""
	case n.Source == "mdns" && strings.HasSuffix(strings.ToLower(n.Name), ".local"):
		return "mdns.local"
	}
	return n.Source
}

// markNamesOld: the names known so far are from an earlier look (the device cache, or before a
// rescan); the first fresh name of the same slot replaces them.
func (h *Host) markNamesOld() {
	h.oldNames = map[NameEntry]bool{}
	for _, n := range h.Names {
		h.oldNames[n] = true
	}
}

// dropOldName: a fresh name arrived; earlier ones of its slot go (the device was renamed).
func (h *Host) dropOldName(source, name string) {
	slot := nameSlot(NameEntry{source, name})
	if len(h.oldNames) == 0 || slot == "" {
		return
	}
	h.Names = slices.DeleteFunc(slices.Clone(h.Names), func(n NameEntry) bool { return h.oldNames[n] && nameSlot(n) == slot })
}

func (h *Host) addService(s string) {
	if s == "" {
		return
	}
	for _, x := range h.Services {
		if x == s {
			return
		}
	}
	h.Services = append(h.Services, s)
	sort.Strings(h.Services)
}

func nameRank(source string) int {
	switch source {
	case "upnp", "ubiquiti":
		return 0
	case "netbios", "llmnr":
		return 1
	case "mdns":
		return 2
	case "snmp":
		return 3
	case "dns", "dns-router":
		return 4
	case "http":
		return 5
	}
	return 50
}

// pickName chooses the display name: UPnP friendly name, NetBIOS, mDNS, DNS, web page title.
func (h *Host) pickName() {
	best, bestRank := "", 99
	for _, n := range h.Names {
		r := nameRank(n.Source)
		if r < bestRank {
			best, bestRank = n.Name, r
		}
	}
	if best != "" {
		for _, suf := range []string{".local", ".lan", ".home.arpa", ".home", ".localdomain", ".internal", ".fritz.box", ".router", ".domain", ".localnet"} {
			if strings.HasSuffix(strings.ToLower(best), suf) && len(best) > len(suf) {
				best = best[:len(best)-len(suf)]
				break
			}
		}
	}
	if h.Self {
		h.Name = "This PC"
		return
	}
	h.Name = best
}

func (h *Host) setPort(p Port) {
	for i := range h.Ports {
		if h.Ports[i].Port == p.Port && h.Ports[i].Proto == p.Proto {
			if p.Detail == "" {
				p.Detail = h.Ports[i].Detail
			}
			if p.TLS == nil {
				p.TLS = h.Ports[i].TLS
			}
			p.NoAuth = p.NoAuth || h.Ports[i].NoAuth
			h.Ports[i] = p
			return
		}
	}
	h.Ports = append(h.Ports, p)
	sortPorts(h.Ports)
}

// sortPorts: TCP first, then UDP, each by number.
func sortPorts(ps []Port) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Proto != ps[j].Proto {
			return ps[i].Proto < ps[j].Proto
		}
		return ps[i].Port < ps[j].Port
	})
}

// hasOpen finds an open TCP port.
func (h *Host) hasOpen(port int) *Port { return h.hasOpenProto(port, "") }

func (h *Host) hasOpenProto(port int, proto string) *Port {
	for i := range h.Ports {
		if h.Ports[i].Port == port && h.Ports[i].Proto == proto {
			return &h.Ports[i]
		}
	}
	return nil
}

func (h *Host) addIPv6(a string) {
	if a == "" || a == h.IP {
		return
	}
	for _, x := range h.IPv6 {
		if x == a {
			return
		}
	}
	h.IPv6 = append(h.IPv6, a)
	sort.Strings(h.IPv6)
}

// finalize recomputes everything derived: display name, type and weak spots.
func (h *Host) finalize() {
	h.pickName()
	if h.Model == "" && isPlayStationMAC(h.MAC) {
		h.Model = "PlayStation" // these consoles announce no name on the network
	}
	h.classifyAuto()
	h.resolveType()
	h.Weak = computeWeak(h)
	h.Kind = recognize(h)
	if h.Kind != nil && h.Kind.Fields == nil {
		h.Kind.Fields = [][2]string{}
	}
}

// classifyAuto runs the classifier and keeps its answer apart from any hand-set type.
func (h *Host) classifyAuto() {
	c := classifyFull(h)
	h.AutoType, h.AutoConf, h.autoLabel = c.Type, c.Confidence, c.Label
	h.autoEv = append(make([]string, 0, len(c.Evidence)), c.Evidence...)
}

// resolveType: a type set by hand always wins; then a learned rule, but only over a type the
// classifier is not certain of, and never on the gateway or this PC; else the classifier.
func (h *Host) resolveType() {
	if h.autoEv == nil {
		h.classifyAuto()
	}
	h.Type, h.Confidence, h.Product, h.TypeSource = h.AutoType, h.AutoConf, h.autoLabel, ""
	h.Evidence = append(make([]string, 0, len(h.autoEv)), h.autoEv...)
	switch {
	case h.UserType != "" && typeLabels[h.UserType] != "":
		if h.UserType != h.AutoType {
			h.Product = ""
		}
		h.Type, h.Confidence, h.TypeSource = h.UserType, confCertain, "user"
		h.Evidence = []string{"Set by you"}
	case h.LearnedType != "" && typeLabels[h.LearnedType] != "" && confRank(h.AutoConf) < confRank(confCertain) && !h.Gateway && !h.Self:
		if h.LearnedType != h.AutoType {
			h.Product = ""
		}
		h.Type, h.Confidence, h.TypeSource = h.LearnedType, confLikely, "learned"
		h.Evidence = append([]string{"Learned from \u201c" + h.LearnedFrom + "\u201d: same maker and the same open ports"}, h.Evidence...)
	}
}

func (h *Host) setFact(k, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if h.Facts == nil {
		h.Facts = map[string]string{}
	}
	h.Facts[k] = v
}

// ConflictMAC is another MAC address that answered for the same IP.
type ConflictMAC struct {
	MAC    string `json:"mac"`
	Vendor string `json:"vendor,omitempty"`
	Name   string `json:"name,omitempty"`
	Source string `json:"source"` // netbios, ubiquiti, mndp, history
}

func (h *Host) addConflict(c ConflictMAC) bool {
	if c.MAC == "" || c.MAC == h.MAC {
		return false
	}
	for _, x := range h.Conflicts {
		if x.MAC == c.MAC {
			return false
		}
	}
	h.Conflicts = append(h.Conflicts, c)
	return true
}

func (h *Host) clone() *Host {
	c := *h
	c.Names = append([]NameEntry(nil), h.Names...)
	c.oldNames = maps.Clone(h.oldNames)
	c.Via = append([]string(nil), h.Via...)
	c.Services = append([]string(nil), h.Services...)
	c.Ports = append([]Port{}, h.Ports...)
	c.IPv6 = append([]string(nil), h.IPv6...)
	c.Weak = append([]Weak(nil), h.Weak...)
	c.Conflicts = append([]ConflictMAC(nil), h.Conflicts...)
	c.Evidence = append([]string(nil), h.Evidence...)
	if h.identPorts != nil {
		c.identPorts = append([]int{}, h.identPorts...)
	}
	if h.autoEv != nil {
		c.autoEv = append(make([]string, 0, len(h.autoEv)), h.autoEv...)
	}
	if h.Facts != nil {
		c.Facts = make(map[string]string, len(h.Facts))
		for k, v := range h.Facts {
			c.Facts[k] = v
		}
	}
	if h.Kind != nil {
		k := *h.Kind
		k.Fields = append(make([][2]string, 0, len(h.Kind.Fields)), h.Kind.Fields...) // never nil: the page expects a list
		c.Kind = &k
	}
	if h.SNMP != nil {
		sn := *h.SNMP
		c.SNMP = &sn
	}
	return &c
}

// mergeHost combines a rescan of one device with what was known before.
// Ports in scanned were checked again: their old state is replaced by the new one.
// Ports outside scanned are kept. Names, MAC, model and services are kept unless the
// rescan found new ones; ping and up/down come from the rescan.
func mergeHost(old, nu *Host, scanned []int) *Host {
	if old == nil {
		return nu.clone()
	}
	m := old.clone()
	m.Up = nu.Up
	m.PingMs = nu.PingMs
	m.Seen = nu.Seen
	if nu.MAC != "" {
		m.MAC, m.Vendor = nu.MAC, nu.Vendor
	}
	if nu.Model != "" {
		m.Model = nu.Model
	}
	if nu.Network != "" {
		m.Network = nu.Network
	}
	m.Self, m.Gateway = old.Self || nu.Self, old.Gateway || nu.Gateway
	if nu.Up {
		m.Offline = false
	}
	for _, a := range nu.IPv6 {
		m.addIPv6(a)
	}
	if nu.SNMP != nil {
		m.SNMP = nu.SNMP
	}
	for k, v := range nu.Facts {
		m.setFact(k, v)
	}
	for _, c := range nu.Conflicts {
		m.addConflict(c)
	}
	for _, v := range nu.Via {
		m.addVia(v)
	}
	for _, n := range nu.Names {
		if !nu.oldNames[n] {
			m.addName(n.Source, n.Name)
		}
	}
	for _, s := range nu.Services {
		m.addService(s)
	}
	if len(scanned) > 0 {
		// A port scan also re-checks the UDP services and the SMBv1 test.
		m.SMB1, m.SNMP = nu.SMB1, nu.SNMP
		in := make(map[int]bool, len(scanned))
		for _, p := range scanned {
			in[p] = true
		}
		oldDetail := map[int]string{}
		kept := m.Ports[:0]
		for _, p := range m.Ports {
			if p.Proto == "" {
				oldDetail[p.Port] = p.Detail
			}
			if p.Proto == "" && !in[p.Port] {
				kept = append(kept, p)
			}
		}
		m.Ports = kept
		for _, p := range nu.Ports {
			if p.Detail == "" && p.Proto == "" {
				p.Detail = oldDetail[p.Port]
			}
			m.setPort(p)
		}
		m.PortsScanned, m.PortsAt = true, nil
		m.PortsChecked = nu.PortsChecked
	}
	m.finalize()
	return m
}

func sortHosts(hs []*Host) {
	sort.Slice(hs, func(i, j int) bool {
		a, b := hs[i].addr(), hs[j].addr()
		if a.IsValid() && b.IsValid() {
			return a.Less(b)
		}
		return hs[i].IP < hs[j].IP
	})
}
