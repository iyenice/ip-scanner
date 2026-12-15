package main

import "strings"

// Device types. The page has one icon per type (ICONS in ui.html).
const (
	typeRouter  = "router"
	typeNAS     = "nas"
	typePC      = "pc"
	typeLaptop  = "laptop"
	typePhone   = "phone"
	typeTV      = "tv"
	typeCamera  = "camera"
	typePrinter = "printer"
	typeIoT     = "iot"
	typeUnknown = "unknown"
	// 1.1.2
	typeAP         = "ap"
	typeSwitch     = "switch"
	typeController = "controller"
	typeSpeaker    = "speaker"
	typeConsole    = "console"
	// 1.2.0 (public)
	typeBoard = "board"
	typeVoIP  = "voip"
)

var typeLabels = map[string]string{
	typeRouter: "Router / gateway", typeNAS: "NAS / storage", typePC: "PC", typeLaptop: "Laptop",
	typePhone: "Phone / tablet", typeTV: "TV / media", typeCamera: "Camera", typePrinter: "Printer",
	typeIoT: "Smart home / IoT", typeUnknown: "Unknown",
	typeAP: "Access point", typeSwitch: "Switch", typeController: "Network controller", typeSpeaker: "Speaker", typeConsole: "Game console",
	typeBoard: "Mini PC / board", typeVoIP: "VoIP phone",
}

// Makers of routers, access points and mesh systems. Being one of them is not enough to be the
// router: only the default gateway is. The others are most likely access points or extenders.
var networkVendors = []string{"tp-link", "netgear", "ubiquiti", "mikrotik", "zyxel", "d-link", "avm", "arris",
	"technicolor", "sagemcom", "airties", "huawei", "zte", "cisco", "ruckus", "aruba", "cambium", "engenius",
	"linksys", "eero", "tenda", "mercusys", "cudy", "grandstream", "meraki", "draytek", "keenetic"}

// hasWord matches whole words only ("nas" must not match "jonas-pc").
func hasWord(words map[string]bool, ws ...string) bool {
	for _, w := range ws {
		if words[w] {
			return true
		}
	}
	return false
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		m[f] = true
	}
	return m
}

func containsAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// classResult is the type with how sure it is and the evidence, in plain words.
type classResult struct {
	Type       string   `json:"type"`
	Confidence string   `json:"confidence"`
	Evidence   []string `json:"evidence"`
	Label      string   `json:"label,omitempty"` // product, where it is safe to say ("PlayStation", "Philips Hue")
}

// classify returns only the type (older callers and tests).
func classify(h *Host) string { return classifyFull(h).Type }

// classifyFull: the gateway and this PC first, then the best of the fingerprint table and the
// general rules below, by confidence (on a tie the more specific fingerprint wins).
func classifyFull(h *Host) classResult {
	in := newFPIn(h)
	var r classResult
	switch {
	case h.Gateway:
		r = classResult{Type: typeRouter, Confidence: confCertain, Evidence: []string{"It is the default gateway of this network (your router)"}}
	case h.Self:
		t := typePC
		if in.findName([]string{"laptop", "notebook", "macbook", "thinkpad", "-nb", "zenbook", "vivobook", "surface"}) != "" {
			t = typeLaptop
		}
		r = classResult{Type: t, Confidence: confCertain, Evidence: []string{"This is the PC IP Scanner runs on"}}
	default:
		r = classifyRules(h, in)
		if fp := fingerprint(in); fp != nil && confRank(fp.Confidence) >= confRank(r.Confidence) {
			r = *fp
		}
	}
	// Labels that tell what kind of computer it is, whatever the type.
	if f := ouiFamilyOf(h.MAC); f != nil && f.Type == "" || isQEMUMAC(h.MAC) {
		lbl, who := "Virtual machine (QEMU/KVM)", "QEMU/KVM"
		if f != nil {
			lbl, who = f.Label, f.Company
		}
		r.Evidence = append(r.Evidence, "Network card of a virtual machine ("+who+")")
		if r.Label == "" {
			r.Label = lbl
		}
		if r.Type == typeUnknown || r.Type == typePhone && r.Confidence == confGuess {
			r.Type, r.Confidence = typePC, confLikely
		}
	}
	if r.Label == "" && (r.Type == typePC || r.Type == typeLaptop) {
		r.Label = osLabel(h, in)
	}
	if r.Evidence == nil {
		r.Evidence = []string{}
	}
	return r
}

// osLabel: Windows, Mac or Linux, when the evidence says so.
func osLabel(h *Host, in *fpIn) string {
	switch {
	case strings.Contains(in.vendor, "apple") || in.findSelf([]string{"macbook", "imac", "macmini", "macpro", "macstudio"}) != nil:
		return "Mac"
	case in.open[3389] || in.open[135] || h.Facts["netbios.name"] != "" || in.findName([]string{"desktop-", "laptop-"}) != "":
		return "Windows"
	case in.findName([]string{"ubuntu", "debian", "fedora", "linux", "arch", "mint"}) != "" || in.findSvc([]string{"computer"}) != "":
		return "Linux"
	}
	return ""
}

// hitter finds keywords in what a device says about itself (certain), its services and its
// names (likely), and writes the evidence line.
type hitter struct {
	in    *fpIn
	words map[string]bool // whole words of everything, for hasWord
}

// find returns the confidence and evidence for the first place one of the keywords appears.
func (x hitter) find(label string, kw ...string) (string, string) {
	if t := x.in.findSelf(kw); t != nil {
		return confCertain, sayAs(t)
	}
	if s := x.in.findSvc(kw); s != "" {
		return confLikely, "Offers the “" + s + "” service"
	}
	if n := x.in.findName(kw); n != "" {
		return confLikely, "Its name “" + shorten(n, 50) + "” points to " + label
	}
	return "", ""
}

// word: a whole-word match ("nas" must not match "jonas-pc"), with its evidence.
func (x hitter) word(label string, ws ...string) (string, string) {
	if !hasWord(x.words, ws...) {
		return "", ""
	}
	for _, t := range x.in.self {
		if hasWord(wordSet(t.lower), ws...) {
			return confCertain, sayAs(&t)
		}
	}
	for _, n := range x.in.names {
		if hasWord(wordSet(strings.ToLower(n)), ws...) {
			return confLikely, "Its name “" + shorten(n, 50) + "” points to " + label
		}
	}
	for _, s := range x.in.svc {
		if hasWord(wordSet(strings.ToLower(s)), ws...) {
			return confLikely, "Offers the “" + s + "” service"
		}
	}
	return confLikely, "Its description points to " + label
}

func portsEv(ps ...int) string {
	if len(ps) == 1 {
		return "Open port " + portList(ps)
	}
	return "Open ports " + portList(ps)
}

// classifyRules: the general rules, from the most specific evidence (services, model names) to
// the weakest (maker alone).
func classifyRules(h *Host, in *fpIn) classResult {
	var b strings.Builder
	for _, n := range h.Names {
		b.WriteString(strings.ToLower(n.Name) + " ")
	}
	names := b.String()
	model := strings.ToLower(h.Model)
	svc := strings.ToLower(strings.Join(h.Services, " "))
	vendor := in.vendor
	all := names + " " + model + " " + svc
	if h.SNMP != nil {
		all += " " + strings.ToLower(h.SNMP.Descr+" "+h.SNMP.Enterprise)
	}
	for _, t := range in.self {
		all += " " + t.lower
	}
	words := wordSet(all)
	open := in.open
	x := hitter{in, words}
	res := func(t, c string, ev ...string) classResult {
		out := []string{}
		for _, e := range ev {
			if e != "" {
				out = append(out, e)
			}
		}
		return classResult{Type: t, Confidence: c, Evidence: out}
	}
	madeBy := ""
	if h.Vendor != "" {
		madeBy = "Made by " + h.Vendor
	}
	// kw: keywords anywhere, with evidence; vendorHit: the maker is one of these.
	kw := func(label string, ws ...string) (string, string) { return x.find(label, ws...) }
	vendorIs := func(ws ...string) bool { return vendor != "" && containsAny(vendor, ws...) }
	// withVendor raises a maker-only or port-only hit to likely when both are there.
	both := func(t string, ev ...string) classResult {
		return res(t, confLikely, append([]string{madeBy}, ev...)...)
	}

	ubnt := vendorIs("ubiquiti") || containsAny(all, "unifi", "ubiquiti", "ubnt")
	netVendor := vendorIs(networkVendors...)

	if c, e := kw("an iPhone or iPad", "iphone", "ipad", "ipod"); c == confCertain && containsAny(model, "iphone", "ipad", "ipod") {
		return res(typePhone, c, e)
	}
	if containsAny(model, "macbook") {
		return res(typeLaptop, confCertain, sayAs(&fpText{"model", h.Model, model}))
	}
	if containsAny(model, "imac", "macmini", "mac mini", "macpro", "mac pro", "macstudio", "mac studio") {
		return res(typePC, confCertain, sayAs(&fpText{"model", h.Model, model}))
	}
	if containsAny(model, "audioaccessory", "homepod") {
		return res(typeSpeaker, confCertain, sayAs(&fpText{"model", h.Model, model}))
	}
	if containsAny(model, "appletv") {
		return res(typeTV, confCertain, sayAs(&fpText{"model", h.Model, model}))
	}
	if ubnt {
		t := classifyUbiquiti(all, words, open)
		if h.Facts["ubnt.model"] != "" || h.Facts["ubnt.short"] != "" {
			return res(t, confCertain, "Answers Ubiquiti discovery as “"+shorten(firstNonEmpty(h.Facts["ubnt.model"], h.Facts["ubnt.short"]), 50)+"”")
		}
		if c, e := kw(typeLabels[t], "unifi", "uck", "udm", "usw", "uap", "u6", "u7", "nanohd", "flexhd", "cloudkey", "cloud key", "usg", "uxg", "edge", "us-", "switch", "uvc", "camera", "ap"); c != "" {
			return res(t, c, madeBy, e)
		}
		if t == typeController && open[8443] && open[8080] {
			return both(t, portsEv(8080, 8443))
		}
		return res(t, confGuess, madeBy, "Most Ubiquiti devices at home are access points")
	}
	if c, e := kw("a game console", "nintendo", "playstation", "ps4-", "ps5-", "xbox", "steamdeck", "steam deck"); c != "" {
		return res(typeConsole, c, e)
	}
	if vendorIs("nintendo") {
		return res(typeConsole, confLikely, madeBy)
	}
	// Managed switches: SNMP system description or switch-style names.
	if c, e := kw("a network switch", "jetstream", "procurve", "catalyst", "cloud router switch", "crs3", "swos", "managed switch", "smart switch", "gs108", "gs308", "gs724", "tl-sg", "tl-sx"); c != "" {
		return res(typeSwitch, c, e)
	}
	if c, e := x.word("a network switch", "switch", "usw"); c != "" {
		return res(typeSwitch, c, e)
	}
	if c, e := kw("an access point", "access point", "range extender", "repeater", "orbi satellite", "eap2", "eap6", "eap7"); c != "" {
		return res(typeAP, c, e)
	}
	if c, e := x.word("an access point", "mesh", "deco", "ap", "extender"); c != "" {
		return res(typeAP, c, madeBy, e)
	}
	if c, e := kw("a router", "internetgatewaydevice", "router", "gateway", "fritz!box", "fritzbox", "modem", "routeros", "edgeos", "orbi", "eero", "airport"); c != "" {
		if netVendor && len(open) == 0 {
			return res(typeAP, confGuess, madeBy, e, "Not the gateway and offers nothing: most likely a mesh node or extender")
		}
		return res(typeRouter, c, e)
	}
	camVendor := vendorIs("hikvision", "dahua", "axis", "reolink", "amcrest", "foscam", "uniview", "ezviz", "hanwha")
	if c, e := kw("a camera", "camera", "ipcam", "nvr", "dvr", "doorbell", "webcam"); c != "" {
		return res(typeCamera, c, e)
	}
	if camVendor {
		if open[554] || open[80] || open[8000] {
			return both(typeCamera, portsEv(firstOpen(open, 554, 8000, 80)))
		}
		return res(typeCamera, confGuess, madeBy)
	}
	if c, e := kw("a printer", "printer", "jetdirect", "_ipp", "_pdl-datastream", "laserjet", "officejet", "deskjet", "pixma", "ecotank", "mfc-", "dcp-", "hl-l"); c != "" {
		return res(typePrinter, c, e)
	}
	if vendorIs("brother", "canon", "epson", "lexmark", "kyocera", "ricoh", "xerox") {
		if open[9100] || open[631] || open[515] {
			return both(typePrinter, portsEv(firstOpen(open, 9100, 631, 515)))
		}
		return res(typePrinter, confGuess, madeBy)
	}
	if open[9100] && open[631] {
		return res(typePrinter, confGuess, portsEv(631, 9100)+" (printing)")
	}
	if c, e := kw("a NAS", "diskstation", "rackstation", "synology", "qnap", "truenas", "unraid", "readynas", "mycloud", "openmediavault"); c != "" {
		return res(typeNAS, c, e)
	}
	if c, e := x.word("a NAS", "nas"); c != "" {
		return res(typeNAS, c, e)
	}
	if vendorIs("synology", "qnap", "western digital", "buffalo", "asustor", "terramaster") {
		if open[5000] || open[5001] || open[445] || open[80] || open[443] {
			return both(typeNAS, portsEv(firstOpen(open, 5000, 5001, 445, 443, 80)))
		}
		return res(typeNAS, confGuess, madeBy)
	}
	if open[5000] && open[5001] && open[445] {
		return res(typeNAS, confGuess, portsEv(445, 5000, 5001)+" (file sharing and a NAS web interface)")
	}
	// Speakers before TV: Sonos and friends also speak AirPlay and UPnP media renderer.
	if c, e := kw("a speaker", "sonos", "soundtouch", "bose", "speaker", "soundbar", "play:1", "play:3", "play:5", "harman", "bang & olufsen", "beosound", "marshall"); c != "" {
		return res(typeSpeaker, c, e)
	}
	if vendorIs("sonos", "bose", "harman", "bang & olufsen", "libratone", "bluesound") {
		return res(typeSpeaker, confGuess, madeBy)
	}
	if c, e := kw("a TV or media player", "googlecast", "google cast", "chromecast", "airplay", "apple tv", "roku", "firetv", "fire tv", "bravia", "smarttv", "smart tv", "denon", "yamaha", "media renderer", "mediarenderer", "kodi", "xbox", "playstation"); c != "" {
		return res(typeTV, c, e)
	}
	if c, e := x.word("a TV or media player", "tv", "shield", "receiver", "raop"); c != "" {
		return res(typeTV, c, e)
	}
	if vendorIs("roku", "vestel", "tcl", "hisense", "denon", "nvidia") {
		return res(typeTV, confGuess, madeBy)
	}
	if open[8009] || open[8060] || (open[8001] && open[8002]) {
		p := firstOpen(open, 8009, 8060, 8001)
		if vendor != "" {
			return both(typeTV, portsEv(p)+" (TV / cast remote control)")
		}
		return res(typeTV, confGuess, portsEv(p)+" (TV / cast remote control)")
	}
	if c, e := kw("a phone or tablet", "iphone", "ipad", "android", "galaxy", "pixel", "redmi", "oneplus", "phone", "tablet", "huawei-p", "_companion-link"); c != "" {
		return res(typePhone, c, e)
	}
	if open[62078] {
		return res(typePhone, confLikely, "Port 62078 open (iPhone / iPad sync service)")
	}
	if c, e := kw("a laptop", "macbook", "laptop", "notebook", "thinkpad", "-nb", "zenbook", "vivobook", "surface", "elitebook", "latitude"); c != "" {
		return res(typeLaptop, c, e)
	}
	if c, e := x.word("a laptop", "xps", "yoga"); c != "" {
		return res(typeLaptop, c, e)
	}
	if c, e := kw("a smart home device", "shelly", "tasmota", "esphome", "esp_", "esp-", "espressif", "tuya", "smart plug", "bulb", "alexa", "home assistant", "homeassistant", "thermostat", "sensor", "_hap", "homekit", "zigbee", "vacuum", "roborock", "dreame", "air purifier", "kasa"); c != "" {
		return res(typeIoT, c, e)
	}
	if c, e := x.word("a smart home device", "plug", "hue", "nest", "echo", "matter"); c != "" {
		return res(typeIoT, c, e)
	}
	if vendorIs("espressif", "tuya", "shelly", "philips hue", "ring", "ecobee", "xiaomi", "amazon", "itead", "broadlink", "lifx", "wiz", "roborock", "nest") {
		return res(typeIoT, confGuess, madeBy)
	}
	if open[1883] || open[8123] {
		p := firstOpen(open, 8123, 1883)
		what := " (MQTT)"
		if p == 8123 {
			what = " (Home Assistant)"
		}
		return res(typeIoT, confGuess, portsEv(p)+what)
	}
	if c, e := kw("a PC", "desktop-", "-pc", "workstation", "imac", "mac-mini", "macmini", "mac pro", "windows", "_smb", "_rdp", "ubuntu"); c != "" {
		return res(typePC, c, e)
	}
	if open[3389] {
		return res(typePC, confGuess, "Port 3389 open (Remote Desktop)")
	}
	if open[135] && open[445] {
		return res(typePC, confGuess, "Ports 135 and 445 open (Windows file sharing)")
	}
	if vendorIs("apple") {
		if h.MAC != "" && isPrivateMAC(h.MAC) {
			return res(typePhone, confGuess, madeBy, "Uses a private (randomised) address, as iPhones and iPads do")
		}
		return res(typeUnknown, confGuess, madeBy+"; Apple's address blocks are shared by all its products")
	}
	if h.Vendor == "Private address" {
		return res(typePhone, confGuess, "Uses a private (randomised) address, as phones and tablets do on Wi-Fi")
	}
	if vendorIs("samsung", "lg", "sony", "panasonic", "philips", "sharp") {
		return res(typeTV, confGuess, madeBy+" (a TV is the most common networked device of this maker)")
	}
	if netVendor {
		// Not the gateway: an access point, mesh node or extender.
		return res(typeAP, confGuess, madeBy, "Not the gateway: most likely an access point or mesh node")
	}
	if vendorIs("micro-star", "gigabyte", "asrock", "intel", "dell", "lenovo", "hp", "asus", "realtek", "lcfc", "msi") {
		return res(typePC, confGuess, madeBy)
	}
	if vendorIs("raspberry pi") {
		return res(typeBoard, confLikely, madeBy)
	}
	if madeBy != "" {
		return res(typeUnknown, confGuess, madeBy+"; nothing else identifies it")
	}
	return res(typeUnknown, confGuess, "Nothing identifies it")
}

func firstOpen(open map[int]bool, ps ...int) int {
	for _, p := range ps {
		if open[p] {
			return p
		}
	}
	return ps[0]
}

// classifyUbiquiti sorts UniFi / Ubiquiti devices that are not the gateway.
func classifyUbiquiti(all string, words map[string]bool, open map[int]bool) string {
	switch {
	case containsAny(all, "cloudkey", "cloud key", "uck-", "uck ", "unvr", "unifi os server", "unifi-os", "udm", "network video recorder", "unifi controller", "network application") ||
		hasWord(words, "uck", "udm", "unvr", "ucg") || (open[8443] && open[8080]):
		return typeController
	case containsAny(all, "usg", "uxg", "edgerouter", "edgeos", "security gateway"):
		return typeRouter
	case containsAny(all, "usw", "us-8", "us-16", "us-24", "us-48", "us8", "us16", "us24", "us48", "unifi switch", "edgeswitch", "flex mini", "usmini") || hasWord(words, "switch", "us"):
		return typeSwitch
	case containsAny(all, "camera", "uvc", "g3-", "g4-", "g5-", "doorbell"):
		return typeCamera
	}
	// UAP, U6, U7, nanoHD, FlexHD, "AP" names, and anything else: access point.
	return typeAP
}

// isPlayStationMAC: Sony Interactive Entertainment's address blocks (generated from the IEEE list,
// see fingerprints.go). The short vendor name is just "Sony", which is also on TVs.
func isPlayStationMAC(mac string) bool {
	f := ouiFamilyOf(mac)
	return f != nil && f.Key == "sony-interactive"
}
