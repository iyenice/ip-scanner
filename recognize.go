package main

import (
	"strconv"
	"strings"
)

// Device recognition (1.2): a "<Kind>" card for the detail panel, built only from what the
// device announces (UPnP, Bonjour TXT, Ubiquiti discovery, ONVIF, MNDP, NetBIOS, web title).
// IP Scanner never signs in to a device.

// KindCard is shown in the detail panel like the Integrations mockup.
type KindCard struct {
	Kind      string      `json:"kind"`                // "Synology NAS", "Sonos", "UniFi access point", ...
	Title     string      `json:"title"`               // e.g. model or name
	Fields    [][2]string `json:"fields"`              // label, value
	Note      string      `json:"note,omitempty"`      // one sentence under the fields
	LinkLabel string      `json:"linkLabel,omitempty"` // "Open web interface", "Open DSM", "Browse shares"
	LinkPort  int         `json:"linkPort,omitempty"`  // open TCP port the link uses (validated by /api/action)
}

func (k *KindCard) add(label, value string) {
	value = strings.TrimSpace(value)
	if value != "" {
		k.Fields = append(k.Fields, [2]string{label, value})
	}
}

// fact returns the first non-empty fact among keys.
func fact(h *Host, keys ...string) string {
	for _, k := range keys {
		if v := h.Facts[k]; v != "" {
			return v
		}
	}
	return ""
}

// mdnsFact finds key in the TXT record of any service type.
func mdnsFact(h *Host, key string) string {
	best := ""
	for k, v := range h.Facts {
		if strings.HasPrefix(k, "mdns:") && strings.HasSuffix(k, ":"+key) && v != "" {
			if best == "" || k < best { // deterministic
				best = k
			}
		}
	}
	if best == "" {
		return ""
	}
	return h.Facts[best]
}

// bestWebPort picks the port for "Open web interface": preferred ports first, HTTPS before
// HTTP on the same family, Plex last.
func bestWebPort(h *Host, prefer ...int) int {
	open := map[int]bool{}
	for _, p := range h.Ports {
		if p.Proto == "" && isWebAction(p.Action) {
			open[p.Port] = true
		}
	}
	for _, p := range append(prefer, 443, 80, 8443, 8080, 5001, 5000, 8000, 8008, 8081, 8888, 9443, 8123, 3000, 9000, 81, 591, 631) {
		if open[p] {
			return p
		}
	}
	for _, p := range h.Ports {
		if open[p.Port] && p.Port != 32400 {
			return p.Port
		}
	}
	return 0
}

func (k *KindCard) webLink(h *Host, label string, prefer ...int) {
	if p := bestWebPort(h, prefer...); p != 0 {
		k.LinkLabel, k.LinkPort = label, p
		scheme := "http"
		if hp := h.hasOpen(p); hp != nil && hp.Action == actOpenHTTPS {
			scheme = "https"
		}
		k.add("Web interface", scheme+"://"+h.IP+":"+strconv.Itoa(p))
	}
}

func hasTCP(h *Host, p int) bool { return h.hasOpen(p) != nil }

func displayNameOf(h *Host) string {
	if h.Custom != "" {
		return h.Custom
	}
	if h.Name != "" {
		return h.Name
	}
	return h.IP
}

// recognize builds the card; nil when nothing specific is known.
func recognize(h *Host) *KindCard {
	vendor := strings.ToLower(h.Vendor)
	upnpMaker := strings.ToLower(fact(h, "upnp.manufacturer"))
	switch {
	case fact(h, "ubnt.model") != "" || (strings.Contains(vendor, "ubiquiti") && h.Type != typeUnknown):
		return recognizeUniFi(h)
	case fact(h, "mndp.identity", "mndp.board") != "":
		k := &KindCard{Kind: "MikroTik", Title: fact(h, "mndp.identity")}
		k.add("Board", fact(h, "mndp.board"))
		k.add("RouterOS", fact(h, "mndp.version"))
		k.add("Found by", "MikroTik discovery")
		k.webLink(h, "Open web interface")
		return k
	case strings.Contains(vendor, "sonos") || strings.Contains(upnpMaker, "sonos"):
		k := &KindCard{Kind: "Sonos", Title: displayNameOf(h)}
		k.add("Room", fact(h, "upnp.room"))
		model := fact(h, "upnp.display", "upnp.model")
		model = strings.TrimPrefix(model, "Sonos ")
		k.add("Model", model)
		k.add("Software", fact(h, "upnp.software"))
		k.add("Found by", "UPnP")
		k.webLink(h, "Open web interface")
		return k
	case isSynology(h):
		model := firstNonEmpty(mdnsFact(h, "model"), fact(h, "upnp.model"))
		k := &KindCard{Kind: "Synology NAS", Title: firstNonEmpty(model, displayNameOf(h))}
		if maj := mdnsFact(h, "version_major"); maj != "" {
			v := maj
			if mi := mdnsFact(h, "version_minor"); mi != "" {
				v += "." + mi
			}
			if b := mdnsFact(h, "version_build"); b != "" {
				v += " (build " + b + ")"
			}
			k.add("DSM", v)
		}
		k.add("Model", model)
		k.add("Services", synologyServices(h))
		k.webLink(h, "Open DSM", 5000, 5001)
		return k
	case h.Type == typePrinter:
		model := strings.Trim(firstNonEmpty(mdnsFact(h, "ty"), mdnsFact(h, "product"), mdnsFact(h, "usb_mdl"), h.Model), "() ")
		k := &KindCard{Kind: "Printer", Title: firstNonEmpty(model, displayNameOf(h))}
		k.add("Model", model)
		if mdnsFact(h, "ty") != "" || mdnsFact(h, "product") != "" {
			k.add("Found by", "Bonjour (_ipp._tcp)")
		}
		var via []string
		if hasTCP(h, 631) {
			via = append(via, "IPP 631")
		}
		if hasTCP(h, 9100) {
			via = append(via, "raw 9100")
		}
		if hasTCP(h, 515) {
			via = append(via, "LPD 515")
		}
		k.add("Prints via", strings.Join(via, ", "))
		k.webLink(h, "Open web interface", 80, 443)
		return k
	case fact(h, "onvif.hardware", "onvif.name") != "" || h.Type == typeCamera:
		k := &KindCard{Kind: "IP camera", Title: displayNameOf(h)}
		maker := firstNonEmpty(fact(h, "onvif.maker"), h.Vendor)
		k.add("Maker · model", strings.TrimSpace(maker+" "+fact(h, "onvif.hardware")))
		if fact(h, "onvif.hardware", "onvif.name") != "" {
			k.add("Found by", "ONVIF discovery")
		}
		if hasTCP(h, 554) {
			k.add("Video", "RTSP on 554")
		}
		k.webLink(h, "Open web interface")
		return k
	case mdnsFact(h, "base_url") != "" || mdnsFact(h, "location_name") != "" || containsAny(strings.ToLower(strings.Join(h.Services, " ")), "home assistant"):
		k := &KindCard{Kind: "Home Assistant", Title: firstNonEmpty(mdnsFact(h, "location_name"), displayNameOf(h))}
		k.add("Version", mdnsFact(h, "version"))
		k.add("Address", firstNonEmpty(mdnsFact(h, "internal_url"), mdnsFact(h, "base_url")))
		k.add("Found by", "Bonjour (_home-assistant._tcp)")
		k.webLink(h, "Open web interface", 8123)
		return k
	case isApple(h):
		model := firstNonEmpty(fact(h, "mdns:_device-info._tcp:model"), mdnsFact(h, "model"))
		k := &KindCard{Kind: "Apple", Title: displayNameOf(h)}
		if model != "" {
			if f := appleModelName(model); f != "" {
				k.add("Model", f+" ("+model+")")
			} else {
				k.add("Model", model)
			}
		}
		if len(h.Services) > 0 {
			k.add("Bonjour", strings.Join(h.Services, ", "))
		}
		k.webLink(h, "Open web interface")
		if k.LinkPort == 0 && (h.Type == typePhone || isPrivateMAC(h.MAC)) {
			k.Note = "No web interface. Phones with private Wi-Fi addresses only show what they announce."
		}
		return k
	case isWindows(h):
		k := &KindCard{Kind: "Windows PC", Title: displayNameOf(h)}
		comp := fact(h, "netbios.name")
		if g := fact(h, "netbios.group"); g != "" && comp != "" {
			comp += " · " + g
		}
		k.add("Computer", comp)
		if hasTCP(h, 3389) {
			k.add("Remote Desktop", "On (port 3389)")
		} else if h.PortsScanned {
			k.add("Remote Desktop", "Off")
		}
		if hasTCP(h, 445) {
			k.LinkLabel, k.LinkPort = "Browse shares", 445
		}
		return k
	}
	return nil
}

func recognizeUniFi(h *Host) *KindCard {
	kind := map[string]string{typeAP: "UniFi access point", typeSwitch: "UniFi switch", typeController: "UniFi controller",
		typeRouter: "UniFi gateway", typeCamera: "UniFi camera"}[h.Type]
	if kind == "" {
		kind = "Ubiquiti device"
	}
	k := &KindCard{Kind: kind, Title: displayNameOf(h)}
	k.add("Model", firstNonEmpty(fact(h, "ubnt.model"), fact(h, "ubnt.short")))
	fw := fact(h, "ubnt.firmware")
	if fw != "" {
		fw = ubntFirmwareShort(fw)
	}
	k.add("Firmware", fw)
	if fact(h, "ubnt.model") != "" {
		k.add("Found by", "UniFi discovery")
	}
	k.webLink(h, "Open web interface", 443, 8443)
	return k
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func isSynology(h *Host) bool {
	if strings.Contains(strings.ToLower(h.Vendor), "synology") || strings.EqualFold(mdnsFact(h, "vendor"), "synology") ||
		strings.Contains(strings.ToLower(fact(h, "upnp.manufacturer")), "synology") {
		return true
	}
	for _, p := range h.Ports {
		if strings.Contains(strings.ToLower(p.Detail), "synology") {
			return true
		}
	}
	return false
}

func synologyServices(h *Host) string {
	var s []string
	add := func(v string) {
		for _, x := range s {
			if x == v {
				return
			}
		}
		s = append(s, v)
	}
	if hasTCP(h, 445) || hasTCP(h, 139) {
		add("SMB")
	}
	if hasTCP(h, 32400) {
		add("Plex")
	}
	if hasTCP(h, 22) {
		add("SSH")
	}
	if hasTCP(h, 2049) {
		add("NFS")
	}
	if hasTCP(h, 548) {
		add("AFP")
	}
	if hasTCP(h, 9900) || hasTCP(h, 9901) {
		add("Surveillance Station")
	}
	for _, sv := range h.Services {
		if strings.Contains(sv, "Time Machine") {
			add("Time Machine")
		}
	}
	return strings.Join(s, ", ")
}

func isApple(h *Host) bool {
	if strings.Contains(strings.ToLower(h.Vendor), "apple") {
		return true
	}
	m := fact(h, "mdns:_device-info._tcp:model")
	if m != "" && appleModelName(m) != "" {
		return true
	}
	for _, sv := range h.Services {
		if sv == "Apple device" || sv == "iPhone / iPad sync" {
			return true
		}
	}
	return false
}

func isWindows(h *Host) bool {
	if h.Type != typePC && h.Type != typeLaptop {
		return false
	}
	return fact(h, "netbios.name") != "" || hasTCP(h, 3389) || (hasTCP(h, 135) && hasTCP(h, 445))
}

// appleModelName turns Apple model identifiers into names people know (common models only).
func appleModelName(id string) string {
	if n, ok := appleModels[id]; ok {
		return n
	}
	low := strings.ToLower(id)
	switch {
	case strings.HasPrefix(low, "iphone"):
		return "iPhone"
	case strings.HasPrefix(low, "ipad"):
		return "iPad"
	case strings.HasPrefix(low, "macbookpro"):
		return "MacBook Pro"
	case strings.HasPrefix(low, "macbookair"):
		return "MacBook Air"
	case strings.HasPrefix(low, "imac"):
		return "iMac"
	case strings.HasPrefix(low, "macmini"):
		return "Mac mini"
	case strings.HasPrefix(low, "appletv"):
		return "Apple TV"
	case strings.HasPrefix(low, "audioaccessory"):
		return "HomePod"
	case strings.HasPrefix(low, "watch"):
		return "Apple Watch"
	}
	return ""
}

var appleModels = map[string]string{
	"iPhone12,1": "iPhone 11", "iPhone12,3": "iPhone 11 Pro", "iPhone12,5": "iPhone 11 Pro Max", "iPhone12,8": "iPhone SE (2nd gen)",
	"iPhone13,1": "iPhone 12 mini", "iPhone13,2": "iPhone 12", "iPhone13,3": "iPhone 12 Pro", "iPhone13,4": "iPhone 12 Pro Max",
	"iPhone14,4": "iPhone 13 mini", "iPhone14,5": "iPhone 13", "iPhone14,2": "iPhone 13 Pro", "iPhone14,3": "iPhone 13 Pro Max",
	"iPhone14,6": "iPhone SE (3rd gen)", "iPhone14,7": "iPhone 14", "iPhone14,8": "iPhone 14 Plus",
	"iPhone15,2": "iPhone 14 Pro", "iPhone15,3": "iPhone 14 Pro Max", "iPhone15,4": "iPhone 15", "iPhone15,5": "iPhone 15 Plus",
	"iPhone16,1": "iPhone 15 Pro", "iPhone16,2": "iPhone 15 Pro Max", "iPhone17,1": "iPhone 16 Pro", "iPhone17,2": "iPhone 16 Pro Max",
	"iPhone17,3": "iPhone 16", "iPhone17,4": "iPhone 16 Plus", "iPhone17,5": "iPhone 16e",
	"iPhone18,1": "iPhone 17 Pro", "iPhone18,2": "iPhone 17 Pro Max", "iPhone18,3": "iPhone 17", "iPhone18,4": "iPhone Air",
	"iPad13,18": "iPad (10th gen)", "iPad13,16": "iPad Air (5th gen)", "iPad14,3": "iPad Pro 11-inch (4th gen)", "iPad14,8": "iPad Air 11-inch (M2)",
	"iPad16,3": "iPad Pro 11-inch (M4)", "iPad15,7": "iPad (A16)",
	"MacBookPro18,1": "MacBook Pro 16-inch (M1 Pro)", "MacBookPro18,3": "MacBook Pro 14-inch (M1 Pro)", "Mac14,7": "MacBook Pro 13-inch (M2)",
	"Mac14,2": "MacBook Air (M2)", "Mac14,15": "MacBook Air 15-inch (M2)", "Mac15,12": "MacBook Air 13-inch (M3)", "Mac15,3": "MacBook Pro 14-inch (M3)",
	"MacBookAir10,1": "MacBook Air (M1)", "Macmini9,1": "Mac mini (M1)", "Mac14,3": "Mac mini (M2)", "Mac16,10": "Mac mini (M4)",
	"iMac21,1": "iMac 24-inch (M1)", "Mac15,4": "iMac 24-inch (M3)", "Mac13,1": "Mac Studio (M1 Max)",
	"AppleTV6,2": "Apple TV 4K", "AppleTV11,1": "Apple TV 4K (2nd gen)", "AppleTV14,1": "Apple TV 4K (3rd gen)",
	"AudioAccessory1,1": "HomePod", "AudioAccessory5,1": "HomePod mini", "AudioAccessory6,1": "HomePod (2nd gen)",
}
