package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Bonjour / mDNS discovery. Queries go to 224.0.0.251:5353 from an ordinary (non-5353) port,
// so responders answer us directly by unicast ("legacy unicast", RFC 6762 section 6.7).
// Every answer is credited to the address it came from.

const mdnsGroup = "224.0.0.251:5353"

// Service types asked for, with the label shown in the detail panel.
var mdnsTypes = map[string]string{
	"_http._tcp":              "Web page",
	"_googlecast._tcp":        "Google Cast",
	"_airplay._tcp":           "AirPlay",
	"_raop._tcp":              "AirPlay audio",
	"_ipp._tcp":               "Printer (IPP)",
	"_ipps._tcp":              "Printer (IPPS)",
	"_printer._tcp":           "Printer (LPD)",
	"_pdl-datastream._tcp":    "Printer (raw)",
	"_smb._tcp":               "Shared folders (SMB)",
	"_afpovertcp._tcp":        "Apple file sharing",
	"_device-info._tcp":       "",
	"_hap._tcp":               "HomeKit",
	"_companion-link._tcp":    "Apple device",
	"_spotify-connect._tcp":   "Spotify Connect",
	"_ssh._tcp":               "SSH",
	"_sftp-ssh._tcp":          "SFTP",
	"_rfb._tcp":               "Screen sharing",
	"_scanner._tcp":           "Scanner",
	"_uscan._tcp":             "Scanner",
	"_home-assistant._tcp":    "Home Assistant",
	"_esphomelib._tcp":        "ESPHome",
	"_matter._tcp":            "Matter",
	"_amzn-wplay._tcp":        "Amazon Fire TV",
	"_androidtvremote2._tcp":  "Android TV",
	"_sonos._tcp":             "Sonos",
	"_workstation._tcp":       "Computer",
	"_plexmediasvr._tcp":      "Plex Media Server",
	"_services._dns-sd._udp":  "",
	"_adisk._tcp":             "Time Machine disk",
	"_mediaremotetv._tcp":     "Apple TV remote",
	"_nvstream_dbd._tcp":      "NVIDIA GameStream",
	"_ewelink._tcp":           "eWeLink smart device",
	"_shelly._tcp":            "Shelly",
	"_elg._tcp":               "Elgato",
	"_printer-service._tcp":   "Printer",
	"_daap._tcp":              "iTunes sharing",
	"_touch-able._tcp":        "Apple remote",
	"_teamviewer._tcp":        "TeamViewer",
	"_googlezone._tcp":        "Google Home group",
	"_meshcop._udp":           "Thread border router",
	"_trel._udp":              "Thread",
	"_hue._tcp":               "Philips Hue",
	"_nut._tcp":               "UPS monitor",
	"_qdiscover._tcp":         "QNAP",
	"_xbmc-jsonrpc-h._tcp":    "Kodi",
	"_airport._tcp":           "AirPort base station",
	"_rdlink._tcp":            "Apple device",
	"_apple-mobdev2._tcp":     "iPhone / iPad sync",
	"_dns-sd._udp":            "",
	"_ipp-tls._tcp":           "Printer (IPP)",
	"_privet._tcp":            "Google Cloud Print",
	"_soundtouch._tcp":        "Bose SoundTouch",
	"_bose._tcp":              "Bose",
	"_axis-video._tcp":        "Axis camera",
	"_amazonecho-remote._tcp": "Amazon Echo",
	"_homekit._tcp":           "HomeKit",
	"_viziocast._tcp":         "Vizio Cast",
	"_ftp._tcp":               "FTP",
	"_telnet._tcp":            "Telnet",
	"_nfs._tcp":               "NFS",
	"_webdav._tcp":            "WebDAV",
	"_https._tcp":             "Web page (HTTPS)",
	"_rtsp._tcp":              "RTSP video",
	"_spotify._tcp":           "Spotify",
	"_miio._udp":              "Xiaomi smart device",
	"_lutron._tcp":            "Lutron",
	"_wled._tcp":              "WLED lights",
	"_ecobee._tcp":            "ecobee",
	"_sleep-proxy._udp":       "Bonjour sleep proxy",
	"_netatmo._tcp":           "Netatmo",
	"_hap._udp":               "HomeKit (Thread)",
	"_ptp._tcp":               "Camera (PTP)",
	"_ipps-3d._tcp":           "3D printer",
	"_octoprint._tcp":         "OctoPrint",
	"_mqtt._tcp":              "MQTT broker",
	"_coap._udp":              "CoAP",
	"_raop-airplay._tcp":      "AirPlay",
	"_androidtvremote._tcp":   "Android TV",
	"_nvstream._tcp":          "NVIDIA GameStream",
	"_steam._tcp":             "Steam",
	"_sonos-api._tcp":         "Sonos",
}

// Types asked for in the first round. More types learned from _services._dns-sd._udp follow.
var mdnsFirstRound = []string{"_services._dns-sd._udp", "_http._tcp", "_googlecast._tcp", "_airplay._tcp",
	"_ipp._tcp", "_smb._tcp", "_device-info._tcp", "_raop._tcp", "_companion-link._tcp", "_hap._tcp",
	"_printer._tcp", "_workstation._tcp", "_home-assistant._tcp", "_ipps._tcp"}

// PassiveInfo is what mDNS and UPnP announced about one address.
type PassiveInfo struct {
	Names    []NameEntry
	Services []string
	Model    string
	Via      string
	Facts    map[string]string // raw announcement data for device recognition (1.2)
}

func (pi *PassiveInfo) setFact(k, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if pi.Facts == nil {
		pi.Facts = map[string]string{}
	}
	if len(v) > 200 {
		v = v[:200]
	}
	pi.Facts[k] = v
}

// txtFactKeys are the Bonjour TXT keys kept for recognition (by service type).
var txtFactKeys = map[string]bool{"model": true, "md": true, "ty": true, "product": true, "vendor": true, "version": true,
	"version_major": true, "version_minor": true, "version_build": true, "base_url": true, "internal_url": true,
	"location_name": true, "fn": true, "osxvers": true, "admin_port": true, "secure_admin_port": true, "note": true,
	"usb_mfg": true, "usb_mdl": true, "mfg": true, "rp": true, "manufacturer": true, "serialnumber": false}

type passiveSet struct {
	mu   sync.Mutex
	byIP map[string]*PassiveInfo
}

func newPassiveSet() *passiveSet { return &passiveSet{byIP: map[string]*PassiveInfo{}} }

func (p *passiveSet) get(ip string) *PassiveInfo {
	pi := p.byIP[ip]
	if pi == nil {
		pi = &PassiveInfo{}
		p.byIP[ip] = pi
	}
	return pi
}

func (pi *PassiveInfo) addName(src, name string) {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	if name == "" {
		return
	}
	for _, n := range pi.Names {
		if n.Source == src && strings.EqualFold(n.Name, name) {
			return
		}
	}
	pi.Names = append(pi.Names, NameEntry{src, name})
}

func (pi *PassiveInfo) addService(s string) {
	if s == "" {
		return
	}
	for _, x := range pi.Services {
		if x == s {
			return
		}
	}
	pi.Services = append(pi.Services, s)
}

// snapshot copies the info for one IP (nil if nothing is known).
func (p *passiveSet) snapshot(ip string) *PassiveInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	pi := p.byIP[ip]
	if pi == nil {
		return nil
	}
	c := *pi
	c.Names = append([]NameEntry(nil), pi.Names...)
	c.Services = append([]string(nil), pi.Services...)
	if pi.Facts != nil {
		c.Facts = make(map[string]string, len(pi.Facts))
		for k, v := range pi.Facts {
			c.Facts[k] = v
		}
	}
	return &c
}

func (p *passiveSet) ips() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.byIP))
	for ip := range p.byIP {
		out = append(out, ip)
	}
	return out
}

// serviceTypeOf splits "Living Room._googlecast._tcp.local" into instance and type.
func serviceTypeOf(name string) (instance, typ string) {
	name = strings.TrimSuffix(strings.TrimSuffix(name, "."), ".local")
	for _, proto := range []string{"._tcp", "._udp"} {
		i := strings.LastIndex(name, proto)
		if i < 0 || i+len(proto) != len(name) {
			continue
		}
		head := name[:i]
		j := strings.LastIndex(head, "._")
		if j < 0 {
			if strings.HasPrefix(head, "_") {
				return "", head + proto
			}
			return "", ""
		}
		return head[:j], head[j+1:] + proto
	}
	return "", ""
}

// applyMDNS records one mDNS reply from src. It returns service types learned from
// _services._dns-sd._udp answers, so the caller can ask for them too.
func (p *passiveSet) applyMDNS(src string, rrs []dnsRR) (learned []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pi := p.get(src)
	pi.Via = "mdns"
	var friendly, host []string
	for _, rr := range rrs {
		switch rr.Type {
		case dnsTypePTR:
			if strings.HasPrefix(rr.Name, "_services._dns-sd._udp") {
				_, t := serviceTypeOf(rr.Target)
				if t != "" {
					learned = append(learned, t)
				}
				continue
			}
			if strings.HasSuffix(rr.Name, ".in-addr.arpa") {
				host = append(host, rr.Target)
				continue
			}
			inst, t := serviceTypeOf(rr.Target)
			if t == "" {
				continue
			}
			if lbl, ok := mdnsTypes[t]; ok {
				pi.addService(lbl)
			} else {
				pi.addService(t)
			}
			if inst != "" && t != "_device-info._tcp" && t != "_sleep-proxy._udp" {
				friendly = append(friendly, cleanInstance(inst))
			}
		case dnsTypeSRV:
			if rr.Target != "" {
				host = append(host, rr.Target)
			}
			inst, t := serviceTypeOf(rr.Name)
			if lbl, ok := mdnsTypes[t]; ok && t != "" {
				pi.addService(lbl)
			}
			if inst != "" && t != "_device-info._tcp" && t != "_sleep-proxy._udp" {
				friendly = append(friendly, cleanInstance(inst))
			}
		case dnsTypeTXT:
			_, t := serviceTypeOf(rr.Name)
			if t != "" {
				for k, v := range rr.TXT {
					if txtFactKeys[k] {
						pi.setFact("mdns:"+t+":"+k, v)
					}
				}
			}
			if v := rr.TXT["fn"]; v != "" { // Google Cast friendly name
				friendly = append([]string{v}, friendly...)
			}
			for _, k := range []string{"md", "model", "ty", "usb_mdl", "product"} {
				if v := strings.Trim(rr.TXT[k], "()"); v != "" && pi.Model == "" {
					pi.Model = v
				}
			}
			if t == "_device-info._tcp" {
				if v := rr.TXT["model"]; v != "" {
					pi.Model = v
				}
			}
		case dnsTypeA:
			if rr.A.IsValid() && rr.A.String() == src {
				host = append(host, rr.Name)
			}
		}
	}
	for _, f := range friendly {
		pi.addName("mdns", f)
	}
	for _, h := range host {
		pi.addName("mdns", h)
	}
	return learned
}

// cleanInstance removes the "@" prefixes and MAC suffixes some devices put in instance names.
func cleanInstance(s string) string {
	s = strings.ReplaceAll(s, `\032`, " ")
	s = strings.ReplaceAll(s, `\.`, ".")
	if i := strings.Index(s, "@"); i >= 0 && i < len(s)-1 && i <= 13 { // "A1B2C3D4E5F6@Living Room" (AirPlay audio)
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

// browseMDNS sends Bonjour queries from each local address and collects answers until ctx
// ends or the wait is over. inScope filters which senders are kept.
func browseMDNS(ctx context.Context, locals []netip.Addr, wait time.Duration, ps *passiveSet, inScope func(string) bool) {
	var wg sync.WaitGroup
	for _, l := range locals {
		wg.Add(1)
		go func(local netip.Addr) {
			defer wg.Done()
			browseMDNSOn(ctx, local, wait, ps, inScope)
		}(l)
	}
	wg.Wait()
}

func browseMDNSOn(ctx context.Context, local netip.Addr, wait time.Duration, ps *passiveSet, inScope func(string) bool) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local.AsSlice()})
	if err != nil {
		return
	}
	defer conn.Close()
	setMulticastIFFn(conn, local)
	dst, _ := net.ResolveUDPAddr("udp4", mdnsGroup)
	asked := map[string]bool{}
	send := func(types []string) {
		var qs []dnsQuestion
		for _, t := range types {
			if asked[t] || len(asked) > 60 {
				continue
			}
			asked[t] = true
			qs = append(qs, dnsQuestion{t + ".local", dnsTypePTR})
			if len(qs) == 14 {
				_, _ = conn.WriteToUDP(buildDNSQuery(0, qs, true), dst)
				qs = nil
			}
		}
		if len(qs) > 0 {
			_, _ = conn.WriteToUDP(buildDNSQuery(0, qs, true), dst)
		}
	}
	send(mdnsFirstRound)
	end := time.Now().Add(wait)
	resend := time.Now().Add(wait / 3)
	var pending []string
	buf := make([]byte, 9000)
	for time.Now().Before(end) && ctx.Err() == nil {
		_ = conn.SetReadDeadline(minTime(end, time.Now().Add(250*time.Millisecond)))
		n, from, err := conn.ReadFromUDP(buf)
		if err == nil {
			src := from.IP.String()
			if inScope == nil || inScope(src) {
				if rrs, perr := parseDNSResponse(buf[:n]); len(rrs) > 0 {
					_ = perr
					pending = append(pending, ps.applyMDNS(src, rrs)...)
				}
			}
		}
		if !resend.IsZero() && time.Now().After(resend) {
			// Second round: types learned from the meta query, and the first round again
			// (mDNS loses packets on busy Wi-Fi).
			for k := range asked {
				delete(asked, k)
			}
			send(append(append([]string{}, mdnsFirstRound...), pending...))
			pending = nil
			resend = time.Time{}
		} else if len(pending) > 0 && resend.IsZero() {
			send(pending)
			pending = nil
		}
	}
}
