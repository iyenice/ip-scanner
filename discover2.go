package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// More announcement-based recognition (1.2), all read-only:
//   - ONVIF WS-Discovery Probe to 239.255.255.250:3702 (IP cameras),
//   - MikroTik Neighbor Discovery (MNDP, UDP 5678).

const wsDiscoveryGroup = "239.255.255.250:3702"

func buildWSProbe() []byte {
	id := randBytes(16)
	uuid := strings.ToLower(itoaHex(id[:4]) + "-" + itoaHex(id[4:6]) + "-" + itoaHex(id[6:8]) + "-" + itoaHex(id[8:10]) + "-" + itoaHex(id[10:16]))
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
		`<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">` +
		`<e:Header><w:MessageID>uuid:` + uuid + `</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>` +
		`<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>` +
		`<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>`)
}

func itoaHex(b []byte) string {
	const hx = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hx[c>>4], hx[c&15])
	}
	return string(out)
}

// OnvifInfo is what a camera says in its ProbeMatch.
type OnvifInfo struct {
	Name     string
	Hardware string
	Maker    string
	XAddrs   []string
	Types    string
}

// parseProbeMatch reads Scopes, XAddrs and Types from a WS-Discovery ProbeMatches message.
func parseProbeMatch(b []byte) (OnvifInfo, error) {
	var info OnvifInfo
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var cur string
	sawMatch := false
	for i := 0; i < 5000; i++ {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = t.Name.Local
			if cur == "ProbeMatch" {
				sawMatch = true
			}
		case xml.EndElement:
			cur = ""
		case xml.CharData:
			txt := strings.TrimSpace(string(t))
			if txt == "" {
				continue
			}
			switch cur {
			case "Scopes":
				for _, sc := range strings.Fields(txt) {
					low := strings.ToLower(sc)
					val := func(prefix string) string {
						v := sc[len(prefix):]
						if u, err := url.PathUnescape(v); err == nil {
							v = u
						}
						return cleanBanner(strings.ReplaceAll(v, "_", " "))
					}
					switch {
					case strings.HasPrefix(low, "onvif://www.onvif.org/name/"):
						info.Name = val("onvif://www.onvif.org/name/")
					case strings.HasPrefix(low, "onvif://www.onvif.org/hardware/"):
						info.Hardware = val("onvif://www.onvif.org/hardware/")
					case strings.HasPrefix(low, "onvif://www.onvif.org/mfr/"):
						info.Maker = val("onvif://www.onvif.org/mfr/")
					case strings.HasPrefix(low, "onvif://www.onvif.org/manufacturer/"):
						info.Maker = val("onvif://www.onvif.org/manufacturer/")
					}
				}
			case "XAddrs":
				info.XAddrs = append(info.XAddrs, strings.Fields(txt)...)
			case "Types":
				info.Types = cleanBanner(txt)
			}
		}
	}
	if !sawMatch {
		return info, errors.New("not a ProbeMatch")
	}
	return info, nil
}

// xaddrHost returns the IPv4 host of the first XAddr ("http://192.168.2.64/onvif/device_service").
func (o OnvifInfo) xaddrHost() string {
	for _, x := range o.XAddrs {
		u, err := url.Parse(x)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Is4() {
			return a.String()
		}
	}
	return ""
}

// discoverONVIF sends one Probe per local address and records answering cameras.
func discoverONVIF(ctx context.Context, locals []netip.Addr, wait time.Duration, ps *passiveSet, inScope func(string) bool) {
	var wg sync.WaitGroup
	for _, l := range locals {
		wg.Add(1)
		go func(local netip.Addr) {
			defer wg.Done()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local.AsSlice()})
			if err != nil {
				return
			}
			defer conn.Close()
			setMulticastIFFn(conn, local)
			dst, _ := net.ResolveUDPAddr("udp4", wsDiscoveryGroup)
			_, _ = conn.WriteToUDP(buildWSProbe(), dst)
			end := time.Now().Add(wait)
			buf := make([]byte, 16384)
			for time.Now().Before(end) && ctx.Err() == nil {
				_ = conn.SetReadDeadline(minTime(end, time.Now().Add(250*time.Millisecond)))
				n, from, err := conn.ReadFromUDP(buf)
				if err != nil {
					continue
				}
				info, err := parseProbeMatch(buf[:n])
				if err != nil {
					continue
				}
				ip := from.IP.String()
				if h := info.xaddrHost(); h != "" {
					ip = h
				}
				if inScope != nil && !inScope(ip) {
					continue
				}
				ps.applyONVIF(ip, info)
			}
		}(l)
	}
	wg.Wait()
}

func (p *passiveSet) applyONVIF(ip string, info OnvifInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pi := p.get(ip)
	if pi.Via == "" {
		pi.Via = "onvif"
	}
	pi.addService("ONVIF camera")
	pi.setFact("onvif.name", info.Name)
	pi.setFact("onvif.hardware", info.Hardware)
	pi.setFact("onvif.maker", info.Maker)
	if info.Hardware != "" && pi.Model == "" {
		pi.Model = strings.TrimSpace(info.Maker + " " + info.Hardware)
	}
}

// ---- MikroTik MNDP ----

// MNDPInfo is what a MikroTik router says about itself.
type MNDPInfo struct {
	MAC      string
	Identity string
	Version  string
	Platform string
	Board    string
	IPv4     string
	Uptime   uint32
	Iface    string
}

// parseMNDP reads a MNDP packet: 2-byte header, 2-byte sequence, then TLVs with
// 16-bit big-endian type and length.
func parseMNDP(b []byte) (MNDPInfo, error) {
	var m MNDPInfo
	if len(b) < 8 {
		return m, errors.New("short MNDP packet")
	}
	found := false
	for off := 4; off+4 <= len(b); {
		t := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		off += 4
		if off+l > len(b) {
			break
		}
		v := b[off : off+l]
		off += l
		str := func() string { return cleanBanner(strings.ToValidUTF8(string(v), "")) }
		switch t {
		case 1:
			if l == 6 {
				m.MAC = strings.ToUpper(net.HardwareAddr(v).String())
				found = true
			}
		case 5:
			m.Identity, found = str(), true
		case 7:
			m.Version = str()
		case 8:
			m.Platform = str()
		case 10:
			if l == 4 {
				m.Uptime = binary.LittleEndian.Uint32(v)
			}
		case 12:
			m.Board = str()
		case 16:
			m.Iface = str()
		case 17:
			if l == 4 {
				m.IPv4 = netip.AddrFrom4([4]byte(v)).String()
			}
		}
	}
	if !found || (m.Platform != "" && !strings.Contains(strings.ToLower(m.Platform), "mikrotik") && m.Identity == "") {
		return m, errors.New("not a MNDP announcement")
	}
	return m, nil
}

// discoverMNDP asks MikroTik devices to announce themselves (a 4-byte request to UDP 5678)
// and listens for announcements. Port 5678 may be taken (e.g. by Winbox); then it only asks.
func discoverMNDP(ctx context.Context, wait time.Duration, ps *passiveSet, inScope func(string) bool) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 5678})
	if err != nil {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			return
		}
	}
	defer conn.Close()
	_, _ = conn.WriteToUDP([]byte{0, 0, 0, 0}, &net.UDPAddr{IP: net.IPv4bcast, Port: 5678})
	end := time.Now().Add(wait)
	buf := make([]byte, 2048)
	for time.Now().Before(end) && ctx.Err() == nil {
		_ = conn.SetReadDeadline(minTime(end, time.Now().Add(250*time.Millisecond)))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil || n <= 4 {
			continue
		}
		m, err := parseMNDP(buf[:n])
		if err != nil {
			continue
		}
		ip := from.IP.String()
		if m.IPv4 != "" {
			ip = m.IPv4
		}
		if inScope != nil && !inScope(ip) {
			continue
		}
		ps.applyMNDP(ip, m)
	}
}

func (p *passiveSet) applyMNDP(ip string, m MNDPInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pi := p.get(ip)
	if pi.Via == "" {
		pi.Via = "mndp"
	}
	pi.addName("mndp", m.Identity)
	pi.addService("MikroTik discovery")
	pi.setFact("mndp.identity", m.Identity)
	pi.setFact("mndp.board", m.Board)
	pi.setFact("mndp.version", m.Version)
	pi.setFact("mndp.platform", m.Platform)
	pi.setFact("mndp.mac", m.MAC)
	if m.Board != "" {
		pi.Model = "MikroTik " + m.Board
	}
}
