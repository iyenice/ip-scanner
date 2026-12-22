package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SSDP / UPnP discovery and the read-only router port-mapping list (UPnP IGD).

const ssdpGroup = "239.255.255.250:1900"

type ssdpReply struct {
	From     string
	Location string
	Server   string
	ST       string
	USN      string
}

func buildMSearch(st string, mx int) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: " + strconv.Itoa(mx) + "\r\n" +
		"ST: " + st + "\r\n" +
		"USER-AGENT: Windows/10 UPnP/1.1 IPScanner/" + appVersion + "\r\n\r\n")
}

// parseSSDPReply reads the HTTP-like answer to an M-SEARCH (or a NOTIFY).
func parseSSDPReply(b []byte) (ssdpReply, error) {
	var r ssdpReply
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), 16384)
	if !sc.Scan() {
		return r, errors.New("empty SSDP reply")
	}
	first := strings.ToUpper(strings.TrimSpace(sc.Text()))
	if !strings.HasPrefix(first, "HTTP/1.1 200") && !strings.HasPrefix(first, "HTTP/1.0 200") && !strings.HasPrefix(first, "NOTIFY ") {
		return r, errors.New("not an SSDP reply")
	}
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "LOCATION":
			r.Location = v
		case "SERVER":
			r.Server = v
		case "ST", "NT":
			r.ST = v
		case "USN":
			r.USN = v
		}
	}
	return r, nil
}

// searchSSDP sends M-SEARCH from each local address and returns the replies.
func searchSSDP(ctx context.Context, locals []netip.Addr, st string, wait time.Duration) []ssdpReply {
	var mu sync.Mutex
	var out []ssdpReply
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
			dst, _ := net.ResolveUDPAddr("udp4", ssdpGroup)
			msg := buildMSearch(st, 2)
			_, _ = conn.WriteToUDP(msg, dst)
			end := time.Now().Add(wait)
			resent := false
			buf := make([]byte, 4096)
			for time.Now().Before(end) && ctx.Err() == nil {
				if !resent && time.Until(end) < wait/2 {
					_, _ = conn.WriteToUDP(msg, dst)
					resent = true
				}
				_ = conn.SetReadDeadline(minTime(end, time.Now().Add(250*time.Millisecond)))
				n, from, err := conn.ReadFromUDP(buf)
				if err != nil {
					continue
				}
				r, err := parseSSDPReply(buf[:n])
				if err != nil {
					continue
				}
				r.From = from.IP.String()
				mu.Lock()
				out = append(out, r)
				mu.Unlock()
			}
		}(l)
	}
	wg.Wait()
	return out
}

// UPnP device description (only the parts used).
type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

type upnpDevice struct {
	DeviceType       string        `xml:"deviceType"`
	FriendlyName     string        `xml:"friendlyName"`
	Manufacturer     string        `xml:"manufacturer"`
	ModelName        string        `xml:"modelName"`
	ModelNumber      string        `xml:"modelNumber"`
	ModelDescription string        `xml:"modelDescription"`
	RoomName         string        `xml:"roomName"` // Sonos and some other speakers
	SoftwareVersion  string        `xml:"softwareVersion"`
	DisplayVersion   string        `xml:"displayVersion"` // Sonos app version shown to users
	ModelURL         string        `xml:"modelURL"`
	PresentationURL  string        `xml:"presentationURL"`
	DisplayName      string        `xml:"displayName"` // Sonos: short model ("Play:5")
	Services         []upnpService `xml:"serviceList>service"`
	Devices          []upnpDevice  `xml:"deviceList>device"`
}

type upnpRoot struct {
	URLBase string     `xml:"URLBase"`
	Device  upnpDevice `xml:"device"`
}

func parseDeviceXML(b []byte) (upnpRoot, error) {
	var r upnpRoot
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	if r.Device.DeviceType == "" && r.Device.FriendlyName == "" {
		return r, errors.New("no device in description")
	}
	return r, nil
}

// walk visits the device and all embedded devices.
func (d *upnpDevice) walk(fn func(*upnpDevice)) {
	fn(d)
	for i := range d.Devices {
		d.Devices[i].walk(fn)
	}
}

// upnpLabel turns "urn:schemas-upnp-org:device:MediaRenderer:1" into "Media renderer (UPnP)".
func upnpLabel(deviceType string) string {
	parts := strings.Split(deviceType, ":")
	if len(parts) < 4 {
		return ""
	}
	name := parts[3]
	switch name {
	case "InternetGatewayDevice":
		return "Internet gateway (UPnP)"
	case "MediaRenderer":
		return "Media renderer (UPnP)"
	case "MediaServer":
		return "Media server (UPnP)"
	case "WFADevice", "WANDevice", "WANConnectionDevice", "LANDevice", "Basic", "basic":
		return ""
	}
	return name + " (UPnP)"
}

// locationAllowed: the description is only fetched from the device that announced it,
// on an address inside the scanned range, over plain http.
func locationAllowed(loc, from string, inScope func(string) bool) (*url.URL, bool) {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" {
		return nil, false
	}
	host := u.Hostname()
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() || host != from {
		return nil, false
	}
	if inScope != nil && !inScope(host) {
		return nil, false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, false
		}
	}
	return u, true
}

// lanHTTP never follows redirects (a redirect could point outside the network).
var lanHTTP = &http.Client{
	Timeout: 3 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384},
}

func fetchLimited(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := lanHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// discoverUPnP runs an SSDP search and reads the description of each device in scope.
func discoverUPnP(ctx context.Context, locals []netip.Addr, wait time.Duration, ps *passiveSet, inScope func(string) bool) {
	readUPnPDevices(ctx, searchSSDP(ctx, locals, "ssdp:all", wait), ps, inScope)
}

const upnpFetchers = 8 // descriptions read at the same time

// readUPnPDevices reads the description each reply points to and stores what the devices say.
// The descriptions are fetched side by side (one that does not answer takes 2.5 s, and a scan
// waits for this), but applied in the order of the replies, so the result does not depend on
// which device was quicker.
func readUPnPDevices(ctx context.Context, replies []ssdpReply, ps *passiveSet, inScope func(string) bool) {
	type job struct {
		r    ssdpReply
		body []byte
	}
	seen := map[string]bool{}
	var jobs []*job
	for _, r := range replies {
		if inScope != nil && !inScope(r.From) {
			continue
		}
		ps.mu.Lock()
		if pi := ps.get(r.From); pi.Via == "" {
			pi.Via = "ssdp"
		}
		ps.mu.Unlock()
		if r.Location == "" || seen[r.Location] || len(seen) > 64 {
			continue
		}
		seen[r.Location] = true
		if _, ok := locationAllowed(r.Location, r.From, inScope); ok {
			jobs = append(jobs, &job{r: r})
		}
	}
	sem := make(chan struct{}, upnpFetchers)
	var wg sync.WaitGroup
	for _, jb := range jobs {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			fctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			jb.body, _ = fetchLimited(fctx, jb.r.Location, 256<<10)
		}()
	}
	wg.Wait()
	for _, jb := range jobs {
		if jb.body == nil {
			continue
		}
		r, body := jb.r, jb.body
		root, err := parseDeviceXML(body)
		if err != nil {
			continue
		}
		ps.mu.Lock()
		pi := ps.get(r.From)
		root.Device.walk(func(d *upnpDevice) {
			pi.addService(upnpLabel(d.DeviceType))
		})
		d := root.Device
		if rn := roomDisplayName(d); rn != "" {
			pi.addName("upnp", rn)
		} else {
			pi.addName("upnp", cleanUPnPName(d.FriendlyName, r.From))
		}
		model := strings.TrimSpace(d.ModelName)
		if d.Manufacturer != "" && !strings.Contains(strings.ToLower(model), strings.ToLower(firstWord(d.Manufacturer))) {
			model = strings.TrimSpace(firstWord(d.Manufacturer) + " " + model)
		}
		if model != "" && (pi.Model == "" || pi.Via == "ssdp") {
			pi.Model = model
		}
		if strings.Contains(d.DeviceType, "InternetGatewayDevice") {
			pi.addService("Internet gateway (UPnP)")
		}
		pi.setFact("upnp.manufacturer", d.Manufacturer)
		pi.setFact("upnp.model", d.ModelName)
		pi.setFact("upnp.modelNumber", d.ModelNumber)
		pi.setFact("upnp.description", d.ModelDescription)
		pi.setFact("upnp.room", d.RoomName)
		pi.setFact("upnp.display", d.DisplayName)
		sw := d.DisplayVersion
		if sw == "" {
			sw = d.SoftwareVersion
		}
		pi.setFact("upnp.software", sw)
		pi.setFact("upnp.friendly", cleanUPnPName(d.FriendlyName, r.From))
		ps.mu.Unlock()
	}
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " ,"); i > 0 {
		return s[:i]
	}
	return s
}

// ---- UPnP IGD: port mappings on the router (read only) ----

// PortMapping is one entry of the router's UPnP port-forwarding table.
type PortMapping struct {
	External    int    `json:"external"`
	Protocol    string `json:"protocol"`
	Internal    int    `json:"internal"`
	Client      string `json:"client"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Remote      string `json:"remote,omitempty"`
	Lease       int    `json:"lease"`
}

// IGDResult is shown in the "Ports open to the internet" dialog.
type IGDResult struct {
	Checked    time.Time     `json:"checked"`
	Router     string        `json:"router,omitempty"` // router IP
	RouterName string        `json:"routerName,omitempty"`
	ExternalIP string        `json:"externalIP,omitempty"`
	Found      bool          `json:"found"` // a UPnP gateway answered
	Mappings   []PortMapping `json:"mappings"`
	Error      string        `json:"error,omitempty"`
}

type igdControl struct {
	URL         string
	ServiceType string
}

// findWANService returns the control URL of WANIPConnection or WANPPPConnection.
func findWANService(root upnpRoot, location string) (igdControl, bool) {
	base, err := url.Parse(location)
	if err != nil {
		return igdControl{}, false
	}
	var found igdControl
	root.Device.walk(func(d *upnpDevice) {
		if found.URL != "" {
			return
		}
		for _, s := range d.Services {
			if strings.Contains(s.ServiceType, ":WANIPConnection:") || strings.Contains(s.ServiceType, ":WANPPPConnection:") {
				ref, err := url.Parse(strings.TrimSpace(s.ControlURL))
				if err != nil {
					continue
				}
				u := base.ResolveReference(ref)
				// Only talk to the same router that answered (ignore URLBase pointing elsewhere).
				if u.Scheme != "http" || u.Hostname() != base.Hostname() {
					continue
				}
				found = igdControl{URL: u.String(), ServiceType: strings.TrimSpace(s.ServiceType)}
				return
			}
		}
	})
	return found, found.URL != ""
}

func soapBody(serviceType, action, inner string) string {
	return `<?xml version="1.0"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + action + ` xmlns:u="` + xmlEscape(serviceType) + `">` + inner + `</u:` + action + `></s:Body></s:Envelope>`
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// parseSOAP reads the leaf elements of a SOAP response body; a fault returns its UPnP error code.
func parseSOAP(b []byte) (map[string]string, string, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	vals := map[string]string{}
	var stack []string
	var text strings.Builder
	fault := false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if t.Name.Local == "Fault" {
				fault = true
			}
			text.Reset()
		case xml.CharData:
			if text.Len() < 4096 {
				text.Write(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				name := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if _, ok := vals[name]; !ok {
					vals[name] = strings.TrimSpace(text.String())
				}
			}
			text.Reset()
		}
		if len(vals) > 200 {
			break
		}
	}
	if fault {
		code := vals["errorCode"]
		if code == "" {
			code = "fault"
		}
		return vals, code, fmt.Errorf("UPnP error %s %s", code, vals["errorDescription"])
	}
	return vals, "", nil
}

func soapCall(ctx context.Context, c igdControl, action, inner string) (map[string]string, string, error) {
	body := soapBody(c.ServiceType, action, inner)
	req, err := http.NewRequestWithContext(ctx, "POST", c.URL, strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+c.ServiceType+"#"+action+`"`)
	resp, err := lanHTTP.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, "", err
	}
	return parseSOAP(b)
}

func mappingFromSOAP(v map[string]string) PortMapping {
	atoi := func(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }
	en := strings.TrimSpace(v["NewEnabled"])
	return PortMapping{
		External:    atoi(v["NewExternalPort"]),
		Protocol:    strings.ToUpper(strings.TrimSpace(v["NewProtocol"])),
		Internal:    atoi(v["NewInternalPort"]),
		Client:      strings.TrimSpace(v["NewInternalClient"]),
		Enabled:     en == "1" || strings.EqualFold(en, "true") || en == "",
		Description: strings.TrimSpace(v["NewPortMappingDescription"]),
		Remote:      strings.TrimSpace(v["NewRemoteHost"]),
		Lease:       atoi(v["NewLeaseDuration"]),
	}
}

// checkIGD finds the router's UPnP service and lists its port mappings. It only reads:
// GetExternalIPAddress and GetGenericPortMappingEntry. Nothing is ever added or deleted.
func checkIGD(ctx context.Context, locals []netip.Addr, gateways map[string]bool) IGDResult {
	res := IGDResult{Checked: time.Now(), Mappings: []PortMapping{}}
	replies := searchSSDP(ctx, locals, "urn:schemas-upnp-org:device:InternetGatewayDevice:1", 2500*time.Millisecond)
	inScope := func(ip string) bool { return gateways[ip] }
	for _, r := range replies {
		if !gateways[r.From] {
			continue
		}
		if _, ok := locationAllowed(r.Location, r.From, inScope); !ok {
			continue
		}
		if got, ok := readIGD(ctx, r.Location, r.From); ok {
			return got
		}
	}
	if len(gateways) == 0 {
		res.Error = "No gateway on the selected networks."
	}
	return res
}

// readIGD reads the router description at location and lists its port mappings.
func readIGD(ctx context.Context, location, from string) (IGDResult, bool) {
	res := IGDResult{Checked: time.Now(), Mappings: []PortMapping{}}
	fctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	body, err := fetchLimited(fctx, location, 256<<10)
	cancel()
	if err != nil {
		return res, false
	}
	root, err := parseDeviceXML(body)
	if err != nil {
		return res, false
	}
	ctl, ok := findWANService(root, location)
	if !ok {
		return res, false
	}
	res.Found = true
	res.Router = from
	res.RouterName = root.Device.FriendlyName
	if v, _, err := soapCall(ctx, ctl, "GetExternalIPAddress", ""); err == nil {
		res.ExternalIP = v["NewExternalIPAddress"]
	}
	for i := 0; i < 256 && ctx.Err() == nil; i++ {
		v, code, err := soapCall(ctx, ctl, "GetGenericPortMappingEntry", "<NewPortMappingIndex>"+strconv.Itoa(i)+"</NewPortMappingIndex>")
		if err != nil {
			if code == "" { // network error, not "no more entries"
				res.Error = "The router stopped answering: " + err.Error()
			}
			break
		}
		res.Mappings = append(res.Mappings, mappingFromSOAP(v))
	}
	return res, true
}

// cleanUPnPName drops noise some devices put in their UPnP friendlyName,
// e.g. Sonos: "192.168.2.247 - Sonos Play:5 - RINCON_5CAAFD00024701400"
// becomes "Sonos Play:5".
func cleanUPnPName(name, ip string) string {
	n := strings.TrimSpace(name)
	if ip != "" {
		for _, sep := range []string{" - ", " – ", ": ", " "} {
			if strings.HasPrefix(n, ip+sep) {
				n = strings.TrimSpace(n[len(ip)+len(sep):])
				break
			}
		}
	}
	if i := strings.LastIndex(n, " - "); i > 0 {
		tail := strings.TrimSpace(n[i+3:])
		if strings.HasPrefix(strings.ToUpper(tail), "RINCON_") || strings.HasPrefix(strings.ToLower(tail), "uuid:") {
			n = strings.TrimSpace(n[:i])
		}
	}
	if n == "" {
		return strings.TrimSpace(name)
	}
	return n
}

// roomDisplayName: devices that know their room (Sonos <roomName>) are named
// "<Room> · <short model>", e.g. "Living Room · Play:5".
func roomDisplayName(d upnpDevice) string {
	room := strings.TrimSpace(d.RoomName)
	if room == "" {
		return ""
	}
	short := strings.TrimSpace(d.DisplayName)
	if short == "" {
		short = strings.TrimSpace(d.ModelName)
		if m := firstWord(d.Manufacturer); m != "" && strings.HasPrefix(strings.ToLower(short), strings.ToLower(m)+" ") {
			short = strings.TrimSpace(short[len(m)+1:])
		}
	}
	if short == "" || strings.EqualFold(short, room) {
		return cleanBanner(room)
	}
	return cleanBanner(room + " · " + short)
}
