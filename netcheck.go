package main

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// "Check my network" (1.3): one click runs every check once and builds a report. The click is
// the user's consent for the internet parts of that run only (pings to 1.1.1.1/8.8.8.8, one DNS
// question to 1.1.1.1, one HTTPS request, Windows' own captive-portal check, the public-IP
// lookup and one TTL-2 probe towards 1.1.1.1 for double NAT).

const (
	stPending = "pending"
	stRunning = "running"
	stPass    = "pass"
	stWarn    = "warn"
	stFail    = "fail"
	stInfo    = "info"
	stSkip    = "skip"
)

// Internet endpoints used by the check (listed in the README's network-traffic table).
var (
	checkHTTPSURL   = "https://www.cloudflare.com/cdn-cgi/trace"
	checkCaptiveURL = "http://www.msftconnecttest.com/connecttest.txt"
	checkCaptiveOK  = "Microsoft Connect Test"
	checkDNSNames   = []string{"www.google.com", "www.microsoft.com", "www.cloudflare.com"}
	checkPingGap    = 200 * time.Millisecond
)

// netcheckHTTPFn fetches a URL without following redirects; it returns the status, up to
// 4 KB of the body and the time taken.
var netcheckHTTPFn = func(ctx context.Context, url string) (status int, body string, ms int, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, "", -1, err
	}
	req.Header.Set("User-Agent", "IPScanner/"+appVersion)
	c := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t0 := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", -1, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b), int(time.Since(t0).Milliseconds()), nil
}

// CheckDetail is one line under a report item (a device, a mapping, a DNS name).
type CheckDetail struct {
	Text   string `json:"text"`
	IP     string `json:"ip,omitempty"`
	Status string `json:"status,omitempty"`
}

// CheckItem is one line of the report.
type CheckItem struct {
	ID      string        `json:"id"`
	Title   string        `json:"title"`
	Status  string        `json:"status"`
	Text    string        `json:"text"`
	Advice  string        `json:"advice,omitempty"`
	IP      string        `json:"ip,omitempty"` // device the item is about (click opens it)
	Details []CheckDetail `json:"details"`
	NotRun  bool          `json:"notRun,omitempty"`
}

// NetReport is the whole report.
type NetReport struct {
	ID           string         `json:"id"`
	App          string         `json:"app"`
	Profile      string         `json:"profile"`
	Range        string         `json:"range"`
	Started      time.Time      `json:"started"`
	Finished     time.Time      `json:"finished,omitempty"`
	IncludePorts bool           `json:"includePorts"`
	Verdict      string         `json:"verdict"`     // good | some | problems ("" while running)
	VerdictText  string         `json:"verdictText"` // "Good" | "Some problems" | "Problems" | "Incomplete"
	NotRun       int            `json:"notRun"`      // steps that did not run (the check was stopped)
	Counts       map[string]int `json:"counts"`
	Items        []*CheckItem   `json:"items"`
	Summary      string         `json:"summary"`
	Stopped      bool           `json:"stopped,omitempty"`
}

var checkSteps = []struct{ ID, Title string }{
	{"conn", "This PC's connection"},
	{"gateway", "Router reachability"},
	{"dns", "Router DNS"},
	{"internet", "Internet"},
	{"captive", "Sign-in page (captive portal)"},
	{"public", "Public IP"},
	{"scan", "Devices on the network"},
	{"conflicts", "IP conflicts"},
	{"newdev", "New and untrusted devices"},
	{"weak", "Weak spots"},
	{"guessed", "Device types"},
	{"upnp", "Router UPnP port forwardings"},
	{"wifi", "Wi-Fi channel"},
	{"nat", "Double NAT"},
}

func newReport() *NetReport {
	r := &NetReport{App: "IP Scanner " + appVersion, Started: time.Now(), Counts: map[string]int{}, Items: []*CheckItem{}}
	r.ID = r.Started.Format("2006-01-02_15-04-05")
	for _, s := range checkSteps {
		r.Items = append(r.Items, &CheckItem{ID: s.ID, Title: s.Title, Status: stPending, Details: []CheckDetail{}})
	}
	return r
}

func (r *NetReport) item(id string) *CheckItem {
	for _, it := range r.Items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

// clone gives the page a copy it can encode while the run goes on.
func (r *NetReport) clone() *NetReport {
	c := *r
	c.Counts = map[string]int{}
	for k, v := range r.Counts {
		c.Counts[k] = v
	}
	c.Items = make([]*CheckItem, 0, len(r.Items))
	for _, it := range r.Items {
		x := *it
		x.Details = append(make([]CheckDetail, 0, len(it.Details)), it.Details...)
		c.Items = append(c.Items, &x)
	}
	return &c
}

// finish works out the overall verdict and the plain-text summary.
func (r *NetReport) finish() {
	r.Finished = time.Now()
	r.Counts = map[string]int{}
	r.NotRun = 0
	for _, it := range r.Items {
		if it.Status == stPending || it.Status == stRunning {
			it.Status, it.Text = stSkip, "Not run (the check was stopped)."
			r.NotRun++
		} else if it.NotRun {
			r.NotRun++
		}
		r.Counts[it.Status]++
	}
	// A check that did not run every step never says Good: it found nothing in the
	// steps it ran, which is not the same. Problems found are still Problems.
	switch {
	case r.Counts[stFail] > 0:
		r.Verdict, r.VerdictText = "problems", "Problems"
	case r.NotRun > 0 || r.Stopped:
		r.Verdict, r.VerdictText = "incomplete", "Incomplete"
	case r.Counts[stWarn] > 0:
		r.Verdict, r.VerdictText = "some", "Some problems"
	default:
		r.Verdict, r.VerdictText = "good", "Good"
	}
	r.Summary = r.summaryText()
}

// countsText: "2 problems, 1 warning" or "all good".
func (r *NetReport) countsText() string {
	var parts []string
	if n := r.Counts[stFail]; n > 0 {
		parts = append(parts, plural(n, "problem"))
	}
	if n := r.Counts[stWarn]; n > 0 {
		parts = append(parts, plural(n, "warning"))
	}
	if r.NotRun > 0 {
		parts = append(parts, itoa(r.NotRun)+" not run")
	}
	if len(parts) == 0 {
		return "all good"
	}
	return strings.Join(parts, ", ")
}

var statusWord = map[string]string{stPass: "OK", stWarn: "WARNING", stFail: "PROBLEM", stInfo: "INFO", stSkip: "SKIPPED"}

func (r *NetReport) summaryText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "IP Scanner network check · %s · %s\n", r.Started.Format("2 Jan 2006 15:04"), firstNonEmpty(r.Profile, "network"))
	fmt.Fprintf(&b, "Result: %s (%s)\n\n", r.VerdictText, r.countsText())
	for _, it := range r.Items {
		fmt.Fprintf(&b, "[%s] %s: %s\n", statusWord[it.Status], it.Title, it.Text)
		if it.Advice != "" && (it.Status == stWarn || it.Status == stFail) {
			fmt.Fprintf(&b, "      What to do: %s\n", it.Advice)
		}
		for _, d := range it.Details {
			fmt.Fprintf(&b, "      - %s\n", d.Text)
		}
	}
	return b.String()
}

// ---- ping statistics ----

type pingStats struct {
	Target string  `json:"target"`
	Sent   int     `json:"sent"`
	Recv   int     `json:"recv"`
	Loss   float64 `json:"loss"` // %
	Avg    float64 `json:"avg"`
	Jitter float64 `json:"jitter"` // mean difference between consecutive replies
	Min    int     `json:"min"`
	Max    int     `json:"max"`
}

func statsOf(target string, rtts []int) pingStats {
	s := pingStats{Target: target, Sent: len(rtts), Min: -1, Max: -1}
	var got []int
	for _, v := range rtts {
		if v >= 0 {
			got = append(got, v)
		}
	}
	s.Recv = len(got)
	if s.Sent > 0 {
		s.Loss = float64(s.Sent-s.Recv) * 100 / float64(s.Sent)
	}
	if len(got) == 0 {
		return s
	}
	sum := 0
	s.Min, s.Max = got[0], got[0]
	for i, v := range got {
		sum += v
		s.Min, s.Max = min(s.Min, v), max(s.Max, v)
		if i > 0 {
			s.Jitter += math.Abs(float64(v - got[i-1]))
		}
	}
	s.Avg = float64(sum) / float64(len(got))
	if len(got) > 1 {
		s.Jitter /= float64(len(got) - 1)
	}
	return s
}

func pingSeries(ctx context.Context, target string, n int, gap time.Duration) []int {
	ip, err := netip.ParseAddr(target)
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			out = append(out, -1)
			continue
		}
		if ms, ok := icmpFn(ip, time.Second); ok {
			out = append(out, ms)
		} else {
			out = append(out, -1)
		}
		if gap > 0 && i < n-1 {
			select {
			case <-ctx.Done():
			case <-time.After(gap):
			}
		}
	}
	return out
}

func fmtMsF(v float64) string {
	if v < 1 {
		return "<1 ms"
	}
	return fmt.Sprintf("%.0f ms", v)
}

// ---- verdicts (pure functions, tested with fake inputs) ----

type checkResult struct {
	Status, Text, Advice string
	Details              []CheckDetail
	NotRun               bool // the step could not be done: the check is Incomplete, never Good (RV-good)
}

func isAPIPA(ip string) bool { return strings.HasPrefix(ip, "169.254.") }

// judgeConnection: the PC's own adapter, gateway, DNS servers and Wi-Fi signal.
func judgeConnection(ad *Adapter, dns []string, wifi *WifiConn) checkResult {
	if ad == nil || ad.IP == "" {
		return checkResult{Status: stFail, Text: "This PC has no network connection with an IPv4 address.", Advice: "Check the network cable or connect to Wi-Fi."}
	}
	if isAPIPA(ad.IP) {
		return checkResult{Status: stFail, Text: ad.ID + " has a self-assigned address (" + ad.IP + "): the router did not hand out an address.",
			Advice: "Restart the router, or unplug and replug the cable / reconnect Wi-Fi."}
	}
	text := ad.ID + " · " + ad.IP + "/" + itoa(ad.Bits)
	if ad.Gateway != "" {
		text += " · gateway " + ad.Gateway
	}
	if len(dns) > 0 {
		text += " · DNS " + strings.Join(dns, ", ")
	}
	r := checkResult{Status: stPass, Text: text + "."}
	if ad.Gateway == "" {
		return checkResult{Status: stFail, Text: text + ". There is no gateway, so only devices on this network can be reached.", Advice: "Check the router's DHCP settings, or the adapter's manual IP settings."}
	}
	if len(dns) == 0 {
		r.Status, r.Advice = stWarn, "No DNS server is set: names will not resolve. Set the adapter to get DNS automatically."
		r.Text = text + ". No DNS server is set."
	}
	if wifi != nil && wifi.RSSI != 0 {
		sig := itoa(wifi.RSSI) + " dBm"
		r.Details = append(r.Details, CheckDetail{Text: "Wi-Fi " + firstNonEmpty(wifi.SSID, wifi.Profile) + ": signal " + sig + ", " + itoa(wifi.RxMbps) + " Mbit/s link"})
		if wifi.RSSI <= -75 && r.Status == stPass {
			r.Status = stWarn
			r.Text = text + ". The Wi-Fi signal is weak (" + sig + ")."
			r.Advice = "Move closer to the access point, or add one nearer to this PC. Below -75 dBm connections get slow and drop."
		}
	}
	return r
}

// judgeGateway: 10 pings to the router. hasMAC = the router answered ARP.
func judgeGateway(s pingStats, hasMAC bool) checkResult {
	t := fmt.Sprintf("%d of %d pings answered", s.Recv, s.Sent)
	if s.Recv > 0 {
		t += fmt.Sprintf(" · avg %s · jitter %s", fmtMsF(s.Avg), fmtMsF(s.Jitter))
	}
	switch {
	case s.Sent == 0:
		return checkResult{Status: stSkip, Text: "No gateway to test."}
	case s.Recv == 0 && hasMAC:
		return checkResult{Status: stWarn, Text: "The router is there (it answered ARP) but does not answer pings.", Advice: "Some routers block ping; if the internet works, this is fine."}
	case s.Recv == 0:
		return checkResult{Status: stFail, Text: "The router does not answer.", Advice: "Check that the router is on and this PC is connected to it (cable / Wi-Fi). Restart the router."}
	case s.Loss > 20:
		return checkResult{Status: stFail, Text: t + fmt.Sprintf(" (%.0f%% lost).", s.Loss), Advice: "Losing pings to your own router points to a bad cable, a weak Wi-Fi signal or interference."}
	case s.Loss > 0:
		return checkResult{Status: stWarn, Text: t + fmt.Sprintf(" (%.0f%% lost).", s.Loss), Advice: "A few lost pings to the router: on Wi-Fi this is usually signal or interference."}
	case s.Avg >= 30:
		return checkResult{Status: stWarn, Text: t + ". Slow for a local router.", Advice: "On Wi-Fi this points to a weak signal or a busy channel; on a cable, to an overloaded router."}
	case s.Jitter >= 20:
		return checkResult{Status: stWarn, Text: t + ". The times vary a lot.", Advice: "Unsteady times hurt calls and games; usually Wi-Fi interference."}
	}
	return checkResult{Status: stPass, Text: t + "."}
}

type dnsTry struct {
	Name string
	Ms   int
	OK   bool
	Err  string
}

// judgeDNS: three names resolved through the PC's DNS server (normally the router).
func judgeDNS(server string, isRouter bool, tries []dnsTry) checkResult {
	who := "DNS server " + server
	if isRouter {
		who = "The router's DNS (" + server + ")"
	}
	if server == "" {
		return checkResult{Status: stSkip, Text: "No DNS server to test."}
	}
	ok, sum, worst := 0, 0, 0
	var det []CheckDetail
	for _, t := range tries {
		if t.OK {
			ok++
			sum += t.Ms
			worst = max(worst, t.Ms)
			det = append(det, CheckDetail{Text: t.Name + ": " + itoa(t.Ms) + " ms", Status: stPass})
		} else {
			det = append(det, CheckDetail{Text: t.Name + ": " + firstNonEmpty(t.Err, "no answer"), Status: stFail})
		}
	}
	switch {
	case ok == 0:
		return checkResult{Status: stFail, Text: who + " did not resolve any name.", Advice: "Restart the router. If that does not help, set a public DNS (for example 1.1.1.1) on the router.", Details: det}
	case ok < len(tries):
		return checkResult{Status: stWarn, Text: who + " resolved " + itoa(ok) + " of " + itoa(len(tries)) + " names.", Advice: "Some lookups failed: the router's DNS or your provider's DNS is unreliable.", Details: det}
	}
	avg := sum / ok
	if avg >= 300 {
		return checkResult{Status: stWarn, Text: fmt.Sprintf("%s answered, but slowly (avg %d ms).", who, avg), Advice: "Slow DNS makes every new site feel slow. Try a public DNS on the router.", Details: det}
	}
	return checkResult{Status: stPass, Text: fmt.Sprintf("%s answered all %d names (avg %d ms).", who, len(tries), avg), Details: det}
}

type internetProbe struct {
	P1, P8   pingStats
	DNSOK    bool
	DNSMs    int
	HTTPSOK  bool
	HTTPSMs  int
	HTTPSErr string
}

// judgeInternet: pings to 1.1.1.1 and 8.8.8.8, DNS via 1.1.1.1, one HTTPS request.
func judgeInternet(p internetProbe) checkResult {
	pingOK := p.P1.Recv > 0 || p.P8.Recv > 0
	var det []CheckDetail
	for _, s := range []pingStats{p.P1, p.P8} {
		if s.Recv > 0 {
			det = append(det, CheckDetail{Text: fmt.Sprintf("Ping %s: avg %s, %.0f%% lost", s.Target, fmtMsF(s.Avg), s.Loss), Status: stPass})
		} else {
			det = append(det, CheckDetail{Text: "Ping " + s.Target + ": no answer", Status: stFail})
		}
	}
	if p.DNSOK {
		det = append(det, CheckDetail{Text: "DNS via 1.1.1.1: " + itoa(p.DNSMs) + " ms", Status: stPass})
	} else {
		det = append(det, CheckDetail{Text: "DNS via 1.1.1.1: no answer", Status: stFail})
	}
	if p.HTTPSOK {
		det = append(det, CheckDetail{Text: "HTTPS to www.cloudflare.com: " + itoa(p.HTTPSMs) + " ms", Status: stPass})
	} else {
		det = append(det, CheckDetail{Text: "HTTPS to www.cloudflare.com: " + firstNonEmpty(p.HTTPSErr, "failed"), Status: stFail})
	}
	switch {
	case !pingOK && !p.DNSOK && !p.HTTPSOK:
		return checkResult{Status: stFail, Text: "No internet: nothing on the internet answered.", Advice: "Restart the modem and router. If the router shows no internet (WAN) light, call your provider.", Details: det}
	case !p.HTTPSOK && (pingOK || p.DNSOK):
		return checkResult{Status: stWarn, Text: "The internet answers, but the HTTPS test failed.", Advice: "A firewall, proxy or sign-in page may be blocking web traffic.", Details: det}
	case !pingOK:
		return checkResult{Status: stPass, Text: "The internet works (web and DNS). Pings to 1.1.1.1 and 8.8.8.8 are blocked on this network, which is common and harmless.", Details: det}
	}
	loss := math.Min(p.P1.Loss, p.P8.Loss)
	if p.P1.Recv == 0 {
		loss = p.P8.Loss
	} else if p.P8.Recv == 0 {
		loss = p.P1.Loss
	}
	best := p.P1.Avg
	if p.P1.Recv == 0 || (p.P8.Recv > 0 && p.P8.Avg < best) {
		best = p.P8.Avg
	}
	switch {
	case loss > 0:
		return checkResult{Status: stWarn, Text: fmt.Sprintf("The internet works, but %.0f%% of pings were lost.", loss), Advice: "Packet loss beyond your router: if it keeps happening, report it to your provider (this report helps).", Details: det}
	case best >= 100:
		return checkResult{Status: stWarn, Text: "The internet works, but the delay is high (" + fmtMsF(best) + ").", Advice: "High delay is normal on satellite or mobile links; on cable or fibre, check whether something is using all the bandwidth.", Details: det}
	case !p.DNSOK:
		return checkResult{Status: stPass, Text: "The internet works (" + fmtMsF(best) + "). This network blocks outside DNS servers like 1.1.1.1, which some networks do.", Details: det}
	}
	return checkResult{Status: stPass, Text: "The internet works: " + fmtMsF(best) + " to the nearest server, no loss.", Details: det}
}

// judgeCaptive: Windows' own connectivity test page must come back unchanged.
func judgeCaptive(status int, body string, err error, internetOK bool) checkResult {
	switch {
	case err != nil && !internetOK:
		return checkResult{Status: stSkip, Text: "Not tested: no internet."}
	case err != nil:
		return checkResult{Status: stInfo, Text: "Could not reach Microsoft's connection test page."}
	case status == 200 && strings.TrimSpace(body) == checkCaptiveOK:
		return checkResult{Status: stPass, Text: "No sign-in page is in the way."}
	case status >= 300 && status < 400:
		return checkResult{Status: stFail, Text: "Web traffic is redirected to a sign-in page (captive portal).", Advice: "Open any website in a browser and sign in or accept the terms (hotel, café or guest Wi-Fi)."}
	}
	return checkResult{Status: stWarn, Text: "Windows' connection test came back changed (status " + itoa(status) + "). A sign-in page or filter may be in the way.", Advice: "Open a website in a browser to see if a sign-in page appears."}
}

func judgePublicIP(ip string, err error, internetOK bool) checkResult {
	switch {
	case err == nil && ip != "":
		return checkResult{Status: stInfo, Text: "Your public IP is " + ip + "."}
	case !internetOK:
		return checkResult{Status: stSkip, Text: "Not tested: no internet."}
	}
	return checkResult{Status: stWarn, Text: "Could not find the public IP (api.ipify.org and checkip.amazonaws.com did not answer).", Advice: "Usually harmless; a filter may block those sites."}
}

func judgeScan(found, newN int, ports bool, err error) checkResult {
	if err != nil {
		return checkResult{Status: stFail, Text: "The scan did not run: " + err.Error()}
	}
	t := plural(found, "device") + " answered"
	if newN > 0 {
		t += ", " + itoa(newN) + " of them new"
	}
	if ports {
		t += " (with port scan)"
	} else {
		t += " (devices only; tick Include ports for a port scan)"
	}
	if found == 0 {
		return checkResult{Status: stWarn, Text: "No device answered on the network.", Advice: "Check that the right network is selected on the Devices tab."}
	}
	return checkResult{Status: stPass, Text: t + "."}
}

func judgeConflicts(hosts []*Host) checkResult {
	var det []CheckDetail
	for _, h := range hosts {
		for _, c := range h.Conflicts {
			det = append(det, CheckDetail{Text: h.IP + " is used by " + h.MAC + " (" + firstNonEmpty(hostLabel(h), h.Vendor) + ") and " + c.MAC + " (" + firstNonEmpty(c.Name, c.Vendor, "unknown") + ")", IP: h.IP, Status: stFail})
		}
	}
	if len(det) == 0 {
		return checkResult{Status: stPass, Text: "No two devices share an IP address."}
	}
	return checkResult{Status: stFail, Text: plural(len(det), "IP address") + " used by two devices at once. Both lose their connection now and then.",
		Advice: "Give one of them a different fixed IP, or let it get its address from the router (DHCP).", Details: det}
}

func judgeNewDevices(hosts []*Host) checkResult {
	var det []CheckDetail
	untrusted := 0
	for _, h := range hosts {
		if h.Self || h.Offline || h.Trusted {
			continue
		}
		untrusted++
		if h.New {
			det = append(det, CheckDetail{Text: firstNonEmpty(hostLabel(h), h.IP) + " · " + h.IP + " · " + firstNonEmpty(h.Vendor, "unknown maker"), IP: h.IP, Status: stWarn})
		}
	}
	switch {
	case len(det) > 0:
		return checkResult{Status: stWarn, Text: plural(len(det), "new device") + " not seen before on this network.",
			Advice: "Check that you know each one; tick Trusted on the Devices tab for those you do. An unknown one may be a neighbour on your Wi-Fi: change the Wi-Fi password.", Details: det}
	case untrusted > 0:
		return checkResult{Status: stPass, Text: "No new devices. " + plural(untrusted, "known device") + " not yet marked trusted."}
	}
	return checkResult{Status: stPass, Text: "No new devices; every device is trusted."}
}

// judgeGuessed: devices whose type is only a guess. Information only, never a warning: the
// page links it to the "Only guesses" filter, where the type can be set by hand.
func judgeGuessed(hosts []*Host) checkResult {
	var det []CheckDetail
	n := 0
	for _, h := range hosts {
		if h.Self || h.Offline || h.Confidence != confGuess {
			continue
		}
		n++
		if len(det) < 30 {
			det = append(det, CheckDetail{Text: firstNonEmpty(hostLabel(h), h.IP) + " · " + h.IP + " · guessed as " + typeLabels[h.Type], IP: h.IP, Status: stInfo})
		}
	}
	if n == 0 {
		return checkResult{Status: stPass, Text: "Every device's type is recognised or set by you."}
	}
	return checkResult{Status: stInfo, Text: plural(n, "device") + " " + map[bool]string{true: "is", false: "are"}[n == 1] + " only guessed.",
		Advice: "Open them with Only guesses on the Devices tab and set the right type where it is wrong; IP Scanner learns from it.", Details: det}
}

var severeWeak = map[string]bool{"vnc-noauth": true, "smb1": true}

// judgeWeak: from the last port data (portsAt = time of that scan, zero = never).
func judgeWeak(hosts []*Host, portsAt time.Time) checkResult {
	scanned := 0
	severe := false
	var det []CheckDetail
	for _, h := range hosts {
		if h.PortsScanned {
			scanned++
		}
		if len(h.Weak) == 0 {
			continue
		}
		var kinds []string
		st := stWarn
		for _, w := range h.Weak {
			kinds = append(kinds, w.Text)
			if severeWeak[w.Kind] {
				severe, st = true, stFail
			}
		}
		det = append(det, CheckDetail{Text: firstNonEmpty(hostLabel(h), h.IP) + " (" + h.IP + "): " + strings.Join(kinds, " "), IP: h.IP, Status: st})
	}
	when := ""
	if !portsAt.IsZero() {
		when = " (port data from " + portsAt.Format("2 Jan 15:04") + ")"
	}
	switch {
	case scanned == 0:
		return checkResult{Status: stSkip, NotRun: true, Text: "Not run: there is no port data yet, so weak spots were not checked.", Advice: "Tick Include ports and run the check again, or scan with ports on the Devices tab."}
	case len(det) == 0:
		return checkResult{Status: stPass, Text: "No weak spots on " + plural(scanned, "device") + " with port data" + when + "."}
	case severe:
		return checkResult{Status: stFail, Text: plural(len(det), "device") + " with weak spots, some serious" + when + ".", Advice: "Open each device and follow its advice; start with the red ones.", Details: det}
	}
	return checkResult{Status: stWarn, Text: plural(len(det), "device") + " with weak spots" + when + ".", Advice: "Open each device to see what to do.", Details: det}
}

func judgeUPnP(igd *IGDResult) checkResult {
	if igd == nil {
		// No result at all (another UPnP check did not finish in time): not run (R2-7).
		return checkResult{Status: stSkip, NotRun: true, Text: "Not run: the UPnP check did not finish in time."}
	}
	if !igd.Found {
		// No answer is not proof of "nothing forwarded": say what is known (RV-good).
		return checkResult{Status: stInfo, Text: "Could not check UPnP port forwarding: the router did not answer UPnP. Usually UPnP is off, which is the safer setting."}
	}
	if len(igd.Mappings) == 0 {
		return checkResult{Status: stPass, Text: "UPnP is on, but no ports are forwarded right now."}
	}
	var det []CheckDetail
	for _, m := range igd.Mappings {
		d := m.Protocol + " " + itoa(m.External) + " → " + m.Client + ":" + itoa(m.Internal)
		if m.Description != "" {
			d += " (" + m.Description + ")"
		}
		det = append(det, CheckDetail{Text: d, IP: m.Client, Status: stWarn})
	}
	return checkResult{Status: stWarn, Text: plural(len(igd.Mappings), "port") + " opened to the internet by devices through UPnP.",
		Advice: "Check that you know each one (game consoles and Plex do this on purpose). If not, turn UPnP off on the router.", Details: det}
}

func judgeWifi(onWifi bool, info *WifiInfo) checkResult {
	if !onWifi {
		return checkResult{Status: stSkip, Text: "This PC is on a cable, so Wi-Fi was not checked."}
	}
	if info == nil || !info.Available {
		return checkResult{Status: stSkip, NotRun: true, Text: "Not run: this PC is on Wi-Fi but Windows gave no Wi-Fi information."}
	}
	if info.LocationBlocked {
		return checkResult{Status: stInfo, Text: "Windows hides nearby networks until Location is allowed for desktop apps.", Advice: "See the Wi-Fi tab for the button to turn it on."}
	}
	c := info.Current
	if c == nil || c.Channel == 0 {
		return checkResult{Status: stInfo, Text: "Could not tell which channel this PC is on."}
	}
	same := 0
	for _, n := range info.Networks {
		if n.Band == c.Band && n.Channel == c.Channel && !n.Own && n.RSSI >= -85 {
			same++
		}
	}
	t := "Channel " + itoa(c.Channel) + " (" + c.Band + ")"
	if info.Suggestion != "" {
		return checkResult{Status: stWarn, Text: t + " is shared with " + plural(same, "other network") + ".", Advice: info.Suggestion}
	}
	if same == 0 {
		return checkResult{Status: stPass, Text: t + " is not shared with any neighbour network."}
	}
	return checkResult{Status: stPass, Text: t + " is shared with " + plural(same, "other network") + ", but there is no clearly better channel."}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// judgeNAT: the router's WAN address (from UPnP) and the address of hop 2 towards 1.1.1.1.
func judgeNAT(igdExt, publicIP string, hop2 netip.Addr) checkResult {
	if a, err := netip.ParseAddr(igdExt); err == nil {
		switch {
		case a.IsPrivate():
			return checkResult{Status: stWarn, Text: "Double NAT: your router gets a private address (" + igdExt + ") from another router or modem in front of it.",
				Advice: "Put the modem in bridge mode, or make your router the modem's DMZ host. Double NAT breaks port forwarding and can disturb games, calls and VPNs."}
		case cgnat.Contains(a):
			return checkResult{Status: stInfo, Text: "Your provider shares one public address between customers (CGNAT, router WAN " + igdExt + ").",
				Advice: "Port forwarding from the internet will not work; ask the provider for a public IP if you need it."}
		case publicIP != "" && publicIP != igdExt:
			return checkResult{Status: stInfo, Text: "The router's WAN address (" + igdExt + ") differs from the public IP (" + publicIP + "): there is another NAT further out."}
		default:
			return checkResult{Status: stPass, Text: "No double NAT: the router has the public address " + igdExt + "."}
		}
	}
	if hop2.IsValid() {
		switch {
		case hop2.Is4() && (netip.MustParsePrefix("192.168.0.0/16").Contains(hop2) || netip.MustParsePrefix("172.16.0.0/12").Contains(hop2)):
			return checkResult{Status: stWarn, Text: "Probably double NAT: the second hop (" + hop2.String() + ") is another home router or modem.",
				Advice: "Put the modem in bridge mode, or make your router the modem's DMZ host."}
		case hop2.IsPrivate() || cgnat.Contains(hop2):
			return checkResult{Status: stInfo, Text: "The second hop (" + hop2.String() + ") is a private address. That is either your provider's network or a second router; the router does not tell (UPnP is off)."}
		}
		return checkResult{Status: stPass, Text: "No double NAT: the second hop (" + hop2.String() + ") is already on the internet."}
	}
	return checkResult{Status: stInfo, Text: "Could not tell (no UPnP on the router and the second hop did not answer)."}
}

// ---- the run ----

type netCheckRun struct {
	ctx context.Context
	a   *App
	j   *Job
	mu  sync.Mutex
	rep *NetReport
}

func (r *netCheckRun) set(id string, res checkResult, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return // stopped under way: what the step saw is no finding (finish says "not run")
	}
	it := r.rep.item(id)
	it.Status, it.Text, it.Advice, it.IP = res.Status, sentenceCase(res.Text), sentenceCase(res.Advice), ip
	it.NotRun = res.NotRun
	it.Details = append(make([]CheckDetail, 0, len(res.Details)), res.Details...)
	r.publish()
}

func (r *netCheckRun) running(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rep.item(id).Status = stRunning
	r.publish()
}

// publish copies the report into the job (the caller holds r.mu).
func (r *netCheckRun) publish() {
	done := 0
	phase := ""
	for _, it := range r.rep.Items {
		switch it.Status {
		case stPending:
		case stRunning:
			if phase == "" {
				phase = it.Title
			}
		default:
			done++
		}
	}
	r.j.set(float64(done)/float64(len(r.rep.Items)), firstNonEmpty(phase, "Finishing"), r.rep.clone())
}

// dnsServersFn lists the PC's DNS servers (GetNetworkParams on Windows, resolv.conf elsewhere).
var dnsServersFn = platformDNSServers

// sysResolveFn asks the system's own resolver for a name (whatever servers it uses).
var sysResolveFn = func(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, name)
	return err
}

func (a *App) runNetCheck(ctx context.Context, j *Job, ports bool) (*NetReport, error) {
	rep := newReport()
	rep.IncludePorts = ports
	a.mu.Lock()
	s := a.settings
	if a.profiles != nil {
		if p := a.profiles.active(); p != nil {
			rep.Profile = p.Name
		}
	}
	a.mu.Unlock()
	run := &netCheckRun{ctx: ctx, a: a, j: j, rep: rep}
	run.mu.Lock()
	run.publish()
	run.mu.Unlock()

	// 1. This PC's connection.
	run.running("conn")
	ads := selectAdapters(a.currentAdapters(true), s.Adapters)
	var ad *Adapter
	for i := range ads {
		if ads[i].Gateway != "" {
			ad = &ads[i]
			break
		}
	}
	if ad == nil && len(ads) > 0 {
		ad = &ads[0]
	}
	dns := dnsServersFn()
	var wifi *WifiInfo
	onWifi := ad != nil && strings.EqualFold(ad.Kind, "Wi-Fi") && wifiAvailableFn()
	if onWifi {
		w := a.wifiInfo(true)
		wifi = &w
	}
	var wconn *WifiConn
	if wifi != nil {
		wconn = wifi.Current
	}
	// GetNetworkParams lists IPv4 servers only. With none, ask Windows itself: names may well
	// resolve through a DNS server set over IPv6.
	sysDNS := len(dns) == 0 && ad != nil && ad.IP != "" && sysResolveFn(ctx, checkDNSNames[0]) == nil
	shown := dns
	if sysDNS {
		shown = []string{"working (no IPv4 server listed)"}
	}
	run.set("conn", judgeConnection(ad, shown, wconn), "")
	gw := ""
	if ad != nil {
		gw = ad.Gateway
		rep.Range = firstNonEmpty(s.Range, ad.Range)
	}

	// 2. Router reachability.
	if ctx.Err() == nil {
		run.running("gateway")
		var st pingStats
		hasMAC := false
		if gw != "" {
			st = statsOf(gw, pingSeries(ctx, gw, 10, checkPingGap))
			if g, err := netip.ParseAddr(gw); err == nil && ad != nil {
				_, hasMAC = arpFn(g, ad.addr())
			}
		}
		run.set("gateway", judgeGateway(st, hasMAC), gw)
	}

	// 3. Router DNS.
	if ctx.Err() == nil {
		run.running("dns")
		server := ""
		if len(dns) > 0 {
			server = dns[0]
		} else if sysDNS {
			server = "used by Windows"
		} else {
			server = gw
		}
		var tries []dnsTry
		if server != "" {
			var wg sync.WaitGroup
			tries = make([]dnsTry, len(checkDNSNames))
			for i, n := range checkDNSNames {
				wg.Add(1)
				go func(i int, n string) {
					defer wg.Done()
					if sysDNS {
						t0 := time.Now()
						err := sysResolveFn(ctx, n)
						tries[i] = dnsTry{Name: n, Ms: int(time.Since(t0).Milliseconds()), OK: err == nil}
						if err != nil {
							tries[i].Err = "no answer"
						}
						return
					}
					r := dnsLookup(ctx, server, "dns", n, 1)
					tries[i] = dnsTry{Name: n, Ms: r.Ms, OK: r.Error == "" && r.Rcode == "OK" && len(r.Records) > 0, Err: r.Error}
					if r.Error == "" && r.Rcode != "OK" {
						tries[i].Err = r.Rcode
					}
				}(i, n)
			}
			wg.Wait()
		}
		run.set("dns", judgeDNS(server, server != "" && server == gw, tries), "")
	}

	// 4 + 5. Internet and captive portal (in parallel).
	internetOK := false
	if ctx.Err() == nil {
		run.running("internet")
		run.running("captive")
		var p internetProbe
		var wg sync.WaitGroup
		var cStatus int
		var cBody string
		var cErr error
		wg.Add(5)
		go func() { defer wg.Done(); p.P1 = statsOf("1.1.1.1", pingSeries(ctx, "1.1.1.1", 4, checkPingGap)) }()
		go func() { defer wg.Done(); p.P8 = statsOf("8.8.8.8", pingSeries(ctx, "8.8.8.8", 4, checkPingGap)) }()
		go func() {
			defer wg.Done()
			r := dnsLookup(ctx, "1.1.1.1", "1.1.1.1", "www.microsoft.com", 1)
			p.DNSOK, p.DNSMs = r.Error == "" && r.Rcode == "OK", r.Ms
		}()
		go func() {
			defer wg.Done()
			st, _, ms, err := netcheckHTTPFn(ctx, checkHTTPSURL)
			p.HTTPSOK, p.HTTPSMs = err == nil && st == 200, ms
			if err != nil {
				p.HTTPSErr = shortNetErr(err)
			} else if st != 200 {
				p.HTTPSErr = "status " + itoa(st)
			}
		}()
		go func() { defer wg.Done(); cStatus, cBody, _, cErr = netcheckHTTPFn(ctx, checkCaptiveURL) }()
		wg.Wait()
		ir := judgeInternet(p)
		internetOK = ir.Status != stFail
		run.set("internet", ir, "")
		run.set("captive", judgeCaptive(cStatus, cBody, cErr, internetOK), "")
	}

	// 6. Public IP.
	publicIP := ""
	if ctx.Err() == nil {
		run.running("public")
		pctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		ip, err := fetchPublicIPFn(pctx)
		cancel()
		if err == nil {
			publicIP = ip
			a.mu.Lock()
			if a.settings.PublicIP {
				a.publicIP, a.publicEr = ip, ""
			}
			a.mu.Unlock()
		}
		run.set("public", judgePublicIP(ip, err, internetOK), "")
	}

	// 7. Scan (port data from before the scan is kept for the weak-spot check).
	var hosts []*Host
	_, _, before := a.sc().snapshot(-1)
	var portsAt time.Time
	if st, _, _ := a.sc().snapshot(-1); st.ScanPorts && !st.Started.IsZero() {
		portsAt = st.Started
	}
	for _, h := range before { // ports kept from an earlier scan (a check without ports)
		if h.PortsAt != nil && portsAt.Before(*h.PortsAt) {
			portsAt = *h.PortsAt
		}
	}
	if ctx.Err() == nil {
		run.running("scan")
		err := a.netCheckScan(ctx, s, ports, ad)
		_, _, hosts = a.sc().snapshot(-1)
		found, newN := 0, 0
		for _, h := range hosts {
			if h.Self || h.Offline {
				continue
			}
			found++
			if h.New {
				newN++
			}
		}
		if ctx.Err() != nil {
			err = nil
		}
		run.set("scan", judgeScan(found, newN, ports, err), "")
		if ports && err == nil {
			portsAt, before = time.Now(), hosts
		}
	}
	if ctx.Err() == nil {
		run.running("conflicts")
		run.set("conflicts", judgeConflicts(hosts), "")
		run.running("newdev")
		run.set("newdev", judgeNewDevices(hosts), "")
		run.running("weak")
		run.set("weak", judgeWeak(before, portsAt), "")
		run.running("guessed")
		run.set("guessed", judgeGuessed(hosts), "")
	}

	// 8. UPnP.
	var igd *IGDResult
	if ctx.Err() == nil {
		run.running("upnp")
		igd = a.refreshIGD()
		if igd == nil { // a check was already running; use its result
			for i := 0; i < 50 && ctx.Err() == nil; i++ {
				a.mu.Lock()
				busy, cur := a.igdBusy, a.igd
				a.mu.Unlock()
				if !busy {
					igd = cur
					break
				}
				time.Sleep(time.Second)
			}
		}
		run.set("upnp", judgeUPnP(igd), "")
	}

	// 9. Wi-Fi.
	if ctx.Err() == nil {
		run.running("wifi")
		run.set("wifi", judgeWifi(onWifi, wifi), "")
	}

	// 10. Double NAT.
	if ctx.Err() == nil {
		run.running("nat")
		ext := ""
		if igd != nil {
			ext = igd.ExternalIP
		}
		var hop2 netip.Addr
		if ext == "" && internetOK {
			for try := 0; try < 2 && !hop2.IsValid(); try++ {
				if from, _, _, ok := icmpTTLFn(netip.MustParseAddr("1.1.1.1"), 2, 2*time.Second); ok {
					hop2 = from
				}
			}
		}
		run.set("nat", judgeNAT(ext, publicIP, hop2), "")
	}

	run.mu.Lock()
	rep.Stopped = ctx.Err() != nil
	rep.finish()
	run.publish()
	out := rep.clone()
	run.mu.Unlock()
	return out, nil
}

// netCheckScan runs a scan of the profile's range: devices only, or with the usual ports.
func (a *App) netCheckScan(ctx context.Context, s Settings, ports bool, ad *Adapter) error {
	sc := a.sc()
	waitScan := func() bool { // false: the check was stopped meanwhile (the scan goes on)
		done := make(chan struct{})
		go func() { sc.Wait(); close(done) }()
		select {
		case <-done:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if !waitScan() { // a scan already running finishes first
		return ctx.Err()
	}
	rng, _ := effectiveRange(s.Range, a.env(s.Adapters, s.TimeoutMs).adapters) // another network now: its own range
	if rng == "" && ad != nil {
		rng = ad.Range
	}
	if rng == "" {
		return fmt.Errorf("no IP range set")
	}
	req := ScanRequest{Range: rng, Adapters: s.Adapters, Preset: s.Preset, Custom: s.Custom, ScanPorts: ports, KeepPorts: true, TimeoutMs: s.TimeoutMs}
	if err := sc.StartRange(req, a.env(s.Adapters, s.TimeoutMs)); err != nil {
		return err
	}
	if !waitScan() {
		sc.Stop()
		sc.Wait()
	}
	return nil
}

// sentenceCase capitalises the first letter and the first letter after ". " ("one device ..."
// from plural at the start of a sentence).
func sentenceCase(s string) string {
	b := []byte(s)
	up := true
	for i, c := range b {
		if up && c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
		if c != ' ' {
			up = c == '.' && i+1 < len(b) && b[i+1] == ' '
		}
	}
	return string(b)
}

func shortNetErr(err error) string {
	if e, ok := err.(net.Error); ok && e.Timeout() {
		return "timed out"
	}
	m := err.Error()
	if i := strings.LastIndex(m, ": "); i >= 0 {
		m = m[i+2:]
	}
	return m
}

// sortedItems is used by the HTML report: problems first.
func sortedItems(items []*CheckItem) []*CheckItem {
	rank := map[string]int{stFail: 0, stWarn: 1, stInfo: 2, stPass: 3, stSkip: 4}
	out := append([]*CheckItem(nil), items...)
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Status] < rank[out[j].Status] })
	return out
}
