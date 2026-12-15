package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- verdicts ----------

func TestSentenceCase(t *testing.T) {
	for in, want := range map[string]string{"one device answered.": "One device answered.", "No new devices. one known device.": "No new devices. One known device.",
		"": "", "DSM 7.2 (build 64570).": "DSM 7.2 (build 64570).", "IP 192.168.2.1. next": "IP 192.168.2.1. Next"} {
		if got := sentenceCase(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestJudgeConnection(t *testing.T) {
	eth := &Adapter{ID: "Ethernet", IP: "192.168.2.42", Bits: 24, Gateway: "192.168.2.1"}
	cases := []struct {
		ad   *Adapter
		dns  []string
		wifi *WifiConn
		want string
		sub  string
	}{
		{nil, nil, nil, stFail, "no network connection"},
		{&Adapter{ID: "Wi-Fi", IP: "169.254.10.2", Bits: 16}, nil, nil, stFail, "self-assigned"},
		{&Adapter{ID: "Ethernet", IP: "192.168.2.42", Bits: 24}, []string{"192.168.2.1"}, nil, stFail, "no gateway"},
		{eth, nil, nil, stWarn, "No DNS server"},
		{eth, []string{"192.168.2.1"}, nil, stPass, "Ethernet · 192.168.2.42/24 · gateway 192.168.2.1 · DNS 192.168.2.1."},
		{eth, []string{"192.168.2.1"}, &WifiConn{SSID: "Home", RSSI: -80, RxMbps: 54}, stWarn, "weak (-80 dBm)"},
		{eth, []string{"192.168.2.1"}, &WifiConn{SSID: "Home", RSSI: -52, RxMbps: 866}, stPass, "gateway"},
	}
	for i, c := range cases {
		r := judgeConnection(c.ad, c.dns, c.wifi)
		if r.Status != c.want || !strings.Contains(r.Text, c.sub) {
			t.Errorf("%d: %+v", i, r)
		}
		if (r.Status == stWarn || r.Status == stFail) && r.Advice == "" {
			t.Errorf("%d: no advice", i)
		}
	}
}

func TestStatsAndGatewayVerdict(t *testing.T) {
	s := statsOf("gw", []int{1, 3, -1, 5, 1})
	if s.Sent != 5 || s.Recv != 4 || s.Loss != 20 || s.Avg != 2.5 || s.Jitter < 2.66 || s.Jitter > 2.67 || s.Min != 1 || s.Max != 5 {
		t.Errorf("%+v", s)
	}
	if z := statsOf("x", nil); z.Loss != 0 || z.Recv != 0 {
		t.Error("empty stats")
	}
	ten := func(v ...int) pingStats { return statsOf("gw", v) }
	cases := []struct {
		s      pingStats
		hasMAC bool
		want   string
	}{
		{ten(1, 1, 1, 1, 1, 1, 1, 1, 1, 1), true, stPass},
		{ten(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1), true, stWarn},
		{ten(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1), false, stFail},
		{ten(1, -1, -1, -1, 1, 1, 1, 1, 1, 1), true, stFail},
		{ten(1, -1, 1, 1, 1, 1, 1, 1, 1, 1), true, stWarn},
		{ten(40, 41, 40, 42, 40, 40, 41, 40, 40, 40), true, stWarn},
		{ten(1, 60, 1, 60, 1, 60, 1, 60, 1, 60), true, stWarn},
		{pingStats{}, false, stSkip},
	}
	for i, c := range cases {
		if r := judgeGateway(c.s, c.hasMAC); r.Status != c.want {
			t.Errorf("%d: %+v", i, r)
		}
	}
}

func TestJudgeDNS(t *testing.T) {
	ok := []dnsTry{{"a", 10, true, ""}, {"b", 20, true, ""}, {"c", 30, true, ""}}
	if r := judgeDNS("192.168.2.1", true, ok); r.Status != stPass || !strings.Contains(r.Text, "router's DNS") || !strings.Contains(r.Text, "avg 20 ms") || len(r.Details) != 3 {
		t.Errorf("%+v", r)
	}
	slow := []dnsTry{{"a", 400, true, ""}, {"b", 500, true, ""}, {"c", 300, true, ""}}
	if r := judgeDNS("9.9.9.9", false, slow); r.Status != stWarn || !strings.Contains(r.Text, "DNS server 9.9.9.9") {
		t.Errorf("%+v", r)
	}
	some := []dnsTry{{"a", 10, true, ""}, {"b", 0, false, "No such name"}, {"c", 30, true, ""}}
	if r := judgeDNS("192.168.2.1", true, some); r.Status != stWarn || r.Details[1].Status != stFail || !strings.Contains(r.Details[1].Text, "No such name") {
		t.Errorf("%+v", r)
	}
	none := []dnsTry{{"a", 0, false, ""}, {"b", 0, false, ""}, {"c", 0, false, ""}}
	if r := judgeDNS("192.168.2.1", true, none); r.Status != stFail {
		t.Errorf("%+v", r)
	}
	if r := judgeDNS("", false, nil); r.Status != stSkip {
		t.Error("no server")
	}
}

func TestJudgeInternet(t *testing.T) {
	up := func(target string, v ...int) pingStats { return statsOf(target, v) }
	good1, good8 := up("1.1.1.1", 12, 13, 12, 12), up("8.8.8.8", 15, 16, 15, 15)
	dead1, dead8 := up("1.1.1.1", -1, -1, -1, -1), up("8.8.8.8", -1, -1, -1, -1)
	cases := []struct {
		p    internetProbe
		want string
		sub  string
	}{
		{internetProbe{P1: good1, P8: good8, DNSOK: true, DNSMs: 14, HTTPSOK: true, HTTPSMs: 90}, stPass, "12 ms"},
		{internetProbe{P1: dead1, P8: dead8}, stFail, "No internet"},
		{internetProbe{P1: dead1, P8: dead8, DNSOK: true, HTTPSOK: true}, stPass, "blocked"},
		{internetProbe{P1: good1, P8: good8, DNSOK: true, HTTPSErr: "timed out"}, stWarn, "HTTPS test failed"},
		{internetProbe{P1: up("1.1.1.1", 12, -1, 12, 12), P8: up("8.8.8.8", 15, -1, 15, 15), DNSOK: true, HTTPSOK: true}, stWarn, "25% of pings were lost"},
		{internetProbe{P1: up("1.1.1.1", 600, 610, 600, 600), P8: up("8.8.8.8", 620, 600, 600, 600), DNSOK: true, HTTPSOK: true}, stWarn, "delay is high"},
		{internetProbe{P1: good1, P8: good8, DNSOK: false, HTTPSOK: true}, stPass, "blocks outside DNS"},
		{internetProbe{P1: good1, P8: dead8, DNSOK: true, HTTPSOK: true}, stPass, "no loss"},
	}
	for i, c := range cases {
		r := judgeInternet(c.p)
		if r.Status != c.want || !strings.Contains(r.Text, c.sub) || len(r.Details) != 4 {
			t.Errorf("%d: %+v", i, r)
		}
	}
}

func TestJudgeCaptivePublicScan(t *testing.T) {
	if r := judgeCaptive(200, "Microsoft Connect Test", nil, true); r.Status != stPass {
		t.Error(r)
	}
	if r := judgeCaptive(302, "", nil, true); r.Status != stFail || r.Advice == "" {
		t.Error(r)
	}
	if r := judgeCaptive(200, "<html>Welcome to Hotel Wi-Fi</html>", nil, true); r.Status != stWarn {
		t.Error(r)
	}
	if r := judgeCaptive(0, "", errors.New("x"), false); r.Status != stSkip {
		t.Error(r)
	}
	if r := judgeCaptive(0, "", errors.New("x"), true); r.Status != stInfo {
		t.Error(r)
	}
	if r := judgePublicIP("203.0.113.7", nil, true); r.Status != stInfo || !strings.Contains(r.Text, "203.0.113.7") {
		t.Error(r)
	}
	if r := judgePublicIP("", errors.New("x"), true); r.Status != stWarn {
		t.Error(r)
	}
	if r := judgePublicIP("", errors.New("x"), false); r.Status != stSkip {
		t.Error(r)
	}
	if r := judgeScan(12, 2, false, nil); r.Status != stPass || !strings.Contains(r.Text, "12 devices answered, 2 of them new") {
		t.Error(r)
	}
	if r := judgeScan(0, 0, true, nil); r.Status != stWarn {
		t.Error(r)
	}
	if r := judgeScan(0, 0, true, errors.New("no IP range set")); r.Status != stFail {
		t.Error(r)
	}
}

func TestJudgeDevices(t *testing.T) {
	hs := []*Host{
		{IP: "192.168.2.1", Name: "Router", Gateway: true, Trusted: true},
		{IP: "192.168.2.40", MAC: "D8:BB:C1:52:0F:6A", Name: "OFFICE-PC", Conflicts: []ConflictMAC{{MAC: "3C:2A:F4:90:B8:15", Vendor: "Brother"}}},
		{IP: "192.168.2.18", Vendor: "Espressif", New: true},
		{IP: "192.168.2.42", Self: true, New: true},
		{IP: "192.168.2.99", Offline: true, New: true},
		{IP: "192.168.2.253", Name: "DS716", Trusted: true, PortsScanned: true, Weak: []Weak{{Kind: "smb1", Text: "SMBv1 is on."}}},
		{IP: "192.168.2.30", Name: "Cam", PortsScanned: true, Weak: []Weak{{Kind: "port", Port: 23, Text: "Telnet is open."}}},
	}
	c := judgeConflicts(hs)
	if c.Status != stFail || len(c.Details) != 1 || c.Details[0].IP != "192.168.2.40" || !strings.Contains(c.Details[0].Text, "Brother") {
		t.Errorf("%+v", c)
	}
	if c := judgeConflicts(hs[:1]); c.Status != stPass {
		t.Error(c)
	}
	n := judgeNewDevices(hs)
	if n.Status != stWarn || len(n.Details) != 1 || n.Details[0].IP != "192.168.2.18" {
		t.Errorf("%+v", n)
	}
	if n := judgeNewDevices([]*Host{{IP: "1", Trusted: true}, {IP: "2"}}); n.Status != stPass || !strings.Contains(n.Text, "one known device not yet marked trusted") {
		t.Errorf("%+v", n)
	}
	at := time.Date(2026, 12, 12, 10, 5, 0, 0, time.Local)
	w := judgeWeak(hs, at)
	if w.Status != stFail || len(w.Details) != 2 || !strings.Contains(w.Text, "12 Dec 10:05") || w.Details[0].Status != stFail || w.Details[1].Status != stWarn {
		t.Errorf("%+v", w)
	}
	if w := judgeWeak(hs[6:], at); w.Status != stWarn {
		t.Error(w)
	}
	if w := judgeWeak([]*Host{{IP: "1", PortsScanned: true}}, time.Time{}); w.Status != stPass {
		t.Error(w)
	}
	// RV-good: no port data means the step did not run; it can never read as Good.
	if w := judgeWeak([]*Host{{IP: "1"}}, time.Time{}); w.Status != stSkip || !w.NotRun || w.Advice == "" {
		t.Error(w)
	}
}

func TestJudgeUPnPWifiNAT(t *testing.T) {
	// RV-good: no UPnP answer is "could not check" (Info), not a pass; no result at all (the
	// wait expired) is not run (R2-7).
	if r := judgeUPnP(nil); r.Status != stSkip || !r.NotRun {
		t.Error(r)
	}
	if r := judgeUPnP(&IGDResult{}); r.Status != stInfo || !strings.Contains(r.Text, "Could not check") {
		t.Error(r)
	}
	if r := judgeUPnP(&IGDResult{Found: true}); r.Status != stPass || !strings.Contains(r.Text, "UPnP is on") {
		t.Error(r)
	}
	r := judgeUPnP(&IGDResult{Found: true, Mappings: []PortMapping{{External: 32400, Protocol: "TCP", Internal: 32400, Client: "192.168.2.253", Description: "Plex"}}})
	if r.Status != stWarn || r.Details[0].IP != "192.168.2.253" || r.Details[0].Text != "TCP 32400 → 192.168.2.253:32400 (Plex)" {
		t.Errorf("%+v", r)
	}
	if r := judgeWifi(false, nil); r.Status != stSkip {
		t.Error(r)
	}
	if r := judgeWifi(true, &WifiInfo{Available: true, LocationBlocked: true}); r.Status != stInfo {
		t.Error(r)
	}
	nets := []WifiBSS{{BSSID: "A", Band: "5 GHz", Channel: 36, Own: true, RSSI: -50}, {BSSID: "B", Band: "5 GHz", Channel: 36, RSSI: -70}, {BSSID: "C", Band: "5 GHz", Channel: 36, RSSI: -95}}
	cur := &WifiConn{Band: "5 GHz", Channel: 36}
	if r := judgeWifi(true, &WifiInfo{Available: true, Current: cur, Networks: nets, Suggestion: "Channels 40 and 44 are free."}); r.Status != stWarn || !strings.Contains(r.Text, "one other network") || r.Advice != "Channels 40 and 44 are free." {
		t.Errorf("%+v", r)
	}
	if r := judgeWifi(true, &WifiInfo{Available: true, Current: cur, Networks: nets[:1]}); r.Status != stPass || !strings.Contains(r.Text, "not shared") {
		t.Errorf("%+v", r)
	}
	if r := judgeWifi(true, &WifiInfo{Available: true, Current: cur, Networks: nets}); r.Status != stPass || !strings.Contains(r.Text, "no clearly better") {
		t.Errorf("%+v", r)
	}
	none := netip.Addr{}
	natCases := []struct {
		ext, pub string
		hop2     netip.Addr
		want     string
		sub      string
	}{
		{"192.168.1.10", "", none, stWarn, "Double NAT"},
		{"100.72.3.4", "", none, stInfo, "CGNAT"},
		{"85.105.1.2", "85.105.1.2", none, stPass, "No double NAT"},
		{"85.105.1.2", "94.1.2.3", none, stInfo, "another NAT"},
		{"", "", netip.MustParseAddr("192.168.1.1"), stWarn, "Probably double NAT"},
		{"", "", netip.MustParseAddr("10.20.0.1"), stInfo, "provider's network"},
		{"", "", netip.MustParseAddr("85.105.0.1"), stPass, "already on the internet"},
		{"", "", none, stInfo, "Could not tell"},
	}
	for i, c := range natCases {
		if r := judgeNAT(c.ext, c.pub, c.hop2); r.Status != c.want || !strings.Contains(r.Text, c.sub) {
			t.Errorf("nat %d: %+v", i, r)
		}
	}
}

// ---------- report ----------

func TestReportBuilder(t *testing.T) {
	r := newReport()
	if len(r.Items) != len(checkSteps) || r.Items[0].Status != stPending || r.Items[0].Details == nil {
		t.Fatal("new report")
	}
	r.Profile, r.Range = "Home", "192.168.2.1 - 192.168.2.254"
	r.item("conn").Status, r.item("conn").Text = stPass, "Ethernet."
	r.item("weak").Status, r.item("weak").Text, r.item("weak").Advice = stFail, "One device <script>alert(1)</script>.", "Turn SMBv1 off."
	r.item("weak").Details = []CheckDetail{{Text: "NAS & co", IP: "192.168.2.253"}}
	r.item("upnp").Status, r.item("upnp").Text, r.item("upnp").Advice = stWarn, "2 ports.", "Check them."
	c := r.clone()
	c.Items[0].Text = "changed"
	if r.Items[0].Text == "changed" {
		t.Error("clone shares items")
	}
	r.finish()
	if r.Verdict != "problems" || r.VerdictText != "Problems" || r.Counts[stSkip] != len(checkSteps)-3 || r.countsText() != "one problem, one warning, "+itoa(len(checkSteps)-3)+" not run" {
		t.Errorf("%+v %v", r.Counts, r.countsText())
	}
	for _, want := range []string{"Result: Problems (one problem, one warning, " + itoa(len(checkSteps)-3) + " not run)", "[PROBLEM] Weak spots: One device", "What to do: Turn SMBv1 off.", "- NAS & co", "[OK] This PC's connection: Ethernet."} {
		if !strings.Contains(r.Summary, want) {
			t.Errorf("summary lacks %q:\n%s", want, r.Summary)
		}
	}
	page, err := reportHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	h := string(page)
	if strings.Contains(h, "<script>alert") || !strings.Contains(h, "&lt;script&gt;") || !strings.Contains(h, "NAS &amp; co") || !strings.Contains(h, "v-problems") ||
		strings.Index(h, "Weak spots") > strings.Index(h, "Router UPnP") || strings.Contains(h, "src=\"http") || !strings.Contains(h, "@media print") {
		t.Errorf("html:\n%s", h)
	}
	// Verdicts.
	g := newReport()
	for _, it := range g.Items {
		it.Status = stPass
	}
	g.finish()
	if g.Verdict != "good" || g.countsText() != "all good" {
		t.Error(g.Verdict)
	}
	g.item("nat").Status = stWarn
	g.finish()
	if g.Verdict != "some" || g.VerdictText != "Some problems" {
		t.Error(g.Verdict)
	}
}

func TestSaveAndListReports(t *testing.T) {
	top := t.TempDir()
	if _, err := saveReport(top, nil); err == nil {
		t.Error("nil report saved")
	}
	if _, err := saveReport(top, newReport()); err == nil {
		t.Error("unfinished report saved")
	}
	base := time.Date(2026, 12, 1, 8, 0, 0, 0, time.Local)
	for i := 0; i < reportsKeep+3; i++ {
		r := newReport()
		r.Started = base.Add(time.Duration(i) * time.Hour)
		r.ID = r.Started.Format("2006-01-02_15-04-05")
		r.finish()
		if _, err := saveReport(top, r); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(top, reportsDir, "notes.txt"), []byte("x"), 0o644)
	l := listReports(top)
	if len(l) != reportsKeep || l[0] != "IPScanner-report-2026-12-02_06-00-00.html" || l[len(l)-1] != "IPScanner-report-2026-12-01_11-00-00.html" {
		t.Errorf("%d %v", len(l), l)
	}
	if listReports(t.TempDir()) == nil {
		t.Error("nil list")
	}
	for _, bad := range []string{"../x.html", "IPScanner-report-2026-12-02_06-00-00.html.exe", "a/IPScanner-report-2026-12-02_06-00-00.html"} {
		if reportNameRe.MatchString(bad) {
			t.Error(bad)
		}
	}
}

// ---------- the whole check through the API, with every outside call faked ----------

type checkFakes struct {
	internet bool
	opened   []string
}

func setupCheck(t *testing.T, f *checkFakes) (*App, *httptestServer) {
	t.Helper()
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "192.0.2.20": "00:11:32:7A:44:C2", "192.0.2.40": "D8:BB:C1:52:0F:6A"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.50"}}
	}
	alive := icmpFn
	icmpFn = func(dst netip.Addr, to time.Duration) (int, bool) {
		if s := dst.String(); s == "1.1.1.1" || s == "8.8.8.8" {
			return 14, f.internet
		}
		return alive(dst, to)
	}
	saved := []any{dnsServersFn, netcheckHTTPFn, udpAskFn, icmpTTLFn, wifiAvailableFn, checkPingGap, checkIGDFn, fetchPublicIPFn}
	t.Cleanup(func() {
		dnsServersFn = saved[0].(func() []string)
		netcheckHTTPFn = saved[1].(func(context.Context, string) (int, string, int, error))
		udpAskFn = saved[2].(func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool))
		icmpTTLFn = saved[3].(func(netip.Addr, int, time.Duration) (netip.Addr, int, bool, bool))
		wifiAvailableFn = saved[4].(func() bool)
		checkPingGap = saved[5].(time.Duration)
		checkIGDFn = saved[6].(func(context.Context, []netip.Addr, map[string]bool) IGDResult)
		fetchPublicIPFn = saved[7].(func(context.Context) (string, error))
	})
	checkPingGap = 0
	dnsServersFn = func() []string { return []string{"192.0.2.1"} }
	wifiAvailableFn = func() bool { return false }
	netcheckHTTPFn = func(ctx context.Context, url string) (int, string, int, error) {
		if !f.internet {
			return 0, "", -1, errors.New("dial tcp: i/o timeout")
		}
		if url == checkCaptiveURL {
			return 200, checkCaptiveOK, 20, nil
		}
		return 200, "fl=1\nip=203.0.113.7\n", 80, nil
	}
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		if strings.HasPrefix(addr, "1.1.1.1") && !f.internet {
			return nil, false
		}
		if strings.HasSuffix(addr, ":53") {
			r := dnsReply(req, 0, [][]byte{rr(1, 60, []byte{93, 184, 216, 34})})
			return r, check(r)
		}
		return nil, false
	}
	icmpTTLFn = func(dst netip.Addr, ttl int, to time.Duration) (netip.Addr, int, bool, bool) {
		return netip.MustParseAddr("192.168.1.1"), 3, false, f.internet
	}
	shellOpenFn = func(target string) error { f.opened = append(f.opened, target); return nil }
	app, srv := newProfileApp(t) // sets its own IGD and public-IP fakes; ours follow
	checkIGDFn = func(context.Context, []netip.Addr, map[string]bool) IGDResult {
		return IGDResult{Found: true, Router: "192.0.2.1", ExternalIP: "192.168.1.10", Mappings: []PortMapping{{External: 32400, Protocol: "TCP", Internal: 32400, Client: "192.0.2.20", Description: "Plex"}}}
	}
	fetchPublicIPFn = func(context.Context) (string, error) {
		if !f.internet {
			return "", errors.New("offline")
		}
		return "203.0.113.7", nil
	}
	app.settings.Range = "192.0.2.1-50"
	return app, &httptestServer{srv.URL, srv}
}

type httptestServer struct {
	URL string
	s   any
}

func (h *httptestServer) call(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	return callURL(t, method, h.URL+path, body)
}

func callURL(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("X-Token", "secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func waitJob(t *testing.T, s *httptestServer, id string) map[string]any {
	t.Helper()
	for i := 0; i < 600; i++ {
		_, j := s.call(t, "GET", "/api/tools/job?id="+id, nil)
		if j["running"] == false {
			return j
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return nil
}

func statusesOf(rep map[string]any) map[string]string {
	out := map[string]string{}
	for _, x := range rep["items"].([]any) {
		it := x.(map[string]any)
		out[it["id"].(string)] = it["status"].(string)
	}
	return out
}

func TestNetCheckRun(t *testing.T) {
	f := &checkFakes{internet: true}
	app, s := setupCheck(t, f)
	code, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	if code != 200 || j["running"] != true {
		t.Fatalf("%d %v", code, j)
	}
	j = waitJob(t, s, j["id"].(string))
	rep := j["result"].(map[string]any)
	st := statusesOf(rep)
	want := map[string]string{"conn": stPass, "gateway": stPass, "dns": stPass, "internet": stPass, "captive": stPass, "public": stInfo, "scan": stPass,
		"conflicts": stPass, "newdev": stPass, "weak": stSkip, "upnp": stWarn, "wifi": stSkip, "nat": stWarn}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: %s, want %s", k, st[k], v)
		}
	}
	// Ports were off, so weak spots did not run: the check is Incomplete (RV-good), never Good.
	if rep["verdict"] != "incomplete" || rep["verdictText"] != "Incomplete" || !strings.Contains(rep["summary"].(string), "2 warnings") {
		t.Errorf("%v %v", rep["verdict"], rep["summary"])
	}
	var nulls []string
	nullPaths(rep, "report", &nulls)
	if len(nulls) > 0 {
		t.Errorf("nulls in report: %v", nulls)
	}
	// The UPnP mapping points at the NAS: the detail carries its IP so the page can open it.
	for _, x := range rep["items"].([]any) {
		it := x.(map[string]any)
		if d, _ := it["details"].([]any); it["id"] == "upnp" && (len(d) != 1 || d[0].(map[string]any)["ip"] != "192.0.2.20") {
			t.Errorf("%v", it)
		}
	}
	evs := app.events().recent(5)
	if len(evs) == 0 || evs[0].Text != "Network check: 2 warnings, 1 not run" || evs[0].Level() != "warn" {
		t.Errorf("event %+v", evs)
	}
	// Last report, save, list, open.
	_, g := s.call(t, "GET", "/api/netcheck", nil)
	if g["last"] == nil {
		t.Error("last report not kept")
	}
	code, sv := s.call(t, "POST", "/api/netcheck/save", map[string]any{})
	if code != 200 || sv["opened"] != true || len(f.opened) != 1 || !strings.HasPrefix(f.opened[0], filepath.Join(app.rootDir, reportsDir)) {
		t.Fatalf("%d %v %v", code, sv, f.opened)
	}
	b, _ := os.ReadFile(f.opened[0])
	if !strings.Contains(string(b), "Incomplete") {
		t.Error("saved page")
	}
	name := sv["name"].(string)
	if code, _ := s.call(t, "POST", "/api/netcheck/open", map[string]any{"name": name}); code != 200 || len(f.opened) != 2 {
		t.Error("open")
	}
	for _, bad := range []string{"../IPScanner-profiles.json", "IPScanner-report-2020-01-01_00-00-00.html", ""} {
		if code, _ := s.call(t, "POST", "/api/netcheck/open", map[string]any{"name": bad}); code != 400 {
			t.Errorf("%q opened", bad)
		}
	}
}

func TestNetCheckNoInternetAndStop(t *testing.T) {
	f := &checkFakes{internet: false}
	_, s := setupCheck(t, f)
	_, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	j = waitJob(t, s, j["id"].(string))
	rep := j["result"].(map[string]any)
	st := statusesOf(rep)
	if st["internet"] != stFail || st["captive"] != stSkip || st["public"] != stSkip || rep["verdict"] != "problems" {
		t.Errorf("%v %v", st, rep["verdict"])
	}
	// Stop: unfinished items are marked as not run and the report is not kept as "last".
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { time.Sleep(300 * time.Millisecond); return 1, true }
	_, j = s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	time.Sleep(400 * time.Millisecond)
	s.call(t, "POST", "/api/tools/stop", map[string]any{"id": j["id"]})
	j = waitJob(t, s, j["id"].(string))
	rep = j["result"].(map[string]any)
	if rep["stopped"] != true || statusesOf(rep)["nat"] != stSkip {
		t.Errorf("%v", rep)
	}
}

// ---------- monitoring on/off ----------

func TestMonitorSettingMigration(t *testing.T) {
	fresh := t.TempDir()
	if loadSettings(fresh).Monitor {
		t.Error("new install: monitoring must start off")
	}
	// 1.2 profile that monitored: settings without the key, monitor folder present.
	v12 := t.TempDir()
	os.WriteFile(filepath.Join(v12, settingsFile), []byte(`{"range":"192.168.2.1-254","monitorInternet":false}`), 0o644)
	os.MkdirAll(filepath.Join(v12, monitorDir), 0o755)
	if !loadSettings(v12).Monitor {
		t.Error("1.2 user: monitoring should stay on")
	}
	// Settings without the key and no monitor data (1.1 file, or unused profile): off.
	old := t.TempDir()
	os.WriteFile(filepath.Join(old, settingsFile), []byte(`{"range":"192.168.2.1-254"}`), 0o644)
	if loadSettings(old).Monitor {
		t.Error("never monitored: should be off")
	}
	// A saved choice wins over the folder.
	os.WriteFile(filepath.Join(v12, settingsFile), []byte(`{"monitor":false}`), 0o644)
	if loadSettings(v12).Monitor {
		t.Error("explicit off ignored")
	}
}

func TestMonitorStartStop(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	var mu sync.Mutex
	var trayStates []bool
	ot := traySetMonitoringFn
	t.Cleanup(func() { traySetMonitoringFn = ot })
	traySetMonitoringFn = func(on bool) { mu.Lock(); trayStates = append(trayStates, on); mu.Unlock() }
	app, srv := newProfileApp(t)
	_, h := call(t, srv, "GET", "/api/health", "secret-token", nil)
	if m := h["monitoring"].(map[string]any); m["on"] != false {
		t.Errorf("%v", m)
	}
	code, m := call(t, srv, "POST", "/api/monitor", "secret-token", map[string]any{"on": true})
	if code != 200 || m["on"] != true || m["since"] == nil || m["every"].(float64) != 60 || m["targets"].(float64) != 1 || m["tray"] != false {
		t.Fatalf("%d %v", code, m)
	}
	if !loadSettings(app.dir()).Monitor {
		t.Error("not saved")
	}
	// The watcher's tray menu toggles it too.
	app.watcher = newWatcher(app)
	app.watcher.command("monitor", "")
	if app.currentSettings().Monitor || app.monitor.isEnabled() {
		t.Error("tray stop")
	}
	mu.Lock()
	if len(trayStates) != 2 || !trayStates[0] || trayStates[1] {
		t.Errorf("tray %v", trayStates)
	}
	mu.Unlock()
	evs := app.events().recent(5)
	if len(evs) < 2 || evs[0].Text != "Monitoring stopped" || evs[1].Text != "Monitoring started" || evs[0].Level() != "warn" {
		t.Errorf("%+v", evs)
	}
	// Per profile: a new profile starts off; going back to Home restores Home's choice.
	call(t, srv, "POST", "/api/monitor", "secret-token", map[string]any{"on": true})
	if c, _ := call(t, srv, "POST", "/api/profiles", "secret-token", map[string]any{"name": "Office"}); c != 200 {
		t.Fatal("profile")
	}
	if app.monitor.isEnabled() {
		t.Error("new profile should not monitor")
	}
	call(t, srv, "POST", "/api/profiles/switch", "secret-token", map[string]any{"id": "home"})
	if !app.monitor.isEnabled() {
		t.Error("home's monitoring not restored")
	}
	// Stale tiles: a sample older than 3 minutes gives no live values.
	old := time.Now().Add(-10 * time.Minute)
	writeSample(app.dir(), old, &Sample{T: old.Unix(), S: map[string]int{keyGateway: 2}})
	_, h = call(t, srv, "GET", "/api/health", "secret-token", nil)
	if tl := h["tiles"].(map[string]any); tl["gatewayMs"] != nil || tl["lastSample"] == nil {
		t.Errorf("stale tiles %v", tl)
	}
}

// The minute loop samples only while monitoring is on, and starting it takes a sample soon.
func TestMonitorLoopRespectsSwitch(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	app, _ := newProfileApp(t)
	m := app.monitor
	m.start()
	t.Cleanup(func() { m.mu.Lock(); close(m.stop); m.mu.Unlock() })
	m.kick <- struct{}{} // first loop pass now instead of after 10 s
	time.Sleep(300 * time.Millisecond)
	if n := len(readSamples(app.dir(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))); n != 0 {
		t.Fatalf("%d samples while off", n)
	}
	m.setEnabled(true)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(readSamples(app.dir(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))) > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("no sample after Start")
}

// ---------- QA support: session file, second browser tab ----------

func TestSessionFileAndSecondTab(t *testing.T) {
	dir := t.TempDir()
	url := "http://127.0.0.1:51234/?t=abc123"
	p := writeSessionFile(dir, url)
	if p == "" || readSessionURL(dir) != url {
		t.Fatalf("%q %q", p, readSessionURL(dir))
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "only works from this PC") {
		t.Error("explanation")
	}
	os.WriteFile(p, []byte("http://evil.example/?t=x\n"), 0o600)
	if readSessionURL(dir) != "" {
		t.Error("foreign URL accepted")
	}
	if writeSessionFile("", url) != "" || readSessionURL(t.TempDir()) != "" {
		t.Error("empty")
	}

	app, srv := newTestApp(t)
	var mu sync.Mutex
	var beats []string
	app.beat = func(kind, page string, hidden bool) {
		mu.Lock()
		beats = append(beats, kind+":"+page+":"+map[bool]string{true: "h", false: "v"}[hidden])
		mu.Unlock()
	}
	// Two pages beat with their own ids; a tab from another browser sends its own Origin.
	for _, pg := range []string{"win", "tab"} {
		req, _ := http.NewRequest("POST", srv.URL+"/api/heartbeat", strings.NewReader(`{"page":"`+pg+`","hidden":`+map[bool]string{true: "true", false: "false"}[pg == "tab"]+`}`))
		req.Header.Set("X-Token", "secret-token")
		req.Header.Set("Origin", "http://"+app.hostPort)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%v %v", err, resp)
		}
		resp.Body.Close()
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/bye?t=secret-token&p=win", nil)
	req.Header.Set("Origin", "http://"+app.hostPort)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	// A page from another site is refused even with the token.
	req, _ = http.NewRequest("POST", srv.URL+"/api/heartbeat", strings.NewReader(`{}`))
	req.Header.Set("X-Token", "secret-token")
	req.Header.Set("Origin", "http://evil.example")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Error("foreign origin accepted")
	}
	resp.Body.Close()
	mu.Lock()
	if strings.Join(beats, " ") != "beat:win:v beat:tab:h bye:win:v" {
		t.Errorf("%v", beats)
	}
	mu.Unlock()
}

// ---------- DNS servers ----------

func TestDNSServerParsers(t *testing.T) {
	rc := "# generated\nnameserver 192.168.2.1\nnameserver  fe80::1%eth0\nnameserver 1.1.1.1\noptions edns0\nnameserver bad\n"
	if got := strings.Join(parseResolvConf(rc), ","); got != "192.168.2.1,1.1.1.1" {
		t.Error(got)
	}
	// FIXED_INFO with a chain of three entries (one duplicate), placed as Windows does.
	buf := make([]byte, 600)
	base := uint64(0x10000000)
	put := func(off int, ip string, next int) {
		copy(buf[off+8:off+24], ip)
		if next > 0 {
			binary.LittleEndian.PutUint64(buf[off:], base+uint64(next))
		}
	}
	put(fixedInfoDNSList, "192.168.2.1", 400)
	put(400, "8.8.8.8", 500)
	put(500, "192.168.2.1", 0)
	if got := strings.Join(parseFixedInfo(buf, base), ","); got != "192.168.2.1,8.8.8.8" {
		t.Error(got)
	}
	binary.LittleEndian.PutUint64(buf[400:], base+100000) // pointer outside the buffer ends the list
	if got := parseFixedInfo(buf, base); len(got) != 2 {
		t.Error(got)
	}
	binary.LittleEndian.PutUint64(buf[400:], base+uint64(fixedInfoDNSList)) // a loop stops after 16
	if got := parseFixedInfo(buf, base); len(got) != 2 {
		t.Error(got)
	}
	if parseFixedInfo(buf[:100], base) != nil {
		t.Error("short buffer")
	}
}

func FuzzDNSServers(f *testing.F) {
	f.Add([]byte("nameserver 1.2.3.4\n"), uint64(0))
	f.Fuzz(func(t *testing.T, b []byte, base uint64) {
		_ = parseResolvConf(string(b))
		_ = parseFixedInfo(b, base)
	})
}
