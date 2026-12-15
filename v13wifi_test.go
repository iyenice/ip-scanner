package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func bss(ssid, bssid, band string, ch, w, rssi int, own bool) WifiBSS {
	return WifiBSS{SSID: ssid, BSSID: bssid, Band: band, Channel: ch, Width: w, RSSI: rssi, Own: own}
}

// The approved mockup (WiFi.dc.html): two UniFi APs of "Yenice-Home" and the neighbours.
func mockupAir() ([]WifiBSS, []*Host) {
	nets := []WifiBSS{
		bss("Yenice-Home", "F4:E2:C6:11:20:31", "5 GHz", 36, 80, -52, true),
		bss("Yenice-Home", "F4:E2:C6:44:09:A2", "5 GHz", 36, 80, -67, true),
		bss("Yenice-Home", "F4:E2:C6:11:20:30", "2.4 GHz", 6, 20, -49, true),
		bss("TurkTelekom_ZT7K", "B0:AC:D2:7F:31:0C", "5 GHz", 44, 20, -71, false),
		bss("SUPERONLINE_5G", "54:67:51:0B:EE:12", "5 GHz", 36, 20, -78, false),
		bss("Komsu-5G", "A0:4F:D4:12:9C:77", "5 GHz", 100, 20, -82, false),
		bss("Misafir", "A0:4F:D4:12:9C:78", "2.4 GHz", 1, 20, -74, false),
		bss("DIRECT-roku-712", "3A:7B:10:EE:01:05", "5 GHz", 149, 20, -80, false),
		bss("", "D8:47:32:0A:11:9E", "2.4 GHz", 11, 20, -85, false),
	}
	hosts := []*Host{
		{IP: "192.168.2.251", MAC: "F4:E2:C6:11:20:2F", Custom: "Office AP", Type: typeAP},
		{IP: "192.168.2.250", MAC: "F4:E2:C6:44:09:A0", Custom: "Hallway AP", Type: typeAP},
		{IP: "192.168.2.245", MAC: "F0:9F:C2:00:02:45", Name: "UniFi-CloudKey", Type: typeController, Ports: []Port{{Port: 8443, Action: actOpenHTTPS}}},
		{IP: "192.168.2.1", MAC: "74:AC:B9:00:00:01", Gateway: true, Type: typeRouter, Ports: []Port{{Port: 443, Action: actOpenHTTPS}}},
	}
	return nets, hosts
}

func bandOf(adv *ChannelAdvice, band string) *BandAdvice {
	for i := range adv.Bands {
		if adv.Bands[i].Band == band {
			return &adv.Bands[i]
		}
	}
	return nil
}

func TestChannelAdviceMockup(t *testing.T) {
	nets, hosts := mockupAir()
	info := &WifiInfo{Available: true, Networks: nets, Current: &WifiConn{SSID: "Yenice-Home", BSSID: "F4:E2:C6:11:20:31", Band: "5 GHz", Channel: 36, Width: 80}}
	adv := channelAdvice(info, hosts)
	if adv.Seen != 9 || len(adv.Bands) != 2 {
		t.Fatalf("%+v", adv)
	}
	b24, b5 := bandOf(adv, "2.4 GHz"), bandOf(adv, "5 GHz")
	if b24.Channel != 11 || b24.Width != 20 || !strings.Contains(b24.Why, "Only weak neighbours: a hidden network (−85 dBm).") || !strings.HasPrefix(b24.Alt, "Avoid 6: your own access point") {
		t.Errorf("2.4: %+v", b24)
	}
	if b5.Channel != 149 || b5.DFS || b5.Width != 80 || b5.Score < 90 || !strings.Contains(b5.Why, "DIRECT-roku-712 (−80 dBm)") || !strings.Contains(b5.Why, "Not a radar (DFS) channel") ||
		!strings.HasPrefix(b5.Alt, "Also good: 52 or 100, but those are DFS channels") {
		t.Errorf("5: %+v", b5)
	}
	rows := map[string]APAdvice{}
	for _, r := range adv.APs {
		rows[r.Name+" "+r.Band] = r
	}
	if len(adv.APs) != 3 {
		t.Fatalf("%+v", adv.APs)
	}
	h := rows["Hallway AP 5 GHz"]
	if h.Priority != "HIGH" || h.Now != 36 || h.Suggested != 149 || h.IP != "192.168.2.250" || !strings.Contains(h.Why, "Shares 36 with your Office AP, so the two take turns. Moving it to 149") {
		t.Errorf("hallway %+v", h)
	}
	o5, o24 := rows["Office AP 5 GHz"], rows["Office AP 2.4 GHz"]
	if o5.Priority != "KEEP" || o5.Suggested != 36 || !strings.Contains(o5.Why, "Strongest of your access points on this channel") {
		t.Errorf("office 5 %+v", o5)
	}
	if o24.Priority != "KEEP" || o24.Suggested != 6 || o24.Why != "Keep. No neighbours on this channel." {
		t.Errorf("office 2.4 %+v", o24)
	}
	if adv.Link == nil || adv.Link.IP != "192.168.2.245" || adv.Link.Port != 8443 || adv.Link.Label != "UniFi controller" {
		t.Errorf("link %+v", adv.Link)
	}
	if s := suggestionFromAdvice(adv, info.Current); !strings.HasPrefix(s, "Move Hallway AP (5 GHz) from channel 36 to 149") {
		t.Error(s)
	}
	// Without a controller the router's web interface is offered.
	if l := adviceLink(hosts[3:]); l == nil || l.Label != "router" || l.Port != 443 {
		t.Errorf("%+v", l)
	}
}

func TestChannelAdviceCases(t *testing.T) {
	// Empty air: nothing seen, no cards.
	if adv := channelAdvice(&WifiInfo{Available: true}, nil); len(adv.Bands) != 0 || adv.APs == nil || adv.Bands == nil {
		t.Errorf("%+v", adv)
	}
	// Only our own AP on 5 GHz: the band card is clean, our radio is KEEP.
	alone := []WifiBSS{bss("Home", "AA:BB:CC:00:00:01", "5 GHz", 36, 80, -50, true)}
	adv := channelAdvice(&WifiInfo{Networks: alone}, nil)
	if b := bandOf(adv, "5 GHz"); b.Channel != 149 || b.Score != 100 || b.Width != 80 {
		t.Errorf("%+v", b)
	}
	if adv.APs[0].Priority != "KEEP" || adv.APs[0].Name != "Access point (AA:BB:CC:…)" || adv.APs[0].Why != "Keep. No neighbours on this channel." {
		t.Errorf("%+v", adv.APs[0])
	}
	// Crowded 2.4 GHz: strong neighbours on 1 and 6, weak on 11 → 11; our AP on 1 is HIGH.
	crowded := []WifiBSS{
		bss("Home", "AA:BB:CC:00:00:02", "2.4 GHz", 1, 20, -45, true),
		bss("N1", "11:00:00:00:00:01", "2.4 GHz", 1, 20, -50, false),
		bss("N2", "11:00:00:00:00:02", "2.4 GHz", 2, 20, -55, false),
		bss("N3", "11:00:00:00:00:03", "2.4 GHz", 6, 20, -60, false),
		bss("N4", "11:00:00:00:00:04", "2.4 GHz", 11, 20, -88, false),
	}
	adv = channelAdvice(&WifiInfo{Networks: crowded}, nil)
	if b := bandOf(adv, "2.4 GHz"); b.Channel != 11 || b.Score < 90 {
		t.Errorf("%+v", b)
	}
	r := adv.APs[0]
	if r.Priority != "HIGH" || r.Suggested != 11 || !strings.HasPrefix(r.Why, "Busy channel: N1 (−50 dBm) and N2 (−55 dBm) overlap it") {
		t.Errorf("%+v", r)
	}
	// Two own APs on 36 with nothing else around: the weaker moves to another non-DFS block.
	shared := []WifiBSS{bss("Home", "AA:BB:CC:00:00:10", "5 GHz", 36, 80, -50, true), bss("Home", "AA:BB:CC:00:01:10", "5 GHz", 36, 80, -60, true)}
	adv = channelAdvice(&WifiInfo{Networks: shared}, nil)
	if adv.APs[0].Priority != "HIGH" || adv.APs[0].BSSID != "AA:BB:CC:00:01:10" || adv.APs[0].Suggested != 149 || adv.APs[1].Priority != "KEEP" {
		t.Errorf("%+v", adv.APs)
	}
	// Every non-DFS channel busy with strong neighbours, DFS free: the card picks DFS and says so.
	var busy []WifiBSS
	for i, c := range []int{36, 40, 44, 48, 149, 153, 157, 161} {
		busy = append(busy, bss("N", "22:00:00:00:00:"+itoa(10+i), "5 GHz", c, 20, -45, false))
	}
	adv = channelAdvice(&WifiInfo{Networks: busy}, nil)
	if b := bandOf(adv, "5 GHz"); !b.DFS || b.Channel != 52 || !strings.Contains(b.Why, "DFS channel: it can pause") {
		t.Errorf("%+v", b)
	}
	// 6 GHz: PSC channels only; a neighbour on 5 (160 MHz) pushes the advice to the next block.
	six := []WifiBSS{bss("N6", "33:00:00:00:00:01", "6 GHz", 5, 160, -60, false)}
	adv = channelAdvice(&WifiInfo{Networks: six}, nil)
	if b := bandOf(adv, "6 GHz"); b.Channel != 37 || !isPSC(b.Channel) || b.Width != 160 || b.Alt != "Only Wi-Fi 6E/7 devices can use 6 GHz." || b.Score != 100 {
		t.Errorf("%+v", b)
	}
	if b := bandCard("6 GHz", nil); b.Channel != 5 || !strings.Contains(b.Why, "No other 6 GHz networks nearby.") {
		t.Errorf("%+v", b)
	}
}

func TestSpansAndNames(t *testing.T) {
	cases := map[string][]int{
		"5 GHz/36/80": {36, 40, 44, 48}, "5 GHz/44/40": {44, 48}, "5 GHz/120/80": {116, 120, 124, 128}, "5 GHz/165/40": {165},
		"5 GHz/100/160": {100, 104, 108, 112, 116, 120, 124, 128}, "6 GHz/37/80": {33, 37, 41, 45}, "6 GHz/5/160": {1, 5, 9, 13, 17, 21, 25, 29}, "2.4 GHz/6/40": {6},
	}
	for k, want := range cases {
		p := strings.Split(k, "/")
		ch, _ := parseIntSafe(p[1])
		w, _ := parseIntSafe(p[2])
		if got := span(p[0], ch, w); fmtInts(got) != fmtInts(want) {
			t.Errorf("%s: %v", k, got)
		}
	}
	if !isPSC(5) || !isPSC(229) || isPSC(1) || isPSC(9) || !isDFS(52) || isDFS(149) || !isDFS(144) {
		t.Error("psc/dfs")
	}
	hosts := []*Host{{IP: "192.168.2.250", MAC: "F4:E2:C6:44:09:A0", Custom: "Hallway AP"}, {IP: "192.168.2.9", MAC: "00:11:32:00:00:01", Name: "nas"}}
	for bssid, want := range map[string]string{
		"F4:E2:C6:44:09:A2": "Hallway AP",                // a few addresses up
		"F6:E2:C6:44:09:A3": "Hallway AP",                // locally administered variant
		"F4:E2:C6:44:0A:A2": "Access point (F4:E2:C6:…)", // too far away
		"zz":                "Access point",
	} {
		if n, _ := apName(WifiBSS{BSSID: bssid}, hosts); n != want {
			t.Errorf("%s: %s", bssid, n)
		}
	}
	if rssiWeight(-100) != 1 || rssiWeight(-120) != 1 || rssiWeight(-80) != 100 {
		t.Error("weights")
	}
	if scoreOf(0, 0) != 100 || scoreOf(1000, 0) != 50 || scoreOf(0, 1) != 50 || scoreOf(1e9, 3) != 0 {
		t.Error("scores")
	}
}

func fmtInts(v []int) string {
	var p []string
	for _, x := range v {
		p = append(p, itoa(x))
	}
	return "[" + strings.Join(p, " ") + "]"
}

func parseIntSafe(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

func FuzzChannelAdvice(f *testing.F) {
	f.Add("5 GHz", 36, 80, -50, true, 44, 20, -70)
	f.Fuzz(func(t *testing.T, band string, c1, w1, r1 int, own bool, c2, w2, r2 int) {
		nets := []WifiBSS{bss("A", "AA:BB:CC:00:00:01", band, c1%300, w1%400, r1, own), bss("B", "AA:BB:CC:00:00:02", band, c2%300, w2%400, r2, !own)}
		adv := channelAdvice(&WifiInfo{Networks: nets}, nil)
		for _, b := range adv.Bands {
			if b.Score < 0 || b.Score > 100 {
				t.Fatalf("%+v", b)
			}
		}
	})
}

// With IPSCANNER_WIFI_JSON set, writes the mockup's Wi-Fi answer (advice included) for the
// headless browser check.
func TestDumpMockupWifi(t *testing.T) {
	path := os.Getenv("IPSCANNER_WIFI_JSON")
	if path == "" {
		t.Skip("set IPSCANNER_WIFI_JSON to write the file")
	}
	nets, hosts := mockupAir()
	info := WifiInfo{Available: true, Interface: "Intel Wi-Fi 6E AX211", Connected: true, Networks: nets,
		Current: &WifiConn{SSID: "Yenice-Home", Profile: "Yenice-Home", BSSID: "F4:E2:C6:11:20:31", RSSI: -52, Quality: 96, RxMbps: 866, TxMbps: 866, Security: "WPA3-Personal", PhyType: "Wi-Fi 6 (802.11ax)", Band: "5 GHz", Channel: 36, Width: 80, APName: "Office AP"}}
	info.Advice = channelAdvice(&info, hosts)
	b, _ := json.Marshal(info)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
