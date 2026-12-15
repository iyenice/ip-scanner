package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Channel advice (1.3): for each band a best channel with a 0-100 score, and for each of
// the user's own access-point radios whether to move it. Everything is based only on what
// this PC saw in its last Wi-Fi scan; IP Scanner only suggests, it never changes anything.

// BandAdvice is one card: the best channel of a band.
type BandAdvice struct {
	Band    string `json:"band"`
	Channel int    `json:"channel"`
	Score   int    `json:"score"`
	Width   int    `json:"width"` // suggested width, MHz
	DFS     bool   `json:"dfs"`
	Why     string `json:"why"`
	Alt     string `json:"alt"` // "Also good: …" or "Avoid …"
	// the channel this PC is connected on in this band, scored the same way (the access
	// point it is connected to does not count against its own channel). nil = not on this band.
	Current *ChannelScore `json:"current,omitempty"`
}

// ChannelScore is one channel's score out of 100.
type ChannelScore struct {
	Channel int `json:"channel"`
	Score   int `json:"score"`
}

// currentChannelScore scores the channel this PC is on, without its own access point.
func currentChannelScore(cur *WifiConn, nets []WifiBSS) *ChannelScore {
	if cur == nil || cur.Channel <= 0 || cur.Band == "" {
		return nil
	}
	cw := map[string]int{"2.4 GHz": 20, "5 GHz": 80, "6 GHz": 160}[cur.Band]
	if cur.Width > 0 && cur.Width < cw {
		cw = cur.Width
	}
	skip := map[string]bool{}
	if cur.BSSID != "" {
		skip[cur.BSSID] = true
	}
	I, own, _ := interference(cur.Band, cur.Channel, cw, nets, skip, nil)
	return &ChannelScore{Channel: cur.Channel, Score: scoreOf(I, len(own))}
}

// APAdvice is one row: one radio of one of the user's access points.
type APAdvice struct {
	Name      string `json:"name"`
	BSSID     string `json:"bssid"`
	IP        string `json:"ip,omitempty"` // device in the scan results, if matched
	Band      string `json:"band"`
	Now       int    `json:"now"`
	Suggested int    `json:"suggested"`
	Score     int    `json:"score"`
	Why       string `json:"why"`
	Priority  string `json:"priority"` // HIGH | LOW | KEEP
}

// AdviceLink points at the controller or router whose web interface changes channels.
type AdviceLink struct {
	IP    string `json:"ip"`
	Port  int    `json:"port"`
	Label string `json:"label"` // "UniFi controller", "router"
}

type ChannelAdvice struct {
	Bands []BandAdvice `json:"bands"`
	APs   []APAdvice   `json:"aps"`
	Seen  int          `json:"seen"`
	Link  *AdviceLink  `json:"link,omitempty"`
}

const (
	adviceK        = 1000.0 // interference weight that costs 50 points
	ownPenalty     = 50     // per own radio already on the channel
	nonDFSBonus    = 15     // ranking preference for channels that never pause for radar
	keepThreshold  = 15     // a channel this many points better gives a LOW suggestion
	busyScoreLimit = 50     // below this the channel is HIGH priority
)

var (
	ch24Candidates = []int{1, 6, 11}
	ch5All         = []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
	block5Starts   = map[int][]int{40: {36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157}, 80: {36, 52, 100, 116, 132, 149}, 160: {36, 100}}
)

func isDFS(ch int) bool { return ch >= 52 && ch <= 144 }

// isPSC: 6 GHz preferred scanning channels 5, 21, 37, …
func isPSC(ch int) bool { return ch >= 5 && (ch-5)%16 == 0 }

// span lists the 20 MHz channels a transmission of width w on channel ch occupies.
func span(band string, ch, w int) []int {
	if w <= 20 || band == "2.4 GHz" {
		return []int{ch}
	}
	n := w / 20
	switch band {
	case "5 GHz":
		for _, s := range block5Starts[w] {
			if ch >= s && ch < s+4*n {
				out := make([]int, n)
				for i := range out {
					out[i] = s + 4*i
				}
				return out
			}
		}
		return []int{ch}
	case "6 GHz":
		if ch < 1 {
			return []int{ch}
		}
		s := 1 + ((ch-1)/(4*n))*(4*n)
		out := make([]int, n)
		for i := range out {
			out[i] = s + 4*i
		}
		return out
	}
	return []int{ch}
}

func rssiWeight(rssi int) float64 {
	r := math.Max(-100, math.Min(-20, float64(rssi)))
	return math.Pow(10, (r+100)/10)
}

type contrib struct {
	BSS    WifiBSS
	Weight float64
}

// interference of everything seen on (band, ch, width). Radios in skip are ignored; own
// radios (or entries of extraOwn, used for moves already planned) count as own hits.
func interference(band string, ch, w int, nets []WifiBSS, skip map[string]bool, extraOwn []WifiBSS) (float64, []WifiBSS, []contrib) {
	var total float64
	var own []WifiBSS
	var cs []contrib
	cand := span(band, ch, w)
	consider := func(b WifiBSS, isOwn bool) {
		if b.Band != band {
			return
		}
		f := 0.0
		if band == "2.4 GHz" {
			d := b.Channel - ch
			if d < 0 {
				d = -d
			}
			if d <= 4 {
				f = float64(5-d) / 5
			}
		} else {
			bw := b.Width
			if bw < 20 {
				bw = 20
			}
			inter := 0
			for _, x := range span(band, b.Channel, bw) {
				for _, y := range cand {
					if x == y {
						inter++
					}
				}
			}
			f = float64(inter) / float64(len(cand))
		}
		if f <= 0 {
			return
		}
		if isOwn {
			own = append(own, b)
			return
		}
		wt := rssiWeight(b.RSSI) * f
		total += wt
		cs = append(cs, contrib{b, wt})
	}
	for _, b := range nets {
		if !skip[b.BSSID] {
			consider(b, b.Own)
		}
	}
	for _, b := range extraOwn { // planned moves: where those radios will be
		consider(b, true)
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].Weight > cs[j].Weight })
	return total, own, cs
}

func scoreOf(I float64, ownHits int) int {
	s := 100 - 100*I/(I+adviceK) - float64(ownPenalty*ownHits)
	return int(math.Round(math.Max(0, math.Min(100, s))))
}

func candidates(band string) []int {
	switch band {
	case "2.4 GHz":
		return ch24Candidates // 13 only where allowed; the country is not known, so never
	case "5 GHz":
		var out []int
		for _, c := range ch5All {
			if c != 165 { // 20 MHz only and not allowed everywhere
				out = append(out, c)
			}
		}
		return out
	case "6 GHz":
		var out []int
		for c := 5; c <= 229; c += 16 {
			out = append(out, c)
		}
		return out
	}
	return nil
}

func bssName(b WifiBSS) string {
	if strings.TrimSpace(b.SSID) == "" {
		return "a hidden network"
	}
	return b.SSID
}

func dbm(r int) string { return strings.Replace(itoa(r), "-", "−", 1) + " dBm" }

type scored struct {
	ch, score, width int
	own              []WifiBSS
	cs               []contrib
}

// bestChannel ranks candidates of a band at width w (0 = the band's preferred width).
func bestChannel(band string, w int, nets []WifiBSS, skip map[string]bool, extraOwn []WifiBSS, allowDFS bool) (best scored, all []scored) {
	for _, c := range candidates(band) {
		if !allowDFS && band == "5 GHz" && isDFS(c) {
			continue
		}
		cw := w
		if cw == 0 {
			cw = map[string]int{"2.4 GHz": 20, "5 GHz": 80, "6 GHz": 160}[band]
		}
		I, own, cs := interference(band, c, cw, nets, skip, extraOwn)
		all = append(all, scored{c, scoreOf(I, len(own)), cw, own, cs})
	}
	rank := func(s scored) int {
		r := s.score
		if band == "5 GHz" && !isDFS(s.ch) {
			r += nonDFSBonus
		}
		return r
	}
	for i, s := range all {
		if i == 0 || rank(s) > rank(best) {
			best = s
		}
	}
	return best, all
}

func neighbourText(cs []contrib, max int) string {
	var parts []string
	seen := map[string]bool{}
	for _, c := range cs {
		k := bssName(c.BSS)
		if seen[k] {
			continue
		}
		seen[k] = true
		parts = append(parts, k+" ("+dbm(c.BSS.RSSI)+")")
		if len(parts) == max {
			break
		}
	}
	return strings.Join(parts, " and ")
}

func strongest(cs []contrib) int {
	m := -200
	for _, c := range cs {
		m = max(m, c.BSS.RSSI)
	}
	return m
}

// bandCard builds the advice card for one band.
func bandCard(band string, nets []WifiBSS) BandAdvice {
	best, all := bestChannel(band, 0, nets, nil, nil, true)
	ba := BandAdvice{Band: band, Channel: best.ch, Score: best.score, DFS: band == "5 GHz" && isDFS(best.ch)}
	var why []string
	switch {
	case len(best.cs) == 0 && len(best.own) == 0 && band == "6 GHz":
		why = append(why, "No other 6 GHz networks nearby.")
	case len(best.cs) == 0 && len(best.own) == 0:
		why = append(why, "No other networks seen on or next to channel "+itoa(best.ch)+".")
	case len(best.cs) > 0 && strongest(best.cs) <= -75:
		why = append(why, "Only weak neighbours: "+neighbourText(best.cs, 2)+".")
	case len(best.cs) > 0:
		why = append(why, "The least busy choice; "+neighbourText(best.cs, 2)+" overlap"+map[bool]string{true: "s", false: ""}[len(best.cs) == 1]+" it.")
	}
	if len(best.own) > 0 {
		why = append(why, "One of your own access points already uses it.")
	}
	if band == "5 GHz" && !ba.DFS {
		why = append(why, "Not a radar (DFS) channel, so it never has to switch away.")
	}
	if band == "5 GHz" && ba.DFS {
		why = append(why, "It is a DFS channel: it can pause for a minute after radar.")
	}
	// Width: the widest block that is still clear around the channel.
	switch band {
	case "2.4 GHz":
		ba.Width = 20
		why = append(why, "Use 20 MHz width.")
	case "5 GHz":
		ba.Width = 40
		if best.score >= 80 {
			ba.Width = 80
		}
		why = append(why, "Use "+itoa(ba.Width)+" MHz"+map[bool]string{true: ".", false: ": the 80 MHz block around it is busy."}[ba.Width == 80])
	case "6 GHz":
		ba.Width = 80
		if best.score >= 80 {
			ba.Width = 160
		}
		why = append(why, "Use "+itoa(ba.Width)+" MHz if your devices support it.")
	}
	ba.Why = strings.Join(why, " ")
	// Alternative / avoid line.
	switch band {
	case "6 GHz":
		ba.Alt = "Only Wi-Fi 6E/7 devices can use 6 GHz."
	case "5 GHz":
		var good []string
		seenBlock := map[int]bool{}
		for _, s := range all {
			b := span(band, s.ch, 80)[0]
			if isDFS(s.ch) && s.score >= best.score-5 && !seenBlock[b] && s.ch != best.ch {
				seenBlock[b] = true
				good = append(good, itoa(s.ch))
			}
			if len(good) == 2 {
				break
			}
		}
		if !ba.DFS && len(good) > 0 {
			ba.Alt = "Also good: " + strings.Join(good, " or ") + ", but those are DFS channels and can pause for a minute after radar."
		} else {
			ba.Alt = avoidLine(band, all, best.ch)
		}
	default:
		ba.Alt = avoidLine(band, all, best.ch)
	}
	return ba
}

func avoidLine(band string, all []scored, bestCh int) string {
	var worst *scored
	for i := range all {
		s := &all[i]
		if s.ch != bestCh && (worst == nil || s.score < worst.score) {
			worst = s
		}
	}
	if worst == nil || worst.score >= 90 {
		return "The other channels are fine too."
	}
	var r []string
	if len(worst.own) > 0 {
		r = append(r, "your own access point")
	}
	if len(worst.cs) > 0 {
		if strongest(worst.cs) > -70 {
			r = append(r, "a strong neighbour ("+neighbourText(worst.cs, 1)+")")
		} else {
			r = append(r, neighbourText(worst.cs, 1))
		}
	}
	verb := " is there."
	if len(r) > 1 {
		verb = " overlap there."
	}
	return "Avoid " + itoa(worst.ch) + ": " + strings.Join(r, " and ") + verb
}

// ---- own access points ----

func macValue(s string) (uint64, bool) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), "-", "")
	if len(s) != 12 {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	return v, err == nil
}

// apHostFor finds the device in the scan results whose LAN MAC is close to a BSSID
// (UniFi and most APs use MACs a few addresses away; some set the locally-administered bit).
func apHostFor(bssid string, hosts []*Host) *Host {
	b, ok := macValue(bssid)
	if !ok {
		return nil
	}
	var best *Host
	bestD := uint64(1 << 62)
	for _, h := range hosts {
		m, ok := macValue(h.MAC)
		if !ok {
			continue
		}
		for _, x := range []uint64{b, b &^ (0x02 << 40)} {
			d := x - m
			if m > x {
				d = m - x
			}
			if d <= 16 && d < bestD {
				best, bestD = h, d
			}
		}
	}
	return best
}

func apName(b WifiBSS, hosts []*Host) (string, string) {
	if h := apHostFor(b.BSSID, hosts); h != nil {
		return hostLabel(h), h.IP
	}
	if len(b.BSSID) >= 8 {
		return "Access point (" + b.BSSID[:8] + ":…)", ""
	}
	return "Access point", ""
}

// overlapsOwn: do two own radios share air (same band, overlapping spans)?
func overlapsOwn(a, b WifiBSS) bool {
	if a.Band != b.Band {
		return false
	}
	if a.Band == "2.4 GHz" {
		d := a.Channel - b.Channel
		return d > -5 && d < 5
	}
	wa, wb := max(a.Width, 20), max(b.Width, 20)
	for _, x := range span(a.Band, a.Channel, wa) {
		for _, y := range span(b.Band, b.Channel, wb) {
			if x == y {
				return true
			}
		}
	}
	return false
}

// apAdvice: one row per own radio. Of own radios sharing a channel, the strongest keeps it
// and the others move (HIGH); radios on a busy channel move too. Moves are planned one by one
// so two radios are never sent to the same channel.
func apAdvice(nets []WifiBSS, hosts []*Host) []APAdvice {
	var own []WifiBSS
	for _, n := range nets {
		if n.Own && n.Channel > 0 {
			own = append(own, n)
		}
	}
	sort.SliceStable(own, func(i, j int) bool { return own[i].RSSI > own[j].RSSI })
	movers := map[string]string{} // bssid -> reason
	sharedWith := map[string]string{}
	for i, a := range own {
		for _, b := range own[:i] { // b is stronger
			if overlapsOwn(a, b) && movers[b.BSSID] == "" {
				n, _ := apName(b, hosts)
				movers[a.BSSID], sharedWith[a.BSSID] = "shared", n
				break
			}
		}
	}
	width := func(b WifiBSS) int {
		if b.Band == "2.4 GHz" || b.Width < 20 {
			return 20
		}
		return b.Width
	}
	// Busy keepers become movers too.
	curScore := map[string]int{}
	curCs := map[string][]contrib{}
	for _, a := range own {
		if movers[a.BSSID] != "" {
			continue
		}
		skip := map[string]bool{a.BSSID: true}
		for k := range movers {
			skip[k] = true
		}
		I, oh, cs := interference(a.Band, a.Channel, width(a), nets, skip, nil)
		curScore[a.BSSID], curCs[a.BSSID] = scoreOf(I, len(oh)), cs
		if curScore[a.BSSID] < busyScoreLimit {
			movers[a.BSSID] = "busy"
		}
	}
	// Plan moves: every mover leaves its channel; planned targets count as own radios.
	var planned []WifiBSS
	target := map[string]scored{}
	for _, a := range own {
		if movers[a.BSSID] == "" {
			continue
		}
		skip := map[string]bool{a.BSSID: true}
		for k := range movers {
			skip[k] = true
		}
		best, _ := bestChannel(a.Band, width(a), nets, skip, planned, true)
		target[a.BSSID] = best
		p := a
		p.Channel, p.Own = best.ch, true
		planned = append(planned, p)
	}
	out := []APAdvice{}
	for _, a := range own {
		name, ip := apName(a, hosts)
		r := APAdvice{Name: name, BSSID: a.BSSID, IP: ip, Band: a.Band, Now: a.Channel, Suggested: a.Channel}
		switch movers[a.BSSID] {
		case "shared":
			t := target[a.BSSID]
			r.Priority, r.Suggested, r.Score = "HIGH", t.ch, t.score
			r.Why = "Shares " + itoa(a.Channel) + " with your " + sharedWith[a.BSSID] + ", so the two take turns. Moving it to " + itoa(t.ch) + " doubles the airtime for both."
		case "busy":
			t := target[a.BSSID]
			r.Priority, r.Suggested, r.Score = "HIGH", t.ch, t.score
			r.Why = "Busy channel: " + neighbourText(curCs[a.BSSID], 2) + " overlap it (score " + itoa(curScore[a.BSSID]) + "). Channel " + itoa(t.ch) + " is clearer."
			if t.ch == a.Channel {
				r.Priority, r.Why = "KEEP", "Busy, but no clearly better channel was seen."
			}
		default:
			// Keeper: is there a clearly better channel, given the planned moves?
			skip := map[string]bool{a.BSSID: true}
			for k := range movers {
				skip[k] = true
			}
			best, _ := bestChannel(a.Band, width(a), nets, skip, planned, false)
			cur := curScore[a.BSSID]
			r.Score = cur
			if best.ch != a.Channel && best.score >= cur+keepThreshold {
				r.Priority, r.Suggested = "LOW", best.ch
				lead := "Channel " + itoa(best.ch) + " is quieter"
				if len(curCs[a.BSSID]) > 0 {
					c := curCs[a.BSSID][0]
					r.Why = bssName(c.BSS) + " overlaps " + itoa(a.Channel) + " at " + dbm(c.BSS.RSSI) + ". " + lead + " (score " + itoa(best.score) + " vs " + itoa(cur) + ")."
				} else {
					r.Why = lead + "."
				}
			} else {
				r.Priority = "KEEP"
				parts := []string{"Keep."}
				for _, b := range own {
					if movers[b.BSSID] == "shared" && overlapsOwn(a, b) {
						parts = append(parts, "Strongest of your access points on this channel.")
						break
					}
				}
				cs := curCs[a.BSSID]
				switch {
				case len(cs) == 0:
					parts = append(parts, "No neighbours on this channel.")
				case strongest(cs) <= -75:
					parts = append(parts, "Only weak neighbours here.")
				default:
					parts = append(parts, "No clearly better channel.")
				}
				r.Why = strings.Join(parts, " ")
			}
		}
		out = append(out, r)
	}
	rank := map[string]int{"HIGH": 0, "LOW": 1, "KEEP": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Priority] < rank[out[j].Priority] })
	return out
}

// channelAdvice puts it together. Bands: those with networks seen, plus the connected one.
func channelAdvice(info *WifiInfo, hosts []*Host) *ChannelAdvice {
	adv := &ChannelAdvice{Bands: []BandAdvice{}, APs: []APAdvice{}, Seen: len(info.Networks)}
	bands := map[string]bool{}
	for _, n := range info.Networks {
		bands[n.Band] = true
	}
	if info.Current != nil && info.Current.Band != "" {
		bands[info.Current.Band] = true
	}
	if len(info.Networks) == 0 {
		return adv
	}
	for _, b := range []string{"2.4 GHz", "5 GHz", "6 GHz"} {
		if bands[b] {
			card := bandCard(b, info.Networks)
			if info.Current != nil && info.Current.Band == b {
				card.Current = currentChannelScore(info.Current, info.Networks)
			}
			adv.Bands = append(adv.Bands, card)
		}
	}
	adv.APs = apAdvice(info.Networks, hosts)
	if adv.APs == nil {
		adv.APs = []APAdvice{}
	}
	adv.Link = adviceLink(hosts)
	return adv
}

// adviceLink: the UniFi controller if there is one with a web interface, else the router.
func adviceLink(hosts []*Host) *AdviceLink {
	pick := func(match func(*Host) bool, label string) *AdviceLink {
		for _, h := range hosts {
			if !match(h) || h.Offline {
				continue
			}
			p := 0
			if h.Kind != nil && h.Kind.LinkPort > 0 {
				p = h.Kind.LinkPort
			} else {
				p = bestWebPort(h)
			}
			if p > 0 {
				return &AdviceLink{IP: h.IP, Port: p, Label: label}
			}
		}
		return nil
	}
	if l := pick(func(h *Host) bool { return h.Type == typeController }, "UniFi controller"); l != nil {
		return l
	}
	return pick(func(h *Host) bool { return h.Gateway }, "router")
}

// suggestionFromAdvice: one sentence for the network check (the radio this PC is on).
func suggestionFromAdvice(adv *ChannelAdvice, cur *WifiConn) string {
	if adv == nil {
		return ""
	}
	for _, r := range adv.APs {
		if r.Priority == "KEEP" {
			continue
		}
		if cur == nil || r.Band == cur.Band || r.Priority == "HIGH" {
			return fmt.Sprintf("Move %s (%s) from channel %d to %d: %s", r.Name, r.Band, r.Now, r.Suggested, r.Why)
		}
	}
	return ""
}
