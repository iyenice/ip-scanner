package main

import (
	"bufio"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Monitoring (1.2): while the window or the tray watch runs, every 60 s it pings the gateway,
// each watched device and (only when turned on) the internet, and asks the router's DNS one
// local question. One compact JSON line per minute goes into a per-day file; 30 days are kept.

const (
	monitorDir      = "IPScanner-monitor"
	monitorKeepDays = 30
	monitorInterval = 60 * time.Second
	keyGateway      = "gateway"
	keyInternet     = "internet"
	slowLANms       = 100
	slowInternetMs  = 250
)

// internetTargets are pinged only when "Monitor the internet" is on or the user clicks Check now.
var internetTargets = []string{"1.1.1.1", "8.8.8.8"}

// Sample is one line of a day file: round-trip times in ms by target key (-1 = no answer).
type Sample struct {
	T   int64          `json:"t"`
	S   map[string]int `json:"s"`
	DNS int            `json:"dns,omitempty"` // router DNS answer time, ms (0 = not measured)
}

type monTarget struct {
	Key   string
	IP    string
	Label string
}

type liveState struct {
	Down  bool
	Since time.Time
	Label string
	IP    string
}

// Monitor samples once a minute.
type Monitor struct {
	app *App

	mu       sync.Mutex
	dir      string // profile folder
	state    map[string]*liveState
	last     *Sample
	lastInet *InternetCheck // last on-demand check
	stop     chan struct{}
	// 1.3: sampling only runs after "Start monitoring" (per profile, saved in settings).
	enabled bool
	since   time.Time
	kick    chan struct{}
	store   *sampleStore // 1.4: parsed day files (Health tab, device history)
	gen     int          // bumped by setDir; a tick from before a profile switch is dropped
	// R2-6: when the adapters (link state) were last re-read.
	adaptersAt time.Time
}

func newMonitor(app *App) *Monitor {
	return &Monitor{app: app, state: map[string]*liveState{}, store: newSampleStore()}
}

// setDir points the monitor at a profile folder (on start and on profile switch).
func (m *Monitor) setDir(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dir = dir
	m.gen++
	m.store = newSampleStore()
	m.state = map[string]*liveState{}
	m.last = nil
}

// start runs the minute loop for the life of the app. Each minute it checks which profile's
// network the PC is on (ARP to the gateway, LAN only) and, when monitoring is on, takes a sample.
func (m *Monitor) start() {
	m.mu.Lock()
	if m.stop != nil {
		m.mu.Unlock()
		return
	}
	m.stop = make(chan struct{})
	m.kick = make(chan struct{}, 1)
	stop, kick := m.stop, m.kick
	m.mu.Unlock()
	go func() {
		first := time.NewTimer(10 * time.Second)
		defer first.Stop()
		select {
		case <-first.C:
		case <-kick:
		case <-stop:
			return
		}
		t := time.NewTicker(monitorInterval)
		defer t.Stop()
		last := time.Now()
		for {
			if now := time.Now(); wokeUp(last, now) {
				// Give Wi-Fi and the router's lease a moment, or every device looks offline.
				select {
				case <-time.After(wakeSettle):
				case <-stop:
					return
				}
			}
			last = time.Now()
			m.app.autoSwitch()
			if m.isEnabled() {
				m.tick(time.Now())
			}
			select {
			case <-t.C:
			case <-kick:
				t.Reset(monitorInterval)
			case <-stop:
				return
			}
		}
	}()
}

// wakeSettle: how long after waking from sleep the first sample is taken.
const wakeSettle = 15 * time.Second

// wokeUp: far more wall-clock time than a minute passed between two rounds: the PC slept.
func wokeUp(last, now time.Time) bool {
	return now.Round(0).Sub(last.Round(0)) > 3*monitorInterval
}

func (m *Monitor) isEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled
}

// setEnabled turns sampling on or off. Turning it on takes the first sample within seconds.
func (m *Monitor) setEnabled(on bool) {
	m.mu.Lock()
	changed := m.enabled != on
	m.enabled = on
	if on && changed {
		m.since = time.Now()
		m.state = map[string]*liveState{} // no "offline for 3 h" across a stopped stretch
	}
	if !on {
		m.since = time.Time{}
	}
	kick := m.kick
	m.mu.Unlock()
	if on && changed && kick != nil {
		go func() {
			time.Sleep(2 * time.Second)
			select {
			case kick <- struct{}{}:
			default:
			}
		}()
	}
}

// status for the Health header: on, since, number of LAN targets.
func (m *Monitor) status() (on bool, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled, m.since
}

// monitorKeys: the key each device's samples are stored under, by address. Normally its device
// key; when several addresses share one MAC, the lowest keeps it and the others add their
// address, or their samples would overwrite each other and look like outages.
func monitorKeys(hs []*Host) map[string]string {
	hs = append([]*Host(nil), hs...)
	sortHosts(hs)
	out, taken := make(map[string]string, len(hs)), map[string]bool{}
	for _, h := range hs {
		k := deviceKey(h)
		if h.is4() && taken[k] {
			k += "@" + h.IP
		} else if h.is4() {
			taken[k] = true
		}
		out[h.IP] = k
	}
	return out
}

// targets: gateway(s) of the profile's adapters, watched devices from the results, internet if on.
func (m *Monitor) targets() []monTarget {
	ts, _ := m.targetsOn()
	return ts
}

// targetsOn: the targets, and the adapters they are measured through.
func (m *Monitor) targetsOn() ([]monTarget, []Adapter) {
	a := m.app
	var out []monTarget
	a.mu.Lock()
	s := a.settings
	a.mu.Unlock()
	env := a.env(s.Adapters, s.TimeoutMs)
	gw := ""
	for _, ad := range env.adapters {
		if ad.Gateway != "" {
			gw = ad.Gateway
			break
		}
	}
	if gw != "" {
		out = append(out, monTarget{keyGateway, gw, "Gateway"})
	}
	if s.MonitorInternet {
		out = append(out, monTarget{keyInternet, internetTargets[0], "Internet"})
	}
	// The last completed result (not the half-built one of a running scan), plus watched
	// devices that went away before it (a NAS that is down stays watched).
	sc := a.sc()
	present := map[string]bool{}
	hs := sc.watchHosts()
	keys := monitorKeys(hs)
	usedBy := map[string]bool{} // addresses that a device in the results answers on now
	for _, h := range hs {
		present[deviceKey(h)] = true
		if h.Up && !h.Offline {
			usedBy[h.IP] = true
		}
		if !h.Watched || h.Self || h.IP == gw || !h.addr().Is4() {
			continue
		}
		out = append(out, monTarget{keys[h.IP], h.IP, hostLabel(h)})
	}
	for _, w := range sc.known.watchedAbsent(present, time.Now()) {
		if w.IP == gw || usedBy[w.IP] {
			continue // another device has its address now: an answer there would not be its own
		}
		out = append(out, monTarget(w))
	}
	return out, env.adapters
}

// monitorAdapterRefresh: how often a tick re-reads the adapters (link state; R2-6). A tick
// whose gateway did not answer last time re-reads them at once (the link may have changed).
var monitorAdapterRefresh = 30 * time.Second

// linkTargets (R2-6): what can be measured over the link there is. With a gateway: everything.
// Without one (a LAN with no router, or no link at all): only devices inside a connected
// adapter's subnet; none means no link, so no sample and no "offline" events (RV-mon).
func linkTargets(ts []monTarget, ads []Adapter) []monTarget {
	for _, t := range ts {
		if t.Key == keyGateway {
			return ts
		}
	}
	var out []monTarget
	for _, t := range ts {
		ip, err := netip.ParseAddr(t.IP)
		if err != nil || t.Key == keyInternet {
			continue
		}
		for _, ad := range ads {
			if p := ad.prefix(); p.IsValid() && p.Bits() > 0 && p.Contains(ip) && !strings.HasPrefix(ad.IP, "169.254.") {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// pingTwice: one retry before calling a target down.
func pingTwice(ip string) int {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return -1
	}
	for i := 0; i < 2; i++ {
		if ms, ok := icmpFn(a, time.Second); ok {
			if ms < 0 {
				ms = 0
			}
			return ms
		}
	}
	return -1
}

// routerDNSTime asks the router one local question (root NS, no recursion) and times the answer.
func routerDNSTime(gw string) int {
	if gw == "" {
		return 0
	}
	req, check := probeDNS()
	t0 := time.Now()
	if _, ok := udpAskFn(contextBG(), net.JoinHostPort(gw, "53"), req, check, 1500*time.Millisecond); !ok {
		return -1
	}
	ms := int(time.Since(t0).Milliseconds())
	if ms == 0 {
		ms = 1
	}
	return ms
}

// tick takes one sample of every target, records it and logs state changes.
func (m *Monitor) tick(now time.Time) {
	// Profile generation, folder and event log are read together under the app lock: a switch
	// changes all three in one critical section (RV2).
	a := m.app
	a.mu.Lock()
	m.mu.Lock()
	gen, dir := m.gen, m.dir
	m.mu.Unlock()
	ev := a.evlog
	a.mu.Unlock()
	if ev == nil {
		ev = a.events()
	}
	// Link state (R2-6): the adapter list is re-read every monitorAdapterRefresh, or at once
	// when the gateway did not answer last time (a cable pulled, Wi-Fi gone).
	m.mu.Lock()
	refresh := now.Sub(m.adaptersAt) >= monitorAdapterRefresh || now.Before(m.adaptersAt) ||
		(m.last != nil && m.last.S[keyGateway] < 0 && now.Sub(m.adaptersAt) >= 5*time.Second)
	if refresh {
		m.adaptersAt = now
	}
	m.mu.Unlock()
	if refresh {
		a.currentAdapters(true)
	}
	ts, ads := m.targetsOn()
	ts = linkTargets(ts, ads)
	if len(ts) == 0 {
		return // no link: nothing is measured, so no sample and no "offline" events (RV-mon)
	}
	smp := &Sample{T: now.Unix(), S: map[string]int{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Add(1)
		go func(t monTarget) {
			defer wg.Done()
			ms := pingTwice(t.IP)
			if t.Key == keyInternet && ms < 0 {
				ms = pingTwice(internetTargets[1]) // 1.1.1.1 failed: try 8.8.8.8
			}
			mu.Lock()
			smp.S[t.Key] = ms
			mu.Unlock()
		}(t)
	}
	gw := ""
	for _, t := range ts {
		if t.Key == keyGateway {
			gw = t.IP
		}
	}
	wg.Add(1)
	go func() { defer wg.Done(); d := routerDNSTime(gw); mu.Lock(); smp.DNS = d; mu.Unlock() }()
	wg.Wait()

	a.mu.Lock()
	m.mu.Lock()
	if m.gen != gen {
		// The profile changed while pinging: these targets and results belong to the other
		// profile; writing them here would mix two networks' records.
		m.mu.Unlock()
		a.mu.Unlock()
		return
	}
	m.last = smp
	var evs []Event
	for _, t := range ts {
		ms := smp.S[t.Key]
		st := m.state[t.Key]
		if st == nil {
			m.state[t.Key] = &liveState{Down: ms < 0, Since: now, Label: t.Label, IP: t.IP}
			continue
		}
		st.Label, st.IP = t.Label, t.IP
		if (ms < 0) == st.Down {
			continue
		}
		dur := now.Sub(st.Since)
		st.Down, st.Since = ms < 0, now
		evs = append(evs, transitionEvent(t, ms < 0, dur, smp))
	}
	m.mu.Unlock()
	a.mu.Unlock()
	if dir == "" {
		return
	}
	writeSample(dir, now, smp)
	for _, e := range evs {
		e.T = now
		ev.add(e)
	}
	if now.Minute() == 0 || m.lastPruneDay(now) {
		pruneMonitor(dir, now)
	}
}

func (m *Monitor) lastPruneDay(now time.Time) bool { return now.Hour() == 0 && now.Minute() < 2 }

func transitionEvent(t monTarget, down bool, dur time.Duration, smp *Sample) Event {
	switch t.Key {
	case keyInternet:
		if down {
			why := "1.1.1.1 and 8.8.8.8 not answering"
			if g, ok := smp.S[keyGateway]; ok && g >= 0 {
				why = "gateway up, " + why
			}
			return Event{Kind: "inet-down", Text: "Internet down: " + why}
		}
		return Event{Kind: "inet-up", Text: "Internet back after " + fmtDuration(dur)}
	case keyGateway:
		if down {
			return Event{Kind: "gw-down", IP: t.IP, Text: "Gateway " + t.IP + " not answering"}
		}
		return Event{Kind: "gw-up", IP: t.IP, Text: "Gateway back after " + fmtDuration(dur)}
	}
	if down {
		return Event{Kind: "offline", IP: t.IP, Text: t.Label + " offline"}
	}
	return Event{Kind: "online", IP: t.IP, Text: t.Label + " back online after " + fmtDuration(dur)}
}

func dayFile(dir string, day time.Time) string {
	return filepath.Join(dir, monitorDir, day.Format("2006-01-02")+".jsonl")
}

func writeSample(dir string, now time.Time, s *Sample) {
	if !writesAllowed() {
		return
	}
	_ = os.MkdirAll(filepath.Join(dir, monitorDir), 0o755)
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	p := dayFile(dir, now)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		logSaveError(p, err) // never silent (RV-errs)
		return
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		logSaveError(p, err)
	}
	f.Close()
}

// pruneMonitor deletes day files older than monitorKeepDays.
func pruneMonitor(dir string, now time.Time) {
	if !writesAllowed() {
		return
	}
	ents, err := os.ReadDir(filepath.Join(dir, monitorDir))
	if err != nil {
		return
	}
	cut := now.AddDate(0, 0, -monitorKeepDays).Format("2006-01-02")
	for _, e := range ents {
		n := e.Name()
		if len(n) == len("2006-01-02.jsonl") && strings.HasSuffix(n, ".jsonl") && n[:10] < cut {
			_ = os.Remove(filepath.Join(dir, monitorDir, n))
		}
	}
}

// readSamples returns the samples between from and to (inclusive), oldest first.
func readSamples(dir string, from, to time.Time) []Sample {
	var out []Sample
	for d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location()); !d.After(to); d = d.AddDate(0, 0, 1) {
		f, err := os.Open(dayFile(dir, d))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 256<<10)
		for sc.Scan() {
			var s Sample
			if json.Unmarshal(sc.Bytes(), &s) != nil || s.S == nil {
				continue
			}
			if s.T >= from.Unix() && s.T <= to.Unix() {
				out = append(out, s)
			}
		}
		f.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}

// ---- Health tab ----

// Segment states for the timeline.
const (
	segNone = "none" // not watched / no samples
	segUp   = "up"
	segSlow = "slow"
	segDown = "down"
)

// Lane is one row of the connectivity timeline.
type Lane struct {
	Key    string   `json:"key"`
	Label  string   `json:"label"`
	IP     string   `json:"ip,omitempty"`
	Segs   []string `json:"segs"`
	Uptime float64  `json:"uptime"` // percent, -1 = no data
	Watch  bool     `json:"watched"`
}

func slowLimit(key string) int {
	if key == keyInternet {
		return slowInternetMs
	}
	return slowLANms
}

// laneStart: the timeline has 24 clock-hour segments, the last one being the current hour. The
// hour starts by the local clock: Truncate counts from UTC, 30 or 45 minutes off in some zones.
func laneStart(now time.Time) time.Time {
	into := time.Duration(now.Minute())*time.Minute + time.Duration(now.Second())*time.Second + time.Duration(now.Nanosecond())
	return now.Add(-into).Add(-23 * time.Hour)
}

// buildLanes makes hourly segments for the last 24 h (24 segments, oldest first).
func buildLanes(samples []Sample, now time.Time, lanes []Lane) []Lane {
	start := laneStart(now)
	for i := range lanes {
		var total, ok [24]int
		var slow [24]int
		for _, s := range samples {
			ms, has := s.S[lanes[i].Key]
			if !has {
				continue
			}
			seg := int(time.Unix(s.T, 0).Sub(start) / time.Hour)
			if seg < 0 || seg > 23 {
				continue
			}
			total[seg]++
			if ms >= 0 {
				ok[seg]++
				if ms >= slowLimit(lanes[i].Key) {
					slow[seg]++
				}
			}
		}
		lanes[i].Segs = make([]string, 24)
		allT, allOK := 0, 0
		for k := 0; k < 24; k++ {
			allT += total[k]
			allOK += ok[k]
			switch {
			case total[k] == 0:
				lanes[i].Segs[k] = segNone
			case total[k]-ok[k] >= 2 || (total[k]-ok[k] >= 1 && total[k] <= 3):
				lanes[i].Segs[k] = segDown
			case total[k]-ok[k] == 1 || slow[k]*4 >= total[k]:
				lanes[i].Segs[k] = segSlow
			default:
				lanes[i].Segs[k] = segUp
			}
		}
		lanes[i].Uptime = -1
		if allT > 0 {
			lanes[i].Uptime = float64(allOK) * 100 / float64(allT)
		}
	}
	return lanes
}

// diagnose explains the most recent internet outage from the lanes.
func diagnose(lanes []Lane, now time.Time) string {
	var inet, gw *Lane
	for i := range lanes {
		switch lanes[i].Key {
		case keyInternet:
			inet = &lanes[i]
		case keyGateway:
			gw = &lanes[i]
		}
	}
	at := func(k int) string { return laneStart(now).Add(time.Duration(k) * time.Hour).Format("15:04") }
	if inet != nil {
		for k := 23; k >= 0; k-- {
			if inet.Segs[k] != segDown {
				continue
			}
			if gw != nil && gw.Segs[k] == segDown {
				return "At " + at(k) + " the internet and the gateway both stopped answering: the problem was your router or local network."
			}
			others := []string{}
			for _, l := range lanes {
				if l.Key != keyInternet && l.Key != keyGateway && l.Segs[k] == segDown {
					others = append(others, l.Label)
				}
			}
			s := "At " + at(k) + " the internet dropped"
			if len(others) > 0 {
				s = "At " + at(k) + " both the internet and " + strings.Join(others, ", ") + " dropped"
			}
			return s + ", but the gateway stayed up: the outage was on the internet side."
		}
	}
	if gw != nil {
		for k := 23; k >= 0; k-- {
			if gw.Segs[k] == segDown {
				return "At " + at(k) + " the gateway stopped answering: your router or local network had a problem."
			}
		}
	}
	return ""
}

// uptimeStats gives the uptime percent and number of outages for one key over the samples.
// ok=false when there are fewer than 6 hours of samples.
func uptimeStats(samples []Sample, key string) (pct float64, outages int, ok bool) {
	total, up := 0, 0
	down := false
	for _, s := range samples {
		ms, has := s.S[key]
		if !has {
			continue
		}
		total++
		if ms >= 0 {
			up++
			down = false
		} else if !down {
			outages++
			down = true
		}
	}
	if total < 360 {
		return 0, outages, false
	}
	return float64(up) * 100 / float64(total), outages, true
}

// InternetCheck is the result of one on-demand "Check now".
type InternetCheck struct {
	T      time.Time `json:"t"`
	Up     bool      `json:"up"`
	Target string    `json:"target"`
	Ms     int       `json:"ms"`
}

func (m *Monitor) checkInternetNow() InternetCheck {
	c := InternetCheck{T: time.Now(), Ms: -1}
	for _, t := range internetTargets {
		if ms := pingTwice(t); ms >= 0 {
			c.Up, c.Target, c.Ms = true, t, ms
			break
		}
		c.Target = t
	}
	m.mu.Lock()
	m.lastInet = &c
	m.mu.Unlock()
	return c
}

// samples returns the monitor's samples between from and to (cached, see sampleStore).
func (m *Monitor) samples(dir string, from, to time.Time) []Sample {
	if m == nil {
		return readSamples(dir, from, to)
	}
	m.mu.Lock()
	st := m.store
	m.mu.Unlock()
	return st.window(dir, from, to)
}

// uptime over the last 30 days for one key (cached per day).
func (m *Monitor) uptime(dir, key string, from, to time.Time) (float64, int, bool) {
	if m == nil {
		return uptimeStats(readSamples(dir, from, to), key)
	}
	m.mu.Lock()
	st := m.store
	m.mu.Unlock()
	return st.uptime(dir, key, from, to)
}
