package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Concurrency limits.
const (
	discoveryWorkers = 128
	hostWorkers      = 64 // devices looked at side by side; most of it is waiting for names
	maxSockets       = 256
	pingTimeout      = 1000 * time.Millisecond
	passiveWait      = 3 * time.Second
)

// ScanRequest comes from the Scan button.
type ScanRequest struct {
	Range     string   `json:"range"`
	Adapters  []string `json:"adapters"`
	Preset    string   `json:"preset"`
	Custom    string   `json:"custom"`
	ScanPorts bool     `json:"scanPorts"`
	TimeoutMs int      `json:"timeoutMs"`
	Watch     bool     `json:"-"`       // background watch scan: no history
	KeepPorts bool     `json:"-"`       // network check without ports: keep showing the last known ones
	Refresh   bool     `json:"refresh"` // 1.4: look again at every device instead of using the cache
}

// Status is the progress line and summary of the current or last scan.
type Status struct {
	Running   bool         `json:"running"`
	Kind      string       `json:"kind"`             // range | host
	Target    string       `json:"target,omitempty"` // ip for a single-device scan
	Phase     string       `json:"phase"`            // idle, discovering, scanning, finished, stopped, loaded
	Progress  float64      `json:"progress"`
	Started   time.Time    `json:"started"`
	Elapsed   float64      `json:"elapsed"`
	Total     int          `json:"total"` // addresses in range
	Checked   int          `json:"checked"`
	PortCount int          `json:"portCount"`
	ScanPorts bool         `json:"scanPorts"`
	Range     string       `json:"range"`
	Preset    string       `json:"preset"`
	Networks  []string     `json:"networks,omitempty"`
	Error     string       `json:"error,omitempty"`
	Watch     bool         `json:"watch,omitempty"`
	Changes   *ScanChanges `json:"changes,omitempty"` // compared with the previous scan of the same range
	// 1.4: after the list is complete, cached devices whose details are due get a fresh look.
	Refreshing  bool `json:"refreshing,omitempty"`
	RefreshLeft int  `json:"refreshLeft,omitempty"`
	FromCache   int  `json:"fromCache,omitempty"` // devices shown from the cache in this scan
}

// Scanner owns the results and runs one scan at a time.
type Scanner struct {
	mu      sync.Mutex
	st      Status
	hosts   map[string]*Host
	rev     int64
	cancel  context.CancelFunc
	done    chan struct{}
	known   *KnownDB
	saveFn  func()        // called after each finished scan
	histDir string        // folder for scan history ("" = no history)
	onNew   func([]*Host) // watch mode: devices that are new after a scan
	// 1.2
	logEvent func(Event)   // event log (Health tab)
	onFinish func([]*Host) // after a finished range scan (gateway MAC learning)

	// 1.4
	cache       *DeviceCache     // nil: every device gets the full look every time
	learned     *LearnedDB       // public 1.2.0: learned device types (nil: none)
	prev        map[string]*Host // the result before the running/last scan started
	cacheMaxAge time.Duration    // details older than this are looked at again after the list

	// names and MACs of the devices online, for matching by name (valid for one state of hosts)
	onRev   int64
	onCount int
	onNames map[string][]string // distinctive name -> MACs
	onMACs  map[string]bool

	shared    map[string]bool // MACs that several addresses answered with (noteShared)
	injected  []*Host         // found by a background scan while this one was running (takeInjected)
	keepPorts bool            // this scan did not look at ports: show the last known ones (carryPorts)
	listDone  bool            // the running scan has found all it will find: matching by name may start

	// live counters of the running scan
	discDone    atomic.Int64
	portsDone   atomic.Int64
	portsQueued atomic.Int64
}

func newScanner(known *KnownDB) *Scanner {
	if known == nil {
		known = &KnownDB{Devices: map[string]*KnownDevice{}}
	}
	return &Scanner{hosts: map[string]*Host{}, known: known, st: Status{Phase: "idle"}}
}

var errBusy = errors.New("A scan is already running. Stop it first.")
var errNotInResults = errors.New("That device is not in the results")
var errBadType = errors.New("Unknown device type")

// snapshot returns a copy of the status and, if rev changed, of all hosts (sorted by IP).
func (s *Scanner) snapshot(sinceRev int64) (Status, int64, []*Host) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st.Running {
		st.Elapsed = time.Since(st.Started).Seconds()
		st.Checked = int(s.discDone.Load())
		st.Progress = s.progressLocked()
	}
	if sinceRev == s.rev {
		return st, s.rev, nil
	}
	hs := make([]*Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		hs = append(hs, h.clone())
	}
	sortHosts(hs)
	return st, s.rev, hs
}

func (s *Scanner) progressLocked() float64 {
	if s.st.Kind == "host" {
		q := s.portsQueued.Load()
		if q == 0 {
			return 0.05
		}
		return clamp01(float64(s.portsDone.Load()) / float64(q))
	}
	total := float64(s.st.Total)
	if total == 0 {
		return 0
	}
	disc := float64(s.discDone.Load()) / total
	if !s.st.ScanPorts {
		return clamp01(disc * 0.97)
	}
	q := s.portsQueued.Load()
	ports := 0.0
	if q > 0 {
		ports = float64(s.portsDone.Load()) / float64(q)
	} else if disc >= 1 {
		ports = 1
	}
	return clamp01(0.3*disc + 0.67*ports*disc)
}

func clamp01(f float64) float64 {
	if f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}

// update changes one host under the lock and marks the results as changed.
func (s *Scanner) update(ip string, fn func(h *Host)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[ip]
	if h == nil {
		return
	}
	fn(h)
	s.rev++
}

func (s *Scanner) host(ip string) *Host {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.hosts[ip]; h != nil {
		return h.clone()
	}
	return nil
}

// Stop cancels the running scan (no-op when idle).
func (s *Scanner) Stop() {
	s.mu.Lock()
	c := s.cancel
	s.mu.Unlock()
	if c != nil {
		c()
	}
}

// Wait blocks until the running scan (if any) has ended, including its refresh phase.
func (s *Scanner) Wait() {
	s.mu.Lock()
	d := s.done
	s.mu.Unlock()
	if d != nil {
		<-d
	}
}

// load puts saved results back (on start).
func (s *Scanner) load(lr *LastResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts = map[string]*Host{}
	for _, h := range lr.Hosts {
		s.hosts[h.IP] = h
	}
	s.noteShared()
	for _, h := range lr.Hosts {
		s.applyMeta(h)
	}
	s.st = lr.Status
	s.st.Running = false
	s.st.Phase = "loaded"
	s.st.Refreshing, s.st.RefreshLeft = false, 0 // closed meanwhile: nothing is being refreshed now
	s.rev++
}

// scanEnv is what a scan needs to know about this PC.
type scanEnv struct {
	adapters []Adapter // selected adapters
	all      []Adapter // all adapters (to recognise this PC)
	timeout  time.Duration
}

func (e scanEnv) gateways() map[string]bool {
	g := map[string]bool{}
	for _, a := range e.all {
		if a.Gateway != "" {
			g[a.Gateway] = true
		}
	}
	return g
}

func (e scanEnv) locals() []netip.Addr {
	var out []netip.Addr
	for _, a := range e.adapters {
		if x := a.addr(); x.IsValid() {
			out = append(out, x)
		}
	}
	return out
}

// StartRange begins a scan of a range. It returns at once; the scan runs in the background.
func (s *Scanner) StartRange(req ScanRequest, env scanEnv) error {
	ips, err := parseRange(req.Range)
	if err != nil {
		return err
	}
	var ports []int
	if req.ScanPorts {
		if ports, err = portsFor(req.Preset, req.Custom); err != nil {
			return err
		}
	}
	s.endRefresh()
	s.mu.Lock()
	if s.st.Running {
		s.mu.Unlock()
		return errBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.listDone = false
	s.done = make(chan struct{})
	s.prev = s.hosts // the last result: monitor targets and identity ports while this one is built
	s.hosts = map[string]*Host{}
	s.rev++
	var nets []string
	for _, a := range env.adapters {
		nets = append(nets, a.ID)
	}
	s.st = Status{Running: true, Kind: "range", Phase: "discovering", Started: time.Now(), Total: len(ips),
		PortCount: len(ports), ScanPorts: req.ScanPorts, Range: req.Range, Preset: req.Preset, Networks: nets, Watch: req.Watch}
	s.discDone.Store(0)
	s.portsDone.Store(0)
	s.portsQueued.Store(0)
	done := s.done
	s.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		work := s.runRange(ctx, ips, ports, env, req.Refresh)
		if ctx.Err() == nil && work != nil && (len(work.ips) > 0 || work.deferPassive) {
			s.mu.Lock()
			s.st.Refreshing = true // set before "finished", so no reader sees a gap between the two
			s.mu.Unlock()
		}
		s.mu.Lock()
		s.keepPorts = req.KeepPorts && !req.ScanPorts
		s.mu.Unlock()
		s.finish(ctx, req.Watch)
		s.refreshPhase(ctx, work, ports, env)
		// A stopped repeat scan skips the refresh phase: still let Bonjour/UPnP discovery (which
		// stops with ctx) end before the scan counts as done, so Wait really waits (found by the
		// race run of TestRV6: discovery outlived a stopped watch scan).
		if work != nil && work.passiveDone != nil {
			cancel()
			<-work.passiveDone
		}
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
	}()
	return nil
}

// endRefresh stops what is left of the previous scan (its refresh phase) before a new one
// replaces the results. A scan that is still running is left alone (the caller says busy).
func (s *Scanner) endRefresh() {
	s.mu.Lock()
	running, c, d := s.st.Running, s.cancel, s.done
	s.mu.Unlock()
	if running || d == nil {
		return
	}
	select {
	case <-d:
		return
	default:
	}
	if c != nil {
		c()
	}
	<-d
}

// StartHost rescans one device that is in the results. ports nil = discovery and names only.
func (s *Scanner) StartHost(ip string, ports []int, env scanEnv) error {
	a, err := netip.ParseAddr(ip)
	if err != nil || (!a.Is4() && !a.Is6()) {
		return errors.New("not an IP address")
	}
	s.endRefresh()
	s.mu.Lock()
	if s.st.Running {
		s.mu.Unlock()
		return errBusy
	}
	if s.hosts[ip] == nil {
		s.mu.Unlock()
		return errors.New("That device is not in the results")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.listDone = false
	s.done = make(chan struct{})
	prev := s.st
	s.st = Status{Running: true, Kind: "host", Target: ip, Phase: "scanning", Started: time.Now(), Total: 1,
		PortCount: len(ports), ScanPorts: len(ports) > 0}
	s.discDone.Store(0)
	s.portsDone.Store(0)
	s.portsQueued.Store(int64(len(ports)))
	done := s.done
	s.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		s.runHost(ctx, a, ports, env)
		s.mu.Lock()
		// Keep the summary of the last full scan; only the timing line changes.
		el := time.Since(s.st.Started).Seconds()
		stopped := ctx.Err() != nil
		s.st = prev
		s.st.Running = false
		s.st.Kind = "host"
		s.st.Target = ip
		s.st.Elapsed = el
		if stopped {
			s.st.Phase = "stopped"
		} else {
			s.st.Phase = "finished"
		}
		s.st.Progress = 1
		s.cancel = nil
		s.takeInjected()
		s.rev++
		s.mu.Unlock()
		if s.saveFn != nil {
			s.saveFn()
		}
	}()
	return nil
}

func (s *Scanner) finish(ctx context.Context, watch bool) {
	finished := ctx.Err() == nil
	s.mu.Lock()
	s.listDone = true
	s.noteShared()
	elapsed := time.Since(s.st.Started).Seconds()
	hs := make([]*Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		hs = append(hs, h)
	}
	sortHosts(hs) // of several addresses on one card the lowest is the one on record
	first := s.known.empty()
	if first && !finished {
		// The first-ever scan was stopped: what it saw is no baseline, or every device it did
		// not get to would be NEW next time. The next finished scan is the first one.
	} else if first {
		// First-ever scan: everything seen now is the baseline.
		s.known.add(hs, false)
	} else {
		s.known.add(hs, true) // refresh last-seen of known devices
	}
	var fresh []*Host
	for _, h := range hs {
		h.New = s.isNew(h)
		s.applyMeta(h)
		if h.New && h.Up {
			fresh = append(fresh, h.clone())
		}
	}
	// History and "changes since last scan" (manual, finished scans only).
	var evs []Event
	if finished && !watch && s.histDir != "" {
		cur := histFromHosts(s.st, hs)
		// The disk is read and written without the lock (the window needs it twice a second);
		// the scan still counts as running, so nothing else changes the result meanwhile.
		s.mu.Unlock()
		prevs := lastHistoriesFor(s.histDir, cur.Range, 2)
		var portBase *HistEntry
		if cur.ScanPorts && len(prevs) > 0 && !prevs[0].ScanPorts {
			portBase = lastPortScan(s.histDir, cur.Range)
		}
		if id, err := saveHistory(s.histDir, cur); err == nil {
			cur.ID = id
		}
		s.mu.Lock()
		var prev *HistEntry
		if len(prevs) > 0 {
			prev = prevs[0]
		}
		// The same IP flipping between two MACs from scan to scan is an IP conflict too.
		if len(prevs) == 2 {
			for _, h := range hs {
				if !h.Up || h.MAC == "" {
					continue
				}
				m1, n1 := histMACAt(prevs[0], h.IP)
				m2, _ := histMACAt(prevs[1], h.IP)
				if m1 != "" && m1 != h.MAC && m2 == h.MAC && !isVirtualOrLocalMAC(m1) {
					if h.addConflict(ConflictMAC{MAC: m1, Vendor: vendorFor(m1), Name: n1, Source: "history"}) {
						evs = append(evs, Event{Kind: "conflict", IP: h.IP, Text: "IP conflict on " + h.IP + ": " + h.MAC + " and " + m1 + " take turns"})
					}
				}
			}
		}
		if prev != nil {
			s.st.Changes = diffScans(prev, cur)
			if portBase != nil {
				// The scan before did not look at ports: compare them with the last one that did.
				pc := diffScans(portBase, cur)
				s.st.Changes.NewPorts, s.st.Changes.ClosedPorts = pc.NewPorts, pc.ClosedPorts
			}
			for _, np := range s.st.Changes.NewPorts {
				evs = append(evs, Event{Kind: "port", IP: np.IP, Text: "New port opened: " + np.Port + " on " + firstNonEmpty(np.Name, np.IP)})
			}
			for _, ph := range prev.Hosts {
				if !contains(s.st.Changes.Disappeared, ph.IP) || s.hosts[ph.IP] != nil {
					continue
				}
				off := &Host{IP: ph.IP, MAC: ph.MAC, Vendor: ph.Vendor, PingMs: -1, Ports: []Port{}, Offline: true, Network: ph.Network}
				if ph.Name != "" {
					off.addName("history", ph.Name)
				}
				off.finalize()
				if ph.Type != "" && typeLabels[ph.Type] != "" && confRank(off.AutoConf) < confRank(confCertain) {
					// It did not answer: keep the type it had when it last did.
					off.AutoType, off.AutoConf = ph.Type, confLikely
					off.autoEv = []string{"Type from the last scan it answered in"}
				}
				s.applyMeta(off)
				s.hosts[off.IP] = off
			}
		}
	}
	for _, h := range hs {
		s.carryPorts(h)
	}
	s.st.Running = false
	s.takeInjected()
	s.st.Elapsed = elapsed
	s.st.Checked = int(s.discDone.Load())
	if finished {
		s.st.Phase = "finished"
		s.st.Progress = 1
	} else {
		s.st.Phase = "stopped"
	}
	s.rev++
	s.mu.Unlock()
	_ = s.known.save()
	if s.saveFn != nil {
		s.saveFn()
	}
	if s.onNew != nil && len(fresh) > 0 {
		s.onNew(fresh)
	}
	if s.logEvent != nil {
		if !first {
			for _, h := range fresh {
				evs = append(evs, newDeviceEvent(h))
			}
		}
		for _, e := range evs {
			s.logEvent(e)
		}
	}
	if s.onFinish != nil && finished {
		cp := make([]*Host, 0, len(hs))
		s.mu.Lock()
		for _, h := range hs {
			cp = append(cp, h.clone())
		}
		s.mu.Unlock()
		s.onFinish(cp)
	}
}

// carryPorts gives a device that this scan saw without looking at its ports the ones it had in
// the result before, with their date (s.mu held). Only the same device: address and MAC.
func (s *Scanner) carryPorts(h *Host) {
	p := s.prev[h.IP]
	if !s.keepPorts || p == nil || !p.PortsScanned || h.PortsScanned || p.MAC != h.MAC {
		return
	}
	o := p.clone()
	at := o.Seen
	if o.PortsAt != nil {
		at = *o.PortsAt
	}
	h.Ports, h.PortsScanned, h.PortsChecked, h.PortsAt = o.Ports, true, o.PortsChecked, &at
	for i := range h.Ports {
		if t := h.Ports[i].TLS; t != nil {
			c := *t
			c.Cached = true // shown with its age
			h.Ports[i].TLS = &c
		}
	}
	h.SMB1, h.SNMP = o.SMB1, o.SNMP
	h.finalize()
	s.applyMeta(h)
}

// newDeviceEvent: logged once per device and session (logEventTo).
func newDeviceEvent(h *Host) Event {
	desc := firstNonEmpty(h.Custom, h.Name, h.Vendor, "unknown maker")
	return Event{Kind: "new", IP: h.IP, device: deviceKey(h), Text: "Unknown device joined: " + h.IP + " · " + desc}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// applyMeta copies the user's custom name and notes from the known-devices list.
func (s *Scanner) applyMeta(h *Host) {
	if !h.PortsScanned && h.identPorts == nil {
		if ps := s.identityPorts(h); ps != nil {
			h.identPorts = ps
			h.classifyAuto()
		}
	}
	m := s.known.metaAll(h)
	h.NameMatched, h.nameMatchKey = "", ""
	if m.Found && m.MatchPending && len(m.MergedFrom) > 0 {
		// Merged by name, not confirmed yet: the panel still asks (R2-5).
		h.NameMatched = strings.TrimPrefix(strings.TrimPrefix(m.MergedFrom[len(m.MergedFrom)-1], "mac:"), "ip:")
	}
	if !m.Found {
		if key, d := s.nameMatch(h); d != nil {
			m = metaOf(d)
			m.Trusted, m.TrustPending = false, d.Trusted // trust waits for the user (RV10)
			h.NameMatched, h.nameMatchKey = firstNonEmpty(d.MAC, key), key
		}
	}
	h.Custom, h.Notes, h.Trusted, h.FirstSeen = m.Custom, m.Notes, m.Trusted, m.FirstSeen
	h.TrustPending = m.TrustPending
	h.UserType, h.LearnedType, h.LearnedFrom = m.Type, "", ""
	if r := s.learned.match(h); r != nil {
		h.LearnedType, h.LearnedFrom = r.Type, r.From
	}
	h.resolveType()
	if m.Watch != nil {
		h.Watched = *m.Watch
	} else {
		h.Watched = defaultWatched(h)
	}
}

// defaultWatched: the monitor samples the gateway, infrastructure and NAS unless told otherwise.
// It goes by the device's role only, not by whether it answers right now: a NAS that went down
// must stay watched, or the timeline would say "not watched" instead of "down".
func defaultWatched(h *Host) bool {
	if h.Self {
		return false
	}
	return h.Gateway || defaultWatchedType(h.Type)
}

func defaultWatchedType(t string) bool {
	switch t {
	case typeRouter, typeAP, typeSwitch, typeController, typeNAS:
		return true
	}
	return false
}

// watchHosts: the devices the monitor should look at. While a scan runs the results are being
// rebuilt from nothing, so the last completed result is used instead.
func (s *Scanner) watchHosts() []*Host {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.hosts
	if s.st.Running && s.st.Kind == "range" && s.prev != nil { // a rescan of one device keeps the list
		src = s.prev
	}
	out := make([]*Host, 0, len(src))
	for _, h := range src {
		out = append(out, h.clone())
	}
	return out
}

// identityPorts: for a device seen without a port scan, the open TCP ports from the last time
// its ports were checked (the previous result, else the device cache). Used to recognise the
// device and to match learned types only; never shown as open ports. nil = not known.
// Called with s.mu held.
func (s *Scanner) identityPorts(h *Host) []int {
	if p := s.prev[h.IP]; p != nil && p.MAC == h.MAC {
		if p.PortsScanned {
			return tcpPorts(p)
		}
		if p.identPorts != nil {
			return append([]int{}, p.identPorts...)
		}
	}
	if s.cache != nil {
		if e := s.cache.getFor(h); e != nil && e.usable(h) && (e.Scanned || e.PortSig != "") {
			return parsePortSig(e.PortSig)
		}
	}
	return nil
}

func tcpPorts(h *Host) []int {
	out := []int{}
	for _, p := range h.Ports {
		if p.Proto == "" {
			out = append(out, p.Port)
		}
	}
	sort.Ints(out)
	return out
}

func parsePortSig(sig string) []int {
	out := []int{}
	for _, f := range strings.Split(sig, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

// SetFlags stores the trusted / watched choice for a device in the results.
func (s *Scanner) SetFlags(ip string, trusted, watch *bool) error {
	if !writesAllowed() {
		return errReadOnly
	}
	s.mu.Lock()
	h := s.hosts[ip]
	if h == nil {
		s.mu.Unlock()
		return errors.New("That device is not in the results")
	}
	cp := h.clone()
	s.mu.Unlock()
	s.known.setFlags(cp, trusted, watch)
	if err := s.known.save(); err != nil {
		return err
	}
	s.mu.Lock()
	if h := s.hosts[ip]; h != nil {
		s.applyMeta(h)
		h.New = s.isNew(h)
	}
	s.rev++
	s.mu.Unlock()
	if s.saveFn != nil {
		s.saveFn()
	}
	return nil
}

// ConfirmMatch answers "matched by name" for a device: the same device, or not (R2-4/R2-5).
func (s *Scanner) ConfirmMatch(ip string, same bool) error {
	if !writesAllowed() {
		return errReadOnly
	}
	s.mu.Lock()
	h := s.hosts[ip]
	if h == nil {
		s.mu.Unlock()
		return errors.New("That device is not in the results")
	}
	cp := h.clone()
	cp.nameMatchKey = h.nameMatchKey
	s.mu.Unlock()
	if err := s.known.confirmMatch(cp, same); err != nil {
		return err
	}
	if err := s.known.save(); err != nil {
		return err
	}
	s.mu.Lock()
	if h := s.hosts[ip]; h != nil {
		s.applyMeta(h)
		h.New = s.isNew(h)
	}
	s.rev++
	s.mu.Unlock()
	if s.saveFn != nil {
		s.saveFn()
	}
	return nil
}

// noteMAC records a MAC that another protocol reported for ip; a different one is an IP conflict.
// Called with the scanner lock held (from update).
func (s *Scanner) noteMAC(h *Host, mac, source, name string) {
	mac = normalizeMAC(mac)
	if mac == "" || h.MAC == "" || mac == h.MAC || h.Self || isVirtualOrLocalMAC(mac) || isVirtualOrLocalMAC(h.MAC) {
		return
	}
	if h.addConflict(ConflictMAC{MAC: mac, Vendor: vendorFor(mac), Name: name, Source: source}) && s.logEvent != nil {
		ev := Event{Kind: "conflict", IP: h.IP, Text: "IP conflict on " + h.IP + " (" + h.MAC + " and " + mac + ")"}
		go s.logEvent(ev)
	}
}

// isVirtualOrLocalMAC: randomised MACs and virtual-machine adapters (Hyper-V, VMware,
// VirtualBox, QEMU, Docker) are not evidence of a second device.
func isVirtualOrLocalMAC(mac string) bool {
	if isPrivateMAC(mac) {
		return true
	}
	for _, p := range []string{"00:15:5D", "00:50:56", "00:0C:29", "00:05:69", "08:00:27", "52:54:00", "02:42:"} {
		if strings.HasPrefix(mac, p) {
			return true
		}
	}
	return false
}

// SetMeta stores a custom name and notes for a device in the results.
func (s *Scanner) SetMeta(ip, name, notes string) error {
	if !writesAllowed() {
		return errReadOnly
	}
	s.mu.Lock()
	h := s.hosts[ip]
	if h == nil {
		s.mu.Unlock()
		return errors.New("That device is not in the results")
	}
	cp := h.clone()
	s.mu.Unlock()
	s.known.setMeta(cp, name, notes)
	if err := s.known.save(); err != nil {
		return err
	}
	s.mu.Lock()
	if h := s.hosts[ip]; h != nil {
		s.applyMeta(h)
		h.New = s.isNew(h)
	}
	s.rev++
	s.mu.Unlock()
	if s.saveFn != nil {
		s.saveFn()
	}
	return nil
}

// inject adds devices found by a watch scan to the results (when no scan is running).
func (s *Scanner) inject(hs []*Host) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Running {
		s.injected = append(s.injected, hs...) // added when the running scan ends
		return
	}
	s.injectLocked(hs, true) // the list is older than this find
}

// takeInjected adds the devices a background scan found while this scan was running. Called with
// the lock held, when the scan has ended.
func (s *Scanner) takeInjected() {
	hs := s.injected
	s.injected = nil
	if len(hs) > 0 {
		s.injectLocked(hs, false) // the scan that just ended saw these addresses itself
	}
}

func (s *Scanner) injectLocked(hs []*Host, newer bool) {
	for _, h := range hs {
		// Another device may have taken an address that the last scan saw in use by someone else.
		if cur := s.hosts[h.IP]; cur == nil || cur.Offline || (newer && h.MAC != "" && cur.MAC != h.MAC && !cur.Self) {
			c := h.clone()
			s.applyMeta(c)
			s.hosts[h.IP] = c
		}
	}
	s.rev++
}

// MarkAllKnown adds every device in the results to the known list and clears NEW badges.
func (s *Scanner) MarkAllKnown() error {
	s.mu.Lock()
	hs := make([]*Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		hs = append(hs, h)
	}
	s.known.add(hs, false)
	for _, h := range hs {
		h.New = false
	}
	s.rev++
	s.mu.Unlock()
	err := s.known.save()
	if s.saveFn != nil {
		s.saveFn()
	}
	return err
}

func (s *Scanner) isSelf(ip string, env scanEnv) (Adapter, bool) {
	for _, a := range env.all {
		if a.IP == ip {
			return a, true
		}
	}
	return Adapter{}, false
}

// discover checks whether one address answers: ARP (same subnet), ping, then a few TCP ports.
func (s *Scanner) discover(ctx context.Context, ip netip.Addr, env scanEnv) *Host {
	ips := ip.String()
	h := &Host{IP: ips, PingMs: -1, Ports: []Port{}, Seen: time.Now()}
	ad := adapterFor(env.adapters, ip)
	if ad == nil {
		ad = adapterFor(env.all, ip)
	}
	if ad != nil {
		h.Network = ad.ID
		if ad.Gateway == ips {
			h.Gateway = true
		}
	}
	if g := env.gateways(); g[ips] {
		h.Gateway = true
	}
	if self, ok := s.isSelf(ips, env); ok {
		h.Up, h.Self, h.MAC, h.PingMs = true, true, self.MAC, 0
		h.addVia("self")
		if hn, err := os.Hostname(); err == nil {
			h.addName("netbios", strings.ToUpper(hn))
		}
		h.Vendor = vendorFor(h.MAC)
		h.pickName()
		return h
	}
	var wg sync.WaitGroup
	var mac string
	var ms int
	var arpOK, pingOK bool
	if !ip.Is4() {
		ad = nil // IPv6: TCP only (ARP and the ping API are IPv4)
	}
	if ad != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mac, arpOK = arpFn(ip, ad.addr())
		}()
	}
	if ip.Is4() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms, pingOK = icmpFn(ip, pingTimeout)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if arpOK {
		h.Up = true
		h.MAC = mac
		h.addVia("arp")
	}
	if pingOK {
		h.Up = true
		h.PingMs = ms
		h.addVia("icmp")
	}
	if !h.Up {
		// Fallback for devices that ignore ping on other subnets: any TCP answer counts,
		// including "connection refused".
		var alive atomic.Bool
		var twg sync.WaitGroup
		for _, p := range discoveryPorts {
			twg.Add(1)
			go func(p int) {
				defer twg.Done()
				if _, ok := tcpOpenFn(ctx, ips, p, env.timeout); ok {
					alive.Store(true)
				}
			}(p)
		}
		twg.Wait()
		if alive.Load() {
			h.Up = true
			h.addVia("tcp")
		}
	}
	if h.Up && h.MAC == "" && ad != nil {
		// Probes above filled the ARP cache; this answers from the cache.
		if m, ok := arpFn(ip, ad.addr()); ok {
			h.MAC = m
		}
	}
	h.Vendor = vendorFor(h.MAC)
	return h
}

// noteShared remembers the MACs that more than one address in the results answers with: a card
// with several addresses, or a Wi-Fi extender that shows its own MAC for the devices behind it.
// Called with s.mu held, when a result is complete.
func (s *Scanner) noteShared() {
	n := map[string]int{}
	for _, h := range s.hosts {
		if h.MAC != "" && h.Up && !h.Offline && h.is4() {
			n[h.MAC]++
		}
	}
	for mac, c := range n {
		if c > 1 {
			if s.shared == nil {
				s.shared = map[string]bool{}
			}
			s.shared[mac] = true
		}
	}
	for _, h := range s.hosts {
		h.sharedMAC = s.shared[h.MAC]
	}
}

// addHost puts a newly found device into the results.
func (s *Scanner) addHost(h *Host) {
	h.finalize()
	s.mu.Lock()
	h.sharedMAC = s.shared[h.MAC]
	h.New = s.isNew(h)
	s.applyMeta(h)
	s.hosts[h.IP] = h
	s.rev++
	s.mu.Unlock()
}

// refreshWork is what is left for the refresh phase after the list is complete.
type refreshWork struct {
	ips          []string // cached devices due for a fresh look
	passive      *passiveSet
	passiveDone  <-chan struct{}
	deferPassive bool // Bonjour/UPnP answers are applied after the list (repeat scans)
	scope        map[string]bool
}

func (s *Scanner) runRange(ctx context.Context, ips []netip.Addr, ports []int, env scanEnv, force bool) *refreshWork {
	scope := make(map[string]bool, len(ips))
	for _, ip := range ips {
		scope[ip.String()] = true
	}
	inScope := func(ip string) bool { return scope[ip] }

	// Bonjour and UPnP listen in the background while addresses are probed.
	passive := newPassiveSet()
	passiveDone := make(chan struct{})
	go func() {
		defer close(passiveDone)
		locals := env.locals()
		if len(locals) == 0 {
			return
		}
		for _, a := range env.adapters {
			ping6MulticastFn(a.Index) // fills the IPv6 neighbour table; read after discovery
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); browseMDNS(ctx, locals, passiveWait, passive, inScope) }()
		go func() { defer wg.Done(); discoverUPnP(ctx, locals, passiveWait, passive, inScope) }()
		wg.Add(2)
		go func() { defer wg.Done(); discoverONVIF(ctx, locals, passiveWait, passive, inScope) }()
		go func() { defer wg.Done(); discoverMNDPFn(ctx, passiveWait, passive, inScope) }()
		wg.Wait()
	}()

	// Repeat scans with a cache do not wait for Bonjour/UPnP before the list is complete:
	// their answers are applied in the refresh phase.
	work := &refreshWork{passive: passive, passiveDone: passiveDone, scope: scope}
	work.deferPassive = !force && s.cache != nil && s.cache.size() > 0
	var workMu sync.Mutex
	sem := make(chan struct{}, maxSockets)
	hostCh := make(chan *Host, len(ips)+256)
	var hwg sync.WaitGroup
	for i := 0; i < hostWorkers; i++ {
		hwg.Add(1)
		go func() {
			defer hwg.Done()
			for h := range hostCh {
				if ctx.Err() != nil {
					continue
				}
				if due := s.examineCached(ctx, h.IP, ports, env, sem, force); due != nil {
					if *due {
						workMu.Lock()
						work.ips = append(work.ips, h.IP)
						workMu.Unlock()
					}
					continue
				}
				if work.deferPassive {
					s.examine(ctx, h.IP, ports, env, sem, nil, nil) // Bonjour/UPnP: in the refresh phase
				} else {
					s.examine(ctx, h.IP, ports, env, sem, passive, passiveDone)
				}
				if s.cache != nil && ctx.Err() == nil {
					if cur := s.host(h.IP); cur != nil {
						s.cache.put(cur, len(ports) > 0, time.Now())
					}
				}
			}
		}()
	}

	ipCh := make(chan netip.Addr)
	var dwg sync.WaitGroup
	for i := 0; i < discoveryWorkers && i < len(ips); i++ {
		dwg.Add(1)
		go func() {
			defer dwg.Done()
			for ip := range ipCh {
				if ctx.Err() == nil {
					if h := s.discover(ctx, ip, env); h != nil && h.Up {
						s.addHost(h)
						s.portsQueued.Add(int64(len(ports)))
						hostCh <- h
					}
				}
				s.discDone.Add(1)
			}
		}()
	}
feed:
	for _, ip := range ips {
		select {
		case ipCh <- ip:
		case <-ctx.Done():
			break feed
		}
	}
	close(ipCh)
	dwg.Wait()
	s.mu.Lock()
	if s.st.Running {
		s.st.Phase = "scanning"
	}
	s.mu.Unlock()
	if work.deferPassive {
		if ctx.Err() == nil {
			for _, h := range s.mergeIPv6(env) {
				s.portsQueued.Add(int64(len(ports)))
				select {
				case hostCh <- h:
				default:
				}
			}
		}
		close(hostCh)
		hwg.Wait()
		return work
	}
	<-passiveDone

	// Devices that only showed up through Bonjour/UPnP (phones that ignore ping, etc.).
	if ctx.Err() == nil {
		for _, ip := range passive.ips() {
			if !scope[ip] {
				continue
			}
			s.mu.Lock()
			exists := s.hosts[ip] != nil
			s.mu.Unlock()
			if exists {
				continue
			}
			a, _ := netip.ParseAddr(ip)
			h := &Host{IP: ip, Up: true, PingMs: -1, Ports: []Port{}, Seen: time.Now()}
			if ad := adapterFor(env.adapters, a); ad != nil {
				h.Network = ad.ID
				if m, ok := arpFn(a, ad.addr()); ok {
					h.MAC, h.Vendor = m, vendorFor(m)
				}
			}
			if pi := passive.snapshot(ip); pi != nil && pi.Via != "" {
				h.addVia(pi.Via)
			}
			s.addHost(h)
			s.portsQueued.Add(int64(len(ports)))
			hostCh <- h
		}
	}
	// IPv6 neighbours: merged into devices by MAC; devices seen only over IPv6 get their own row.
	if ctx.Err() == nil {
		for _, h := range s.mergeIPv6(env) {
			s.portsQueued.Add(int64(len(ports)))
			select {
			case hostCh <- h:
			default: // channel full (cap reached): row stays without names/ports
			}
		}
	}
	close(hostCh)
	hwg.Wait()
	return work
}

// mergeIPv6 reads the neighbour table for the selected adapters and returns new IPv6-only rows.
func (s *Scanner) mergeIPv6(env scanEnv) []*Host {
	idx := map[int]Adapter{}
	for _, a := range env.adapters {
		idx[a.Index] = a
	}
	byMAC := map[string][]netip.Addr{}
	netOf := map[string]string{}
	for _, n := range neighbors6Fn() {
		a, ok := idx[n.IfIndex]
		if !ok {
			continue
		}
		byMAC[n.MAC] = append(byMAC[n.MAC], n.IP)
		netOf[n.MAC] = a.ID
	}
	if len(byMAC) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	macHost := map[string]*Host{}
	for _, h := range s.hosts {
		if o := macHost[h.MAC]; h.MAC != "" && (o == nil || h.addr().Less(o.addr())) {
			macHost[h.MAC] = h // always the same row when several share a MAC
		}
	}
	var fresh []*Host
	for mac, addrs := range byMAC {
		if h := macHost[mac]; h != nil {
			for _, a := range addrs {
				h.addIPv6(a.String())
			}
			continue
		}
		if len(s.hosts) >= maxHosts {
			continue
		}
		best := bestIPv6(addrs)
		h := &Host{IP: best.String(), Up: true, MAC: mac, Vendor: vendorFor(mac), PingMs: -1, Ports: []Port{},
			Network: netOf[mac], Seen: time.Now()}
		for _, a := range addrs {
			h.addIPv6(a.String())
		}
		h.addVia("ndp")
		h.finalize()
		h.New = s.isNew(h)
		s.applyMeta(h)
		s.hosts[h.IP] = h
		fresh = append(fresh, h)
	}
	s.rev++
	return fresh
}

// examine finds names, open ports and banners for one device that is up.
func (s *Scanner) examine(ctx context.Context, ip string, ports []int, env scanEnv, sem chan struct{}, passive *passiveSet, passiveDone <-chan struct{}) {
	a, _ := netip.ParseAddr(ip)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.findNames(ctx, a, env)
	}()
	var open []int
	if len(ports) > 0 {
		open = s.scanPorts(ctx, ip, ports, env.timeout, sem)
		if a.Is4() && ctx.Err() == nil {
			s.scanUDP(ctx, ip, env.timeout, sem)
		}
	}
	wg.Wait()
	if passiveDone != nil {
		select {
		case <-passiveDone:
		case <-ctx.Done():
		}
	}
	if passive != nil {
		if pi := passive.snapshot(ip); pi != nil {
			s.update(ip, func(h *Host) {
				for _, n := range pi.Names {
					h.addName(n.Source, n.Name)
				}
				for _, sv := range pi.Services {
					h.addService(sv)
				}
				if pi.Model != "" {
					h.Model = pi.Model
				}
				if pi.Via != "" {
					h.addVia(pi.Via)
				}
				for k, v := range pi.Facts {
					h.setFact(k, v)
				}
				if m := pi.Facts["mndp.mac"]; m != "" {
					s.noteMAC(h, m, "mndp", pi.Facts["mndp.identity"])
				}
			})
		}
	}
	if len(open) > 0 && ctx.Err() == nil {
		s.grabBanners(ctx, ip, open)
	}
	s.update(ip, func(h *Host) {
		if len(ports) > 0 && ctx.Err() == nil {
			h.PortsScanned = true
			h.PortsChecked = len(ports)
		}
		h.finalize()
		h.New = s.isNew(h)
		s.applyMeta(h)
	})
}

// scanUDP asks the well-known UDP services and records those that answer (SNMP: system info).
func (s *Scanner) scanUDP(ctx context.Context, ip string, timeout time.Duration, sem chan struct{}) {
	// The UDP probes count as a few sockets for the global limit.
	for i := 0; i < 4; i++ {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			for ; i > 0; i-- {
				<-sem
			}
			return
		}
	}
	res := checkUDP(ctx, ip, timeout*2)
	for i := 0; i < 4; i++ {
		<-sem
	}
	s.update(ip, func(h *Host) {
		var kept []Port
		for _, p := range h.Ports {
			if p.Proto != "udp" {
				kept = append(kept, p)
			}
		}
		h.Ports = kept
		if h.Ports == nil {
			h.Ports = []Port{}
		}
		h.SNMP = nil
		for _, r := range res {
			sv := udpServiceFor(r.Port)
			p := Port{Port: r.Port, Proto: "udp", Label: sv.Label, Action: sv.Action, Risk: sv.Risk}
			if r.Port == 161 {
				// parse again without the id check: the reply already passed it
				if v, err := parseSNMPAny(r.Reply); err == nil {
					h.SNMP = snmpInfoFrom(v)
					h.addName("snmp", h.SNMP.Name)
					if h.SNMP.Descr != "" {
						p.Detail = firstLine(h.SNMP.Descr)
					}
				}
			}
			h.setPort(p)
		}
	})
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return cutBytes(s, 60)
}

// findNames asks NetBIOS, Bonjour (unicast) and DNS for the device's name, in parallel.
func (s *Scanner) findNames(ctx context.Context, a netip.Addr, env scanEnv) {
	ip := a.String()
	var wg sync.WaitGroup
	if !a.Is4() {
		if n := reverseDNS(ctx, ip); n != "" {
			s.update(ip, func(h *Host) { h.addName("dns", n) })
		}
		return
	}
	run := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	run(func() {
		if st, err := queryNetBIOSFn(ctx, ip, 900*time.Millisecond); err == nil {
			host, group := st.Host()
			s.update(ip, func(h *Host) {
				h.addName("netbios", host)
				h.setFact("netbios.name", host)
				h.setFact("netbios.group", group)
				if h.MAC == "" && st.MAC != "" && !h.Self {
					h.MAC, h.Vendor = st.MAC, vendorFor(st.MAC)
				} else if st.MAC != "" {
					s.noteMAC(h, st.MAC, "netbios", host)
				}
			})
		}
	})
	run(func() {
		if n := queryMDNSName(ctx, a, 800*time.Millisecond); n != "" {
			s.update(ip, func(h *Host) { h.addName("mdns", n) })
		}
	})
	run(func() {
		if n := queryLLMNRName(ctx, a, 800*time.Millisecond); n != "" {
			s.update(ip, func(h *Host) { h.addName("llmnr", n) })
		}
	})
	run(func() {
		if n := reverseDNS(ctx, ip); n != "" {
			s.update(ip, func(h *Host) { h.addName("dns", n) })
		}
	})
	// The gateway's own DNS server often knows DHCP client names the system resolver does not.
	gw := map[string]bool{}
	for _, ad := range env.all {
		if ad.Gateway != "" && ad.prefix().Contains(a) {
			gw[ad.Gateway] = true
		}
	}
	for g := range gw {
		g := g
		run(func() {
			ga, err := netip.ParseAddr(g)
			if err != nil {
				return
			}
			if n := reverseDNSViaRouter(ctx, a, ga); n != "" {
				s.update(ip, func(h *Host) { h.addName("dns-router", n) })
			}
		})
	}
	// UniFi / Ubiquiti devices describe themselves on UDP 10001.
	if cur := s.host(ip); cur != nil && strings.Contains(strings.ToLower(cur.Vendor), "ubiquiti") {
		run(func() {
			u, ok := queryUbnt(ctx, ip)
			if !ok {
				return
			}
			s.update(ip, func(h *Host) {
				h.addName("ubiquiti", u.Hostname)
				if u.Model != "" {
					h.Model = u.Model
					if u.Firmware != "" {
						h.Model += " (firmware " + ubntFirmwareShort(u.Firmware) + ")"
					}
				}
				h.addService("Ubiquiti discovery")
				h.setFact("ubnt.model", u.Model)
				h.setFact("ubnt.short", u.Short)
				h.setFact("ubnt.firmware", u.Firmware)
				h.setFact("ubnt.hostname", u.Hostname)
				for _, pr := range u.Pairs {
					if pr[1] == h.IP {
						s.noteMAC(h, pr[0], "ubiquiti", u.Hostname)
					}
				}
			})
		})
	}
	wg.Wait()
}

// scanPorts tries each port with a TCP connect, at most maxSockets at a time overall.
func (s *Scanner) scanPorts(ctx context.Context, ip string, ports []int, timeout time.Duration, sem chan struct{}) []int {
	var mu sync.Mutex
	var open []int
	var wg sync.WaitGroup
loop:
	for _, p := range ports {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			ok, _ := tcpOpenFn(ctx, ip, p, timeout)
			s.portsDone.Add(1)
			if !ok {
				return
			}
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
			sv := serviceFor(p)
			s.update(ip, func(h *Host) {
				h.setPort(Port{Port: p, Label: sv.Label, Action: sv.Action, Risk: sv.Risk})
			})
		}(p)
	}
	wg.Wait()
	return open
}

// genericTitles are page titles that say nothing about the device.
var genericTitles = []string{"login", "log in", "sign in", "index", "home", "welcome", "404", "401", "403",
	"not found", "error", "unauthorized", "forbidden", "redirect", "loading", "document", "web", "untitled", "default",
	"router", "admin", "administration", "dashboard", "web interface", "web ui", "webui", "setup", "configuration",
	"status", "main", "portal", "it works!", "test page", "nginx", "apache", "iis windows server", "unifi os"}

func usefulTitle(t string) bool {
	l := strings.ToLower(strings.TrimSpace(t))
	if len(l) < 3 {
		return false
	}
	for _, g := range genericTitles {
		if l == g {
			return false
		}
	}
	for _, p := range []string{"index of", "login", "log in", "sign in", "welcome to ", "401", "403", "404", "500 ", "error "} {
		if strings.HasPrefix(l, p) {
			return false
		}
	}
	return true
}

// grabBanners reads the SSH version and web page titles of open ports, and runs the
// read-only weak-spot checks: TLS on HTTPS ports, SMBv1 on 445/139, VNC without password.
func (s *Scanner) grabBanners(ctx context.Context, ip string, open []int) {
	var wg sync.WaitGroup
	lim := make(chan struct{}, 4)
	a, _ := netip.ParseAddr(ip)
	zoned := a.Zone() != "" // link-local IPv6: URLs cannot carry the zone
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lim <- struct{}{}
			defer func() { <-lim }()
			fn()
		}()
	}
	openSet := map[int]bool{}
	for _, p := range open {
		openSet[p] = true
	}
	smbPort := 0
	if openSet[445] {
		smbPort = 445
	} else if openSet[139] {
		smbPort = 139
	}
	if smbPort != 0 && a.Is4() {
		run(func() {
			v1, err := checkSMB1Fn(ctx, ip, smbPort)
			if err == nil {
				s.update(ip, func(h *Host) { h.SMB1 = v1 })
			}
		})
	}
	for _, p := range open {
		p := p
		sv := serviceFor(p)
		switch {
		case p == 22:
			run(func() {
				if b := sshBanner(ctx, ip, p); b != "" {
					s.update(ip, func(h *Host) {
						if hp := h.hasOpen(p); hp != nil {
							hp.Detail = b
						}
					})
				}
			})
		case strings.Contains(sv.Label, "VNC"):
			run(func() {
				if none, ok := vncNoAuthFn(ctx, ip, p); ok {
					s.update(ip, func(h *Host) {
						if hp := h.hasOpen(p); hp != nil {
							hp.NoAuth = none
						}
					})
				}
			})
		case isWebAction(sv.Action) && !zoned:
			https := sv.Action == actOpenHTTPS
			run(func() {
				title, server, ok := httpInfo(ctx, ip, p, https)
				var ti *TLSInfo
				if https {
					ti = checkTLSFn(ctx, ip, p)
				}
				if !ok && ti == nil {
					return
				}
				s.update(ip, func(h *Host) {
					hp := h.hasOpen(p)
					if hp == nil {
						return
					}
					if ti != nil {
						hp.TLS = ti
					}
					switch {
					case title != "":
						hp.Detail = title
					case server != "":
						hp.Detail = server
					}
					if usefulTitle(title) {
						h.addName("http", title)
					}
				})
			})
		}
	}
	wg.Wait()
}

var (
	checkTLSFn  = checkTLS
	checkSMB1Fn = checkSMB1
)

// runHost rescans one device and merges the outcome into the results.
func (s *Scanner) runHost(ctx context.Context, a netip.Addr, ports []int, env scanEnv) {
	ip := a.String()
	s.update(ip, func(h *Host) { h.markNamesOld() }) // a name answered now replaces the earlier one
	old := s.host(ip)
	nu := s.discover(ctx, a, env)
	if nu == nil || ctx.Err() != nil {
		return
	}
	// Keep the existing row while scanning; ports in this scan are re-checked live.
	s.update(ip, func(h *Host) {
		h.Up = nu.Up
		if nu.Up {
			h.Offline = false
		}
		h.PingMs = nu.PingMs
		h.Seen = nu.Seen
		if nu.MAC != "" {
			h.MAC, h.Vendor = nu.MAC, nu.Vendor
		}
		for _, v := range nu.Via {
			h.addVia(v)
		}
	})
	sem := make(chan struct{}, maxSockets)
	var open []int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); s.findNames(ctx, a, env) }()
	if len(ports) > 0 {
		open = s.scanPorts(ctx, ip, ports, env.timeout, sem)
		if a.Is4() && ctx.Err() == nil {
			s.scanUDP(ctx, ip, env.timeout, sem)
		}
	}
	wg.Wait()
	if len(open) > 0 && ctx.Err() == nil {
		s.grabBanners(ctx, ip, open)
	}
	cur := s.host(ip)
	if cur == nil {
		return
	}
	var scanned []int
	if ctx.Err() == nil {
		scanned = ports
	}
	// Ports that the rescan found stay; ports in the scanned set that did not answer go away.
	found := cur.clone()
	if len(scanned) > 0 {
		openSet := map[int]bool{}
		for _, p := range open {
			openSet[p] = true
		}
		kept := found.Ports[:0]
		for _, p := range found.Ports {
			if p.Proto == "udp" || openSet[p.Port] {
				kept = append(kept, p)
			}
		}
		found.Ports = kept
		found.PortsChecked = len(scanned)
	}
	merged := mergeHost(old, found, scanned)
	if len(scanned) == 0 && old != nil {
		// Stopped or names-only: keep what the live updates added.
		merged = cur
	}
	merged.Cached, merged.CachedAt = false, nil // "Rescan this device" is a fresh look
	merged.finalize()
	s.mu.Lock()
	merged.New = s.isNew(merged)
	s.applyMeta(merged)
	s.hosts[ip] = merged
	s.rev++
	s.mu.Unlock()
	if s.cache != nil && ctx.Err() == nil {
		s.cache.put(merged, len(scanned) > 0, time.Now())
		s.saveCache()
	}
}

// ---- 1.4: cached identity and the refresh phase ----

// examineCached handles a device the cache knows. It returns nil when the device needs the
// full look now (not cached, the user asked for a refresh, another device on that IP, or its
// open ports changed); otherwise whether its details are due for the refresh phase.
func (s *Scanner) examineCached(ctx context.Context, ip string, ports []int, env scanEnv, sem chan struct{}, force bool) *bool {
	if s.cache == nil || force {
		return nil
	}
	h := s.host(ip)
	if h == nil {
		return nil
	}
	ce := s.cache.getFor(h)
	if !ce.usable(h) {
		return nil
	}
	s.update(ip, func(h *Host) {
		ce.applyIdentity(h)
		h.finalize()
		h.New = s.isNew(h)
		s.applyMeta(h)
	})
	a, _ := netip.ParseAddr(ip)
	var open []int
	if len(ports) > 0 {
		open = s.scanPorts(ctx, ip, ports, env.timeout, sem) // ports are always live
		if a.Is4() && ctx.Err() == nil {
			s.scanUDP(ctx, ip, env.timeout, sem)
		}
	}
	if ctx.Err() != nil {
		due := false
		return &due
	}
	if len(ports) > 0 && ce.PortSig != "" {
		if cur := s.host(ip); cur != nil && portSig(cur) != ce.PortSig {
			// Other ports than last time: look again now (banners, names, weak spots).
			s.findNames(ctx, a, env)
			if len(open) > 0 {
				s.grabBanners(ctx, ip, open)
			}
			s.update(ip, func(h *Host) {
				h.PortsScanned, h.PortsChecked = true, len(ports)
				h.Cached = false
				h.finalize()
				h.New = s.isNew(h)
				s.applyMeta(h)
			})
			if cur := s.host(ip); cur != nil {
				s.cache.put(cur, true, time.Now())
			}
			due := false
			return &due
		}
	}
	s.update(ip, func(h *Host) {
		ce.applyPorts(h)
		if len(ports) > 0 {
			h.PortsScanned, h.PortsChecked = true, len(ports)
		}
		h.finalize()
		h.New = s.isNew(h)
		s.applyMeta(h)
	})
	s.mu.Lock()
	s.st.FromCache++
	s.mu.Unlock()
	due := time.Since(ce.Refreshed) > s.maxAge() || (len(ports) > 0 && len(open) > 0 && ce.PortSig == "")
	return &due
}

func (s *Scanner) maxAge() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cacheMaxAge > 0 {
		return s.cacheMaxAge
	}
	return 24 * time.Hour
}

// applyPassive copies what a device announced over Bonjour/UPnP/ONVIF/MNDP.
func (s *Scanner) applyPassive(ip string, passive *passiveSet) {
	if passive == nil {
		return
	}
	pi := passive.snapshot(ip)
	if pi == nil {
		return
	}
	s.update(ip, func(h *Host) {
		for _, n := range pi.Names {
			h.addName(n.Source, n.Name)
		}
		for _, sv := range pi.Services {
			h.addService(sv)
		}
		if pi.Model != "" {
			h.Model = pi.Model
		}
		if pi.Via != "" {
			h.addVia(pi.Via)
		}
		for k, v := range pi.Facts {
			h.setFact(k, v)
		}
		if m := pi.Facts["mndp.mac"]; m != "" {
			s.noteMAC(h, m, "mndp", pi.Facts["mndp.identity"])
		}
		h.finalize()
	})
}

// refreshPhase runs after the list is complete and the scan has finished: Bonjour/UPnP answers
// of a repeat scan, devices seen only that way, and a fresh look at cached devices whose
// details are due. Lowest priority: four devices at a time; rows update as answers come in.
func (s *Scanner) refreshPhase(ctx context.Context, w *refreshWork, ports []int, env scanEnv) {
	if w == nil || ctx.Err() != nil || (len(w.ips) == 0 && !w.deferPassive) {
		s.mu.Lock()
		if s.st.Refreshing {
			s.st.Refreshing = false
			s.rev++
		}
		s.mu.Unlock()
		s.saveCache()
		return
	}
	s.mu.Lock()
	s.st.Refreshing = true
	s.st.RefreshLeft = len(w.ips)
	s.rev++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.st.Refreshing = false
		s.st.RefreshLeft = 0
		s.rev++
		s.mu.Unlock()
		s.saveCache()
		if s.saveFn != nil {
			s.saveFn()
		}
	}()
	sem := make(chan struct{}, 32) // well below the scan's socket budget
	if w.deferPassive {
		select {
		case <-w.passiveDone:
		case <-ctx.Done():
			return
		}
		s.mu.Lock()
		ips := make([]string, 0, len(s.hosts))
		for ip := range s.hosts {
			ips = append(ips, ip)
		}
		s.mu.Unlock()
		for _, ip := range ips {
			s.applyPassive(ip, w.passive)
		}
		// Devices that only showed up through Bonjour/UPnP get the full look. One that was in the
		// last scan has just been listed as offline: it is not, it only does not answer pings.
		var late []string
		for _, ip := range w.passive.ips() {
			if ctx.Err() != nil || !w.scope[ip] {
				continue
			}
			gone := s.host(ip)
			if gone != nil && !gone.Offline {
				continue
			}
			a, _ := netip.ParseAddr(ip)
			h := &Host{IP: ip, Up: true, PingMs: -1, Ports: []Port{}, Seen: time.Now()}
			if ad := adapterFor(env.adapters, a); ad != nil {
				h.Network = ad.ID
				if m, ok := arpFn(a, ad.addr()); ok {
					h.MAC, h.Vendor = m, vendorFor(m)
				}
			}
			if pi := w.passive.snapshot(ip); pi != nil {
				h.addVia(firstNonEmpty(pi.Via, "mdns"))
				if gone != nil && h.MAC == "" && s.known.sameName(gone, pi.Names) {
					// It announces the name the device at this address had: the same one.
					h.MAC, h.Vendor = gone.MAC, gone.Vendor
				}
			}
			s.addHost(h)
			late = append(late, ip)
			s.examine(ctx, ip, ports, env, sem, w.passive, w.passiveDone)
			if cur := s.host(ip); cur != nil && s.cache != nil {
				s.cache.put(cur, len(ports) > 0, time.Now())
			}
		}
		s.lateHosts(late)
	}
	lim := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, ip := range w.ips {
		if ctx.Err() != nil {
			break
		}
		lim <- struct{}{}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			defer func() { <-lim }()
			s.refreshOne(ctx, ip, len(ports) > 0, env)
			s.mu.Lock()
			if s.st.RefreshLeft > 0 {
				s.st.RefreshLeft--
			}
			s.rev++
			s.mu.Unlock()
		}(ip)
	}
	wg.Wait()
}

// lateHosts does for devices found after the list was complete what finish did for the others:
// they are not gone, known ones are seen now, and unknown ones are announced.
func (s *Scanner) lateHosts(ips []string) {
	if len(ips) == 0 {
		return
	}
	s.mu.Lock()
	var hs, fresh []*Host
	for _, ip := range ips {
		if h := s.hosts[ip]; h != nil {
			s.carryPorts(h)
			hs = append(hs, h)
			if h.New {
				fresh = append(fresh, h.clone())
			}
		}
	}
	if c := s.st.Changes; c != nil { // a new value: the page may be reading the old one
		n := *c
		n.Disappeared, n.Details.Disappeared = []string{}, []DiffItem{}
		for _, ip := range c.Disappeared {
			if !contains(ips, ip) {
				n.Disappeared = append(n.Disappeared, ip)
			}
		}
		for _, d := range c.Details.Disappeared {
			if !contains(ips, d.IP) {
				n.Details.Disappeared = append(n.Details.Disappeared, d)
			}
		}
		s.st.Changes = &n
	}
	s.known.add(hs, true)
	s.rev++
	s.mu.Unlock()
	_ = s.known.save()
	if s.onNew != nil && len(fresh) > 0 {
		s.onNew(fresh)
	}
	if s.logEvent != nil {
		for _, h := range fresh {
			s.logEvent(newDeviceEvent(h))
		}
	}
}

// refreshOne looks again at a cached device: names, and banners/weak spots of its open ports.
func (s *Scanner) refreshOne(ctx context.Context, ip string, portsScanned bool, env scanEnv) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	s.findNames(ctx, a, env)
	var open []int
	if cur := s.host(ip); cur != nil {
		for _, p := range cur.Ports {
			if p.Proto == "" {
				open = append(open, p.Port)
			}
		}
	}
	if len(open) > 0 && ctx.Err() == nil {
		s.grabBanners(ctx, ip, open)
	}
	if ctx.Err() != nil {
		return
	}
	s.update(ip, func(h *Host) {
		h.Cached = false
		h.finalize()
		h.New = s.isNew(h)
		s.applyMeta(h)
	})
	if cur := s.host(ip); cur != nil && s.cache != nil {
		s.cache.put(cur, portsScanned, time.Now())
	}
}

func (s *Scanner) saveCache() {
	if s.cache != nil {
		_ = s.cache.save()
	}
}
