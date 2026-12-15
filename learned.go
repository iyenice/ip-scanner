package main

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Learned device types (public 1.2.0). Setting a device's type by hand also teaches a rule:
// {maker's address block (first 3 bytes) + the exact set of open TCP ports among the Common
// preset's ports} → type. Only the Common ports count, so a rule learned after a Common
// scan still matches after a Top 1000 or All-ports scan, and the other way round. Devices seen
// without a port scan use the ports of their last port scan (identity ports, see scan.go). Another
// device without a hand-set type whose block and port set match exactly gets that type, but
// only where the classifier is not certain, and never the gateway or this PC. Rules are only
// made from devices whose ports were scanned and that have a real (not randomised) MAC.

const (
	learnedFile    = "learned-types.json"
	learnedVersion = 2 // 1 = keys over all open ports; 2 = keys over the Common ports only
	learnedMax     = 200
)

// LearnedRule is one generalised correction.
type LearnedRule struct {
	Key     string            `json:"key"`   // "AA:BB:CC|22,80,443"
	OUI     string            `json:"oui"`   // "AA:BB:CC"
	Ports   string            `json:"ports"` // open TCP ports, sorted ("" = none)
	Vendor  string            `json:"vendor,omitempty"`
	Type    string            `json:"type"`
	From    string            `json:"from"`    // name of the device it was learned from (the latest)
	Sources map[string]string `json:"sources"` // device key → type set by hand on it
	Updated time.Time         `json:"updated"`
}

type LearnedDB struct {
	mu    sync.Mutex
	path  string
	Rules map[string]*LearnedRule
}

func loadLearned(dir string) *LearnedDB {
	l := &LearnedDB{Rules: map[string]*LearnedRule{}}
	if dir == "" {
		return l
	}
	l.path = filepath.Join(dir, learnedFile)
	b, err := readStoreReplacing(l.path) // the registry's only list of this folder
	if err != nil {
		return l
	}
	var f struct {
		Version int            `json:"version"`
		Rules   []*LearnedRule `json:"rules"`
	}
	if json.Unmarshal(b, &f) != nil || f.Version < 1 {
		if len(b) > 0 {
			keepCorrupt(l.path)
		}
		return l
	}
	types := map[string]map[string]bool{} // key → the types merged into it
	for _, r := range f.Rules {
		if r == nil || r.Key == "" || typeLabels[r.Type] == "" || learnOUIOK(r.OUI) == false {
			continue
		}
		if r.Sources == nil {
			r.Sources = map[string]string{}
		}
		// Version 1 keys used every open port: recompute over the Common ports. Rules that
		// become the same key are merged; if they disagree the merged rule is ambiguous.
		if r.Ports == "" && strings.Contains(r.Key, "|") {
			r.Ports = strings.SplitN(r.Key, "|", 2)[1]
		}
		r.Ports = commonSig(parsePortSig(r.Ports))
		r.Key = r.OUI + "|" + r.Ports
		if types[r.Key] == nil {
			types[r.Key] = map[string]bool{}
		}
		types[r.Key][r.Type] = true
		if old := l.Rules[r.Key]; old != nil {
			for k, v := range r.Sources {
				old.Sources[k] = v
			}
			if r.Updated.After(old.Updated) {
				old.From, old.Vendor, old.Updated = r.From, r.Vendor, r.Updated
			}
			continue
		}
		l.Rules[r.Key] = r
	}
	for k, ts := range types {
		if len(ts) > 1 {
			delete(l.Rules, k)
		}
	}
	l.trimLocked()
	if f.Version < learnedVersion {
		_ = l.save() // keep the file in the new form
	}
	return l
}

// commonSig: the open ports among the Common preset's ports, sorted ("80,443").
func commonSig(ports []int) string {
	common := map[int]bool{}
	for _, p := range commonPorts {
		common[p] = true
	}
	var in []int
	seen := map[int]bool{}
	for _, p := range ports {
		if common[p] && !seen[p] {
			seen[p] = true
			in = append(in, p)
		}
	}
	sort.Ints(in)
	return portList2(in)
}

func portList2(ps []int) string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(p))
	}
	return b.String()
}

func learnOUIOK(oui string) bool {
	return len(oui) == 8 && oui[2] == ':' && oui[5] == ':' && !isPrivateMAC(oui+":00:00:00")
}

func (l *LearnedDB) save() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	return writeJSONAtomic(l.path, struct {
		App     string         `json:"app"`
		Version int            `json:"version"`
		Rules   []*LearnedRule `json:"rules"`
	}{"IP Scanner " + appVersion, learnedVersion, l.listLocked()})
}

func (l *LearnedDB) listLocked() []*LearnedRule {
	out := make([]*LearnedRule, 0, len(l.Rules))
	for _, r := range l.Rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Updated.Equal(out[j].Updated) {
			return out[i].Updated.After(out[j].Updated)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// trimLocked keeps the newest learnedMax rules.
func (l *LearnedDB) trimLocked() {
	if len(l.Rules) <= learnedMax {
		return
	}
	for _, r := range l.listLocked()[learnedMax:] {
		delete(l.Rules, r.Key)
	}
}

// learnKey: the rule key for a device, if it may teach or use a rule. The ports are this
// scan's when ports were scanned, else the last port scan's (identity ports); a device whose
// ports were never scanned has no key.
func learnKey(h *Host) (key, oui string, ok bool) {
	if h == nil || h.Self || h.Gateway || h.MAC == "" || isPrivateMAC(h.MAC) || isQEMUMAC(h.MAC) {
		return "", "", false
	}
	var ports []int
	switch {
	case h.PortsScanned:
		ports = tcpPorts(h)
	case h.identPorts != nil:
		ports = h.identPorts
	default:
		return "", "", false
	}
	m := normalizeMAC(h.MAC)
	if len(m) < 8 {
		return "", "", false
	}
	oui = m[:8]
	return oui + "|" + commonSig(ports), oui, true
}

// correct records a type set by hand on a device ("" = back to automatic). The same device set
// again replaces its earlier choice (newest wins); two devices with the same key set to different
// types make the rule ambiguous, and it is dropped.
func (l *LearnedDB) correct(h *Host, typ, name string, now time.Time) {
	key, oui, ok := learnKey(h)
	if !ok {
		return
	}
	dk := deviceKey(h)
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.Rules[key]
	if typ == "" {
		if r != nil {
			delete(r.Sources, dk)
			if len(r.Sources) == 0 {
				delete(l.Rules, key)
			}
		}
		return
	}
	if r == nil {
		r = &LearnedRule{Key: key, OUI: oui, Ports: strings.SplitN(key, "|", 2)[1], Sources: map[string]string{}}
		l.Rules[key] = r
	}
	r.Sources[dk] = typ
	for _, t := range r.Sources {
		if t != typ {
			delete(l.Rules, key) // ambiguous: the same kind of device was given two types
			return
		}
	}
	r.Type, r.From, r.Vendor, r.Updated = typ, name, h.Vendor, now
	l.trimLocked()
}

// match finds the rule for a device without a hand-set type (not the rule's own sources).
func (l *LearnedDB) match(h *Host) *LearnedRule {
	if l == nil || h.UserType != "" {
		return nil
	}
	key, _, ok := learnKey(h)
	if !ok {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.Rules[key]
	if r == nil || r.Sources[deviceKey(h)] != "" {
		return nil
	}
	cp := *r
	return &cp
}

func (l *LearnedDB) remove(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.Rules[key] == nil {
		return false
	}
	delete(l.Rules, key)
	return true
}

func (l *LearnedDB) clear() {
	l.mu.Lock()
	l.Rules = map[string]*LearnedRule{}
	l.mu.Unlock()
}

// LearnedView is one rule as the Settings list shows it.
type LearnedView struct {
	Key       string    `json:"key"`
	OUI       string    `json:"oui"`
	Vendor    string    `json:"vendor"`
	Ports     string    `json:"ports"`
	Type      string    `json:"type"`
	TypeLabel string    `json:"typeLabel"`
	From      string    `json:"from"`
	Devices   int       `json:"devices"` // devices it was set on by hand
	Updated   time.Time `json:"updated"`
}

func (l *LearnedDB) views() []LearnedView {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []LearnedView{}
	for _, r := range l.listLocked() {
		out = append(out, LearnedView{Key: r.Key, OUI: r.OUI, Vendor: r.Vendor, Ports: r.Ports, Type: r.Type, TypeLabel: typeLabels[r.Type],
			From: r.From, Devices: len(r.Sources), Updated: r.Updated})
	}
	return out
}

func (l *LearnedDB) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.Rules)
}

// ---- scanner side ----

// SetType stores a type set by hand on a device ("" = automatic) and the rule it teaches,
// then applies both to every device in the results.
func (s *Scanner) SetType(ip, typ string) error {
	if !writesAllowed() {
		return errReadOnly
	}
	if typ != "" && typeLabels[typ] == "" {
		return errBadType
	}
	s.mu.Lock()
	h := s.hosts[ip]
	if h == nil {
		s.mu.Unlock()
		return errNotInResults
	}
	cp := h.clone()
	s.mu.Unlock()
	s.known.setType(cp, typ)
	if err := s.known.save(); err != nil {
		return err
	}
	if s.learned != nil {
		name := firstNonEmpty(cp.Custom, cp.Name, cp.IP)
		s.learned.correct(cp, typ, name, time.Now())
		if err := s.learned.save(); err != nil {
			return err
		}
	}
	s.reapplyTypes()
	return nil
}

// reapplyTypes re-reads hand-set types and learned rules for every device in the results.
func (s *Scanner) reapplyTypes() {
	s.mu.Lock()
	for _, h := range s.hosts {
		s.applyMeta(h)
	}
	s.rev++
	s.mu.Unlock()
	if s.saveFn != nil {
		s.saveFn()
	}
}
