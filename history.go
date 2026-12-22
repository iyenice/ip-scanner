package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scan history: one compact JSON per finished scan in IPScanner-history/ next to the exe,
// the newest 30 kept.

const (
	historyDir  = "IPScanner-history"
	historyKeep = 30
)

// HistHost is one device in a saved scan.
type HistHost struct {
	Key     string   `json:"key"`
	IP      string   `json:"ip"`
	MAC     string   `json:"mac,omitempty"`
	Name    string   `json:"name,omitempty"`
	Type    string   `json:"type,omitempty"`
	Vendor  string   `json:"vendor,omitempty"`
	Network string   `json:"network,omitempty"`
	Ports   []string `json:"ports,omitempty"` // "80", "161/udp"
}

// HistEntry is one saved scan.
type HistEntry struct {
	ID        string     `json:"id,omitempty"`
	Time      time.Time  `json:"time"`
	Range     string     `json:"range"`
	Networks  []string   `json:"networks,omitempty"`
	Total     int        `json:"total"`
	ScanPorts bool       `json:"scanPorts"`
	Hosts     []HistHost `json:"hosts"`
}

// HistSummary is a line in the History dialog.
type HistSummary struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Range     string    `json:"range"`
	Networks  []string  `json:"networks,omitempty"`
	Devices   int       `json:"devices"`
	OpenPorts int       `json:"openPorts"`
	ScanPorts bool      `json:"scanPorts"`
}

// DiffItem is one device in a comparison.
type DiffItem struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
	Port string `json:"port,omitempty"`
}

// ScanChanges is what changed between two scans of the same range.
type ScanChanges struct {
	Since       time.Time  `json:"since"`
	Appeared    []string   `json:"appeared"`    // IPs
	Disappeared []string   `json:"disappeared"` // IPs
	NewPorts    []DiffItem `json:"newPorts"`
	ClosedPorts []DiffItem `json:"closedPorts"`
	Details     struct {
		Appeared    []DiffItem `json:"appeared"`
		Disappeared []DiffItem `json:"disappeared"`
	} `json:"details"`
}

func portKey(p Port) string {
	if p.Proto == "udp" {
		return strconv.Itoa(p.Port) + "/udp"
	}
	return strconv.Itoa(p.Port)
}

// histFromHosts makes the compact record of a scan (devices that answered only).
func histFromHosts(st Status, hs []*Host) *HistEntry {
	e := &HistEntry{Time: time.Now(), Range: st.Range, Networks: st.Networks, Total: st.Total, ScanPorts: st.ScanPorts, Hosts: []HistHost{}}
	for _, h := range hs {
		if !h.Up || h.Offline {
			continue
		}
		hh := HistHost{Key: deviceKey(h), IP: h.IP, MAC: h.MAC, Name: h.Name, Type: h.Type, Vendor: h.Vendor, Network: h.Network}
		if h.Custom != "" {
			hh.Name = h.Custom
		}
		for _, p := range h.Ports {
			hh.Ports = append(hh.Ports, portKey(p))
		}
		e.Hosts = append(e.Hosts, hh)
	}
	sort.Slice(e.Hosts, func(i, j int) bool { return e.Hosts[i].IP < e.Hosts[j].IP })
	return e
}

// matchHistHosts finds each device of cur in prev (its index, -1 = not there). The key alone is
// not enough: one network card can have several addresses, and a Wi-Fi extender answers with its
// own MAC for every device behind it. The same key and address goes first; what is left with the
// same key is a device whose address changed.
func matchHistHosts(prev, cur []HistHost) []int {
	exact, byKey := map[string]int{}, map[string][]int{}
	for i, h := range prev {
		exact[h.Key+" "+h.IP] = i
	}
	out, used := make([]int, len(cur)), map[int]bool{}
	for i, h := range cur {
		out[i] = -1
		if p, ok := exact[h.Key+" "+h.IP]; ok && !used[p] {
			out[i], used[p] = p, true
		}
	}
	for i, h := range prev {
		if !used[i] {
			byKey[h.Key] = append(byKey[h.Key], i)
		}
	}
	for i, h := range cur {
		if left := byKey[h.Key]; out[i] < 0 && len(left) > 0 {
			out[i], byKey[h.Key] = left[0], left[1:]
		}
	}
	return out
}

// diffScans compares two scans. Ports are compared only for devices in both scans and only
// when both scans checked ports.
func diffScans(prev, cur *HistEntry) *ScanChanges {
	c := &ScanChanges{Since: prev.Time, Appeared: []string{}, Disappeared: []string{}, NewPorts: []DiffItem{}, ClosedPorts: []DiffItem{}}
	c.Details.Appeared, c.Details.Disappeared = []DiffItem{}, []DiffItem{}
	before := matchHistHosts(prev.Hosts, cur.Hosts)
	still := map[int]bool{}
	for i, h := range cur.Hosts {
		pi := before[i]
		if pi < 0 {
			c.Appeared = append(c.Appeared, h.IP)
			c.Details.Appeared = append(c.Details.Appeared, DiffItem{IP: h.IP, Name: h.Name})
			continue
		}
		still[pi] = true
		if !prev.ScanPorts || !cur.ScanPorts {
			continue
		}
		old := prev.Hosts[pi]
		was := map[string]bool{}
		for _, p := range old.Ports {
			was[p] = true
		}
		is := map[string]bool{}
		for _, p := range h.Ports {
			is[p] = true
			if !was[p] {
				c.NewPorts = append(c.NewPorts, DiffItem{IP: h.IP, Name: h.Name, Port: p})
			}
		}
		for _, p := range old.Ports {
			if !is[p] {
				c.ClosedPorts = append(c.ClosedPorts, DiffItem{IP: h.IP, Name: h.Name, Port: p})
			}
		}
	}
	for i, h := range prev.Hosts {
		if !still[i] {
			c.Disappeared = append(c.Disappeared, h.IP)
			c.Details.Disappeared = append(c.Details.Disappeared, DiffItem{IP: h.IP, Name: h.Name})
		}
	}
	return c
}

// saveHistory writes the entry and deletes the oldest files beyond historyKeep.
func saveHistory(dir string, e *HistEntry) (string, error) {
	if !writesAllowed() {
		return "", errReadOnly
	}
	hd := filepath.Join(dir, historyDir)
	if err := os.MkdirAll(hd, 0o755); err != nil {
		logSaveError(hd, err) // never silent (RV-errs)
		return "", err
	}
	base := "scan-" + e.Time.Format("20060102-150405")
	id := base + ".json"
	for i := 2; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(hd, id)); os.IsNotExist(err) {
			break
		}
		id = base + "-" + strconv.Itoa(i) + ".json"
	}
	e.ID = id
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(hd, id), b, 0o644); err != nil {
		logSaveError(filepath.Join(hd, id), err)
		return "", err
	}
	pruneHistory(hd, historyKeep)
	return id, nil
}

func historyIDs(hd string) []string {
	ents, err := os.ReadDir(hd)
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range ents {
		if !e.IsDir() && isHistoryID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	// Names sort by time; "-2" suffixes sort after the plain name of the same second.
	sort.Slice(ids, func(i, j int) bool { return histSortKey(ids[i]) < histSortKey(ids[j]) })
	return ids
}

func histSortKey(id string) string {
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(id, "scan-"), ".json"), "-")
	suffix := "001"
	if len(parts) == 3 {
		suffix = strings.Repeat("0", 3-len(parts[2])) + parts[2]
	}
	if len(parts) < 2 {
		return id
	}
	return parts[0] + parts[1] + suffix
}

func pruneHistory(hd string, keep int) {
	ids := historyIDs(hd)
	for len(ids) > keep {
		_ = os.Remove(filepath.Join(hd, ids[0]))
		ids = ids[1:]
	}
}

func loadHistory(dir, id string) (*HistEntry, error) {
	if !isHistoryID(id) {
		return nil, errors.New("unknown scan")
	}
	b, err := os.ReadFile(filepath.Join(dir, historyDir, id))
	if err != nil {
		return nil, errors.New("unknown scan")
	}
	var e HistEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	e.ID = id
	return &e, nil
}

// listHistory gives the saved scans, newest first.
func listHistory(dir string) []HistSummary {
	ids := historyIDs(filepath.Join(dir, historyDir))
	out := []HistSummary{}
	for i := len(ids) - 1; i >= 0; i-- {
		e, err := loadHistory(dir, ids[i])
		if err != nil {
			continue
		}
		sm := HistSummary{ID: e.ID, Time: e.Time, Range: e.Range, Networks: e.Networks, Devices: len(e.Hosts), ScanPorts: e.ScanPorts}
		for _, h := range e.Hosts {
			sm.OpenPorts += len(h.Ports)
		}
		out = append(out, sm)
	}
	return out
}

// lastHistoriesFor returns up to n newest saved scans of the same range, newest first.
func lastHistoriesFor(dir, rng string, n int) []*HistEntry {
	ids := historyIDs(filepath.Join(dir, historyDir))
	var out []*HistEntry
	for i := len(ids) - 1; i >= 0 && len(out) < n; i-- {
		e, err := loadHistory(dir, ids[i])
		if err == nil && strings.TrimSpace(e.Range) == strings.TrimSpace(rng) {
			out = append(out, e)
		}
	}
	return out
}

// lastPortScan returns the newest saved scan of the range that looked at ports.
func lastPortScan(dir, rng string) *HistEntry {
	ids := historyIDs(filepath.Join(dir, historyDir))
	for i := len(ids) - 1; i >= 0; i-- {
		e, err := loadHistory(dir, ids[i])
		if err == nil && e.ScanPorts && strings.TrimSpace(e.Range) == strings.TrimSpace(rng) {
			return e
		}
	}
	return nil
}

// histMACAt returns the MAC and name recorded for ip in a saved scan.
func histMACAt(e *HistEntry, ip string) (string, string) {
	for _, h := range e.Hosts {
		if h.IP == ip {
			return h.MAC, h.Name
		}
	}
	return "", ""
}

// deviceIPHistory lists the addresses a device had in saved scans (oldest first, changes only).
func deviceIPHistory(dir, key string) []IPSeen {
	ids := historyIDs(filepath.Join(dir, historyDir))
	var out []IPSeen
	for _, id := range ids {
		e, err := loadHistory(dir, id)
		if err != nil {
			continue
		}
		// A card with several addresses did not change as long as the last one is still there.
		now := ""
		for _, h := range e.Hosts {
			if h.Key != key {
				continue
			}
			if now == "" || (len(out) > 0 && out[len(out)-1].IP == h.IP) {
				now = h.IP
			}
		}
		if now != "" && (len(out) == 0 || out[len(out)-1].IP != now) {
			out = append(out, IPSeen{IP: now, Since: e.Time})
		}
	}
	return out
}
