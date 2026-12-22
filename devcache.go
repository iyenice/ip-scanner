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

// Device cache (1.4): what each device told about itself last time (names and where they
// came from, model, announced facts, services, SNMP, banners and weak-spot inputs of its
// ports). A repeat scan shows a known device at once with that identity, marked as cached;
// the slow lookups run again only when the entry is older than the refresh interval, when
// the user asks, or when something changed (other MAC on the IP, other open ports).
// Open ports themselves are never cached: they are always scanned live.

const (
	deviceCacheFile    = "device-cache.json"
	deviceCacheVersion = 2    // 2 = public 1.2.0: type, confidence and evidence kept with the identity
	deviceCacheMax     = 2000 // entries; the oldest refresh goes first
)

// CachedPort holds what was learned about one open port.
type CachedPort struct {
	Port   int      `json:"port"`
	Proto  string   `json:"proto,omitempty"`
	Detail string   `json:"detail,omitempty"`
	TLS    *TLSInfo `json:"tls,omitempty"`
	NoAuth bool     `json:"noAuth,omitempty"`
}

// CacheEntry is one device's identity.
type CacheEntry struct {
	IP       string            `json:"ip"`
	MAC      string            `json:"mac,omitempty"`
	Vendor   string            `json:"vendor,omitempty"`
	Names    []NameEntry       `json:"names,omitempty"`
	Model    string            `json:"model,omitempty"`
	Facts    map[string]string `json:"facts,omitempty"`
	Services []string          `json:"services,omitempty"`
	SNMP     *SNMPInfo         `json:"snmp,omitempty"`
	SMB1     bool              `json:"smb1,omitempty"`
	Ports    []CachedPort      `json:"ports,omitempty"`
	PortSig  string            `json:"portSig,omitempty"` // open TCP ports when last scanned
	Scanned  bool              `json:"scanned,omitempty"` // ports were scanned at least once (PortSig "" = none open)
	// 2: what the classifier made of it when refreshed (recomputed on use; kept for the record)
	Type       string    `json:"type,omitempty"`
	Confidence string    `json:"confidence,omitempty"`
	Evidence   []string  `json:"evidence,omitempty"`
	Refreshed  time.Time `json:"refreshed"`
}

type DeviceCache struct {
	mu      sync.Mutex
	path    string
	Version int                    `json:"version"`
	Entries map[string]*CacheEntry `json:"entries"`
	dirty   bool
	changes uint64     // bumped by every put; a save clears dirty only if nothing changed meanwhile
	saveMu  sync.Mutex // one save at a time, so an older snapshot never lands after a newer one (RV-cache)
}

func cacheKeyOf(h *Host) string {
	if h.sharedMAC && h.MAC != "" {
		return "mac:" + h.MAC + "@" + h.IP
	}
	return cacheKey(h.MAC, h.IP)
}

func cacheKey(mac, ip string) string {
	if mac != "" && !isPrivateMAC(mac) {
		return "mac:" + mac
	}
	return "ip:" + ip
}

func loadDeviceCache(dir string) *DeviceCache {
	c := &DeviceCache{Version: deviceCacheVersion, Entries: map[string]*CacheEntry{}}
	if dir == "" {
		return c
	}
	c.path = filepath.Join(dir, deviceCacheFile)
	b, err := readStoreReplacing(c.path) // the registry's only cache of this folder
	if err != nil {
		return c
	}
	var f DeviceCache
	// Version 1 has the same identity fields (type and evidence are recomputed); anything else
	// or a broken file: start over (it is only a cache).
	if json.Unmarshal(b, &f) != nil || (f.Version != deviceCacheVersion && f.Version != 1) || f.Entries == nil {
		return c
	}
	for k, e := range f.Entries {
		if e == nil {
			delete(f.Entries, k) // a null entry would crash trim and lookups (RV9)
		}
	}
	c.Entries = f.Entries
	return c
}

func (c *DeviceCache) save() error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	if !c.dirty || c.path == "" {
		c.mu.Unlock()
		return nil
	}
	c.trimLocked()
	b, err := json.Marshal(c)
	at := c.changes
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if !writesAllowed() {
		return errReadOnly
	}
	if err := replaceFile(c.path, b); err != nil {
		return err // still dirty: the next save tries again (RV-cache)
	}
	c.mu.Lock()
	if c.changes == at {
		c.dirty = false
	}
	c.mu.Unlock()
	return nil
}

func (c *DeviceCache) trimLocked() {
	if len(c.Entries) <= deviceCacheMax {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(c.Entries))
	for k, e := range c.Entries {
		all = append(all, kv{k, e.Refreshed})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, x := range all[:len(all)-deviceCacheMax] {
		delete(c.Entries, x.k)
	}
}

// get returns a copy of the entry for a device (by MAC, else by IP).
func (c *DeviceCache) get(mac, ip string) *CacheEntry { return c.getFor(&Host{MAC: mac, IP: ip}) }

func (c *DeviceCache) getFor(h *Host) *CacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.Entries[cacheKeyOf(h)]
	if e == nil {
		return nil
	}
	cp := *e
	return &cp
}

// put stores what a full look at the device found.
func (c *DeviceCache) put(h *Host, portsScanned bool, now time.Time) {
	if h == nil || h.Offline || !h.Up {
		return
	}
	e := &CacheEntry{IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Model: h.Model, SNMP: h.SNMP, SMB1: h.SMB1, Refreshed: now,
		Type: h.AutoType, Confidence: h.AutoConf}
	e.Evidence = append(e.Evidence, h.autoEv...)
	e.Names = append(e.Names, h.Names...)
	e.Services = append(e.Services, h.Services...)
	if len(h.Facts) > 0 {
		e.Facts = make(map[string]string, len(h.Facts))
		for k, v := range h.Facts {
			e.Facts[k] = v
		}
	}
	for _, p := range h.Ports {
		if p.Detail != "" || p.TLS != nil || p.NoAuth {
			e.Ports = append(e.Ports, CachedPort{Port: p.Port, Proto: p.Proto, Detail: p.Detail, TLS: p.TLS, NoAuth: p.NoAuth})
		}
	}
	c.mu.Lock()
	// TLS details keep the time they were observed: a TLS result taken over from the cache is not
	// re-stamped by this look (RV-tls). Results without one get the old entry's time.
	old := c.Entries[cacheKeyOf(h)]
	for i := range e.Ports {
		if t := e.Ports[i].TLS; t != nil {
			cp := *t
			cp.Cached = false
			if cp.CheckedAt.IsZero() && old != nil {
				cp.CheckedAt = old.Refreshed
				for _, op := range old.Ports {
					if op.Port == e.Ports[i].Port && op.Proto == e.Ports[i].Proto && op.TLS != nil && !op.TLS.CheckedAt.IsZero() {
						cp.CheckedAt = op.TLS.CheckedAt
					}
				}
			}
			e.Ports[i].TLS = &cp
		}
	}
	if portsScanned {
		e.PortSig, e.Scanned = portSig(h), true
	} else if old := c.Entries[cacheKeyOf(h)]; old != nil && (old.Scanned || old.PortSig != "") {
		// A look without a port scan keeps what the last port scan learned.
		e.PortSig, e.Scanned = old.PortSig, true
		if len(e.Ports) == 0 {
			e.Ports = append(e.Ports, old.Ports...)
		}
	}
	c.Entries[cacheKeyOf(h)] = e
	c.dirty = true
	c.changes++
	c.mu.Unlock()
}

// portSig lists the open TCP ports, sorted ("22,80,443").
func portSig(h *Host) string {
	var ps []int
	for _, p := range h.Ports {
		if p.Proto == "" {
			ps = append(ps, p.Port)
		}
	}
	sort.Ints(ps)
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(p))
	}
	return b.String()
}

// usable: the entry may stand in for a fresh look at this device right now.
// A different MAC on a cached IP, or another maker, means it is another device.
func (e *CacheEntry) usable(h *Host) bool {
	if e == nil {
		return false
	}
	if e.MAC != "" && h.MAC != "" && e.MAC != h.MAC {
		return false
	}
	if e.Vendor != "" && h.Vendor != "" && e.Vendor != h.Vendor {
		return false
	}
	return true
}

// applyIdentity puts the cached identity on a freshly discovered device.
func (e *CacheEntry) applyIdentity(h *Host) {
	for _, n := range e.Names {
		h.addName(n.Source, n.Name)
	}
	h.markNamesOld()
	if h.Model == "" {
		h.Model = e.Model
	}
	for k, v := range e.Facts {
		h.setFact(k, v)
	}
	for _, s := range e.Services {
		h.addService(s)
	}
	if h.SNMP == nil && e.SNMP != nil {
		sn := *e.SNMP
		h.SNMP = &sn
	}
	h.SMB1 = h.SMB1 || e.SMB1
	h.Cached = true
	t := e.Refreshed
	h.CachedAt = &t
}

// applyPorts gives ports that are open now what was learned about them before.
func (e *CacheEntry) applyPorts(h *Host) {
	for _, cp := range e.Ports {
		for i := range h.Ports {
			p := &h.Ports[i]
			if p.Port == cp.Port && p.Proto == cp.Proto {
				if p.Detail == "" {
					p.Detail = cp.Detail
				}
				if p.TLS == nil && cp.TLS != nil {
					t := *cp.TLS // a copy: marked as from the cache, with when it was observed
					t.Cached = true
					if t.CheckedAt.IsZero() {
						t.CheckedAt = e.Refreshed
					}
					p.TLS = &t
				}
				p.NoAuth = p.NoAuth || cp.NoAuth
			}
		}
	}
}

func (c *DeviceCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.Entries)
}
