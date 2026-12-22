package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Files kept next to the exe. IP Scanner is portable: it never writes anywhere else.
const (
	settingsFile = "IPScanner-settings.json"
	lastFile     = "IPScanner-last.json"
	knownFile    = "known-devices.json"
)

// Settings remembered between runs.
type Settings struct {
	Adapters  []string `json:"adapters"` // adapter ids; ["*"] = all networks
	Range     string   `json:"range"`
	Preset    string   `json:"preset"`
	Custom    string   `json:"custom"`
	ScanPorts bool     `json:"scanPorts"`
	TimeoutMs int      `json:"timeoutMs"`
	PublicIP  bool     `json:"publicIP"`
	// 1.1
	Watch        bool `json:"watch"`        // keep watching in the tray
	WatchMinutes int  `json:"watchMinutes"` // 5, 15, 30 or 60
	ShowOffline  bool `json:"showOffline"`
	// 1.2 (app-wide, stored in IPScanner-profiles.json)
	MonitorInternet bool   `json:"monitorInternet"`
	View            string `json:"view"` // "list" or "groups" (Devices tab)
	// 1.3 (per profile): health monitoring runs only after "Start monitoring".
	Monitor bool `json:"monitor"`
	// 1.4: device details (names, banners…) are looked at again after this many hours.
	CacheHours int `json:"cacheHours"`
}

func mkdirAll(dir string) error { return os.MkdirAll(dir, 0o755) }

func defaultSettings() Settings {
	return Settings{Adapters: []string{}, Preset: "common", ScanPorts: true, TimeoutMs: 400, PublicIP: true, WatchMinutes: 15, ShowOffline: true}
}

func (s *Settings) clamp() {
	switch s.CacheHours {
	case 1, 6, 24, 72, 168:
	default:
		s.CacheHours = 24
	}
	if s.Adapters == nil {
		s.Adapters = []string{} // the page iterates it
	}
	if s.TimeoutMs < 50 {
		s.TimeoutMs = 50
	}
	if s.TimeoutMs > 5000 {
		s.TimeoutMs = 5000
	}
	if _, err := portsFor(s.Preset, "1"); err != nil {
		s.Preset = "common"
	}
	if len(s.Custom) > 2000 {
		s.Custom = s.Custom[:2000]
	}
	switch s.WatchMinutes {
	case 5, 15, 30, 60:
	default:
		s.WatchMinutes = 15
	}
	if len(s.Range) > 2000 {
		s.Range = s.Range[:2000]
	}
}

// dataDirFor returns the exe folder when it is writable; otherwise "" and false (the app then refuses to start).
func dataDirFor(exeDir string) (dir string, nextToExe bool) {
	probe := filepath.Join(exeDir, ".ipscanner-write-test")
	if f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644); err == nil {
		f.Close()
		os.Remove(probe)
		return exeDir, true
	}
	return "", false // portable: nothing is ever written outside the exe folder
}

// writeJSONAtomic writes through a temp file so a crash never leaves half a file. In read-only
// mode (the folder is in use on another PC) nothing is written.
func writeJSONAtomic(path string, v any) error {
	if !writesAllowed() {
		return errReadOnly
	}
	return writeJSONAtomicAlways(path, v)
}

// writeJSONAtomicAlways also writes in read-only mode (the folder lock itself). The new content
// goes to a uniquely named temp file in the same folder, is flushed to disk, and only then
// replaces the old file: a failed or interrupted save leaves the old file as it was, and two
// saves of the same file at once cannot swap in a half-written one.
func writeJSONAtomicAlways(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(path, b)
}

// syncFileFn flushes a file to disk (a hook so tests can make a save fail half-way).
var syncFileFn = func(f *os.File) error { return f.Sync() }

func replaceFile(path string, b []byte) error {
	if err := unreadableErr(path); err != nil {
		return err // never save over a file that could not be read (RV-read)
	}
	// A unique temp name next to the file (never the system temp folder: portable).
	var f *os.File
	var tmp string
	var err error
	for i := 0; i < 20; i++ {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		tmp = path + "." + hex.EncodeToString(rnd[:]) + ".tmp"
		if f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); err == nil || !os.IsExist(err) {
			break
		}
	}
	if err != nil {
		logSaveError(path, err)
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = syncFileFn(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameRetry(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		logSaveError(path, err)
		return err
	}
	return nil
}

// renameFn and the retry timing are hooks for tests.
var (
	renameFn       = os.Rename
	renameTries    = 5
	renameRetryGap = 250 * time.Millisecond
	// saveErrorFn records a save that failed (set by main to append to IPScanner-errors.log).
	saveErrorFn func(path string, err error)
)

// logSaveError: a failed save is never silent (RV-errs), whoever started it.
func logSaveError(path string, err error) {
	if f := saveErrorFn; f != nil && err != nil {
		f(path, err)
	}
}

// renameRetry: on Windows a destination that another program (antivirus, Dropbox, a viewer)
// holds open without FILE_SHARE_DELETE cannot be replaced for a moment (ACCESS_DENIED or
// SHARING_VIOLATION). Try a few times over about a second; then give up, leaving the old file
// as it was.
func renameRetry(from, to string) error {
	var err error
	for i := 0; i < renameTries; i++ {
		if err = renameFn(from, to); err == nil || !renameRetryable(err) {
			return err
		}
		if i < renameTries-1 {
			time.Sleep(renameRetryGap)
		}
	}
	return err
}

// keepCorrupt moves a file that exists but cannot be read aside as "<name>.corrupt-<time>",
// so the next save does not overwrite the user's data with an empty list. The copy
// can be repaired or restored by hand; nothing deletes it.
func keepCorrupt(path string) {
	if !writesAllowed() {
		return
	}
	// Never over an earlier copy (two damaged versions within one second): -2, -3, …
	base := path + ".corrupt-" + time.Now().Format("20060102-150405")
	dst := base
	for i := 2; i < 1000; i++ {
		if _, err := os.Lstat(dst); os.IsNotExist(err) {
			break
		}
		dst = base + "-" + strconv.Itoa(i)
	}
	if _, err := os.Lstat(dst); os.IsNotExist(err) {
		_ = os.Rename(path, dst)
	}
}

// loadSettings reads a profile's settings for a look only (it never makes an unreadable file
// savable again). The settings that become the app's state come from loadSettingsInUse.
func loadSettings(dir string) Settings {
	s, _ := readSettings(dir, false)
	return s
}

// loadSettingsInUse: the settings that replace the app's in-memory settings (start, profile
// switch). Only this read makes an unreadable settings file savable again (R3-1).
func loadSettingsInUse(dir string) Settings {
	s, _ := readSettings(dir, true)
	return s
}

func readSettings(dir string, replacing bool) (Settings, error) {
	s := defaultSettings()
	b, err := readStoreOpt(filepath.Join(dir, settingsFile), replacing)
	if err == nil {
		if json.Unmarshal(b, &s) != nil {
			keepCorrupt(filepath.Join(dir, settingsFile))
			s = defaultSettings()
		}
		var keys map[string]json.RawMessage
		if json.Unmarshal(b, &keys) == nil {
			if _, ok := keys["monitor"]; !ok {
				// Saved before 1.3: monitoring ran implicitly in 1.2. Keep it on where it
				// ran (the profile has monitor data); off for older or unused profiles.
				if fi, err := os.Stat(filepath.Join(dir, monitorDir)); err == nil && fi.IsDir() {
					s.Monitor = true
				}
			}
		}
	}
	s.clamp()
	return s, err
}

func saveSettings(dir string, s Settings) error {
	return writeJSONAtomic(filepath.Join(dir, settingsFile), s)
}

// LastResult is the saved result of the last scan, loaded on start.
type LastResult struct {
	App    string  `json:"app"`
	Saved  string  `json:"saved"`
	Status Status  `json:"status"`
	Hosts  []*Host `json:"hosts"`
}

func loadLast(dir string) (*LastResult, error) {
	b, err := readStoreReplacing(filepath.Join(dir, lastFile)) // only for a new scanner, whose results replace it
	if err != nil {
		return nil, err
	}
	var lr LastResult
	if err := json.Unmarshal(b, &lr); err != nil {
		return nil, err
	}
	if len(lr.Hosts) > maxHosts {
		return nil, errors.New("too many hosts in last result")
	}
	for _, h := range lr.Hosts {
		if h == nil || !h.addr().IsValid() { // IPv4, or a device seen only over IPv6
			return nil, errors.New("bad host in last result")
		}
		if h.Ports == nil {
			h.Ports = []Port{}
		}
	}
	return &lr, nil
}

// ---- Known devices (new-device alert) ----

// KnownDevice is one device seen before. The key is "mac:AA:BB:..", or "ip:x.x.x.x" without MAC.
type KnownDevice struct {
	Name      string     `json:"name,omitempty"`
	IP        string     `json:"ip"`
	MAC       string     `json:"mac,omitempty"`
	Vendor    string     `json:"vendor,omitempty"`
	FirstSeen time.Time  `json:"firstSeen"`
	LastSeen  time.Time  `json:"lastSeen"`
	Custom    string     `json:"customName,omitempty"` // 1.1: name given by the user
	Notes     string     `json:"notes,omitempty"`      // 1.1
	Trusted   bool       `json:"trusted,omitempty"`    // 1.2
	Watch     *bool      `json:"watch,omitempty"`      // 1.2: nil = default (infrastructure and NAS)
	IPs       []IPSeen   `json:"ips,omitempty"`        // 1.2: address changes, oldest first
	Type      string     `json:"type,omitempty"`       // public 1.2.0: device type set by hand ("" = automatic)
	TypeSet   *time.Time `json:"typeSet,omitempty"`
	LastType  string     `json:"lastType,omitempty"` // type when last seen (watch default for offline devices)
	// devices with a private (rotating) MAC are also found by a distinctive name.
	NameKey    string     `json:"nameKey,omitempty"`    // the distinctive name, normalised
	MergedInto string     `json:"mergedInto,omitempty"` // this entry moved to another key (a new private MAC)
	MergedFrom []string   `json:"mergedFrom,omitempty"` // earlier keys of this device (matched by name)
	MergedAt   *time.Time `json:"mergedAt,omitempty"`
	// TrustPending: matched by name to a trusted device; trust waits for the user (RV10).
	TrustPending bool `json:"trustPending,omitempty"`
	// MatchPending: this entry was moved here by a name match the user has not confirmed yet: it
	// shows NEW (and alerts) until Trusted, Mark all as known or "Same device" (R2-5).
	MatchPending bool `json:"matchPending,omitempty"`
	// NotSame: MACs the user said are not this device ("Not the same device"): never matched
	// to it by name again (R2-4).
	NotSame []string `json:"notSame,omitempty"`
}

// IPSeen records the address a device had from a moment on.
type IPSeen struct {
	IP    string    `json:"ip"`
	Since time.Time `json:"since"`
}

// knownFileVersion: 1 = first builds (no version field), 2 = names and notes, 3 = trust, watch and
// IP changes, 4 = type set by hand, 5 = (last type, name key, merged entries for
// private MACs). Older files load as they are: the new fields are empty; a newer file than this
// build knows is read too, unknown fields are dropped.
const knownFileVersion = 5

type KnownDB struct {
	mu      sync.Mutex
	path    string
	Devices map[string]*KnownDevice `json:"devices"`
	// unavail: the file exists but could not be read (R2-1b). Then nothing counts as new (an
	// empty list would make every device NEW and alert), and the file is read again now and
	// then; once it reads, its contents replace whatever is in memory.
	unavail   bool
	retriedAt time.Time
}

// knownRetryGap: how often an unreadable known-devices file is tried again (a hook for tests).
var knownRetryGap = 10 * time.Second

func deviceKey(h *Host) string {
	if h.MAC != "" {
		return "mac:" + h.MAC
	}
	return "ip:" + h.IP
}

func loadKnown(dir string) *KnownDB {
	k := &KnownDB{path: filepath.Join(dir, knownFile), Devices: map[string]*KnownDevice{}}
	k.Devices, k.unavail = readKnownFile(k.path)
	return k
}

// readKnownFile: the devices in the file; unavail when it exists but cannot be read.
func readKnownFile(path string) (map[string]*KnownDevice, bool) {
	devs := map[string]*KnownDevice{}
	b, err := readStoreReplacing(path) // loadKnown and retryLocked: the result replaces the list
	if err != nil && !os.IsNotExist(err) {
		return devs, true
	}
	if err == nil {
		var f struct {
			Devices map[string]*KnownDevice `json:"devices"`
		}
		if json.Unmarshal(b, &f) == nil && f.Devices != nil {
			for key, d := range f.Devices {
				if d == nil { // "null" entries (a damaged or hand-edited file) are dropped (RV9)
					delete(f.Devices, key)
				}
			}
			devs = f.Devices
		} else if len(b) > 0 {
			keepCorrupt(path) // never save an empty list over a damaged one
		}
	}
	return devs, false
}

// retryLocked (k.mu held): an unreadable file is read again (at most every knownRetryGap);
// once it reads, its contents replace the stand-in list (R2-1b).
func (k *KnownDB) retryLocked() {
	if !k.unavail || time.Since(k.retriedAt) < knownRetryGap {
		return
	}
	k.retriedAt = time.Now()
	if devs, unavail := readKnownFile(k.path); !unavail {
		k.Devices, k.unavail = devs, false
	}
}

func (k *KnownDB) save() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.path == "" {
		return nil
	}
	return writeJSONAtomic(k.path, struct {
		App     string                  `json:"app"`
		Version int                     `json:"version"`
		Devices map[string]*KnownDevice `json:"devices"`
	}{"IP Scanner " + appVersion, knownFileVersion, k.Devices})
}

// empty: no scan has been recorded yet (first-ever scan: nothing counts as new).
func (k *KnownDB) empty() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.retryLocked()
	return len(k.Devices) == 0
}

// isNew reports a device that is not in the list. With an empty list nothing is new.
func (k *KnownDB) isNew(h *Host) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.unavail {
		return false // the list could not be read: no NEW badges and no alerts (R2-1b)
	}
	return newDevice(k.Devices, h)
}

// lookupLocked finds the entry for a device: by MAC, or by IP when it was first known without one.
func (k *KnownDB) lookupLocked(h *Host) *KnownDevice {
	if d := k.Devices[deviceKey(h)]; d != nil {
		return d
	}
	if h.MAC != "" {
		if d := k.Devices["ip:"+h.IP]; d != nil && d.MAC == "" {
			return d
		}
	}
	return nil
}

// meta returns the custom name and notes for a device.
// DeviceMeta is what the user set for a device, plus when it was first seen.
type DeviceMeta struct {
	Custom, Notes string
	Trusted       bool
	Watch         *bool
	FirstSeen     time.Time
	LastSeen      time.Time
	IPs           []IPSeen
	Type          string
	Found         bool     // there is an entry for the device
	MergedFrom    []string // earlier keys (matched by name)
	TrustPending  bool
	MatchPending  bool
}

func (k *KnownDB) metaAll(h *Host) DeviceMeta {
	k.mu.Lock()
	defer k.mu.Unlock()
	d := k.lookupLocked(h)
	if d == nil {
		return DeviceMeta{}
	}
	return metaOf(d)
}

func metaOf(d *KnownDevice) DeviceMeta {
	return DeviceMeta{Custom: d.Custom, Notes: d.Notes, Trusted: d.Trusted, Watch: d.Watch, FirstSeen: d.FirstSeen,
		LastSeen: d.LastSeen, IPs: append([]IPSeen(nil), d.IPs...), Type: d.Type, Found: true, MergedFrom: append([]string(nil), d.MergedFrom...),
		TrustPending: d.TrustPending, MatchPending: d.MatchPending}
}

// sameName: one of the names is what the known device h was called when it was last seen.
func (k *KnownDB) sameName(h *Host, names []NameEntry) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	d := k.Devices[deviceKey(h)]
	if d == nil || normName(d.Name) == "" || nameIsGeneric(normName(d.Name)) {
		return false
	}
	for _, n := range names {
		if normName(n.Name) == normName(d.Name) {
			return true
		}
	}
	return false
}

// setFlags stores trust and watch choices (nil = unchanged). It makes the device known.
func (k *KnownDB) setFlags(h *Host, trusted *bool, watch *bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	d := k.findOrMergeLocked(h)
	if d == nil {
		now := time.Now()
		d = &KnownDevice{FirstSeen: now, LastSeen: now, IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Name: h.Name}
		k.Devices[deviceKey(h)] = d
	}
	if trusted != nil {
		// An explicit trust choice also confirms a name match (R2-5).
		d.Trusted, d.TrustPending, d.MatchPending = *trusted, false, false
	}
	if watch != nil {
		w := *watch
		d.Watch = &w
	}
}

// watchTarget is a known device the monitor should keep pinging although it is not in the
// current result (it went away more than one scan ago).
type watchTarget struct{ Key, IP, Label string }

// watchedAbsent lists watched known devices that are not in present (device keys). Watched means
// the user's explicit choice, else the default for the type it had when last seen. Devices not
// seen for 30 days (90 when watched explicitly) are dropped, so a removed device is not pinged
// for ever.
func (k *KnownDB) watchedAbsent(present map[string]bool, now time.Time) []watchTarget {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []watchTarget
	for key, d := range k.Devices {
		if present[key] || d.IP == "" || d.MergedInto != "" {
			continue
		}
		if a, err := netip.ParseAddr(d.IP); err != nil || !a.Is4() {
			continue
		}
		watch, maxAge := defaultWatchedType(d.LastType), 30*24*time.Hour
		if d.Watch != nil {
			watch, maxAge = *d.Watch, 90*24*time.Hour
		}
		if !watch || now.Sub(d.LastSeen) > maxAge {
			continue
		}
		out = append(out, watchTarget{key, d.IP, firstNonEmpty(d.Custom, d.Name, d.IP)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// setType stores a type set by hand ("" = automatic again). It makes the device known.
func (k *KnownDB) setType(h *Host, typ string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	d := k.findOrMergeLocked(h)
	if d == nil {
		if typ == "" {
			return
		}
		now := time.Now()
		d = &KnownDevice{FirstSeen: now, LastSeen: now, IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Name: h.Name}
		k.Devices[deviceKey(h)] = d
	}
	d.Type = typ
	d.TypeSet = nil
	if typ != "" {
		now := time.Now()
		d.TypeSet = &now
	}
}

// setMeta stores a custom name and notes. Naming a device also makes it known.
func (k *KnownDB) setMeta(h *Host, name, notes string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	name = strings.TrimSpace(name)
	name, notes = cutBytes(name, 80), cutBytes(notes, 2000)
	d := k.findOrMergeLocked(h)
	if d == nil {
		now := time.Now()
		d = &KnownDevice{FirstSeen: now, LastSeen: now, IP: h.IP, MAC: h.MAC, Vendor: h.Vendor, Name: h.Name}
		k.Devices[deviceKey(h)] = d
	}
	d.Custom, d.Notes = name, notes
}

func newDevice(known map[string]*KnownDevice, h *Host) bool {
	if len(known) == 0 || h.Self || h.Offline {
		return false
	}
	if d := known[deviceKey(h)]; d != nil {
		// Moved here by a name match the user has not confirmed: still new (RV10, R2-5).
		return d.MatchPending || d.TrustPending
	}
	// A device first known by IP (no MAC then) is not new once its MAC shows up.
	if h.MAC != "" {
		if d := known["ip:"+h.IP]; d != nil && d.MAC == "" {
			return false
		}
	}
	return true
}

// add records devices as known (all of them, or only already-known ones when onlyKnown).
func (k *KnownDB) add(hosts []*Host, onlyKnown bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	online := map[string]bool{} // devices up in this scan: never merged with each other
	upAt := map[string]bool{}   // key + address of every row up in this scan
	names := map[string]int{}   // distinctive names of devices up in this scan
	for _, h := range hosts {
		if h.Up && !h.Offline {
			upAt[deviceKey(h)+" "+h.IP] = true
		}
		if h.Up && !h.Offline && h.MAC != "" {
			online[h.MAC] = true
			if n := distinctiveName(h); n != "" {
				names[n]++
			}
		}
	}
	for _, h := range hosts {
		if !h.Up {
			continue
		}
		key := deviceKey(h)
		d := k.Devices[key]
		if old := k.Devices["ip:"+h.IP]; d == nil && h.MAC != "" && old != nil && old.MAC == "" {
			// First seen without a MAC, now with it: the entry moves to the MAC. Left under the
			// address, it would hand its name and trust to the next device that gets the address.
			d = old
			k.Devices[key] = d
			delete(k.Devices, "ip:"+h.IP)
		}
		if d == nil {
			// A private-MAC device known under an earlier address: recognised by its name.
			if name := distinctiveName(h); name != "" && names[name] == 1 {
				if oldKey, old := k.byNameLocked(name, online, h); old != nil && old.MAC != h.MAC {
					d = k.mergeLocked(oldKey, h)
				}
			}
		}
		if d == nil {
			if onlyKnown {
				continue
			}
			d = &KnownDevice{FirstSeen: now}
			k.Devices[key] = d
		}
		if !onlyKnown {
			// "Mark all as known" confirms a name match; it does not restore trust (R2-4).
			d.MatchPending, d.TrustPending = false, false
		}
		d.LastSeen = now
		if d.IP != "" && d.IP != h.IP && upAt[key+" "+d.IP] {
			// Another address of the same card (or a device behind the same extender): the one
			// on record is still there, so its address, name and type stay.
			continue
		}
		if len(d.IPs) == 0 && d.IP != "" {
			d.IPs = []IPSeen{{IP: d.IP, Since: d.FirstSeen}}
		}
		if len(d.IPs) == 0 || d.IPs[len(d.IPs)-1].IP != h.IP {
			d.IPs = append(d.IPs, IPSeen{IP: h.IP, Since: now})
			if len(d.IPs) > 10 {
				d.IPs = d.IPs[len(d.IPs)-10:]
			}
		}
		d.IP, d.MAC, d.Vendor = h.IP, h.MAC, h.Vendor
		if h.Type != "" {
			d.LastType = h.Type
		}
		if n := distinctiveName(h); n != "" {
			d.NameKey = n
		}
		if h.Name != "" && !h.Self {
			d.Name = h.Name
		}
	}
}
