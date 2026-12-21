package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

// App plumbing for 1.2: the current profile folder, scanner, events, monitor and profile switching.

func contextBG() context.Context { return context.Background() }

// dir is the current profile folder (settings, last result, known devices, history, monitor).
func (a *App) dir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dataDir
}

// sc is the scanner of the current profile (it is replaced when the profile changes).
func (a *App) sc() *Scanner {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.scanner
}

func (a *App) events() *EventLog {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.evlog == nil {
		a.mu.Unlock()
		ev := a.storesFor(a.dir()).ev
		a.mu.Lock()
		if a.evlog == nil {
			a.evlog = ev
		}
	}
	return a.evlog
}

// logEvent writes an event; "Unknown device joined" only once per device and session.
func (a *App) logEvent(e Event) { a.logEventTo(a.events(), e) }

func (a *App) logEventTo(ev *EventLog, e Event) {
	if e.Kind == "new" {
		a.mu.Lock()
		if a.announced == nil {
			a.announced = map[string]bool{}
		}
		k := ev.path + "|" + firstNonEmpty(e.device, e.IP)
		seen := a.announced[k]
		a.announced[k] = true
		a.mu.Unlock()
		if seen {
			return
		}
	}
	ev.add(e)
}

// applyGlobal copies the app-wide preferences into a profile's settings.
func (a *App) applyGlobal(s Settings) Settings {
	if a.profiles == nil {
		return s
	}
	g := a.profiles.Global
	s.PublicIP, s.Watch, s.WatchMinutes, s.MonitorInternet = g.PublicIP, g.Watch, g.WatchMinutes, g.MonitorInternet
	s.clamp()
	return s
}

// storeGlobal saves app-wide preferences from settings (caller holds no lock).
func (a *App) storeGlobal(s Settings) {
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return
	}
	a.profiles.Global = GlobalPrefs{PublicIP: s.PublicIP, Watch: s.Watch, WatchMinutes: s.WatchMinutes, MonitorInternet: s.MonitorInternet}
	a.mu.Unlock()
	_ = a.persistProfiles()
}

// newScannerFor builds the scanner for a profile folder and loads its last result.
func (a *App) newScannerFor(dir string) *Scanner {
	return a.newScannerWith(dir, loadSettings(dir))
}

// newScannerWith: the same with the settings already read (start and profile switch read them
// once and use that one value everywhere: R3-1).
func (a *App) newScannerWith(dir string, set Settings) *Scanner {
	st := a.storesFor(dir)
	sc := newScanner(st.known)
	sc.histDir = dir
	sc.cache = st.cache
	sc.learned = st.learned
	sc.cacheMaxAge = time.Duration(set.CacheHours) * time.Hour
	sc.logEvent = func(e Event) { a.logEventTo(st.ev, e) } // this profile's log, even after a switch
	sc.onFinish = a.learnGatewayFrom
	sc.saveFn = func() {
		st, _, hosts := sc.snapshot(-1)
		_ = writeJSONAtomic(filepath.Join(dir, lastFile), LastResult{
			App: "IP Scanner " + appVersion, Saved: time.Now().Format(time.RFC3339), Status: st, Hosts: hosts})
	}
	if lr, err := loadLast(dir); err == nil {
		sc.load(lr)
	}
	return sc
}

// learnGatewayFrom stores the gateway's MAC in the active profile after a scan, so the
// profile can be chosen automatically when the PC joins this network again.
func (a *App) learnGatewayFrom(hs []*Host) {
	for _, h := range hs {
		if h.Gateway && h.MAC != "" {
			// Not from inside the finishing scan: a switch waits for that scan to end.
			a.bg.Add(1)
			go func(mac string) { defer a.bg.Done(); a.onGateway(mac) }(h.MAC)
			return
		}
	}
}

func (a *App) learnGateway(mac string) {
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return
	}
	p := a.profiles.active()
	// Only a profile that knows no router yet learns one; another router is a new network.
	if p == nil || p.GatewayMAC != "" || len(p.OtherGateways) > 0 || a.profiles.byGatewayMAC(mac) != nil {
		a.mu.Unlock()
		return
	}
	p.GatewayMAC = mac
	a.mu.Unlock()
	_ = a.persistProfiles()
}

// currentGatewayMAC asks the gateway of the first adapter for its MAC (ARP, LAN only).
func (a *App) currentGatewayMAC() string {
	for _, ad := range a.currentAdapters(false) {
		gw, err := netip.ParseAddr(ad.Gateway)
		if err != nil || !gw.Is4() {
			continue
		}
		if mac, ok := arpFn(gw, ad.addr()); ok {
			return mac
		}
		return ""
	}
	return ""
}

// autoSwitch moves to the profile whose gateway MAC matches the network the PC is on now. The
// adapters are read again first: with monitoring off nothing else notices another network.
func (a *App) autoSwitch() {
	a.currentAdapters(true)
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	a.publicIPAfterNetworkChange()
	a.onGateway(a.currentGatewayMAC())
}

func (s *Scanner) snapshotRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Running
}

// switchProfile makes another profile active: stops a running scan, swaps the scanner,
// settings, events and monitor folder.
func (a *App) switchProfile(id, reason string) error {
	// One switch at a time, and no settings read-modify-save across it (RV1/RV3).
	a.switchMu.Lock()
	defer a.switchMu.Unlock()
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return errors.New("profiles are not available")
	}
	p := a.profiles.find(id)
	if p == nil {
		a.mu.Unlock()
		return errors.New("unknown profile")
	}
	old := a.scanner
	w := a.watcher
	a.mu.Unlock()
	if w != nil {
		w.stopScan() // a tray watch scan belongs to the old profile (RV6)
	}
	if old != nil {
		old.Stop()
		old.Wait()
	}
	dir := profileDir(a.rootDir, id)
	settings := loadSettingsInUse(dir)
	sc := a.newScannerWith(dir, settings)
	ev := a.storesFor(dir).ev
	a.mu.Lock()
	a.profiles.Active = id
	a.dataDir = dir
	a.scanner = sc
	a.evlog = ev
	a.settings = a.applyGlobal(settings)
	a.shareCache = nil
	a.igd = nil
	a.profGen++
	if a.monitor != nil {
		a.monitor.setDir(dir) // in the same critical section as the scanner swap (RV2)
	}
	a.mu.Unlock()
	_ = a.persistProfiles()
	if a.monitor != nil {
		a.monitor.setEnabled(a.currentSettings().Monitor)
		traySetMonitoringFn(a.currentSettings().Monitor)
	}
	if reason != "" {
		a.logEvent(Event{Kind: "profile", Text: reason})
	}
	return nil
}

// createProfile adds a profile (folder included) and switches to it.
func (a *App) createProfile(name string) (*Profile, error) {
	if !writesAllowed() {
		return nil, errReadOnly
	}
	name, err := validProfileName(name)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return nil, errors.New("profiles are not available")
	}
	for _, p := range a.profiles.Profiles {
		if strings.EqualFold(p.Name, name) {
			a.mu.Unlock()
			return nil, errors.New("A profile with that name already exists")
		}
	}
	if len(a.profiles.Profiles) >= 20 {
		a.mu.Unlock()
		return nil, errors.New("At most 20 profiles")
	}
	p := Profile{ID: newProfileID(a.rootDir, name, a.profiles.Profiles), Name: name, Created: time.Now()}
	a.profiles.Profiles = append(a.profiles.Profiles, p)
	root := a.rootDir
	a.mu.Unlock()
	dir := profileDir(root, p.ID)
	a.dropStores(dir)
	if err := mkdirAll(dir); err != nil {
		return nil, err
	}
	if err := a.switchProfile(p.ID, "Created profile "+name); err != nil {
		return nil, err
	}
	return &p, nil
}

func (a *App) currentSettings() Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

// setMonitoring starts or stops health monitoring for the current profile (saved in its settings).
func (a *App) setMonitoring(on bool) error {
	if !writesAllowed() {
		return errReadOnly
	}
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	a.mu.Lock()
	was := a.settings.Monitor
	a.settings.Monitor = on
	s := a.settings
	a.mu.Unlock()
	if err := saveSettings(a.dir(), s); err != nil {
		a.mu.Lock()
		a.settings.Monitor = was
		a.mu.Unlock()
		return err
	}
	if a.monitor != nil {
		a.monitor.setEnabled(on)
	}
	traySetMonitoringFn(on)
	if was != on {
		if on {
			a.logEvent(Event{Kind: "monitor-on", Text: "Monitoring started"})
		} else {
			a.logEvent(Event{Kind: "monitor-off", Text: "Monitoring stopped"})
		}
	}
	return nil
}

func (a *App) apiMonitor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	if err := a.setMonitoring(req.On); err != nil {
		fail(w, 500, "Could not save settings: "+err.Error())
		return
	}
	writeJSON(w, 200, a.monitorStatus())
}

// monitorStatus feeds the Health header line.
func (a *App) monitorStatus() map[string]any {
	on, since := false, time.Time{}
	if a.monitor != nil {
		on, since = a.monitor.status()
	}
	s := a.currentSettings()
	n := 0
	if on && a.monitor != nil {
		for _, t := range a.monitor.targets() {
			if t.Key != keyInternet {
				n++
			}
		}
	}
	out := map[string]any{"on": on, "every": int(monitorInterval / time.Second), "targets": n,
		"internet": s.MonitorInternet, "tray": s.Watch}
	if !since.IsZero() {
		out["since"] = since
	}
	return out
}
