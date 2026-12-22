package main

import (
	"strings"
	"sync"
	"time"
)

// Watcher runs discovery-only scans in the background ("Keep watching in the tray") and
// shows a Windows notification when an unknown device joins. Its scans run on their own
// Scanner so the results in the window are not replaced; new devices are added to them.

type Watcher struct {
	app *App

	mu       sync.Mutex
	on       bool // tray icon up and timer running
	paused   bool
	scanning bool
	interval time.Duration
	stop     chan struct{}
	notified map[string]bool // device keys already announced in this session
	lastRun  time.Time
	cur      *Scanner // the running watch scan (stopped by a profile switch)
}

// stopScan ends a running watch scan (a profile switch: it belongs to the old profile).
func (w *Watcher) stopScan() {
	w.mu.Lock()
	sc := w.cur
	w.mu.Unlock()
	if sc != nil {
		sc.Stop()
	}
}

func newWatcher(app *App) *Watcher {
	return &Watcher{app: app, notified: map[string]bool{}}
}

// active: the exe should stay in the tray when the window closes.
func (w *Watcher) active() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.on
}

// apply turns watching on or off to match the settings.
func (w *Watcher) apply(s Settings) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	iv := time.Duration(s.WatchMinutes) * time.Minute
	if !s.Watch {
		if w.on {
			close(w.stop)
			w.on = false
			trayStopFn()
		}
		return nil
	}
	if w.on && w.interval == iv {
		return nil
	}
	if !w.on {
		if err := trayStartFn(w.command); err != nil {
			return err
		}
	} else {
		close(w.stop)
	}
	w.on = true
	w.interval = iv
	w.stop = make(chan struct{})
	traySetPausedFn(w.paused)
	go w.loop(w.stop, iv)
	return nil
}

func (w *Watcher) loop(stop chan struct{}, iv time.Duration) {
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			w.mu.Lock()
			p := w.paused
			w.mu.Unlock()
			if !p {
				w.scanNow()
			}
		}
	}
}

// command handles the tray menu and notification clicks.
func (w *Watcher) command(cmd, arg string) {
	switch cmd {
	case "open":
		if w.app.openWindow != nil {
			w.app.openWindow(arg)
		}
	case "scan":
		go w.scanNow()
	case "pause":
		w.mu.Lock()
		w.paused = !w.paused
		p := w.paused
		w.mu.Unlock()
		traySetPausedFn(p)
	case "monitor":
		_ = w.app.setMonitoring(!w.app.currentSettings().Monitor)
	case "exit":
		if w.app.exit != nil {
			w.app.exit()
		}
	}
}

// scanNow runs one discovery-only scan of the remembered range and announces new devices.
func (w *Watcher) scanNow() {
	w.mu.Lock()
	if w.scanning {
		w.mu.Unlock()
		return
	}
	w.scanning = true
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.scanning = false
		w.lastRun = time.Now()
		w.mu.Unlock()
	}()
	a := w.app
	a.mu.Lock()
	s, main := a.settings, a.scanner // together: a switch in between would mix two networks
	gen := a.profGen
	a.mu.Unlock()
	env := a.env(s.Adapters, s.TimeoutMs)
	rng, _ := effectiveRange(s.Range, env.adapters) // the saved range, unless the PC is on another network now
	sc := newScanner(main.known)
	sc.cache, sc.cacheMaxAge = main.cache, main.cacheMaxAge // watch scans use the device cache too
	sc.logEvent = main.logEvent                             // the profile's own event log
	sc.learned = main.learned
	var fresh []*Host
	sc.onNew = func(hs []*Host) { fresh = append(fresh, hs...) } // again for devices found late
	w.mu.Lock()
	w.cur = sc
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.cur = nil
		w.mu.Unlock()
	}()
	if err := sc.StartRange(ScanRequest{Range: rng, Adapters: s.Adapters, ScanPorts: false, TimeoutMs: s.TimeoutMs, Watch: true}, env); err != nil {
		return
	}
	sc.Wait()
	if len(fresh) == 0 {
		return
	}
	// The profile changed during the scan: these devices belong to the other network (RV6).
	a.mu.Lock()
	same := a.profGen == gen
	a.mu.Unlock()
	if !same {
		return
	}
	a.sc().inject(fresh)
	w.announce(fresh)
}

// announce shows one notification per new device (at most three, then a summary).
func (w *Watcher) announce(hs []*Host) {
	var todo []*Host
	w.mu.Lock()
	for _, h := range hs {
		k := deviceKey(h)
		if w.notified[k] {
			continue
		}
		w.notified[k] = true
		todo = append(todo, h)
	}
	w.mu.Unlock()
	for i, h := range todo {
		if i == 3 {
			trayNotifyFn("IP Scanner", itoa(len(todo)-3)+" more unknown devices joined. Open IP Scanner to see them.", "")
			break
		}
		trayNotifyFn("Unknown device joined", newDeviceText(h), h.IP)
		time.Sleep(1500 * time.Millisecond) // let Windows show them one after another
	}
}

// newDeviceText: "<type> <name> <ip> <vendor>".
func newDeviceText(h *Host) string {
	parts := []string{typeLabels[h.Type]}
	if h.Name != "" {
		parts = append(parts, h.Name)
	}
	parts = append(parts, h.IP)
	if h.Vendor != "" {
		parts = append(parts, h.Vendor)
	}
	return strings.Join(parts, " · ")
}
