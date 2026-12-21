// IP Scanner: a portable Windows tool that finds the devices on the local network and the
// open ports ("access points") on each. One exe, no install. The window is a local web page
// (ui.html, embedded) shown in an Edge app window; the exe serves it on 127.0.0.1.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const appVersion = "1.0.0"

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Dir(p)
}

func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// edgeArgs are the flags for the Edge app window: own profile, no extensions or sign-in
// prompts, and no timer throttling (the page's heartbeat keeps the exe alive).
func edgeArgs(url, profileDir string) []string {
	return []string{
		"--app=" + url,
		"--user-data-dir=" + profileDir,
		"--disable-extensions",
		"--disable-sync",
		"--disable-default-apps",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-timer-throttling",
		"--disable-renderer-backgrounding",
		"--disable-backgrounding-occluded-windows",
		"--window-size=1320,880",
		"--disk-cache-size=1048576", // keep the profile folder next to the exe small
		"--disable-component-update",
		// 1.4: no downloads of extras and no background traffic of Edge's own.
		"--disable-background-networking",
		"--disable-features=OptimizationHints,OptimizationHintsFetching,OptimizationGuideModelDownloading,Translate,MediaRouter,DialMediaRouteProvider,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
		"--no-pings",
		"--disable-domain-reliability",
		"--disable-breakpad",
		"--disable-client-side-phishing-detection",
		"--metrics-recording-only",
	}
}

// lifecycle ends the program when no page is open any more. Every page (the app window, or
// any browser tab opened with the session URL) sends a heartbeat every 2 s with its own random
// id, and a "bye" when it unloads; the app window's pages also end when the Edge process
// exits. Closing is seen from those two signals, within seconds. Silence alone counts only
// after 150 s: Chromium slows a minimised, hidden or covered window's timers to one a minute
// after five minutes (1.2.4), so a quiet page is not a closed one. With two pages open, a bye
// from one does not end the exe while the other still beats.
type lifecycle struct {
	mu          sync.Mutex
	started     time.Time
	pages       map[string]*pageBeat
	emptySince  time.Time
	beatLimit   time.Duration // visible pages
	hiddenLimit time.Duration // hidden pages
	suspended   bool          // window closed, still watching in the tray
	lastCheck   time.Time     // of shouldExit
}

type pageBeat struct {
	last   time.Time
	hidden bool
	window bool // the page is in the Edge app window (its URL carries &w=1)
	bye    bool
}

// sleepGap: shouldExit runs once a second; a gap this long means the PC was asleep.
const sleepGap = 30 * time.Second

const exitGrace = 4 * time.Second // a reload sends "bye" and then a new page's heartbeat

func newLifecycle(now time.Time) *lifecycle {
	return &lifecycle{started: now, pages: map[string]*pageBeat{}, beatLimit: 150 * time.Second, hiddenLimit: 150 * time.Second}
}

// suspend: the window is gone but the exe stays in the tray.
func (l *lifecycle) suspend() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.suspended = true
	l.pages, l.emptySince = map[string]*pageBeat{}, time.Time{}
}

// resume: a window is being opened again.
func (l *lifecycle) resume() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.suspended = false
	l.started = time.Now()
	l.pages, l.emptySince = map[string]*pageBeat{}, time.Time{}
}

func (l *lifecycle) beat(kind, page string, hidden bool) { l.beatAt(kind, page, hidden, time.Now()) }

// windowClosed: the Edge app window's process ended; its pages are gone.
func (l *lifecycle) windowClosed() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range l.pages {
		if p.window {
			p.bye = true
		}
	}
}

func (l *lifecycle) beatAt(kind, page string, hidden bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pages == nil {
		l.pages = map[string]*pageBeat{}
	}
	window := strings.HasPrefix(page, "w-") // pages of the app window have ids "w-…"
	p := l.pages[page]
	if kind == "bye" {
		if p != nil {
			p.bye = true
		}
		return
	}
	if p == nil {
		if len(l.pages) > 200 { // forget long-dead pages
			for id, x := range l.pages {
				if x.bye || now.Sub(x.last) > l.hiddenLimit {
					delete(l.pages, id)
				}
			}
		}
		p = &pageBeat{}
		l.pages[page] = p
	}
	p.last, p.hidden, p.window, p.bye = now, hidden, window, false
}

// livePages counts pages that are still open.
func (l *lifecycle) livePages(now time.Time) int {
	n := 0
	for _, p := range l.pages {
		lim := l.beatLimit
		if p.hidden {
			lim = l.hiddenLimit
		}
		if !p.bye && now.Sub(p.last) <= lim {
			n++
		}
	}
	return n
}

// shouldExit is checked once a second.
func (l *lifecycle) shouldExit(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.lastCheck.IsZero() && now.Sub(l.lastCheck) > sleepGap {
		// The PC slept: the open pages could not send a heartbeat. Count from now, or a
		// minimised window (one beat a minute) would look closed right after waking.
		for _, p := range l.pages {
			if !p.bye {
				p.last = now
			}
		}
		l.started = now
	}
	l.lastCheck = now
	if l.suspended {
		return false
	}
	if len(l.pages) == 0 {
		return now.Sub(l.started) > 90*time.Second // the page never loaded
	}
	if l.livePages(now) > 0 {
		l.emptySince = time.Time{}
		return false
	}
	if l.emptySince.IsZero() {
		l.emptySince = now
	}
	return now.Sub(l.emptySince) >= exitGrace
}

// sessionFileName holds the current URL (with its token) while the exe runs, for opening
// the app in another browser on this PC; it is removed on exit.
const sessionFileName = "IPScanner-session.txt"

func writeSessionFile(dir, url string) string {
	return writeSessionFileNamed(dir, sessionFileName, url)
}

func writeSessionFileNamed(dir, name, url string) string {
	if dir == "" {
		return ""
	}
	p := filepath.Join(dir, name)
	text := url + "\r\n\r\nThis address opens IP Scanner in any browser on this PC while IPScanner.exe runs.\r\n" +
		"The token in it is new each time the program starts and only works from this PC (127.0.0.1).\r\n" +
		"The file is deleted when IP Scanner exits.\r\n"
	if os.WriteFile(p, []byte(text), 0o600) != nil {
		return ""
	}
	return p
}

// readSessionURL returns the URL from a session file written by a running copy.
func readSessionURL(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, sessionFileName))
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if !strings.HasPrefix(line, "http://127.0.0.1:") || strings.ContainsAny(line, " \"'<>") {
		return ""
	}
	return line
}

// wantsBrowser: "--browser" or "browser" on the command line opens the default browser
// instead of the Edge app window.
func wantsBrowser(args []string) bool {
	for _, a := range args {
		switch strings.ToLower(strings.TrimLeft(a, "-/")) {
		case "browser":
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println("IP Scanner " + appVersion)
		return
	}
	headless := os.Getenv("IPSCANNER_NO_WINDOW") == "1"

	var showMu sync.Mutex
	var showFn func()
	if !headless {
		primary := singleInstanceFn(func() {
			showMu.Lock()
			f := showFn
			showMu.Unlock()
			if f != nil {
				f()
			}
		})
		if !primary {
			// "IPScanner.exe --browser" while it runs: open the running session in the browser.
			if wantsBrowser(os.Args[1:]) {
				root, _ := dataDirFor(exeDir())
				if u := readSessionURL(root); u != "" {
					_ = shellOpenFn(u)
				}
			}
			return
		}
	}

	root, nextToExe := dataDirFor(exeDir())
	if !nextToExe {
		msg := "IP Scanner is portable: it keeps everything in its own folder and never writes anywhere else.\n\nThis folder cannot be written to:\n" + exeDir() + "\n\nMove IPScanner.exe to a folder you can write to (for example a folder on your Desktop or in Documents) and start it again."
		if headless {
			fmt.Fprintln(os.Stderr, msg)
		} else {
			messageBoxFn("IP Scanner", msg)
		}
		os.Exit(1)
	}
	go removeLegacyTempProfile()
	browser := wantsBrowser(os.Args[1:])
	// the folder may be in use on another PC (a synced folder): then read-only.
	saveErrorFn = func(p string, err error) {
		writeClientLog(root, "Could not save "+filepath.Base(p)+": "+err.Error()+" (the previous version was kept)", "IP Scanner "+appVersion, time.Now())
	}
	lockOther, stopLock := acquireFolderLock(root, time.Now())
	roQuit := make(chan struct{})
	var roOnce sync.Once
	if lockOther != nil {
		readOnlyMode.Store(true)
		stopLock = func() {}
	}

	// 1.4: listen first. The window starts while profiles, settings and the last results load;
	// requests wait for that (App.ready). Adapters, Wi-Fi and the public IP come afterwards.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		messageBoxFn("IP Scanner", "Could not start: "+err.Error())
		os.Exit(1)
	}
	app := &App{token: randomToken(), rootDir: root, nextToExe: nextToExe, ready: make(chan struct{}), usage: &selfUsage{}, lockOther: lockOther}
	// Read-only: notice when the other computer's copy has gone (RV-ro). Lost our lock later:
	// read-only from then on, and the page is told (RV7).
	gone := func() { app.mu.Lock(); app.lockGone = true; app.mu.Unlock() }
	if lockOther != nil {
		go watchOtherLock(root, roQuit, gone)
	}
	lockLostFn = func(l *FolderLock) {
		readOnlyMode.Store(true)
		app.mu.Lock()
		app.lockOther, app.lockAnswered, app.sessionFile = l, true, "" // the session file is no longer ours to delete
		app.mu.Unlock()
		go watchOtherLock(root, roQuit, gone)
	}
	app.dataDir = root
	port := ln.Addr().(*net.TCPAddr).Port
	app.hostPort = "127.0.0.1:" + strconv.Itoa(port)
	url := "http://" + app.hostPort + "/?t=" + app.token

	life := newLifecycle(time.Now())
	app.beat = life.beat
	srv := &http.Server{Handler: app.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	profile := filepath.Join(root, windowDirName) // the window's own Edge profile, next to the exe
	if lockOther != nil {
		// Read-only: the other PC's Edge uses IPScanner-window; this one gets its own folder.
		profile = filepath.Join(root, windowDirName+"-"+safeFileName(computerNameFn()))
	}
	windowTrimmed := make(chan struct{})
	go func() {
		if writesAllowed() {
			trimWindowData(profile, false)
		}
		close(windowTrimmed)
	}()
	if headless {
		fmt.Println(url) // listening
	}
	go sweepTemps(root, time.Now()) // stale temp files of an interrupted save (exact own pattern only)
	app.load(root)
	go app.prefetch()
	sessName := sessionFileName
	if lockOther != nil {
		// Read-only: never overwrite or delete the other copy's session file (RV-ro).
		sessName = "IPScanner-session-" + safeFileName(computerNameFn()) + ".txt"
	}
	sf := writeSessionFileNamed(app.topDir(), sessName, url)
	app.mu.Lock()
	app.sessionFile = sf
	app.mu.Unlock()
	cleanup := func() {
		app.stopIperfServer()
		app.sc().Stop()
		roOnce.Do(func() { close(roQuit) })
		stopLock()
		app.mu.Lock()
		sf := app.sessionFile
		app.mu.Unlock()
		if sf != "" {
			_ = os.Remove(sf)
		}
	}

	if headless {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		cleanup()
		return
	}

	var winMu sync.Mutex
	open := func() {
		winMu.Lock()
		defer winMu.Unlock()
		life.mu.Lock()
		suspended := life.suspended
		life.mu.Unlock()
		if !suspended && focusWindowFn("IP Scanner") {
			return
		}
		life.resume()
		<-windowTrimmed // caches are trimmed before Edge opens the folder
		var err error
		var wait func()
		if browser {
			err = shellOpenFn(url)
		} else {
			wait, _, err = launchWindowFn(url+"&w=1", profile)
		}
		if err != nil {
			messageBoxFn("IP Scanner", "Could not open the window: "+err.Error()+"\n\nOpen this address in a browser:\n"+url)
			return
		}
		if wait != nil {
			go func() {
				t0 := time.Now()
				wait()
				if time.Since(t0) > 5*time.Second { // a quick exit means Edge handed over to a running copy
					life.windowClosed()
				}
			}()
		}
	}
	showMu.Lock()
	showFn = open
	showMu.Unlock()
	app.openWindow = func(ip string) {
		if ip != "" {
			app.requestSelect(ip)
		}
		open()
	}
	app.exit = func() {
		cleanup()
		trimWindowDataAfterExit(profile)
		trayStopFn()
		os.Exit(0)
	}
	if app.settings.Watch {
		if err := app.watcher.apply(app.settings); err != nil {
			app.settings.Watch = false
		}
	}
	open()

	for range time.Tick(time.Second) {
		if life.shouldExit(time.Now()) {
			if app.watcher.active() {
				life.suspend() // keep watching in the tray
				continue
			}
			cleanup()
			trimWindowDataAfterExit(profile)
			os.Exit(0)
		}
	}
}

// load reads profiles, settings and the last results (the slow part of start-up), then
// lets requests through.
func (a *App) load(root string) {
	defer close(a.ready)
	dir := root
	if pf, err := loadProfiles(root); err == nil {
		a.profiles = pf
		dir = profileDir(root, pf.active().ID)
	} else {
		a.rootDir = "" // profiles unavailable: work in the data folder itself
	}
	a.mu.Lock()
	a.dataDir = dir
	a.mu.Unlock()
	set := loadSettingsInUse(dir) // read once: the in-memory settings and the scanner's (R3-1)
	a.settings = a.applyGlobal(set)
	a.scanner = a.newScannerWith(dir, set)
	a.watcher = newWatcher(a)
	a.monitor = newMonitor(a)
	a.monitor.setDir(dir)
	a.monitor.setEnabled(a.settings.Monitor)
	traySetMonitoringFn(a.settings.Monitor)
	a.monitor.start()
}

// prefetch fills the slow lookups the page needs, right after start-up, and starts the
// once-every-10-s reading of IP Scanner's own CPU time (About: "last minute").
func (a *App) prefetch() {
	go func() {
		for now := range time.Tick(10 * time.Second) {
			a.usage.note(now)
		}
	}()
	a.currentAdapters(false)
	a.setWifiKnown(wifiAvailableFn())
	a.refreshPublicIP()
}

// windowDirName is the folder next to the exe that holds the window's Edge profile.
const windowDirName = "IPScanner-window"

// removeLegacyTempProfile deletes the Edge profile that versions before 1.3.1 kept in
// %TEMP%\IPScanner-Edge, so nothing of IP Scanner is left outside its own folder.
func removeLegacyTempProfile() {
	old := filepath.Join(os.TempDir(), "IPScanner-Edge")
	if st, err := os.Stat(old); err == nil && st.IsDir() {
		_ = os.RemoveAll(old)
	}
}
