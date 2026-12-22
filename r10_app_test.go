package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The whole app on two networks (home and office, both 192.0.2.0/24 with other routers): scans
// that finish or are stopped, scans without ports, rescans, background watching, monitoring,
// names, disks that refuse a save, moves between the networks and restarts. After every step it
// is compared with the truth: nothing of one network shows up in the other, names stay on their
// device, monitoring reports exactly the real outages, watching announces exactly the strangers.
func TestR10WholeApp(t *testing.T) {
	seed := time.Now().UnixNano()
	if n, err := strconv.ParseInt(os.Getenv("IPSCANNER_SEED"), 10, 64); err == nil {
		seed = n
	}
	r := rand.New(rand.NewSource(seed))
	t.Logf("seed %d", seed)
	fakeNet(t, nil)
	type dev struct {
		net       int
		mac, name string
		ip        string
		up        bool
		ports     []int
		custom    string
		trusted   bool
		known     bool // seen by the first scan or marked known
	}
	var mu sync.Mutex
	here := 0
	var devs []*dev
	find := func(ip string) *dev {
		mu.Lock()
		defer mu.Unlock()
		for _, d := range devs {
			if d.net == here && d.ip == ip && d.up {
				c := *d
				return &c
			}
		}
		return nil
	}
	adapter := Adapter{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.60", Bits: 26, Prefix: "192.0.2.0/26", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.30"}
	saved := []any{tcpOpenFn, udpAskFn, queryNetBIOSFn, checkSMB1Fn, trayStartFn, trayStopFn, trayNotifyFn, renameFn, renameRetryGap, saveErrorFn}
	t.Cleanup(func() {
		tcpOpenFn = saved[0].(func(context.Context, string, int, time.Duration) (bool, bool))
		udpAskFn = saved[1].(func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool))
		queryNetBIOSFn = saved[2].(func(context.Context, string, time.Duration) (nbStatus, error))
		checkSMB1Fn = saved[3].(func(context.Context, string, int) (bool, error))
		trayStartFn = saved[4].(func(func(string, string)) error)
		trayStopFn = saved[5].(func())
		trayNotifyFn = saved[6].(func(string, string, string))
		renameFn = saved[7].(func(string, string) error)
		renameRetryGap = saved[8].(time.Duration)
		saveErrorFn = saved[9].(func(string, error))
	})
	adaptersFn = func() []Adapter { return []Adapter{adapter} }
	arpFn = func(d, _ netip.Addr) (string, bool) {
		if x := find(d.String()); x != nil {
			return x.mac, true
		}
		return "", false
	}
	icmpFn = func(d netip.Addr, _ time.Duration) (int, bool) { return 1, find(d.String()) != nil }
	slow := false
	tcpOpenFn = func(ctx context.Context, ip string, p int, _ time.Duration) (bool, bool) {
		mu.Lock()
		sl := slow
		mu.Unlock()
		if sl {
			select {
			case <-ctx.Done():
			case <-time.After(20 * time.Millisecond):
			}
		}
		x := find(ip)
		return x != nil && slices.Contains(x.ports, p), x != nil
	}
	udpAskFn = func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool) {
		return nil, false
	}
	checkSMB1Fn = func(context.Context, string, int) (bool, error) { return false, errors.New("no") }
	queryNetBIOSFn = func(_ context.Context, ip string, _ time.Duration) (nbStatus, error) {
		if x := find(ip); x != nil {
			return nbStatus{Names: []nbName{{Name: x.name, Suffix: 0}}}, nil
		}
		return nbStatus{}, errors.New("no answer")
	}
	trayStartFn, trayStopFn = func(func(string, string)) error { return nil }, func() {}
	var toasts []string
	trayNotifyFn = func(_, _, ip string) { mu.Lock(); toasts = append(toasts, ip); mu.Unlock() }
	failing := false
	renameRetryGap = time.Millisecond
	saveErrorFn = func(string, error) {}
	renameFn = func(a, b string) error {
		mu.Lock()
		f := failing
		mu.Unlock()
		if f {
			return errors.New("disk says no")
		}
		return os.Rename(a, b)
	}

	root := t.TempDir()
	var app *App
	start := func() {
		pf, err := loadProfiles(root)
		if err != nil {
			t.Fatal(err)
		}
		app = &App{token: "x", rootDir: root, profiles: pf, nextToExe: true}
		app.dataDir = profileDir(root, pf.active().ID)
		app.settings = app.applyGlobal(loadSettingsInUse(app.dataDir))
		app.scanner = app.newScannerWith(app.dataDir, app.settings)
		app.monitor = newMonitor(app)
		app.monitor.setDir(app.dataDir)
		app.watcher = newWatcher(app)
	}
	checkIGDFn = func(context.Context, []netip.Addr, map[string]bool) IGDResult { return IGDResult{} }
	mu.Lock()
	for n := 0; n < 2; n++ {
		devs = append(devs, &dev{net: n, mac: fmt.Sprintf("74:AC:B9:00:0%d:01", n), name: fmt.Sprintf("ROUTER%d", n), ip: "192.0.2.1", up: true})
		for i := 0; i < 8; i++ {
			devs = append(devs, &dev{net: n, mac: fmt.Sprintf("00:11:32:0%d:00:%02X", n, i+1), name: fmt.Sprintf("N%dBOX%02d", n, i+1), ip: fmt.Sprintf("192.0.2.%d", 2+i), up: true})
		}
	}
	mu.Unlock()
	start()
	step := 0
	var steps []string
	fail := func(f string, a ...any) {
		t.Helper()
		t.Fatalf("seed %d step %d: %s\nsteps %v", seed, step, fmt.Sprintf(f, a...), steps[max(0, len(steps)-30):])
	}
	scan := func(ports bool) {
		req := ScanRequest{Range: "192.0.2.1-30", Adapters: []string{}, Preset: "custom", Custom: "139,3389,5900", ScanPorts: ports, TimeoutMs: 50}
		if err := app.sc().StartRange(req, app.env(nil, 50)); err != nil {
			fail("scan: %v", err)
		}
	}
	idle := func() { app.sc().Wait(); app.bg.Wait() }
	check := func(full bool) {
		_, _, hosts := app.sc().snapshot(-1)
		got := map[string]*Host{}
		for _, h := range hosts {
			got[h.IP] = h
		}
		mu.Lock()
		defer mu.Unlock()
		for _, d := range devs {
			h := got[d.ip]
			if d.net == here && d.up && full && (h == nil || !h.Up || h.Offline) {
				fail("%s %s is up but not shown", d.name, d.ip)
			}
			if h == nil || h.MAC != d.mac {
				continue
			}
			if d.net != here {
				fail("%s belongs to the other network", d.name)
			}
			if h.Custom != d.custom || h.Trusted != d.trusted {
				fail("%s: custom %q trusted %v, want %q %v", d.name, h.Custom, h.Trusted, d.custom, d.trusted)
			}
			if full && d.up && h.New == d.known {
				fail("%s %s: new=%v, known=%v", d.name, d.ip, h.New, d.known)
			}
			if full && d.up && h.Name != "" && h.Name != d.name && h.Name != d.custom {
				fail("%s is shown as %q", d.name, h.Name)
			}
		}
	}
	// first scans: both networks get their baseline
	for n := 0; n < 2; n++ {
		mu.Lock()
		here = n
		mu.Unlock()
		app.autoSwitch()
		idle()
		scan(true)
		idle()
		mu.Lock()
		for _, d := range devs {
			if d.net == n {
				d.known = true
			}
		}
		mu.Unlock()
		check(true)
	}
	if len(app.profiles.Profiles) != 2 {
		fail("%d profiles", len(app.profiles.Profiles))
	}
	next := 100
	for step = 1; step <= r8Runs(120); step++ {
		mu.Lock()
		var mine []*dev
		for _, d := range devs {
			if d.net == here {
				mine = append(mine, d)
			}
		}
		pick := mine[1+r.Intn(len(mine)-1)]
		mu.Unlock()
		k := r.Intn(13)
		steps = append(steps, fmt.Sprintf("%d:%s@%s", k, pick.name, pick.ip))
		switch k {
		case 0: // the PC moves to the other network
			mu.Lock()
			here = 1 - here
			mu.Unlock()
			app.autoSwitch()
			idle()
			check(false)
			if app.profiles.active().GatewayMAC != fmt.Sprintf("74:AC:B9:00:0%d:01", here) {
				fail("wrong profile %s", app.profiles.Active)
			}
		case 1: // restart
			idle()
			start()
			check(false)
		case 2, 3:
			scan(k == 2)
			idle()
			check(true)
		case 4: // a scan that is stopped half-way
			mu.Lock()
			slow = true
			mu.Unlock()
			scan(true)
			time.Sleep(time.Duration(r.Intn(60)) * time.Millisecond)
			app.sc().Stop()
			idle()
			mu.Lock()
			slow = false
			mu.Unlock()
			check(false)
		case 5: // name or trust
			scan(false)
			idle()
			if h := app.sc().host(pick.ip); h != nil && h.MAC == pick.mac {
				if r.Intn(2) == 0 {
					pick.custom = fmt.Sprintf("Name %d", step)
					if err := app.sc().SetMeta(pick.ip, pick.custom, ""); err != nil {
						fail("name: %v", err)
					}
				} else {
					pick.trusted = !pick.trusted
					if err := app.sc().SetFlags(pick.ip, &pick.trusted, nil); err != nil {
						fail("trust: %v", err)
					}
				}
				pick.known = true
			}
			check(false)
		case 6: // goes away or comes back
			mu.Lock()
			pick.up = !pick.up
			mu.Unlock()
		case 7: // another address (never one in use)
			mu.Lock()
			for ip := 2; ip < 30; ip++ {
				free := true
				a := fmt.Sprintf("192.0.2.%d", ip)
				for _, d := range mine {
					free = free && d.ip != a
				}
				if free && r.Intn(3) == 0 {
					pick.ip = a
					break
				}
			}
			mu.Unlock()
		case 8: // a stranger joins; the background scan announces it, once
			mu.Lock()
			used := map[string]bool{}
			for _, d := range mine {
				used[d.ip] = true
			}
			ip := ""
			for i := 2; i < 30 && ip == ""; i++ {
				if a := fmt.Sprintf("192.0.2.%d", i); !used[a] {
					ip = a
				}
			}
			next++
			var strangers []string
			if ip != "" {
				devs = append(devs, &dev{net: here, mac: fmt.Sprintf("00:11:32:EE:00:%02X", next%256), name: fmt.Sprintf("X%d", next), ip: ip, up: true})
				strangers = []string{ip}
			}
			toasts = nil
			mu.Unlock()
			app.watcher.scanNow()
			app.watcher.scanNow()
			mu.Lock()
			for _, a := range strangers {
				n := 0
				for _, x := range toasts {
					if x == a {
						n++
					}
				}
				if n != 1 && !(n == 0 && slices.Contains(toasts, "")) { // "" = "3 more joined"
					mu.Unlock()
					fail("stranger at %s announced %d times (%v)", a, n, toasts)
				}
			}
			mu.Unlock()
			if ip != "" {
				if h := app.sc().host(ip); h == nil || !h.New {
					fail("the announced stranger %s is not in the list", ip)
				}
			}
		case 9: // mark all as known
			scan(false)
			idle()
			if err := app.sc().MarkAllKnown(); err != nil {
				fail("mark: %v", err)
			}
			mu.Lock()
			for _, d := range mine {
				if h := app.sc().host(d.ip); h != nil && h.MAC == d.mac && h.Up {
					d.known = true
				}
			}
			mu.Unlock()
			check(true)
		case 10: // a disk that refuses saves: nothing in the window changes, nothing is lost later
			mu.Lock()
			failing = true
			mu.Unlock()
			scan(true)
			idle()
			check(true)
			mu.Lock()
			failing = false
			mu.Unlock()
			scan(true)
			idle()
			check(true)
		case 11: // rescan one device
			if app.sc().host(pick.ip) != nil {
				if err := app.sc().StartHost(pick.ip, []int{139, 3389}, app.env(nil, 50)); err != nil {
					fail("rescan: %v", err)
				}
				idle()
				check(false)
			}
		case 12: // monitoring sees exactly the real outage
			scan(false)
			idle()
			h := app.sc().host(pick.ip)
			if h == nil || !h.Up || h.MAC != pick.mac {
				break
			}
			on := true
			if err := app.sc().SetFlags(pick.ip, nil, &on); err != nil {
				fail("watch: %v", err)
			}
			pick.known = true
			now := time.Now()
			app.monitor.tick(now)
			before := len(app.events().recent(1000))
			app.monitor.tick(now.Add(time.Minute))
			if evs := app.events().recent(1000); len(evs) != before {
				fail("an event with nothing changed: %+v", evs[0])
			}
			mu.Lock()
			pick.up = false
			mu.Unlock()
			app.monitor.tick(now.Add(2 * time.Minute))
			mu.Lock()
			pick.up = true
			mu.Unlock()
			app.monitor.tick(now.Add(3 * time.Minute))
			evs := app.events().recent(1000)
			if len(evs) != before+2 && before < 990 || evs[1].Kind != "offline" || evs[1].IP != pick.ip || evs[0].Kind != "online" || !strings.Contains(evs[0].Text, "1 min") {
				fail("outage of %s: %+v", pick.ip, evs[:min(3, len(evs))])
			}
		}
	}
	idle()
	left, _ := filepath.Glob(filepath.Join(root, "*", "*", "*.tmp"))
	bad, _ := filepath.Glob(filepath.Join(root, "*", "*", "*.corrupt-*"))
	if len(left)+len(bad) > 0 {
		t.Errorf("left behind: %v %v", left, bad)
	}
}
