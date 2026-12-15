//go:build !windows

package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Measurements for the 1.4 report. Run with IPSCANNER_PERF=1 go test -run Perf -v .
// They are skipped in normal test runs.

// perfNet: 40 devices on 192.0.2.0/24 (TEST-NET, nothing answers name lookups, so NetBIOS,
// mDNS, LLMNR and DNS wait for their timeouts as with real silent devices). Every third
// device has web, SSH and SMB ports; the TLS and SMB checks take as long as a slow NAS.
func perfNet(t *testing.T) {
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"}
	for i := 10; i < 50; i++ {
		alive["192.0.2."+strconv.Itoa(i)] = fmt.Sprintf("00:11:32:00:00:%02X", i)
	}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.2", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.254"}}
	}
	ot, otls, osmb := tcpOpenFn, checkTLSFn, checkSMB1Fn
	t.Cleanup(func() { tcpOpenFn, checkTLSFn, checkSMB1Fn = ot, otls, osmb })
	tcpOpenFn = func(ctx context.Context, ip string, port int, to time.Duration) (bool, bool) {
		a, _ := netip.ParseAddr(ip)
		last := int(a.As4()[3])
		if _, ok := alive[ip]; !ok || last%3 != 0 {
			return false, false
		}
		time.Sleep(2 * time.Millisecond)
		return port == 22 || port == 80 || port == 443 || port == 445, false
	}
	checkTLSFn = func(ctx context.Context, ip string, port int) *TLSInfo {
		time.Sleep(800 * time.Millisecond)
		return &TLSInfo{Oldest: "TLS 1.2", Newest: "TLS 1.3", SelfSigned: true}
	}
	checkSMB1Fn = func(ctx context.Context, ip string, port int) (bool, error) {
		time.Sleep(500 * time.Millisecond)
		return false, nil
	}
}

func timeScan(t *testing.T, srv string, ports bool) (listDone, allDone time.Duration) {
	t0 := time.Now()
	if c, _ := callURL(t, "POST", srv+"/api/scan", ScanRequest{Range: "192.0.2.1-254", ScanPorts: ports, Preset: "common"}); c != 200 {
		t.Fatalf("scan %d", c)
	}
	for {
		_, st := callURL(t, "GET", srv+"/api/state", nil)
		s := st["status"].(map[string]any)
		if s["running"] == false && listDone == 0 {
			listDone = time.Since(t0)
		}
		if s["running"] == false && s["refreshing"] != true {
			return listDone, time.Since(t0)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPerfRepeatScan(t *testing.T) {
	if os.Getenv("IPSCANNER_PERF") == "" {
		t.Skip("set IPSCANNER_PERF=1")
	}
	perfNet(t)
	for _, ports := range []bool{false, true} {
		_, srv := newProfileApp(t)
		l1, a1 := timeScan(t, srv.URL, ports)
		l2, a2 := timeScan(t, srv.URL, ports)
		_, st := callURL(t, "GET", srv.URL+"/api/state", nil)
		hs := st["hosts"].([]any)
		cached := 0
		for _, h := range hs {
			if h.(map[string]any)["cached"] == true {
				cached++
			}
		}
		fmt.Printf("PERF scan ports=%v: first %.2f s (all done %.2f s) · repeat %.2f s (all done %.2f s) · %d devices, %d from cache\n",
			ports, l1.Seconds(), a1.Seconds(), l2.Seconds(), a2.Seconds(), len(hs), cached)
	}
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// 24 h of monitoring at full speed: 20 watched devices, 30 days of day files already on
// disk, /api/health and /api/events every minute as an open Health tab would.
func TestPerfMonitorDay(t *testing.T) {
	if os.Getenv("IPSCANNER_PERF") == "" {
		t.Skip("set IPSCANNER_PERF=1")
	}
	alive := map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"}
	for i := 10; i < 30; i++ {
		alive["192.0.2."+strconv.Itoa(i)] = fmt.Sprintf("00:11:32:00:00:%02X", i)
	}
	fakeNet(t, alive)
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.0.2.2", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	}
	ou := udpAskFn
	t.Cleanup(func() { udpAskFn = ou })
	udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
		r := append([]byte{}, req...)
		r[2] |= 0x80
		return r, check(r)
	}
	app, srv := newProfileApp(t)
	sc := app.sc()
	sc.mu.Lock()
	var keys []string
	for ip, mac := range alive {
		h := &Host{IP: ip, Up: true, MAC: mac, Type: typeNAS, Ports: []Port{}, Gateway: ip == "192.0.2.1"}
		h.finalize()
		sc.applyMeta(h)
		h.Watched = true
		sc.hosts[ip] = h
		keys = append(keys, deviceKey(h))
	}
	sc.mu.Unlock()
	start := time.Now().Truncate(24 * time.Hour).Add(-30 * 24 * time.Hour)
	// 30 days of history on disk.
	for d := 0; d < 30; d++ {
		day := start.Add(time.Duration(d) * 24 * time.Hour)
		for m := 0; m < 1440; m++ {
			smp := &Sample{T: day.Add(time.Duration(m) * time.Minute).Unix(), S: map[string]int{keyGateway: 2}, DNS: 3}
			for _, k := range keys {
				smp.S[k] = 4
			}
			writeSample(app.dir(), day.Add(time.Duration(m)*time.Minute), smp)
		}
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	c0 := cpuTime()
	wall0 := time.Now()
	now := start.Add(30 * 24 * time.Hour)
	maxHeap := uint64(0)
	var healthTotal time.Duration
	for i := 0; i < 1440; i++ {
		ts := now.Add(time.Duration(i) * time.Minute)
		app.monitor.tick(ts)
		if i%10 == 0 { // the Health tab refreshes every 20 s; sample a sixth of the minutes
			h0 := time.Now()
			callURL(t, "GET", srv.URL+"/api/health", nil)
			callURL(t, "GET", srv.URL+"/api/events?limit=30", nil)
			healthTotal += time.Since(h0)
		}
		if i%120 == 0 {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			maxHeap = max(maxHeap, ms.HeapInuse)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	cpu := cpuTime() - c0
	ents, _ := os.ReadDir(app.dir() + "/" + monitorDir)
	evb, _ := os.ReadFile(app.dir() + "/" + eventsFile)
	// Device history: 30 days of uptime for one device, the 1.3 way and the cached way.
	end := now.Add(24 * time.Hour)
	o0 := time.Now()
	for i := 0; i < 5; i++ {
		uptimeStats(readSamples(app.dir(), end.AddDate(0, 0, -30), end), keys[3])
	}
	oldHist := time.Since(o0) / 5
	w0 := time.Now()
	app.monitor.uptime(app.dir(), keys[3], end.AddDate(0, 0, -30), end) // first call builds the day totals
	firstHist := time.Since(w0)
	n0 := time.Now()
	for i := 0; i < 5; i++ {
		app.monitor.uptime(app.dir(), keys[3], end.AddDate(0, 0, -30), end)
	}
	newHist := time.Since(n0) / 5
	p1, o1, _ := uptimeStats(readSamples(app.dir(), end.AddDate(0, 0, -30), end), keys[3])
	p2, o2, _ := app.monitor.uptime(app.dir(), keys[3], end.AddDate(0, 0, -30), end)
	fmt.Printf("PERF device history (30 days): re-read every time %.0f ms · cached: first %.0f ms, then %.1f ms (same result: %v)\n",
		float64(oldHist.Microseconds())/1000, float64(firstHist.Microseconds())/1000, float64(newHist.Microseconds())/1000, p1 == p2 && o1 == o2)
	fmt.Printf("PERF monitor 24h: CPU %.2f s (wall %.2f s) · /api/health+events avg %.1f ms · heap in use %.1f MB → %.1f MB (peak %.1f MB) · %d day files · events file %d KB · lines %d\n",
		cpu.Seconds(), time.Since(wall0).Seconds(), float64(healthTotal.Milliseconds())/144, float64(m0.HeapInuse)/1e6, float64(m1.HeapInuse)/1e6, float64(maxHeap)/1e6, len(ents), len(evb)/1024, strings.Count(string(evb), "\n"))
}

// Memory of the MAC maker table: the 1.3 map against the 1.4 packed table.
func TestPerfOUIMemory(t *testing.T) {
	if os.Getenv("IPSCANNER_PERF") == "" {
		t.Skip("set IPSCANNER_PERF=1")
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	h0 := heap()
	old := readOUISource(t) // map[uint32]string, as 1.3 kept it
	h1 := heap()
	tab, err := decodeOUI(ouiBin)
	if err != nil {
		t.Fatal(err)
	}
	h2 := heap()
	fmt.Printf("PERF OUI table in memory: 1.3 map %.1f MB · 1.4 packed %.1f MB (%d entries)\n", float64(h1-h0)/1e6, float64(h2-h1)/1e6, len(tab.prefixes))
	runtime.KeepAlive(old)
	runtime.KeepAlive(tab)
}

// IPSCANNER_WINDIR=<folder>: size of a browser profile before and after trimWindowData.
func TestPerfWindowTrim(t *testing.T) {
	dir := os.Getenv("IPSCANNER_WINDIR")
	if dir == "" {
		t.Skip("set IPSCANNER_WINDIR")
	}
	before := dirSize(dir)
	trimWindowData(dir, false)
	after := dirSize(dir)
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	fmt.Printf("PERF window data: %.1f MB → %.2f MB after trim (kept: %s)\n", float64(before)/1e6, float64(after)/1e6, strings.Join(names, ", "))
}
