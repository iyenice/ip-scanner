package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Pressing Stop while Check my network is testing the internet is not "No internet".
func TestR5StoppedCheckReportsNoFalseProblem(t *testing.T) {
	f := &checkFakes{internet: true}
	_, srv := setupCheck(t, f)
	entered := make(chan struct{})
	var once sync.Once
	ok := netcheckHTTPFn
	netcheckHTTPFn = func(ctx context.Context, url string) (int, string, int, error) {
		once.Do(func() { close(entered) })
		<-ctx.Done() // the user presses Stop while this is under way
		return 0, "", -1, ctx.Err()
	}
	defer func() { netcheckHTTPFn = ok }()
	_, j := srv.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
	id := j["id"].(string)
	<-entered
	srv.call(t, "POST", "/api/tools/stop", map[string]any{"id": id})
	rep := waitJob(t, srv, id)["result"].(map[string]any)
	st := statusesOf(rep)
	if st["internet"] != stSkip || st["captive"] != stSkip || rep["verdict"] != "incomplete" {
		t.Fatalf("internet %q, captive %q, verdict %v; want skipped and incomplete", st["internet"], st["captive"], rep["verdict"])
	}
}

// A hop that once answered in under 1 ms (0 ms on Windows) keeps that as its best time.
func TestR5HopBestZero(t *testing.T) {
	var h Hop
	for _, ms := range []int{0, 5, 3} {
		h.record(ms, true)
	}
	if h.Best != 0 || h.Worst != 5 {
		t.Fatalf("best %d worst %d", h.Best, h.Worst)
	}
}

func speedServer(t *testing.T, down, up int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var open atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/__down", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		if n > 0 && down != 200 {
			http.Error(w, strings.Repeat("x", 500), down)
			return
		}
		if n == 0 {
			time.Sleep(20 * time.Millisecond) // a latency that every clock can show
		}
		_, _ = w.Write(make([]byte, n))
	})
	mux.HandleFunc("/__up", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(up)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	old := speedBaseURL
	speedBaseURL = srv.URL
	t.Cleanup(func() { speedBaseURL = old })
	return srv, &open
}

var r5SpeedCfg = speedCfg{Pings: 2, Streams: 2, DownSecs: 1300 * time.Millisecond, UpSecs: 300 * time.Millisecond, DownChunk: 1_000_000, UpChunk: 500_000}

// The speed server turning the test away (429) is an error, not a measured speed.
func TestR5SpeedTestRefused(t *testing.T) {
	for _, c := range [][2]int{{429, 200}, {200, 429}} {
		speedServer(t, c[0], c[1])
		j := newJobManager().start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, r5SpeedCfg) })
		<-j.done
		if e, _ := j.view()["error"].(string); !strings.Contains(e, "429") {
			t.Errorf("down %d up %d: error %q, want one that says 429", c[0], c[1], e)
		}
	}
}

// A finished speed test leaves no connection to the speed server open.
func TestR5SpeedTestClosesConnections(t *testing.T) {
	_, open := speedServer(t, 200, 200)
	j := newJobManager().start("speed", func(ctx context.Context, j *Job) (any, error) { return runSpeedTest(ctx, j, r5SpeedCfg) })
	<-j.done
	for i := 0; i < 40 && open.Load() > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
}

// Stopping the iPerf3 server while a client's test is being set up: at once, and the test does
// not stay "running" in the list.
func TestR5IperfServerStopDuringSetup(t *testing.T) {
	app, port := startOurServer(t)
	c, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(iperfCookie())
	if st, err := readState(c); err != nil || st != ipParamExchange {
		t.Fatal(st, err)
	}
	_ = writeJSONMsg(c, iperfParams{Time: 1, Parallel: 1, Len: 1024}.json())
	if st, err := readState(c); err != nil || st != ipCreateStreams {
		t.Fatal(st, err)
	}
	time.Sleep(100 * time.Millisecond) // it now waits for the data stream
	app.iperfSrv().stop("")
	ts := app.iperfSrv().status()["tests"].([]IperfServerTest)
	if len(ts) != 1 || ts[0].Running || ts[0].Error == "" {
		t.Fatalf("%+v", ts)
	}
}

func TestR5IperfServerStopIsQuick(t *testing.T) {
	for _, silent := range []string{"no cookie", "no parameters"} {
		app, port := startOurServer(t)
		c, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		if silent == "no parameters" {
			_, _ = c.Write(iperfCookie())
			_, _ = readState(c)
		}
		time.Sleep(100 * time.Millisecond)
		t0 := time.Now()
		app.iperfSrv().stop("")
		if d := time.Since(t0); d > time.Second {
			t.Errorf("%s: Stop took %v", silent, d)
		}
		c.Close()
	}
}

// Stop while the iPerf3 client waits for a silent server.
func TestR5IperfClientStopDuringSetup(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	t0 := time.Now()
	_, err = iperfRunOnce(ctx, l.Addr().String(), iperfParams{Time: 1, Parallel: 1, Len: 1024}, nil)
	if d := time.Since(t0); d > 2*time.Second || err != context.Canceled {
		t.Fatalf("after %v: %v", d, err)
	}
}

// A watched device that has been away for more than one scan is still pinged once a minute, so
// its row stays on the Health timeline.
func TestR5AbsentWatchedDeviceKeepsItsLane(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01"})
	app, srv := newProfileApp(t)
	yes := true
	nas := &Host{IP: "192.0.2.20", MAC: "00:11:32:7A:44:C2", Name: "NAS", Up: true, Type: typeNAS}
	app.sc().known.add([]*Host{nas}, false)
	app.sc().known.setFlags(nas, nil, &yes)
	found := false
	for _, x := range app.monitor.targets() {
		found = found || x.IP == nas.IP
	}
	if !found {
		t.Fatal("set-up: the device is not monitored")
	}
	_, h := call(t, srv, "GET", "/api/health", "secret-token", nil)
	for _, l := range h["lanes"].([]any) {
		if l.(map[string]any)["ip"] == nas.IP {
			return
		}
	}
	t.Fatalf("no lane for a monitored device: %v", h["lanes"])
}

// The public IP belongs to the network it was asked on.
func TestR5PublicIPFollowsTheNetwork(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.1": "74:AC:B9:00:00:01", "198.51.100.1": "00:11:32:00:00:99"})
	ads := []Adapter{{ID: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	old := adaptersFn
	t.Cleanup(func() { adaptersFn = old })
	adaptersFn = func() []Adapter { return ads }
	app, _ := newProfileApp(t)
	var asked atomic.Int64
	oldPub := fetchPublicIPFn
	t.Cleanup(func() { fetchPublicIPFn = oldPub })
	fetchPublicIPFn = func(context.Context) (string, error) {
		return "203.0.113." + strconv.FormatInt(asked.Add(1), 10), nil
	}
	app.mu.Lock()
	app.settings.PublicIP = true
	app.mu.Unlock()
	app.currentAdapters(true)
	app.refreshPublicIP()
	shown := func() string {
		app.bg.Wait()
		app.mu.Lock()
		defer app.mu.Unlock()
		return app.publicIP
	}
	app.autoSwitch()
	app.autoSwitch()
	if shown() != "203.0.113.1" || asked.Load() != 1 {
		t.Fatalf("same network: %s, asked %d times", shown(), asked.Load())
	}
	ads = []Adapter{{ID: "Wi-Fi", IP: "198.51.100.7", Bits: 24, Prefix: "198.51.100.0/24", Gateway: "198.51.100.1"}}
	app.autoSwitch()
	if shown() != "203.0.113.2" {
		t.Fatalf("another network, still the old public IP: %s", shown())
	}
	ads = []Adapter{}
	app.autoSwitch()
	if shown() != "" || asked.Load() != 2 {
		t.Fatalf("no network: %q, asked %d times", shown(), asked.Load())
	}
	ads = []Adapter{{ID: "Wi-Fi", IP: "198.51.100.7", Bits: 24, Prefix: "198.51.100.0/24", Gateway: "198.51.100.1"}}
	app.autoSwitch() // the same network is back
	if shown() != "203.0.113.3" {
		t.Fatalf("the network came back: %q", shown())
	}
	app.mu.Lock()
	app.settings.PublicIP = false
	app.mu.Unlock()
	ads = []Adapter{{ID: "Wi-Fi", IP: "192.0.2.7", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1"}}
	app.autoSwitch()
	app.bg.Wait()
	if asked.Load() != 3 {
		t.Fatal("asked although the setting is off")
	}
}

// 6 GHz access points tell their width only in the HE operation element.
func TestR5Width6GHz(t *testing.T) {
	he := func(ctrl byte, vht, cohosted bool) []byte {
		p := []byte{0, 0, 2} // bit 17: 6 GHz information present
		var extra []byte
		if vht {
			p[1] |= 0x40
			extra = append(extra, 0, 0, 0)
		}
		if cohosted {
			p[1] |= 0x80
			extra = append(extra, 0)
		}
		v := append([]byte{36}, p...)
		v = append(v, 0, 0, 0) // colour, basic MCS set
		v = append(v, extra...)
		v = append(v, 37, ctrl, 39, 0, 0)
		return append([]byte{255, byte(len(v))}, v...)
	}
	for ctrl, want := range map[byte]int{0: 20, 1: 40, 2: 80, 3: 160} {
		for i := 0; i < 4; i++ {
			if _, w := parseIEs(he(ctrl, i&1 != 0, i&2 != 0), true); w != want {
				t.Errorf("control %d, variant %d: %d MHz, want %d", ctrl, i, w, want)
			}
		}
	}
	for n := 0; n < 13; n++ { // cut short: no panic
		b := he(3, false, false)[2 : 2+n]
		parseIEs(append([]byte{255, byte(len(b))}, b...), false)
	}
}

// A traceroute's last answer holds the names that arrived after its last round.
func TestR5TraceNamesComplete(t *testing.T) {
	ot, on := icmpTTLFn, reverseDNSFn
	t.Cleanup(func() { icmpTTLFn, reverseDNSFn = ot, on })
	icmpTTLFn = func(d netip.Addr, ttl int, to time.Duration) (netip.Addr, int, bool, bool) { return d, 1, true, true }
	reverseDNSFn = func(ctx context.Context, ip string) string {
		select {
		case <-time.After(3500 * time.Millisecond):
			return "slow.example"
		case <-ctx.Done():
			return ""
		}
	}
	j := newJobManager().start("trace", func(ctx context.Context, j *Job) (any, error) {
		return runTrace(ctx, j, "192.0.2.9", false, nil)
	})
	<-j.done
	r := j.view()["result"].(*TraceResult)
	if len(r.Hops) != 1 || r.Hops[0].Name != "slow.example" {
		t.Fatalf("%+v", r.Hops)
	}
}

func TestR5ArloBaseStation(t *testing.T) {
	h := &Host{IP: "192.0.2.30", MAC: "A0:40:A0:00:00:01", Up: true, Ports: []Port{}}
	h.addName("dns", "VMB4000")
	h.finalize()
	if h.Type != typeIoT {
		t.Fatalf("type %s (%s)", h.Type, h.Confidence)
	}
}
