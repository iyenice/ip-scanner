package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- protocol pieces ----------

func TestIperfParams(t *testing.T) {
	p, err := parseIperfParams([]byte(`{"tcp":true,"omit":2,"time":30,"parallel":4,"reverse":true,"len":131072,"client_version":"3.16","pacing_timer":1000,"unknown":[1,2]}`))
	if err != nil || p.UDP || p.Time != 30 || p.Omit != 2 || p.Parallel != 4 || !p.Reverse || p.Len != 131072 || p.ClientVersion != "3.16" {
		t.Fatalf("%+v %v", p, err)
	}
	// UDP defaults: 1 Mbit/s, 1460-byte datagrams; caps for a network-facing server.
	p, _ = parseIperfParams([]byte(`{"udp":true}`))
	if !p.UDP || p.Bandwidth != 1<<20 || p.Len != 1460 || p.Time != 10 || p.Parallel != 1 {
		t.Errorf("udp defaults %+v", p)
	}
	p, _ = parseIperfParams([]byte(`{"tcp":true,"time":99999,"parallel":1000,"omit":500,"len":999999999,"bandwidth":1e15,"bidirectional":1,"udp_counters_64bit":1}`))
	if p.Time != iperfMaxSeconds || p.Parallel != iperfMaxStreams || p.Omit != iperfMaxOmit || p.Len != 1<<20 || p.Bandwidth != 100e9 || !p.Bidir || !p.Counters64 {
		t.Errorf("caps %+v", p)
	}
	p, _ = parseIperfParams([]byte(`{"udp":1,"len":3}`))
	if p.Len != 20 {
		t.Errorf("udp min len %d", p.Len)
	}
	for _, bad := range []string{``, `[]`, `null`, `{`, `"x"`} {
		if _, err := parseIperfParams([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// What the client sends reads back the same.
	q := iperfParams{UDP: true, Time: 7, Omit: 1, Parallel: 3, Reverse: true, Len: 1460, Bandwidth: 10e6, NoDelay: true}
	b, _ := json.Marshal(q.json())
	back, _ := parseIperfParams(b)
	q.ClientVersion = "3.16"
	if back != q {
		t.Errorf("round trip %+v != %+v", back, q)
	}
}

func TestIperfResults(t *testing.T) {
	good := `{"cpu_util_total":1.5,"cpu_util_user":1,"cpu_util_system":0.5,"sender_has_retransmits":1,"congestion_used":"cubic",
	 "streams":[{"id":1,"bytes":1000000,"retransmits":3,"jitter":0.0012,"errors":2,"packets":100,"omitted_errors":0,"start_time":0,"end_time":10.0}]}`
	r, err := parseIperfResults([]byte(good))
	if err != nil || r.HasRetransmits != 1 || len(r.Streams) != 1 || r.Streams[0].Retransmits != 3 || r.Streams[0].Jitter != 0.0012 || r.Streams[0].End != 10 {
		t.Fatalf("%+v %v", r, err)
	}
	for name, bad := range map[string]string{
		"no cpu":        `{"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0,"streams":[]}`,
		"no streams":    `{"cpu_util_total":1,"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0}`,
		"stream no id":  `{"cpu_util_total":1,"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0,"streams":[{"bytes":1,"retransmits":0,"jitter":0,"errors":0,"packets":0}]}`,
		"negative":      `{"cpu_util_total":1,"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0,"streams":[{"id":1,"bytes":-5,"retransmits":0,"jitter":0,"errors":0,"packets":0}]}`,
		"stream string": `{"cpu_util_total":1,"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0,"streams":["x"]}`,
		"not json":      `<html>`,
	} {
		if _, err := parseIperfResults([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Our own message is readable by our parser (and has every key iperf3 requires).
	b, _ := json.Marshal(iperfResults{HasRetransmits: -1, Streams: []iperfStreamRes{{ID: 1, Bytes: 5, Retransmits: -1}}})
	if _, err := parseIperfResults(b); err != nil {
		t.Errorf("own results: %v (%s)", err, b)
	}
	if streamID(0) != 1 || streamID(1) != 3 || streamID(3) != 5 {
		t.Error("stream ids")
	}
}

func TestUDPHeaderJitterLoss(t *testing.T) {
	b := make([]byte, 1460)
	at := time.Unix(1700000000, 123456000)
	putUDPHeader(b, at, 77, false)
	sec, usec, seq, ok := parseUDPHeader(b, false)
	if !ok || sec != 1700000000 || usec != 123456 || seq != 77 {
		t.Fatal(sec, usec, seq, ok)
	}
	putUDPHeader(b, at, 1<<40, true)
	if _, _, seq, ok := parseUDPHeader(b, true); !ok || seq != 1<<40 {
		t.Error("64-bit counter")
	}
	if _, _, _, ok := parseUDPHeader(b[:11], false); ok {
		t.Error("short datagram")
	}
	// Jitter: transit times 10, 12, 10, 14 ms (constant clock offset does not matter).
	var u udpRecv
	sent := time.Unix(1000, 0)
	for i, tr := range []int{10, 12, 10, 14} {
		s := sent.Add(time.Duration(i) * 100 * time.Millisecond)
		u.add(uint32(s.Unix()), uint32(s.Nanosecond()/1000), uint64(i+1), s.Add(time.Duration(tr)*time.Millisecond+5*time.Second))
	}
	// RFC 1889: J += (|D| - J)/16 over D = 0, 2, 2, 4 ms.
	j := 0.0
	for _, d := range []float64{0, 0.002, 0.002, 0.004} {
		j += (d - j) / 16
	}
	if math.Abs(u.Jitter-j) > 1e-9 || u.Lost != 0 || u.Packets != 4 {
		t.Errorf("jitter %v want %v, %+v", u.Jitter, j, u)
	}
	// Loss with reordering: 1 2 4 5 3 7 → 6 lost, 3 late (cancels one counted loss).
	var l udpRecv
	for _, s := range []uint64{1, 2, 4, 5, 3, 7} {
		l.add(1000, 0, s, time.Unix(1000, 0))
	}
	if l.Packets != 7 || l.Lost != 1 || l.OutOfOrder != 1 {
		t.Errorf("loss %+v", l)
	}
}

func TestIntervals(t *testing.T) {
	iv := intervalFrom(1, 2, []int64{0, 1000000}, []int64{125000, 1125000})
	if iv.Mbps != 2 || iv.Streams[0] != 1 || iv.Streams[1] != 1 || iv.Start != 1 || iv.End != 2 {
		t.Errorf("%+v", iv)
	}
	if iv := intervalFrom(1, 2, []int64{500}, []int64{100}); iv.Mbps != 0 {
		t.Error("counter going back counts as nothing")
	}
	if iv := intervalFrom(1, 1, nil, []int64{100}); iv.Mbps != 0 {
		t.Error("zero time")
	}
	ivs := []IperfInterval{{Start: 0, End: 1, Mbps: 50, Omitted: true}, {Start: 1, End: 2, Mbps: 900}, {Start: 2, End: 3, Mbps: 940}, {Start: 3, End: 3.2, Mbps: 10}}
	if mn, mx, avg := minMaxAvg(ivs); mn != 900 || mx != 940 || avg != 920 {
		t.Errorf("%v %v %v", mn, mx, avg)
	}
}

func TestIperfRequestAndHistory(t *testing.T) {
	q := IperfRequest{Host: "x", Direction: "both", Protocol: "udp"}
	if err := q.validate(); err != nil || q.Port != 5201 || q.Seconds != 10 || q.Parallel != 1 || q.Bitrate != 1<<20 {
		t.Errorf("%+v %v", q, err)
	}
	for _, bad := range []IperfRequest{{Direction: "send", Protocol: "tcp", Parallel: 17}, {Direction: "up", Protocol: "tcp"}, {Direction: "send", Protocol: "sctp"},
		{Direction: "send", Protocol: "tcp", Seconds: 4000}, {Direction: "send", Protocol: "tcp", Port: 70000}, {Direction: "send", Protocol: "tcp", Omit: 61}} {
		b := bad
		if err := b.validate(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	app, _ := newTestApp(t)
	for i := 0; i < iperfHistoryMax+20; i++ {
		app.recordIperf(IperfEntry{T: time.Unix(int64(1700000000+i), 0), Role: "client", PeerIP: "192.0.2.5", Direction: "upload", Seconds: 10, AvgMbps: float64(i)})
	}
	app.recordIperf(IperfEntry{PeerIP: "192.0.2.6"}) // nothing measured: not kept
	es := loadIperfHistory(app.dir())
	if len(es) != iperfHistoryMax || es[0].AvgMbps != 20 || es[len(es)-1].AvgMbps != float64(iperfHistoryMax+19) {
		t.Errorf("history %d %v", len(es), es[0].AvgMbps)
	}
	if cleanName("a\x00b\nc"+strings.Repeat("x", 100)) != "abc"+strings.Repeat("x", 77) {
		t.Error("cleanName")
	}
	run := &IperfRun{Direction: "receive", Protocol: "TCP", Streams: 2, Seconds: 10, AvgMbps: 941}
	if e := iperfEntryFromRun("client", "192.0.2.5", "NAS\n", run); e.Direction != "download" || e.PeerName != "NAS" || e.AvgMbps != 941 {
		t.Errorf("%+v", e)
	}
}

// ---------- interop with the real iperf3 ----------

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func needIperf3(t *testing.T) string {
	bin, err := exec.LookPath("iperf3")
	if err != nil {
		t.Skip("iperf3 not on PATH")
	}
	return bin
}

// realServer starts "iperf3 -s" on a free port.
func realServer(t *testing.T) int {
	bin := needIperf3(t)
	port := freePort(t)
	cmd := exec.Command(bin, "-s", "-p", strconv.Itoa(port), "-B", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ {
		// A UDP probe would not hold the server; look for the listening port in /proc.
		if b, _ := os.ReadFile("/proc/net/tcp"); bytes.Contains(b, []byte(fmt.Sprintf(":%04X 00000000:0000 0A", port))) {
			return port
		}
		if runtime.GOOS == "windows" {
			b, _ := exec.Command("netstat", "-an", "-p", "TCP").Output()
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "127.0.0.1:"+strconv.Itoa(port)+" ") && strings.Contains(l, "0.0.0.0:0") {
					return port
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("iperf3 server did not start")
	return 0
}

var interopLog = struct {
	sync.Mutex
	lines []string
}{}

func logInterop(format string, args ...any) {
	interopLog.Lock()
	defer interopLog.Unlock()
	interopLog.lines = append(interopLog.lines, fmt.Sprintf(format, args...))
}

func TestMain(m *testing.M) {
	qualRunStart()
	code := m.Run()
	qualRunEnd()
	if len(interopLog.lines) > 0 && os.Getenv("IPSCANNER_INTEROP_LOG") != "" {
		_ = os.WriteFile(os.Getenv("IPSCANNER_INTEROP_LOG"), []byte(strings.Join(interopLog.lines, "\n")+"\n"), 0o644)
	}
	os.Exit(code)
}

type clientCase struct {
	name string
	p    iperfParams
	min  float64 // Mbit/s the receiver must see at least
	max  float64 // and at most (UDP is paced)
}

var clientCases = []clientCase{
	{"TCP send", iperfParams{Time: 2, Parallel: 1, Len: iperfDefaultTCPLen}, 200, 1e9},
	{"TCP receive (-R)", iperfParams{Time: 2, Parallel: 1, Len: iperfDefaultTCPLen, Reverse: true}, 200, 1e9},
	{"TCP send, 4 streams (-P 4)", iperfParams{Time: 2, Parallel: 4, Len: iperfDefaultTCPLen}, 200, 1e9},
	{"TCP receive, 4 streams (-R -P 4)", iperfParams{Time: 2, Parallel: 4, Len: iperfDefaultTCPLen, Reverse: true}, 200, 1e9},
	{"UDP send 10 Mbit/s (-u -b 10M)", iperfParams{UDP: true, Time: 2, Parallel: 1, Len: 1460, Bandwidth: 10e6}, 8, 12},
	{"UDP receive 10 Mbit/s (-u -b 10M -R)", iperfParams{UDP: true, Time: 2, Parallel: 1, Len: 1460, Bandwidth: 10e6, Reverse: true}, 8, 12},
	{"UDP send, 2 streams of 5 Mbit/s (-u -b 5M -P 2)", iperfParams{UDP: true, Time: 2, Parallel: 2, Len: 1460, Bandwidth: 5e6}, 8, 12},
	{"UDP send 100 Mbit/s (-u -b 100M)", iperfParams{UDP: true, Time: 2, Parallel: 1, Len: 1460, Bandwidth: 100e6}, 90, 110},
	{"UDP receive 100 Mbit/s (-u -b 100M -R)", iperfParams{UDP: true, Time: 2, Parallel: 1, Len: 1460, Bandwidth: 100e6, Reverse: true}, 90, 110},
	{"TCP send, omit 1 s (-O 1)", iperfParams{Time: 2, Omit: 1, Parallel: 1, Len: iperfDefaultTCPLen}, 200, 1e9},
}

func checkRun(t *testing.T, label string, c clientCase, run *IperfRun, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %s: %v", label, c.name, err)
		logInterop("FAIL  %s · %s: %v", label, c.name, err)
		return
	}
	ok := run.Done && run.ReceiverMbps >= c.min && run.ReceiverMbps <= c.max && len(run.PerStream) == c.p.Parallel && len(run.Intervals) >= 2
	if c.p.UDP {
		ok = ok && run.Packets > 0 && run.LossPct < 5
	}
	extra := ""
	if c.p.UDP {
		extra = fmt.Sprintf(", jitter %.3f ms, lost %d/%d (%.1f%%)", run.JitterMs, run.Lost, run.Packets, run.LossPct)
	} else if run.Retransmits >= 0 {
		extra = fmt.Sprintf(", %d retransmits", run.Retransmits)
	}
	line := fmt.Sprintf("%s · %s: sender %.0f Mbit/s, receiver %.0f Mbit/s, min/max %.0f/%.0f%s", label, c.name, run.SenderMbps, run.ReceiverMbps, run.MinMbps, run.MaxMbps, extra)
	if !ok {
		t.Errorf("%s: bad run %+v", line, run)
		logInterop("FAIL  %s", line)
		return
	}
	logInterop("PASS  %s", line)
}

func TestIperfOurClientRealServer(t *testing.T) {
	for _, c := range clientCases {
		if runtime.GOOS == "windows" && c.p.UDP && c.p.Parallel > 1 {
			// iperf3.exe 3.22.1 fails this against itself too ("unable to read from stream
			// socket"): its server cannot take a second UDP stream on Windows.
			t.Logf("not run on Windows, iperf3's own limit: %s", c.name)
			continue
		}
		port := realServer(t)
		run, err := iperfRunOnce(context.Background(), "127.0.0.1:"+strconv.Itoa(port), c.p, nil)
		checkRun(t, "our client → iperf3 -s", c, run, err)
	}
}

func startOurServer(t *testing.T) (*App, int) {
	app, _ := newTestApp(t)
	port := freePort(t)
	if err := app.iperfSrv().start(port, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.stopIperfServer() })
	return app, port
}

func TestIperfOurClientOurServer(t *testing.T) {
	app, port := startOurServer(t)
	for _, c := range clientCases {
		run, err := iperfRunOnce(context.Background(), "127.0.0.1:"+strconv.Itoa(port), c.p, nil)
		checkRun(t, "our client → our server", c, run, err)
		time.Sleep(200 * time.Millisecond)
	}
	st := app.iperfSrv().status()
	tests := st["tests"].([]IperfServerTest)
	if len(tests) != len(clientCases) || tests[0].Running || tests[0].Mbps <= 0 || tests[0].Peer != "127.0.0.1" {
		t.Errorf("server list %+v", tests)
	}
	es := loadIperfHistory(app.dir())
	if len(es) != len(clientCases) || es[0].Role != "server" {
		t.Errorf("server history %d", len(es))
	}
}

type realClientCase struct {
	name string
	args []string
	min  float64
	max  float64
}

func TestIperfRealClientOurServer(t *testing.T) {
	bin := needIperf3(t)
	app, port := startOurServer(t)
	cases := []realClientCase{
		{"TCP (iperf3 -c -t 3)", []string{"-t", "3"}, 200, 1e9},
		{"TCP reverse (-R)", []string{"-t", "2", "-R"}, 200, 1e9},
		{"TCP 4 streams (-P 4)", []string{"-t", "2", "-P", "4"}, 200, 1e9},
		{"TCP reverse, 4 streams (-R -P 4)", []string{"-t", "2", "-R", "-P", "4"}, 200, 1e9},
		{"TCP omit 1 s (-O 1)", []string{"-t", "2", "-O", "1"}, 200, 1e9},
		{"UDP 10 Mbit/s (-u -b 10M)", []string{"-t", "2", "-u", "-b", "10M"}, 8, 12},
		{"UDP reverse 10 Mbit/s (-u -b 10M -R)", []string{"-t", "2", "-u", "-b", "10M", "-R"}, 8, 12},
		{"UDP 2 streams (-u -b 5M -P 2)", []string{"-t", "2", "-u", "-b", "5M", "-P", "2"}, 8, 12},
		{"UDP 64-bit counters (-u -b 10M --udp-counters-64bit)", []string{"-t", "2", "-u", "-b", "10M", "--udp-counters-64bit"}, 8, 12},
	}
	for _, c := range cases {
		args := append([]string{"-c", "127.0.0.1", "-p", strconv.Itoa(port), "-J"}, c.args...)
		out, err := exec.Command(bin, args...).Output()
		var res struct {
			End struct {
				SumReceived struct {
					Bps float64 `json:"bits_per_second"`
				} `json:"sum_received"`
				SumSent struct {
					Bps float64 `json:"bits_per_second"`
				} `json:"sum_sent"`
				Sum struct {
					Bps         float64 `json:"bits_per_second"`
					LostPercent float64 `json:"lost_percent"`
					Jitter      float64 `json:"jitter_ms"`
				} `json:"sum"`
			} `json:"end"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(out, &res)
		rate := res.End.SumReceived.Bps / 1e6
		if strings.Contains(c.name, "UDP") {
			rate = res.End.Sum.Bps / 1e6
		}
		line := fmt.Sprintf("iperf3 -c → our server · %s: %.0f Mbit/s", c.name, rate)
		if strings.Contains(c.name, "UDP") {
			line += fmt.Sprintf(", lost %.1f%%, jitter %.3f ms", res.End.Sum.LostPercent, res.End.Sum.Jitter)
		}
		if err != nil || res.Error != "" || rate < c.min || rate > c.max {
			t.Errorf("%s: exit %v, error %q", line, err, res.Error)
			logInterop("FAIL  %s (exit %v, %s)", line, err, res.Error)
		} else {
			logInterop("PASS  %s", line)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// --bidir (not offered by this server) is refused: iperf3 exits with an error, does not hang.
	cmd := exec.Command(bin, "-c", "127.0.0.1", "-p", strconv.Itoa(port), "-t", "1", "--bidir")
	t0 := time.Now()
	bout, berr := cmd.CombinedOutput()
	if berr == nil || time.Since(t0) > 10*time.Second {
		t.Errorf("--bidir: %v after %v\n%s", berr, time.Since(t0), bout)
	} else {
		logInterop("PASS  iperf3 -c --bidir → our server: refused (%s)", strings.TrimSpace(string(bout)))
	}
	time.Sleep(200 * time.Millisecond)
	// The text output a person sees ends with a summary.
	out, err := exec.Command(bin, "-c", "127.0.0.1", "-p", strconv.Itoa(port), "-t", "1").CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("receiver")) || !bytes.Contains(out, []byte("iperf Done.")) {
		t.Errorf("plain output: %v\n%s", err, out)
	}
	if es := loadIperfHistory(app.dir()); len(es) < len(cases) {
		t.Errorf("history %d", len(es))
	}
}

func TestIperfErrorsAndStop(t *testing.T) {
	// Nothing listening.
	port := freePort(t)
	_, err := iperfRunOnce(context.Background(), "127.0.0.1:"+strconv.Itoa(port), iperfParams{Time: 1, Parallel: 1, Len: 1024}, nil)
	if err == nil || !strings.Contains(err.Error(), "Nothing is listening") {
		t.Errorf("%v", err)
	}
	// Busy: our server runs one test at a time.
	_, sport := startOurServer(t)
	addr := "127.0.0.1:" + strconv.Itoa(sport)
	done := make(chan struct{})
	go func() {
		iperfRunOnce(context.Background(), addr, iperfParams{Time: 3, Parallel: 1, Len: iperfDefaultTCPLen}, nil)
		close(done)
	}()
	time.Sleep(700 * time.Millisecond)
	_, err = iperfRunOnce(context.Background(), addr, iperfParams{Time: 1, Parallel: 1, Len: iperfDefaultTCPLen}, nil)
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Errorf("busy: %v", err)
	}
	<-done
	// Busy against the real iperf3 server too.
	if _, err := exec.LookPath("iperf3"); err == nil {
		rp := realServer(t)
		raddr := "127.0.0.1:" + strconv.Itoa(rp)
		done2 := make(chan struct{})
		go func() {
			iperfRunOnce(context.Background(), raddr, iperfParams{Time: 3, Parallel: 1, Len: iperfDefaultTCPLen}, nil)
			close(done2)
		}()
		time.Sleep(700 * time.Millisecond)
		_, err = iperfRunOnce(context.Background(), raddr, iperfParams{Time: 1, Parallel: 1, Len: iperfDefaultTCPLen}, nil)
		if err == nil || !strings.Contains(err.Error(), "busy") {
			t.Errorf("real busy: %v", err)
		} else {
			logInterop("PASS  our client → iperf3 -s · busy server: %q", err.Error())
		}
		<-done2
	}
	// Stop during a test ends it cleanly with what was measured.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(1500*time.Millisecond, cancel)
	run, err := iperfRunOnce(ctx, addr, iperfParams{Time: 20, Parallel: 2, Len: iperfDefaultTCPLen}, nil)
	if err != nil || !run.Stopped || !run.Done || run.Seconds < 1 || run.Seconds > 3 || run.ReceiverMbps <= 0 {
		t.Errorf("stop: %v %+v", err, run)
	}
	// Not an iperf3 server.
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	_, err = iperfRunOnce(context.Background(), l.Addr().String(), iperfParams{Time: 1, Parallel: 1, Len: 1024}, nil)
	l.Close()
	if err == nil || !strings.Contains(err.Error(), "does not speak iperf3") {
		t.Errorf("http: %v", err)
	}
}

func TestIperfServerLifecycle(t *testing.T) {
	app, port := startOurServer(t)
	s := app.iperfSrv()
	if err := s.start(port, true); err == nil {
		t.Error("started twice")
	}
	st := s.status()
	if st["running"] != true || st["port"] != port || st["idleLeft"] == nil {
		t.Errorf("%v", st)
	}
	// Idle stop after the (shortened) idle time.
	s.mu.Lock()
	s.idleAfter = 50 * time.Millisecond
	s.lastActive = time.Now().Add(-time.Second)
	s.mu.Unlock()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && s.status()["running"] == true {
		time.Sleep(100 * time.Millisecond)
	}
	if st := s.status(); st["running"] != false || !strings.Contains(st["message"].(string), "30 minutes") {
		t.Errorf("idle stop: %v", st)
	}
	// The port is free again.
	if l, err := net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(port)); err != nil {
		t.Errorf("port not released: %v", err)
	} else {
		l.Close()
	}
	// --bidir is refused with SERVER_ERROR, not misread.
	if err := s.start(port, false); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.Write(iperfCookie())
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if st, _ := readState(c); st != ipParamExchange {
		t.Fatalf("state %d", st)
	}
	writeJSONMsg(c, map[string]any{"tcp": true, "time": 1, "parallel": 1, "bidirectional": true})
	if st, _ := readState(c); st != ipServerError {
		t.Errorf("bidir: state %d", st)
	}
	c.Close()
	s.stop("Stopped.")
	if s.status()["running"] != false {
		t.Error("stop")
	}
}

func TestIperfAPI(t *testing.T) {
	fakeNet(t, map[string]string{"192.0.2.20": "00:11:32:00:00:14"})
	app, srv := newTestApp(t)
	sc := app.sc()
	sc.mu.Lock()
	sc.hosts["192.0.2.20"] = &Host{IP: "192.0.2.20", Up: true, Name: "nas", Ports: []Port{{Port: 5201}}}
	sc.hosts["192.0.2.30"] = &Host{IP: "192.0.2.30", Up: true, Name: "pc", Ports: []Port{}}
	sc.mu.Unlock()
	c, r := call(t, srv, "GET", "/api/iperf/targets", "secret-token", nil)
	ts := r["targets"].([]any)
	if c != 200 || len(ts) != 2 || ts[0].(map[string]any)["ip"] != "192.0.2.20" || ts[0].(map[string]any)["reason"] != "port 5201 open" {
		t.Errorf("%v", r)
	}
	port := freePort(t)
	c, r = call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "start", "port": port})
	if c != 200 || r["running"] != true {
		t.Fatalf("%d %v", c, r)
	}
	c, r = call(t, srv, "POST", "/api/iperf/test", "secret-token", map[string]any{"host": "127.0.0.1", "port": port, "seconds": 1, "direction": "both", "protocol": "tcp", "parallel": 2})
	if c != 200 {
		t.Fatalf("%d %v", c, r)
	}
	id := r["id"].(string)
	var res map[string]any
	for i := 0; i < 100; i++ {
		_, j := call(t, srv, "GET", "/api/tools/job?id="+id, "secret-token", nil)
		if j["running"] == false {
			res = j
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	runs, _ := res["result"].(map[string]any)["runs"].([]any)
	if res["error"] != "" || len(runs) != 2 {
		t.Fatalf("%v", res)
	}
	c, r = call(t, srv, "GET", "/api/iperf/history", "secret-token", nil)
	if es := r["entries"].([]any); c != 200 || len(es) != 4 { // 2 client runs and 2 server runs
		t.Errorf("history %d", len(es))
	}
	_, r = call(t, srv, "GET", "/api/iperf/history?ip=127.0.0.1", "secret-token", nil)
	if es := r["entries"].([]any); len(es) != 4 {
		t.Errorf("filtered %d", len(es))
	}
	for _, bad := range []map[string]any{{"host": "127.0.0.1", "direction": "x", "protocol": "tcp"}, {"host": "bad host!", "direction": "send", "protocol": "tcp"}, {"host": "127.0.0.1", "direction": "send", "protocol": "tcp", "parallel": 99}} {
		if c, _ := call(t, srv, "POST", "/api/iperf/test", "secret-token", bad); c != 400 {
			t.Errorf("%v accepted", bad)
		}
	}
	if c, _ := call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "explode"}); c != 400 {
		t.Error("bad action")
	}
	c, r = call(t, srv, "POST", "/api/iperf/server", "secret-token", map[string]any{"action": "stop"})
	if c != 200 || r["running"] != false {
		t.Errorf("%v", r)
	}
	for _, p := range []string{"/api/iperf/server", "/api/iperf/history", "/api/iperf/targets"} {
		var nulls []string
		nullPaths(getJSON(t, srv.URL+p), "", &nulls)
		for _, n := range nulls {
			t.Errorf("%s: null at %s", p, n)
		}
	}
	var nulls []string
	nullPaths(res, "", &nulls)
	for _, n := range nulls {
		t.Errorf("job: null at %s", n)
	}
}

// ---------- fuzz ----------

func FuzzIperfParsers(f *testing.F) {
	f.Add([]byte(`{"tcp":true,"time":10,"parallel":1}`))
	f.Add([]byte(`{"cpu_util_total":1,"cpu_util_user":1,"cpu_util_system":0,"sender_has_retransmits":0,"streams":[{"id":1,"bytes":1,"retransmits":0,"jitter":0,"errors":0,"packets":0}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := parseIperfParams(b); err == nil {
			if p.Time < 1 || p.Time > iperfMaxSeconds || p.Parallel < 1 || p.Parallel > iperfMaxStreams || p.Len < 20 || p.Len > 1<<20 {
				t.Fatalf("out of bounds %+v", p)
			}
		}
		if r, err := parseIperfResults(b); err == nil && len(r.Streams) > iperfMaxStreams*2 {
			t.Fatal("too many streams")
		}
		var u udpRecv
		if len(b) >= 12 {
			s, us, q, _ := parseUDPHeader(b, len(b)%2 == 0)
			u.add(s, us, q, time.Now())
		}
	})
}

// The server's control channel fed with anything: it must answer or close, never hang or panic.
func FuzzIperfServerControl(f *testing.F) {
	app := &App{dataDir: f.TempDir()}
	s := &iperfServer{a: app, autoStop: false, idleAfter: time.Hour, tests: []*IperfServerTest{}}
	params := func(js string) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(len(js)))
		return append(b, js...)
	}
	f.Add(params(`{"tcp":true,"time":1,"parallel":1}`))
	f.Add(append(params(`{"udp":true,"time":1,"parallel":2}`), 4, 12, 16))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(params(`{"tcp":true,"bidirectional":true}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		srvSide, cliSide := net.Pipe()
		quit := make(chan struct{})
		tst := &srvTest{cookie: iperfCookie(), peerIP: "", tcpCh: make(chan net.Conn, iperfMaxStreams), udpBy: map[string]*ipStream{}, udpReady: make(chan struct{})}
		done := make(chan struct{})
		go func() { s.runTest(srvSide, tst, quit); close(done) }()
		go func() {
			buf := make([]byte, 4096)
			for {
				cliSide.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := cliSide.Read(buf); err != nil {
					return
				}
			}
		}()
		cliSide.SetWriteDeadline(time.Now().Add(time.Second))
		cliSide.Write(b)
		cliSide.Close()
		close(quit)
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("server hung")
		}
	})
}
