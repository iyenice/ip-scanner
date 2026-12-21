package main

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// iPerf3 client (works with real iperf3 3.x servers and with IP Scanner's own server).

// ipStream is one data stream, used by the client and the server alike.
type ipStream struct {
	id       int
	tcp      net.Conn
	udp      *net.UDPConn // client: connected socket; server: the shared listening socket
	peer     *net.UDPAddr // server, UDP: the client's address for this stream
	bytes    atomic.Int64 // counted bytes (sent or received)
	pkts     atomic.Int64 // UDP datagrams sent
	counting atomic.Bool
	mu       sync.Mutex
	recv     udpRecv
}

// tcpSend writes blocks until stop is closed.
func (s *ipStream) tcpSend(stop <-chan struct{}, blk int) {
	buf := make([]byte, blk)
	for i := range buf {
		buf[i] = byte(i)
	}
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = s.tcp.SetWriteDeadline(time.Now().Add(time.Second))
		n, err := s.tcp.Write(buf)
		if s.counting.Load() {
			s.bytes.Add(int64(n))
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
	}
}

// tcpRecv reads (and counts while counting) until the connection ends or quit closes.
func (s *ipStream) tcpRecv(quit <-chan struct{}) {
	buf := make([]byte, 256<<10)
	for {
		select {
		case <-quit:
			return
		default:
		}
		_ = s.tcp.SetReadDeadline(time.Now().Add(time.Second))
		n, err := s.tcp.Read(buf)
		if s.counting.Load() {
			s.bytes.Add(int64(n))
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
	}
}

// udpSend sends paced datagrams (rate bit/s for this stream, 0 = as fast as possible).
func (s *ipStream) udpSend(stop <-chan struct{}, size int, rate int64, c64 bool) {
	buf := make([]byte, size)
	start := time.Now()
	var seq uint64
	for {
		select {
		case <-stop:
			return
		default:
		}
		if rate > 0 {
			allowed := uint64(float64(rate) * time.Since(start).Seconds() / float64(size*8))
			if seq >= allowed {
				time.Sleep(time.Millisecond)
				continue
			}
		}
		seq++
		putUDPHeader(buf, time.Now(), seq, c64)
		var n int
		var err error
		if s.peer != nil {
			n, err = s.udp.WriteToUDP(buf, s.peer)
		} else {
			n, err = s.udp.Write(buf)
		}
		if err == nil && s.counting.Load() {
			s.bytes.Add(int64(n))
			s.pkts.Add(1)
		} else if err != nil {
			time.Sleep(time.Millisecond) // e.g. buffer full or the peer refused for a moment
		}
	}
}

// udpDatagram accounts one received datagram.
func (s *ipStream) udpDatagram(b []byte, at time.Time, c64 bool) {
	sec, usec, seq, ok := parseUDPHeader(b, c64)
	if !ok || !s.counting.Load() {
		return
	}
	s.bytes.Add(int64(len(b)))
	s.mu.Lock()
	s.recv.add(sec, usec, seq, at)
	s.mu.Unlock()
}

// udpRecvLoop reads the client's connected UDP socket until quit closes.
func (s *ipStream) udpRecvLoop(quit <-chan struct{}, c64 bool) {
	buf := make([]byte, 65536)
	for {
		select {
		case <-quit:
			return
		default:
		}
		_ = s.udp.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := s.udp.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // ICMP port unreachable and similar: keep listening
		}
		s.udpDatagram(buf[:n], time.Now(), c64)
	}
}

func (s *ipStream) recvStats() udpRecv {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recv
}

func (s *ipStream) close() {
	if s.tcp != nil {
		s.tcp.Close()
	}
	if s.udp != nil && s.peer == nil {
		s.udp.Close()
	}
}

// ---- results as shown ----

// IperfStreamView is one stream of a finished run.
type IperfStreamView struct {
	ID           int     `json:"id"`
	SenderMbps   float64 `json:"senderMbps"`
	ReceiverMbps float64 `json:"receiverMbps"`
	Retransmits  int64   `json:"retransmits"` // -1 = not reported
	JitterMs     float64 `json:"jitterMs"`
	Lost         int64   `json:"lost"`
	Packets      int64   `json:"packets"`
}

// IperfRun is one direction of a test.
type IperfRun struct {
	Direction     string            `json:"direction"` // "send": this PC → peer; "receive": peer → this PC
	Protocol      string            `json:"protocol"`  // "TCP" | "UDP"
	Streams       int               `json:"streams"`
	Seconds       float64           `json:"seconds"` // measured (after omitted seconds)
	Planned       int               `json:"planned"`
	Omit          int               `json:"omit"`
	Bitrate       int64             `json:"bitrate,omitempty"` // UDP target per stream
	Intervals     []IperfInterval   `json:"intervals"`
	SenderMbps    float64           `json:"senderMbps"`
	ReceiverMbps  float64           `json:"receiverMbps"`
	AvgMbps       float64           `json:"avgMbps"`
	MinMbps       float64           `json:"minMbps"`
	MaxMbps       float64           `json:"maxMbps"`
	BytesSent     int64             `json:"bytesSent"`
	BytesReceived int64             `json:"bytesReceived"`
	Retransmits   int64             `json:"retransmits"` // -1 = not reported
	JitterMs      float64           `json:"jitterMs"`
	Lost          int64             `json:"lost"`
	Packets       int64             `json:"packets"`
	LossPct       float64           `json:"lossPct"`
	PerStream     []IperfStreamView `json:"perStream"`
	Stopped       bool              `json:"stopped,omitempty"`
	Done          bool              `json:"done"`
}

func (r *IperfRun) clone() *IperfRun {
	c := *r
	c.Intervals = append([]IperfInterval{}, r.Intervals...)
	c.PerStream = append([]IperfStreamView{}, r.PerStream...)
	return &c
}

// ---- errors in plain words ----

func iperfDialError(addr string, err error) error {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "refused"):
		return errors.New("Nothing is listening on " + addr + ". Start an iperf3 server there (iperf3 -s, or Server in IP Scanner on that PC).")
	case isTimeout(err):
		return errors.New("No answer from " + addr + " within 4 s: the device is off, or a firewall drops the connection (allow TCP and UDP 5201 there).")
	}
	return errors.New("Could not connect to " + addr + ": " + err.Error())
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// serverErrText reads the two numbers iperf3 sends after SERVER_ERROR.
func serverErrText(ctl net.Conn) string {
	var b [8]byte
	_ = ctl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ioReadFull(ctl, b[:]); err != nil {
		return "The iperf3 server reported an error."
	}
	code := int32(binary.BigEndian.Uint32(b[:4]))
	return "The iperf3 server reported an error (code " + strconv.Itoa(int(code)) + "). It may not support these settings (for example UDP, many streams or a long test)."
}

// ---- one direction ----

// iperfRunOnce runs one test. live gets a copy of the run once a second.
func iperfRunOnce(ctx context.Context, addr string, p iperfParams, live func(*IperfRun)) (run *IperfRun, err error) {
	run = &IperfRun{Direction: "send", Protocol: "TCP", Streams: p.Parallel, Planned: p.Time, Omit: p.Omit,
		Intervals: []IperfInterval{}, PerStream: []IperfStreamView{}, Retransmits: -1}
	if p.Reverse {
		run.Direction = "receive"
	}
	if p.UDP {
		run.Protocol, run.Bitrate = "UDP", p.Bandwidth
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	ctl, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return run, iperfDialError(addr, err)
	}
	defer ctl.Close()
	// Stop before the test runs: end the waiting read at once. Once it runs, Stop ends the test
	// in the protocol's own way instead, so what was measured is kept.
	setupDone := context.AfterFunc(ctx, func() { ctl.Close() })
	defer func() {
		if !setupDone() && err != nil && !run.Stopped && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	if tc, ok := ctl.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true) // control messages go out at once
	}
	cookie := iperfCookie()
	if _, err := ctl.Write(cookie); err != nil {
		return run, err
	}
	var streams []*ipStream
	quit := make(chan struct{}) // ends the receivers (after the results)
	var quitOnce sync.Once
	defer func() {
		quitOnce.Do(func() { close(quit) })
		for _, s := range streams {
			s.close()
		}
	}()
	stopSend := make(chan struct{})
	var stopOnce sync.Once
	var wg sync.WaitGroup
	var measured float64
	var base []int64
	var serverRes *iperfResults
	var pending chan int // a state read already in progress
	var pendingErr chan error
	nextState := func(timeout time.Duration) (int, error) {
		if pending != nil {
			select {
			case st := <-pending:
				pending = nil
				return st, nil
			case err := <-pendingErr:
				pending = nil
				return 0, err
			case <-time.After(timeout):
				return 0, errors.New("the server did not answer in time")
			}
		}
		_ = ctl.SetReadDeadline(time.Now().Add(timeout))
		return readState(ctl)
	}
	counters := func() []int64 {
		out := make([]int64, len(streams))
		for i, s := range streams {
			out[i] = s.bytes.Load()
		}
		return out
	}
	for {
		st, err := nextState(15 * time.Second)
		if err != nil {
			if isTimeout(err) {
				return run, errors.New("The iperf3 server stopped answering (a firewall may block the test streams).")
			}
			return run, errors.New("The iperf3 server closed the connection: " + err.Error())
		}
		switch st {
		case ipParamExchange:
			if err := writeJSONMsg(ctl, p.json()); err != nil {
				return run, err
			}
		case ipCreateStreams:
			for i := 0; i < p.Parallel; i++ {
				s := &ipStream{id: streamID(i)}
				if p.UDP {
					c, err := connectUDP(ctx, addr)
					if err != nil {
						return run, err
					}
					s.udp = c
				} else {
					c, err := d.DialContext(ctx, "tcp", addr)
					if err != nil {
						return run, iperfDialError(addr, err)
					}
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(p.NoDelay)
						_ = tc.SetReadBuffer(4 << 20)
						_ = tc.SetWriteBuffer(4 << 20)
					}
					s.tcp = c
					if _, err := c.Write(cookie); err != nil {
						return run, err
					}
				}
				streams = append(streams, s)
			}
		case ipTestStart:
		case ipTestRunning:
			if len(streams) == 0 {
				return run, errors.New("iperf3: no data streams")
			}
			if !setupDone() {
				return run, ctx.Err()
			}
			for _, s := range streams {
				s.counting.Store(true)
				wg.Add(1)
				go func(s *ipStream) {
					defer wg.Done()
					switch {
					case p.UDP && !p.Reverse:
						s.udpSend(stopSend, p.Len, p.Bandwidth, p.Counters64)
					case p.UDP:
						s.udpRecvLoop(quit, p.Counters64)
					case !p.Reverse:
						s.tcpSend(stopSend, p.Len)
					default:
						s.tcpRecv(quit)
					}
				}(s)
			}
			t0 := time.Now()
			total := time.Duration(p.Omit+p.Time) * time.Second
			end := time.NewTimer(total)
			tick := time.NewTicker(time.Second)
			// The server says nothing during the test unless it ends it; listen for that.
			pending, pendingErr = make(chan int, 1), make(chan error, 1)
			_ = ctl.SetReadDeadline(time.Now().Add(total + 60*time.Second))
			go func(pc chan int, pe chan error) {
				s, err := readState(ctl)
				if err != nil {
					pe <- err
					return
				}
				pc <- s
			}(pending, pendingErr)
			last, lastT := counters(), 0.0
			omitEnd := float64(p.Omit)
			if p.Omit == 0 {
				base = last
			}
		running:
			for {
				select {
				case <-tick.C:
					now := time.Since(t0).Seconds()
					cur := counters()
					iv := intervalFrom(lastT, now, last, cur)
					iv.Omitted = now <= omitEnd+0.01 && p.Omit > 0
					if base == nil && now >= omitEnd {
						base = cur
					}
					run.Intervals = append(run.Intervals, iv)
					last, lastT = cur, now
					if live != nil {
						live(run.clone())
					}
				case <-end.C:
					break running
				case <-ctx.Done():
					run.Stopped = true
					break running
				case st := <-pending: // the server ended the test
					pending = nil
					tick.Stop()
					switch st {
					case ipAccessDenied:
						return run, errors.New("The iperf3 server is busy running a test. Try again in a moment.")
					case ipServerError:
						return run, errors.New(serverErrText(ctl))
					}
					return run, errors.New("The iperf3 server ended the test (state " + itoa(st) + ").")
				case err := <-pendingErr:
					pending = nil
					tick.Stop()
					return run, errors.New("The iperf3 server closed the connection during the test: " + err.Error())
				}
			}
			end.Stop()
			tick.Stop()
			now := time.Since(t0).Seconds()
			cur := counters()
			for _, s := range streams {
				s.counting.Store(false)
			}
			if now-lastT > 0.2 {
				iv := intervalFrom(lastT, now, last, cur)
				iv.Omitted = now <= omitEnd+0.01 && p.Omit > 0
				run.Intervals = append(run.Intervals, iv)
			}
			if base == nil { // stopped during the omitted seconds
				base = cur
			}
			measured = math.Max(0, now-math.Min(omitEnd, now))
			stopOnce.Do(func() { close(stopSend) })
			if _, err := ctl.Write([]byte{ipTestEnd}); err != nil {
				return run, err
			}
		case ipExchangeResults:
			res := iperfResults{HasRetransmits: -1, Streams: []iperfStreamRes{}}
			for i, s := range streams {
				sr := iperfStreamRes{ID: s.id, Bytes: s.bytes.Load() - base[i], Retransmits: -1, End: measured}
				if p.UDP {
					if p.Reverse {
						u := s.recvStats()
						sr.Jitter, sr.Errors, sr.Packets = u.Jitter, u.Lost, u.Packets
					} else {
						sr.Packets = s.pkts.Load()
					}
				}
				res.Streams = append(res.Streams, sr)
			}
			if err := writeJSONMsg(ctl, res); err != nil {
				return run, err
			}
			_ = ctl.SetReadDeadline(time.Now().Add(15 * time.Second))
			b, err := readJSONBytes(ctl)
			if err != nil {
				return run, errors.New("The iperf3 server did not send its results: " + err.Error())
			}
			r, err := parseIperfResults(b)
			if err != nil {
				return run, errors.New("Version mismatch: " + err.Error())
			}
			serverRes = &r
		case ipDisplayResults:
			_, _ = ctl.Write([]byte{ipIperfDone})
			quitOnce.Do(func() { close(quit) })
			wg.Wait()
			if serverRes == nil {
				return run, errors.New("iperf3: the server sent no results")
			}
			own := make([]iperfStreamRes, len(streams))
			for i, s := range streams {
				own[i] = iperfStreamRes{ID: s.id, Bytes: s.bytes.Load() - base[i], Retransmits: -1, End: measured}
				if p.UDP && p.Reverse {
					u := s.recvStats()
					own[i].Jitter, own[i].Errors, own[i].Packets = u.Jitter, u.Lost, u.Packets
				} else if p.UDP {
					own[i].Packets = s.pkts.Load()
				}
			}
			finishRun(run, p, own, *serverRes, measured)
			return run, nil
		case ipAccessDenied:
			return run, errors.New("The iperf3 server is busy running a test. Try again in a moment.")
		case ipServerError:
			return run, errors.New(serverErrText(ctl))
		case ipServerTerminate:
			return run, errors.New("The iperf3 server ended the test.")
		case ipIperfStart, ipTestEnd:
		default:
			return run, errors.New("The other side does not speak iperf3 (or another version): it sent state " + itoa(st) + ".")
		}
	}
}

// finishRun combines this side's and the server's results into what is shown.
func finishRun(run *IperfRun, p iperfParams, own []iperfStreamRes, srv iperfResults, measured float64) {
	run.Done = true
	run.Seconds = round1(measured)
	byID := map[int]iperfStreamRes{}
	for _, s := range srv.Streams {
		byID[s.ID] = s
	}
	rate := func(b int64, secs float64) float64 {
		if secs <= 0 {
			return 0
		}
		return round1(float64(b) * 8 / secs / 1e6)
	}
	var jit float64
	retrans := int64(0)
	haveRetrans := false
	for _, o := range own {
		sv := byID[o.ID]
		snd, rcv := o, sv
		if p.Reverse {
			snd, rcv = sv, o
		}
		sdur, rdur := measured, measured
		if snd.End > 0 {
			sdur = snd.End
		}
		if rcv.End > 0 {
			rdur = rcv.End
		}
		v := IperfStreamView{ID: o.ID, SenderMbps: rate(snd.Bytes, sdur), ReceiverMbps: rate(rcv.Bytes, rdur), Retransmits: -1}
		run.BytesSent += snd.Bytes
		run.BytesReceived += rcv.Bytes
		if p.Reverse && srv.HasRetransmits == 1 && snd.Retransmits >= 0 {
			v.Retransmits = snd.Retransmits
			retrans += snd.Retransmits
			haveRetrans = true
		}
		if p.UDP {
			v.JitterMs = math.Round(rcv.Jitter*1e6) / 1e3
			v.Lost, v.Packets = rcv.Errors, snd.Packets
			if v.Packets == 0 {
				v.Packets = rcv.Packets
			}
			jit += rcv.Jitter
			run.Lost += v.Lost
			run.Packets += v.Packets
		}
		run.PerStream = append(run.PerStream, v)
	}
	if haveRetrans {
		run.Retransmits = retrans
	}
	run.SenderMbps = rate(run.BytesSent, measured)
	run.ReceiverMbps = rate(run.BytesReceived, measured)
	if p.UDP && len(own) > 0 {
		run.JitterMs = math.Round(jit/float64(len(own))*1e6) / 1e3
		if run.Packets > 0 {
			run.LossPct = math.Round(float64(run.Lost)*1000/float64(run.Packets)) / 10
		}
	}
	run.MinMbps, run.MaxMbps, _ = minMaxAvg(run.Intervals)
	run.AvgMbps = run.ReceiverMbps
}

// connectUDP opens a UDP data stream: the client announces itself with UDP_CONNECT_MSG and
// the server answers UDP_CONNECT_REPLY (or the legacy values).
func connectUDP(ctx context.Context, addr string) (*net.UDPConn, error) {
	ra, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	defer context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })()
	buf := make([]byte, 65536)
	for try := 0; try < 3 && ctx.Err() == nil; try++ {
		if _, err := c.Write(udpHello(udpConnectMsg)); err != nil {
			continue
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if n == 4 && isUDPHello(buf[:n], udpConnectReply, udpLegacyConnectRply) {
				_ = c.SetReadDeadline(time.Time{})
				return c, nil
			}
		}
	}
	c.Close()
	return nil, errors.New("The iperf3 server did not answer over UDP: a firewall may block UDP " + portOf(addr) + ", or the server does not do UDP.")
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// ---- the job ----

// IperfTest is the whole test (one or two directions) as the page shows it.
type IperfTest struct {
	Host    string      `json:"host"`
	IP      string      `json:"ip"`
	Name    string      `json:"name,omitempty"`
	Port    int         `json:"port"`
	Runs    []*IperfRun `json:"runs"`
	Live    *IperfRun   `json:"live,omitempty"`
	Phase   string      `json:"phase"`
	Planned []string    `json:"planned"` // directions in order
}

func (t *IperfTest) clone() *IperfTest {
	c := *t
	c.Runs = append([]*IperfRun{}, t.Runs...)
	c.Planned = append([]string{}, t.Planned...)
	return &c
}

// IperfRequest comes from the Test tab.
type IperfRequest struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Seconds   int    `json:"seconds"`
	Direction string `json:"direction"` // send | receive | both
	Protocol  string `json:"protocol"`  // tcp | udp
	Parallel  int    `json:"parallel"`
	Bitrate   int64  `json:"bitrate"` // UDP, bit/s per stream
	Omit      int    `json:"omit"`
	NoDelay   bool   `json:"nodelay"`
}

func (q *IperfRequest) validate() error {
	if q.Port == 0 {
		q.Port = 5201
	}
	if q.Seconds == 0 {
		q.Seconds = 10
	}
	if q.Parallel == 0 {
		q.Parallel = 1
	}
	switch {
	case q.Port < 1 || q.Port > 65535:
		return errors.New("Port 1-65535")
	case q.Seconds < 1 || q.Seconds > iperfMaxSeconds:
		return errors.New("Duration 1-3600 seconds")
	case q.Parallel < 1 || q.Parallel > 16:
		return errors.New("Parallel streams 1-16")
	case q.Omit < 0 || q.Omit > iperfMaxOmit:
		return errors.New("Omit 0-60 seconds")
	case q.Direction != "send" && q.Direction != "receive" && q.Direction != "both":
		return errors.New("Direction must be send, receive or both")
	case q.Protocol != "tcp" && q.Protocol != "udp":
		return errors.New("Protocol must be TCP or UDP")
	case q.Bitrate < 0 || q.Bitrate > 100e9:
		return errors.New("UDP bitrate up to 100 Gbit/s")
	}
	if q.Protocol == "udp" && q.Bitrate == 0 {
		q.Bitrate = 1 << 20 // iperf3's default for UDP
	}
	return nil
}

func (q IperfRequest) params(reverse bool) iperfParams {
	p := iperfParams{UDP: q.Protocol == "udp", Time: q.Seconds, Omit: q.Omit, Parallel: q.Parallel, Reverse: reverse, NoDelay: q.NoDelay, Len: iperfDefaultTCPLen}
	if p.UDP {
		p.Len, p.Bandwidth = iperfDefaultUDPLen, q.Bitrate
	}
	return p
}

// runIperfTest runs the requested directions one after the other and records each run.
func (a *App) runIperfTest(ctx context.Context, j *Job, q IperfRequest) (any, error) {
	dataDir := a.dir() // results go to the profile the test started in (RV-misc1)
	ip, err := resolveHost(ctx, q.Host)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip.String(), itoa(q.Port))
	t := &IperfTest{Host: q.Host, IP: ip.String(), Port: q.Port, Runs: []*IperfRun{}, Name: a.deviceName(ip.String())}
	dirs := []string{q.Direction}
	if q.Direction == "both" {
		dirs = []string{"send", "receive"}
	}
	t.Planned = dirs
	total := float64(len(dirs) * (q.Seconds + q.Omit))
	for k, dir := range dirs {
		if ctx.Err() != nil {
			break
		}
		if k > 0 {
			time.Sleep(500 * time.Millisecond) // let the server get ready for the next test
		}
		t.Phase = map[string]string{"send": "This PC → " + q.Host, "receive": q.Host + " → this PC"}[dir]
		done := float64(k * (q.Seconds + q.Omit))
		j.set(done/total, t.Phase, t.clone())
		run, err := iperfRunOnce(ctx, addr, q.params(dir == "receive"), func(r *IperfRun) {
			c := t.clone()
			c.Live = r
			el := 0.0
			if n := len(r.Intervals); n > 0 {
				el = r.Intervals[n-1].End
			}
			j.set(math.Min(0.99, (done+el)/total), t.Phase, c)
		})
		if run != nil && (run.Done || len(run.Intervals) > 0) {
			t.Runs = append(t.Runs, run)
		}
		if err != nil {
			t.Phase = "Stopped"
			j.set(-1, t.Phase, t.clone())
			return t, err
		}
		a.recordIperfIn(dataDir, iperfEntryFromRun("client", t.IP, t.Name, run))
	}
	t.Phase = "Done"
	if ctx.Err() != nil {
		t.Phase = "Stopped"
	}
	return t, nil
}

// deviceName is the name shown for an IP in the device list ("" if unknown).
func (a *App) deviceName(ip string) string {
	if a.scanner == nil {
		return ""
	}
	if h := a.sc().host(ip); h != nil {
		return firstNonEmpty(h.Custom, h.Name)
	}
	return ""
}

// ioReadFull is io.ReadFull for a net.Conn (kept local so the file imports stay small).
func ioReadFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
