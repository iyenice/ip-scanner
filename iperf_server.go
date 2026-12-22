package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// iPerf3 server mode: another PC running IP Scanner, or any iperf3 client (iperf3 -c, phone
// apps), can test against this PC. It runs only after Start, binds TCP and UDP on one port of
// 0.0.0.0 only while running, runs one test at a time (others get ACCESS_DENIED, as with
// iperf3) and stops on Stop, on exit, and after 30 minutes without tests (setting, default on).
//
// It faces the network, so: every read has a deadline, the test length (1 h), streams (32)
// and control messages (64 KB) are capped, unknown parameters are ignored, data streams are
// only accepted from the IP that opened the test, and nothing a client sends is written to
// disk except numbers (the history stores the peer's IP and the device name from the list).

const (
	iperfIdleStop = 30 * time.Minute
	iperfKeepRuns = 20
)

// IperfServerTest is one test a client ran against this PC (newest first in the Server tab).
type IperfServerTest struct {
	T         time.Time `json:"t"`
	Peer      string    `json:"peer"`
	Name      string    `json:"name,omitempty"`
	Direction string    `json:"direction"` // from this PC: "receive" (client sends) | "send"
	Protocol  string    `json:"protocol"`
	Streams   int       `json:"streams"`
	Seconds   float64   `json:"seconds"`
	Mbps      float64   `json:"mbps"`
	Running   bool      `json:"running"`
	Error     string    `json:"error,omitempty"`
}

type srvTest struct {
	cookie    []byte
	peerIP    string
	p         iperfParams
	tcpCh     chan net.Conn
	udpMu     sync.Mutex
	udpWant   int
	udpBy     map[string]*ipStream
	udpList   []*ipStream
	udpReady  chan struct{}
	counting  bool
	paramsSet bool // p is written under udpMu; datagrams before it are ignored
}

type iperfServer struct {
	a          *App
	mu         sync.Mutex
	port       int
	ln         net.Listener
	udp        *net.UDPConn
	running    bool
	cur        *srvTest
	tests      []*IperfServerTest
	lastActive time.Time
	autoStop   bool
	message    string
	adaptersAt time.Time // last adapter refresh for status (RV-ipexp)
	bind       string    // "" = all IPv4 interfaces, else the one address listened on
	quit       chan struct{}
	wg         *sync.WaitGroup // one per run: a Stop that still waits must not wait for the next Start (RV8)
	idleAfter  time.Duration
	conns      map[net.Conn]bool // connections being served: Stop closes them, so no read holds it up
}

// track notes a connection being served; false when the server was stopped meanwhile.
func (s *iperfServer) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return false
	}
	if s.conns == nil {
		s.conns = map[net.Conn]bool{}
	}
	s.conns[c] = true
	return true
}

func (s *iperfServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (a *App) iperfSrv() *iperfServer {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.iperfServer == nil {
		a.iperfServer = &iperfServer{a: a, port: 5201, autoStop: true, idleAfter: iperfIdleStop, tests: []*IperfServerTest{}}
	}
	return a.iperfServer
}

// stopIperfServer ends server mode on exit (if it was ever started).
func (a *App) stopIperfServer() {
	a.mu.Lock()
	s := a.iperfServer
	a.mu.Unlock()
	if s != nil {
		s.stop("")
	}
}

// start binds TCP and UDP on the port of every IPv4 address.
func (s *iperfServer) start(port int, autoStop bool) error { return s.startOn(port, autoStop, "") }

// startOn listens on all IPv4 interfaces (bind "") or on one adapter's address.
func (s *iperfServer) startOn(port int, autoStop bool, bind string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return errors.New("The server is already running on port " + itoa(s.port))
	}
	if port < 1 || port > 65535 {
		return errors.New("Port 1-65535")
	}
	ip := net.IPv4zero
	if bind != "" {
		ok := false
		for _, ad := range s.a.currentAdapters(true) {
			if ad.IP == bind {
				ok = true
			}
		}
		a, err := netip.ParseAddr(bind)
		if !ok || err != nil || !a.Is4() {
			return errors.New("That address belongs to no network adapter of this PC (any more)")
		}
		ip = net.IP(a.AsSlice())
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), itoa(port)))
	if err != nil {
		return errors.New("Could not listen on TCP " + itoa(port) + " (is another iperf3 server running?): " + err.Error())
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		ln.Close()
		return errors.New("Could not listen on UDP " + itoa(port) + ": " + err.Error())
	}
	_ = uc.SetReadBuffer(4 << 20)
	_ = uc.SetWriteBuffer(4 << 20)
	s.ln, s.udp, s.port, s.autoStop, s.running, s.bind = ln, uc, port, autoStop, true, bind
	s.quit = make(chan struct{})
	s.lastActive = time.Now()
	s.message = ""
	wg := &sync.WaitGroup{}
	s.wg = wg
	wg.Add(3)
	go s.acceptLoop(ln, wg)
	go s.udpLoop(uc, wg)
	go s.idleLoop(s.quit, wg)
	return nil
}

// stop closes the listeners and ends a running test.
func (s *iperfServer) stop(why string) {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.message = why
	close(s.quit)
	s.ln.Close()
	s.udp.Close()
	for c := range s.conns {
		c.Close()
	}
	wg := s.wg
	s.mu.Unlock()
	wg.Wait()
}

func (s *iperfServer) acceptLoop(ln net.Listener, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() { defer wg.Done(); s.handleConn(c) }()
	}
}

func remoteIP(c net.Conn) string {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return ta.IP.String()
	}
	return ""
}

// handleConn: a new control connection starts a test; a connection with the running test's
// cookie (from the same IP) is one of its data streams; anything else is turned away.
func (s *iperfServer) handleConn(c net.Conn) {
	if !s.track(c) {
		c.Close()
		return
	}
	defer s.untrack(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	cookie := make([]byte, iperfCookieLen)
	if _, err := ioReadFull(c, cookie); err != nil {
		c.Close()
		return
	}
	s.mu.Lock()
	cur := s.cur
	if cur != nil {
		s.mu.Unlock()
		if bytes.Equal(cookie, cur.cookie) && remoteIP(c) == cur.peerIP {
			// Handed over under s.mu, so the test cannot end between the check and the send:
			// whatever is still queued when it ends is closed there.
			s.mu.Lock()
			queued := false
			if s.cur == cur {
				select {
				case cur.tcpCh <- c:
					queued = true
				default:
				}
			}
			s.mu.Unlock()
			if queued {
				return
			}
		}
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte{byte(0xFF)}) // ACCESS_DENIED: busy
		c.Close()
		return
	}
	t := &srvTest{cookie: cookie, peerIP: remoteIP(c), tcpCh: make(chan net.Conn, iperfMaxStreams), udpBy: map[string]*ipStream{}, udpReady: make(chan struct{})}
	s.cur = t
	quit := s.quit
	s.mu.Unlock()
	s.runTest(c, t, quit)
	s.endTest(t)
	// Stream connections that arrived but were never used (extra streams, a test that failed
	// before collecting them): close them, or they stay open.
	for {
		select {
		case dc := <-t.tcpCh:
			dc.Close()
		default:
			return
		}
	}
}

// endTest frees the server for the next client.
func (s *iperfServer) endTest(t *srvTest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == t {
		s.cur = nil
		s.lastActive = time.Now()
	}
}

func (s *iperfServer) addTest(t *IperfServerTest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tests = append([]*IperfServerTest{t}, s.tests...)
	if len(s.tests) > iperfKeepRuns {
		s.tests = s.tests[:iperfKeepRuns]
	}
}

func (s *iperfServer) updateTest(t *IperfServerTest, fn func(*IperfServerTest)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(t)
}

func sendServerError(c net.Conn) {
	var b [9]byte
	b[0] = byte(0xFE) // SERVER_ERROR (-2), then i_errno and errno
	binary.BigEndian.PutUint32(b[1:], 1)
	binary.BigEndian.PutUint32(b[5:], 0)
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(b[:])
}

// runTest is the server side of one test.
func (s *iperfServer) runTest(ctl net.Conn, t *srvTest, quit chan struct{}) {
	defer ctl.Close()
	dir := s.a.dir() // the profile the test started in keeps its result (RV-misc1)
	if tc, ok := ctl.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	info := &IperfServerTest{T: time.Now(), Peer: t.peerIP, Name: s.a.deviceName(t.peerIP), Running: true, Protocol: "TCP", Direction: "receive"}
	fail := func(msg string) {
		select {
		case <-quit: // Stop closes the connections: that is no fault of the client
			msg = "The server was stopped"
		default:
		}
		s.updateTest(info, func(x *IperfServerTest) { x.Running, x.Error = false, msg })
	}
	write := func(st byte) error {
		_ = ctl.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := ctl.Write([]byte{st})
		return err
	}
	if write(ipParamExchange) != nil {
		return
	}
	_ = ctl.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := readJSONBytes(ctl)
	if err != nil {
		return
	}
	p, err := parseIperfParams(b)
	if err != nil || p.Bidir {
		sendServerError(ctl) // --bidir is not offered by this server
		return
	}
	t.udpMu.Lock()
	t.p, t.paramsSet = p, true // udpLoop reads p.Counters64 under the same lock
	t.udpMu.Unlock()
	if p.UDP {
		info.Protocol = "UDP"
	}
	if p.Reverse {
		info.Direction = "send"
	}
	info.Streams = p.Parallel
	s.addTest(info)
	t.udpMu.Lock()
	t.udpWant = p.Parallel
	t.udpMu.Unlock()
	if write(ipCreateStreams) != nil {
		fail("The client went away")
		return
	}
	var streams []*ipStream
	defer func() {
		for _, st := range streams {
			st.close()
		}
	}()
	deadline := time.After(10 * time.Second)
	if p.UDP {
		select {
		case <-t.udpReady:
		case <-deadline:
			fail("The client's UDP streams did not arrive (firewall?)")
			sendServerError(ctl)
			return
		case <-quit:
			fail("")
			return
		}
		t.udpMu.Lock()
		streams = append(streams, t.udpList...)
		t.udpMu.Unlock()
	} else {
		for len(streams) < p.Parallel {
			select {
			case c := <-t.tcpCh:
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(p.NoDelay)
					_ = tc.SetReadBuffer(4 << 20)
					_ = tc.SetWriteBuffer(4 << 20)
				}
				streams = append(streams, &ipStream{id: streamID(len(streams)), tcp: c})
			case <-deadline:
				fail("The client's streams did not arrive (firewall?)")
				sendServerError(ctl)
				return
			case <-quit:
				fail("")
				return
			}
		}
	}
	if write(ipTestStart) != nil || write(ipTestRunning) != nil {
		fail("The client went away")
		return
	}
	stopSend := make(chan struct{})
	recvQuit := make(chan struct{})
	var wg sync.WaitGroup
	t0 := time.Now()
	for _, st := range streams {
		st.counting.Store(true)
		wg.Add(1)
		go func(st *ipStream) {
			defer wg.Done()
			switch {
			case p.UDP && p.Reverse:
				st.udpSend(stopSend, p.Len, p.Bandwidth, p.Counters64)
			case p.UDP:
				<-recvQuit // datagrams arrive through udpLoop
			case p.Reverse:
				st.tcpSend(stopSend, p.Len)
			default:
				st.tcpRecv(recvQuit)
			}
		}(st)
	}
	t.udpMu.Lock()
	t.counting = true
	t.udpMu.Unlock()
	stateCh := make(chan int, 1)
	errCh := make(chan error, 1)
	limit := time.Duration(p.Omit+p.Time)*time.Second + 30*time.Second
	_ = ctl.SetReadDeadline(time.Now().Add(limit))
	go func() {
		st, err := readState(ctl)
		if err != nil {
			errCh <- err
			return
		}
		stateCh <- st
	}()
	counters := func() []int64 {
		out := make([]int64, len(streams))
		for i, st := range streams {
			out[i] = st.bytes.Load()
		}
		return out
	}
	var ivs []IperfInterval
	var base []int64
	if p.Omit == 0 {
		base = counters()
	}
	last, lastT := counters(), 0.0
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	ended := false
	for !ended {
		select {
		case <-tick.C:
			now := time.Since(t0).Seconds()
			cur := counters()
			iv := intervalFrom(lastT, now, last, cur)
			iv.Omitted = p.Omit > 0 && now <= float64(p.Omit)+0.01
			if base == nil && now >= float64(p.Omit) {
				base = cur
			}
			ivs = append(ivs, iv)
			last, lastT = cur, now
			_, _, avg := minMaxAvg(ivs)
			s.updateTest(info, func(x *IperfServerTest) { x.Mbps, x.Seconds = avg, round1(math.Max(0, now-float64(p.Omit))) })
		case st := <-stateCh:
			if st != ipTestEnd {
				fail("The client ended the test")
				close(stopSend)
				close(recvQuit)
				wg.Wait()
				return
			}
			ended = true
		case <-errCh:
			fail("The client went away during the test")
			close(stopSend)
			close(recvQuit)
			wg.Wait()
			return
		case <-quit:
			fail("")
			close(stopSend)
			close(recvQuit)
			wg.Wait()
			return
		}
	}
	now := time.Since(t0).Seconds()
	cur := counters()
	for _, st := range streams {
		st.counting.Store(false)
	}
	t.udpMu.Lock()
	t.counting = false
	t.udpMu.Unlock()
	if now-lastT > 0.2 {
		ivs = append(ivs, intervalFrom(lastT, now, last, cur))
	}
	if base == nil {
		base = cur
	}
	measured := math.Max(0, now-float64(p.Omit))
	close(stopSend)
	own := make([]iperfStreamRes, len(streams))
	for i, st := range streams {
		own[i] = iperfStreamRes{ID: st.id, Bytes: st.bytes.Load() - base[i], Retransmits: -1, End: measured}
		if p.UDP {
			if p.Reverse {
				own[i].Packets = st.pkts.Load()
			} else {
				u := st.recvStats()
				own[i].Jitter, own[i].Errors, own[i].Packets = u.Jitter, u.Lost, u.Packets
			}
		}
	}
	if write(ipExchangeResults) != nil {
		fail("The client went away")
		close(recvQuit)
		wg.Wait()
		return
	}
	_ = ctl.SetReadDeadline(time.Now().Add(10 * time.Second))
	cb, err := readJSONBytes(ctl)
	var cres iperfResults
	if err == nil {
		cres, err = parseIperfResults(cb)
	}
	if err != nil {
		fail("The client sent no usable results")
		close(recvQuit)
		wg.Wait()
		return
	}
	_ = ctl.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeJSONMsg(ctl, iperfResults{HasRetransmits: -1, Streams: own}); err != nil {
		fail("The client went away")
		close(recvQuit)
		wg.Wait()
		return
	}
	_ = write(ipDisplayResults)
	_ = ctl.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = readState(ctl) // IPERF_DONE
	close(recvQuit)
	wg.Wait()
	// The client's view decides who sent: from this PC, sending happens when the client reversed.
	view := &IperfRun{Intervals: ivs, PerStream: []IperfStreamView{}, Retransmits: -1, Streams: p.Parallel, Planned: p.Time, Omit: p.Omit, Protocol: info.Protocol, Direction: info.Direction}
	if p.UDP {
		view.Bitrate = p.Bandwidth
	}
	flip := p
	flip.Reverse = !p.Reverse
	finishRun(view, flip, own, cres, measured)
	s.updateTest(info, func(x *IperfServerTest) { x.Running, x.Mbps, x.Seconds = false, view.AvgMbps, view.Seconds })
	s.endTest(t) // before the disk: saving may take a second, and the next client would be turned away
	s.a.recordIperfIn(dir, iperfEntryFromRun("server", t.peerIP, info.Name, view))
}

// udpLoop receives every datagram on the port: UDP stream announcements of the running
// test (only from its client's IP) and the datagrams of its streams.
func (s *iperfServer) udpLoop(uc *net.UDPConn, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 65536)
	for {
		n, addr, err := uc.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		at := time.Now()
		s.mu.Lock()
		t := s.cur
		s.mu.Unlock()
		if t == nil || addr.IP.String() != t.peerIP {
			continue
		}
		key := addr.String()
		t.udpMu.Lock()
		if !t.paramsSet { // stray datagrams from the peer before the parameters are known
			t.udpMu.Unlock()
			continue
		}
		st := t.udpBy[key]
		isConnect := n == 4 && isUDPHello(buf[:n], udpConnectMsg, udpLegacyConnectMsg)
		if isConnect {
			if st == nil && len(t.udpList) < t.udpWant {
				st = &ipStream{id: streamID(len(t.udpList)), udp: uc, peer: addr}
				t.udpBy[key] = st
				t.udpList = append(t.udpList, st)
				if len(t.udpList) == t.udpWant {
					close(t.udpReady)
				}
			}
			t.udpMu.Unlock()
			if st != nil {
				reply := uint32(udpConnectReply)
				if isUDPHello(buf[:n], udpLegacyConnectMsg) {
					reply = udpLegacyConnectRply
				}
				_, _ = uc.WriteToUDP(udpHello(reply), addr)
			}
			continue
		}
		c64 := t.p.Counters64
		t.udpMu.Unlock()
		if st != nil {
			st.udpDatagram(buf[:n], at, c64)
		}
	}
}

// idleLoop stops the server after 30 minutes without a test (when that setting is on).
func (s *iperfServer) idleLoop(quit chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-quit:
			return
		case <-t.C:
			s.mu.Lock()
			idle := s.running && s.autoStop && s.cur == nil && time.Since(s.lastActive) > s.idleAfter
			s.mu.Unlock()
			if idle {
				go s.stop("Stopped after 30 minutes without tests.")
				return
			}
		}
	}
}

// status is what the Server tab shows.
// setAutoStop turns the idle stop on or off; turning it on restarts the idle clock.
func (s *iperfServer) setAutoStop(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoStop = on
	s.lastActive = time.Now()
}

func (s *iperfServer) status() map[string]any {
	// RV-ipexp: re-read the adapters (at most every few seconds), so a VPN that came up after
	// the app started is listed and flagged while the server runs.
	s.mu.Lock()
	refresh := time.Since(s.adaptersAt) >= iperfAdapterRefresh
	if refresh {
		s.adaptersAt = time.Now()
	}
	s.mu.Unlock()
	ads := s.a.currentAdapters(refresh)
	s.mu.Lock()
	defer s.mu.Unlock()
	tests := make([]IperfServerTest, 0, len(s.tests))
	for _, t := range s.tests {
		tests = append(tests, *t)
	}
	// Every interface this PC has, what kind it is and whether the server listens there now
	// (all of them when bound to 0.0.0.0). Shown before Start too, so the choice is informed.
	ifaces := iperfInterfaces(ads)
	addrs := []IperfIface{}
	if s.running {
		for _, f := range ifaces {
			if s.bind == "" || f.IP == s.bind {
				addrs = append(addrs, f)
			}
		}
	}
	out := map[string]any{"running": s.running, "port": s.port, "addrs": addrs, "interfaces": ifaces, "bind": s.bind,
		"exposureWarning": exposureWarning(addrs), "tests": tests, "autoStop": s.autoStop, "busy": s.cur != nil, "message": s.message}
	if s.running && s.autoStop && s.cur == nil {
		left := s.idleAfter - time.Since(s.lastActive)
		out["idleLeft"] = int(math.Max(0, left.Seconds()))
	}
	return out
}

// ---- history (iperf-history.json in the profile folder) ----

const (
	iperfHistoryFile = "iperf-history.json"
	iperfHistoryMax  = 500
)

// IperfEntry is one finished test in the history.
type IperfEntry struct {
	T            time.Time `json:"t"`
	Role         string    `json:"role"` // client | server
	PeerIP       string    `json:"peerIP"`
	PeerName     string    `json:"peerName,omitempty"`
	Direction    string    `json:"direction"` // upload: this PC sent; download: this PC received
	Protocol     string    `json:"protocol"`
	Streams      int       `json:"streams"`
	Seconds      float64   `json:"seconds"`
	AvgMbps      float64   `json:"avgMbps"`
	MinMbps      float64   `json:"minMbps"`
	MaxMbps      float64   `json:"maxMbps"`
	SenderMbps   float64   `json:"senderMbps"`
	ReceiverMbps float64   `json:"receiverMbps"`
	Retransmits  int64     `json:"retransmits"`
	JitterMs     float64   `json:"jitterMs"`
	Lost         int64     `json:"lost"`
	Packets      int64     `json:"packets"`
	LossPct      float64   `json:"lossPct"`
	Stopped      bool      `json:"stopped,omitempty"`
}

func iperfEntryFromRun(role, ip, name string, r *IperfRun) IperfEntry {
	dir := "upload"
	if r.Direction == "receive" {
		dir = "download"
	}
	return IperfEntry{T: time.Now(), Role: role, PeerIP: ip, PeerName: cleanName(name), Direction: dir, Protocol: r.Protocol, Streams: r.Streams,
		Seconds: r.Seconds, AvgMbps: r.AvgMbps, MinMbps: r.MinMbps, MaxMbps: r.MaxMbps, SenderMbps: r.SenderMbps, ReceiverMbps: r.ReceiverMbps,
		Retransmits: r.Retransmits, JitterMs: r.JitterMs, Lost: r.Lost, Packets: r.Packets, LossPct: r.LossPct, Stopped: r.Stopped}
}

// cleanName keeps a device name printable and short.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	return cutBytes(s, 80)
}

type iperfHistory struct {
	Version int          `json:"version"`
	Entries []IperfEntry `json:"entries"`
}

func loadIperfHistory(dir string) []IperfEntry {
	b, err := readStoreReplacing(filepath.Join(dir, iperfHistoryFile)) // every save re-reads first
	if err != nil {
		return []IperfEntry{}
	}
	var h iperfHistory
	if json.Unmarshal(b, &h) != nil || h.Version != 1 || h.Entries == nil {
		if len(b) > 0 {
			keepCorrupt(filepath.Join(dir, iperfHistoryFile))
		}
		return []IperfEntry{}
	}
	return h.Entries
}

var iperfHistMu sync.Mutex

// iperfAdapterRefresh: how often the server status re-reads the adapters (a hook for tests).
var iperfAdapterRefresh = 5 * time.Second

// recordIperf appends a finished test (oldest dropped beyond 500).
func (a *App) recordIperf(e IperfEntry) { a.recordIperfIn(a.dir(), e) }

// recordIperfIn saves into the given profile folder: a test that started before a profile
// switch is recorded where it started, not in the new profile (RV-misc1).
func (a *App) recordIperfIn(dir string, e IperfEntry) {
	if e.Seconds <= 0 && e.AvgMbps == 0 {
		return
	}
	iperfHistMu.Lock()
	defer iperfHistMu.Unlock()
	es := append(loadIperfHistory(dir), e)
	sort.SliceStable(es, func(i, j int) bool { return es[i].T.Before(es[j].T) })
	if len(es) > iperfHistoryMax {
		es = es[len(es)-iperfHistoryMax:]
	}
	_ = writeJSONAtomic(filepath.Join(dir, iperfHistoryFile), iperfHistory{Version: 1, Entries: es})
}
