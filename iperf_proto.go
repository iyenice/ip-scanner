package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"time"
)

// iPerf3 protocol (compatible with iperf 3.x): the control connection carries one state byte
// at a time and JSON messages with a 4-byte big-endian length. Data streams are TCP
// connections that start with the test's 37-byte cookie, or UDP sockets that announce
// themselves with a 4-byte "connect" datagram. Everything here is a pure function or a
// small type, tested and fuzzed without a network.

// Control states (iperf_api.h).
const (
	ipTestStart       = 1
	ipTestRunning     = 2
	ipTestEnd         = 4
	ipParamExchange   = 9
	ipCreateStreams   = 10
	ipServerTerminate = 11
	ipClientTerminate = 12
	ipExchangeResults = 13
	ipDisplayResults  = 14
	ipIperfStart      = 15
	ipIperfDone       = 16
	ipAccessDenied    = -1
	ipServerError     = -2
)

const (
	iperfCookieLen       = 37 // 36 characters and a NUL
	iperfCookieChars     = "abcdefghijklmnopqrstuvwxyz234567"
	udpConnectMsg        = 0x36373839 // "6789"
	udpConnectReply      = 0x39383736 // "9876"
	udpLegacyConnectMsg  = 123456789
	udpLegacyConnectRply = 987654321
	iperfMaxJSON         = 64 << 10 // control messages larger than this are refused
	iperfDefaultTCPLen   = 128 << 10
	iperfDefaultUDPLen   = 1460
	iperfMaxSeconds      = 3600
	iperfMaxStreams      = 32
	iperfMaxOmit         = 60
)

func iperfCookie() []byte {
	b := randBytes(iperfCookieLen - 1)
	for i := range b {
		b[i] = iperfCookieChars[int(b[i])%len(iperfCookieChars)]
	}
	return append(b, 0)
}

func writeJSONMsg(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	_, err = w.Write(append(hdr[:], b...))
	return err
}

// readJSONBytes reads one length-prefixed control message (at most iperfMaxJSON bytes).
func readJSONBytes(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > iperfMaxJSON {
		return nil, errors.New("iperf3 control message too big")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func readState(c net.Conn) (int, error) {
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return 0, err
	}
	return int(int8(b[0])), nil
}

// ---- parameters (PARAM_EXCHANGE) ----

// iperfParams are the test settings the client sends.
type iperfParams struct {
	UDP           bool
	Time          int // seconds, measured part
	Omit          int // seconds skipped at the start
	Parallel      int
	Reverse       bool
	Bidir         bool
	Len           int   // bytes per write / datagram
	Bandwidth     int64 // bit/s per stream (UDP pacing; 0 = unlimited)
	NoDelay       bool
	Counters64    bool // UDP sequence numbers are 64 bit
	ClientVersion string
}

func num(m map[string]any, k string) (float64, bool) {
	switch v := m[k].(type) {
	case float64:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func truthy(m map[string]any, k string) bool {
	v, ok := num(m, k)
	return ok && v != 0
}

// parseIperfParams reads the client's settings, with iperf3's defaults; unknown keys are
// ignored and values are capped (the server faces the network).
func parseIperfParams(b []byte) (iperfParams, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return iperfParams{}, errors.New("bad test parameters")
	}
	p := iperfParams{Time: 10, Parallel: 1}
	p.UDP = truthy(m, "udp")
	if v, ok := num(m, "time"); ok && v > 0 {
		p.Time = int(math.Min(v, iperfMaxSeconds))
	}
	if v, ok := num(m, "omit"); ok && v > 0 {
		p.Omit = int(math.Min(v, iperfMaxOmit))
	}
	if v, ok := num(m, "parallel"); ok && v >= 1 {
		p.Parallel = int(math.Min(v, iperfMaxStreams))
	}
	p.Reverse = truthy(m, "reverse")
	p.Bidir = truthy(m, "bidirectional")
	p.NoDelay = truthy(m, "nodelay")
	p.Counters64 = truthy(m, "udp_counters_64bit")
	if p.UDP {
		p.Len, p.Bandwidth = iperfDefaultUDPLen, 1<<20
	} else {
		p.Len = iperfDefaultTCPLen
	}
	if v, ok := num(m, "len"); ok && v > 0 {
		p.Len = int(v)
	}
	if p.UDP {
		p.Len = int(math.Max(16+4, math.Min(float64(p.Len), 65507)))
	} else {
		p.Len = int(math.Max(1024, math.Min(float64(p.Len), 1<<20)))
	}
	if v, ok := num(m, "bandwidth"); ok && v >= 0 {
		p.Bandwidth = int64(math.Min(v, 100e9))
	}
	if s, ok := m["client_version"].(string); ok && len(s) <= 32 {
		p.ClientVersion = s
	}
	return p, nil
}

// json gives the message the client sends (iperf3 3.x keys).
func (p iperfParams) json() map[string]any {
	m := map[string]any{"omit": p.Omit, "time": p.Time, "num": 0, "blockcount": 0, "parallel": p.Parallel,
		"len": p.Len, "pacing_timer": 1000, "client_version": "3.16"}
	if p.UDP {
		m["udp"] = true
		m["bandwidth"] = p.Bandwidth
	} else {
		m["tcp"] = true
	}
	if p.Reverse {
		m["reverse"] = true
	}
	if p.NoDelay {
		m["nodelay"] = true
	}
	return m
}

// ---- results (EXCHANGE_RESULTS) ----

type iperfStreamRes struct {
	ID          int     `json:"id"`
	Bytes       int64   `json:"bytes"`
	Retransmits int64   `json:"retransmits"`
	Jitter      float64 `json:"jitter"` // seconds
	Errors      int64   `json:"errors"` // datagrams lost
	Packets     int64   `json:"packets"`
	OmitErrors  int64   `json:"omitted_errors"`
	OmitPackets int64   `json:"omitted_packets"`
	Start       float64 `json:"start_time"`
	End         float64 `json:"end_time"`
}

type iperfResults struct {
	CPUTotal       float64          `json:"cpu_util_total"`
	CPUUser        float64          `json:"cpu_util_user"`
	CPUSystem      float64          `json:"cpu_util_system"`
	HasRetransmits int              `json:"sender_has_retransmits"` // 1 yes, 0 no, -1 unknown
	Congestion     string           `json:"congestion_used,omitempty"`
	Streams        []iperfStreamRes `json:"streams"`
}

// parseIperfResults checks the keys iperf3 itself requires, so a peer speaking another
// version is reported instead of misread.
func parseIperfResults(b []byte) (iperfResults, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return iperfResults{}, errors.New("the other side sent results this version cannot read")
	}
	var r iperfResults
	for _, k := range []string{"cpu_util_total", "cpu_util_user", "cpu_util_system", "sender_has_retransmits"} {
		if _, ok := num(m, k); !ok {
			return r, errors.New("the other side's results lack " + k + " (another iperf version?)")
		}
	}
	r.CPUTotal, _ = num(m, "cpu_util_total")
	r.CPUUser, _ = num(m, "cpu_util_user")
	r.CPUSystem, _ = num(m, "cpu_util_system")
	hr, _ := num(m, "sender_has_retransmits")
	r.HasRetransmits = int(hr)
	r.Congestion, _ = m["congestion_used"].(string)
	ss, ok := m["streams"].([]any)
	if !ok {
		return r, errors.New("the other side's results have no streams")
	}
	if len(ss) > iperfMaxStreams*2 {
		return r, errors.New("too many streams in the results")
	}
	r.Streams = []iperfStreamRes{}
	for _, x := range ss {
		sm, ok := x.(map[string]any)
		if !ok {
			return r, errors.New("bad stream in the results")
		}
		var s iperfStreamRes
		for _, k := range []string{"id", "bytes", "retransmits", "jitter", "errors", "packets"} {
			if _, ok := num(sm, k); !ok {
				return r, errors.New("a stream in the results lacks " + k)
			}
		}
		f := func(k string) float64 { v, _ := num(sm, k); return v }
		s.ID, s.Bytes, s.Retransmits = int(f("id")), int64(f("bytes")), int64(f("retransmits"))
		s.Jitter, s.Errors, s.Packets = f("jitter"), int64(f("errors")), int64(f("packets"))
		s.OmitErrors, s.OmitPackets, s.Start, s.End = int64(f("omitted_errors")), int64(f("omitted_packets")), f("start_time"), f("end_time")
		if s.Bytes < 0 || s.Packets < 0 || s.Errors < 0 || math.IsNaN(s.Jitter) || math.IsInf(s.Jitter, 0) {
			return r, errors.New("impossible values in the results")
		}
		r.Streams = append(r.Streams, s)
	}
	return r, nil
}

// The UDP connect message and reply are a native unsigned int in iperf3 (write(s, &buf,
// sizeof(buf))), so on the little-endian PCs and phones it runs on they go out little-endian.
// Both byte orders are accepted when reading.
func udpHello(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func isUDPHello(b []byte, want ...uint32) bool {
	if len(b) < 4 {
		return false
	}
	le, be := binary.LittleEndian.Uint32(b), binary.BigEndian.Uint32(b)
	for _, w := range want {
		if le == w || be == w {
			return true
		}
	}
	return false
}

// streamIDs: iperf3 numbers streams 1, 3, 4, 5, … (2 is skipped for compatibility).
func streamID(i int) int {
	if i == 0 {
		return 1
	}
	return i + 2
}

// ---- UDP datagrams ----

// UDP header: seconds and microseconds of the send time, then the sequence number (32 or
// 64 bit), all big-endian; the rest of the datagram is padding.
func udpHeaderLen(c64 bool) int {
	if c64 {
		return 16
	}
	return 12
}

func putUDPHeader(b []byte, t time.Time, seq uint64, c64 bool) {
	binary.BigEndian.PutUint32(b[0:], uint32(t.Unix()))
	binary.BigEndian.PutUint32(b[4:], uint32(t.Nanosecond()/1000))
	if c64 {
		binary.BigEndian.PutUint64(b[8:], seq)
	} else {
		binary.BigEndian.PutUint32(b[8:], uint32(seq))
	}
}

func parseUDPHeader(b []byte, c64 bool) (sec, usec uint32, seq uint64, ok bool) {
	if len(b) < udpHeaderLen(c64) {
		return 0, 0, 0, false
	}
	sec, usec = binary.BigEndian.Uint32(b[0:]), binary.BigEndian.Uint32(b[4:])
	if c64 {
		seq = binary.BigEndian.Uint64(b[8:])
	} else {
		seq = uint64(binary.BigEndian.Uint32(b[8:]))
	}
	return sec, usec, seq, usec < 1000000
}

// udpRecv keeps iperf3's receiver statistics for one UDP stream: jitter as in RFC 1889
// (A.8, with iperf3's first-packet start), and loss counted from sequence gaps where a late
// (reordered) datagram cancels one counted loss.
type udpRecv struct {
	Packets     int64   // highest sequence number seen
	Lost        int64   // gaps not filled by late datagrams
	OutOfOrder  int64   //
	Jitter      float64 // seconds
	prevTransit float64
	started     bool
}

func (u *udpRecv) add(sec, usec uint32, seq uint64, arrival time.Time) {
	sent := float64(sec) + float64(usec)/1e6
	got := float64(arrival.Unix()) + float64(arrival.Nanosecond())/1e9
	transit := math.Abs(got - sent)
	if !u.started {
		u.prevTransit, u.started = transit, true
	}
	d := math.Abs(transit - u.prevTransit)
	u.prevTransit = transit
	u.Jitter += (d - u.Jitter) / 16
	s := int64(seq)
	if s >= u.Packets+1 {
		if s > u.Packets+1 {
			u.Lost += s - 1 - u.Packets
		}
		u.Packets = s
	} else {
		u.OutOfOrder++
		if u.Lost > 0 {
			u.Lost--
		}
	}
}

// ---- intervals ----

// IperfInterval is one second of a test.
type IperfInterval struct {
	Start   float64   `json:"start"` // seconds from the start
	End     float64   `json:"end"`
	Mbps    float64   `json:"mbps"`    // all streams
	Streams []float64 `json:"streams"` // Mbit/s per stream
	Omitted bool      `json:"omitted,omitempty"`
}

// intervalFrom turns two readings of the per-stream byte counters into an interval.
func intervalFrom(start, end float64, before, after []int64) IperfInterval {
	iv := IperfInterval{Start: start, End: end, Streams: make([]float64, len(after))}
	dt := end - start
	for i := range after {
		var b int64
		if i < len(before) {
			b = before[i]
		}
		d := after[i] - b
		if d < 0 || dt <= 0 {
			d = 0
		}
		if dt > 0 {
			iv.Streams[i] = round1(float64(d) * 8 / dt / 1e6)
		}
		iv.Mbps += iv.Streams[i]
	}
	iv.Mbps = round1(iv.Mbps)
	return iv
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// minMaxAvg over the counted (not omitted) intervals.
func minMaxAvg(ivs []IperfInterval) (mn, mx, avg float64) {
	n := 0
	for _, iv := range ivs {
		if iv.Omitted || iv.End-iv.Start < 0.5 {
			continue
		}
		if n == 0 || iv.Mbps < mn {
			mn = iv.Mbps
		}
		mx = math.Max(mx, iv.Mbps)
		avg += iv.Mbps
		n++
	}
	if n > 0 {
		avg = round1(avg / float64(n))
	}
	return mn, mx, avg
}
