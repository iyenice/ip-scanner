package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tools tab (1.2). Everything here runs only when the user clicks; hosts typed by the user
// may be on the internet (ping, traceroute, port scan), which is the point of the tools.

// ---- jobs: long-running tools report progress while the page polls ----

type Job struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Running  bool      `json:"running"`
	Progress float64   `json:"progress"`
	Phase    string    `json:"phase,omitempty"`
	Result   any       `json:"result,omitempty"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	mu       sync.Mutex
	cancel   context.CancelFunc
	done     chan struct{}
}

func (j *Job) set(progress float64, phase string, result any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if progress >= 0 {
		j.Progress = progress
	}
	if phase != "" {
		j.Phase = phase
	}
	if result != nil {
		j.Result = result
	}
}

func (j *Job) view() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	return map[string]any{"id": j.ID, "kind": j.Kind, "running": j.Running, "progress": j.Progress, "phase": j.Phase,
		"result": j.Result, "error": j.Error, "started": j.Started}
}

type jobManager struct {
	mu     sync.Mutex
	jobs   map[string]*Job
	byKind map[string]*Job
	n      int
}

func newJobManager() *jobManager {
	return &jobManager{jobs: map[string]*Job{}, byKind: map[string]*Job{}}
}

// start runs fn in the background; a running job of the same kind is stopped first.
func (m *jobManager) start(kind string, fn func(ctx context.Context, j *Job) (any, error)) *Job {
	m.mu.Lock()
	if old := m.byKind[kind]; old != nil && old.cancel != nil {
		old.cancel()
	}
	m.n++
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{ID: kind + "-" + itoa(m.n), Kind: kind, Running: true, Started: time.Now(), cancel: cancel, done: make(chan struct{})}
	m.jobs[j.ID] = j
	m.byKind[kind] = j
	if len(m.jobs) > 50 { // forget old finished jobs
		for id, x := range m.jobs {
			x.mu.Lock()
			r := x.Running
			x.mu.Unlock()
			if !r && m.byKind[x.Kind] != x {
				delete(m.jobs, id)
			}
		}
	}
	m.mu.Unlock()
	go func() {
		defer close(j.done)
		defer cancel()
		res, err := fn(ctx, j)
		j.mu.Lock()
		j.Running = false
		if res != nil {
			j.Result = res
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			j.Error = err.Error()
		}
		if err == nil {
			j.Progress = 1
		}
		j.mu.Unlock()
	}()
	return j
}

func (m *jobManager) get(id string) *Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jobs[id]
}

// ---- host names typed by the user ----

// resolveHost turns "192.168.2.1", "nas.local" or "netflix.com" into an IPv4 address.
func resolveHost(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return netip.Addr{}, errors.New("The tools work with IPv4 addresses")
		}
		return a, nil
	}
	if len(host) > 253 || !isHostname(host) {
		return netip.Addr{}, errors.New("Enter an IP address or a host name")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := lookupIPFn(ctx, host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, errors.New("Could not find " + host)
	}
	return ips[0], nil
}

var lookupIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	var out []netip.Addr
	for _, a := range ips {
		out = append(out, a.Unmap())
	}
	return out, err
}

// ---- traceroute / MTR ----

// Hop is one row of the traceroute table (statistics over all rounds).
type Hop struct {
	TTL     int     `json:"ttl"`
	IP      string  `json:"ip,omitempty"`
	Name    string  `json:"name,omitempty"`
	Sent    int     `json:"sent"`
	Recv    int     `json:"recv"`
	Last    int     `json:"last"`
	Avg     float64 `json:"avg"`
	Best    int     `json:"best"`
	Worst   int     `json:"worst"`
	Loss    float64 `json:"loss"`
	sum     int
	Gateway bool `json:"gateway,omitempty"`
}

// TraceResult is the traceroute job's result.
type TraceResult struct {
	Target  string `json:"target"`
	IP      string `json:"ip"`
	Rounds  int    `json:"rounds"`
	Reached bool   `json:"reached"`
	Hops    []Hop  `json:"hops"`
	Explain string `json:"explain,omitempty"`
}

func (h *Hop) record(ms int, ok bool) {
	h.Sent++
	if ok {
		if ms < 0 {
			ms = 0
		}
		h.Recv++
		h.Last = ms
		h.sum += ms
		if h.Recv == 1 || ms < h.Best {
			h.Best = ms
		}
		if ms > h.Worst {
			h.Worst = ms
		}
		h.Avg = float64(h.sum) / float64(h.Recv)
	}
	h.Loss = 100 * float64(h.Sent-h.Recv) / float64(h.Sent)
}

// traceRound sends one probe per TTL (in parallel) and returns the replies by TTL.
// Hops after the one where the destination answered are dropped.
type hopReply struct {
	From    netip.Addr
	Ms      int
	OK      bool
	Reached bool
}

func traceRound(dst netip.Addr, maxHops int) []hopReply {
	out := make([]hopReply, maxHops)
	var wg sync.WaitGroup
	for ttl := 1; ttl <= maxHops; ttl++ {
		wg.Add(1)
		go func(ttl int) {
			defer wg.Done()
			from, ms, reached, ok := icmpTTLFn(dst, ttl, 1500*time.Millisecond)
			out[ttl-1] = hopReply{From: from, Ms: ms, OK: ok, Reached: reached}
		}(ttl)
	}
	wg.Wait()
	for i, r := range out {
		if r.Reached {
			return out[:i+1]
		}
	}
	return out
}

// explainTrace writes the one sentence under the traceroute table.
func explainTrace(hops []Hop, reached bool) string {
	if len(hops) == 0 {
		return ""
	}
	last := hops[len(hops)-1]
	if !reached {
		lastOK := 0
		for _, h := range hops {
			if h.Recv > 0 {
				lastOK = h.TTL
			}
		}
		if lastOK == 0 {
			return "No hop answered. The host may block pings, or the route is down at your router."
		}
		return "The trace stops after hop " + itoa(lastOK) + ". The host may block pings, or the route ends there."
	}
	if last.Loss > 0 {
		first := last.TTL
		for i := len(hops) - 1; i >= 0 && hops[i].Loss > 0; i-- {
			first = hops[i].TTL
		}
		return "Loss starts at hop " + itoa(first) + " and continues to the destination, so the problem is at or after hop " + itoa(first) + "."
	}
	for _, h := range hops[:len(hops)-1] {
		if h.Loss > 0 && h.Sent >= 3 {
			return "Hop " + itoa(h.TTL) + " drops " + strconv.FormatFloat(math.Round(h.Loss), 'f', 0, 64) + "% but later hops don't, so it is only a router that answers pings slowly. Your connection is fine."
		}
	}
	return "Every hop answered. The route looks healthy."
}

// runTrace does rounds until ctx ends (MTR) or once (3 probes per hop) for a plain trace.
func runTrace(ctx context.Context, j *Job, target string, keep bool, gateways map[string]bool) (any, error) {
	dst, err := resolveHost(ctx, target)
	if err != nil {
		return nil, err
	}
	res := &TraceResult{Target: target, IP: dst.String(), Hops: []Hop{}}
	var hops []Hop
	names := map[string]string{}
	var nmu sync.Mutex
	var lookups sync.WaitGroup
	rounds := 3
	dest := 0 // how many hops away the destination is, once it has answered
	for r := 0; keep || r < rounds; r++ {
		if ctx.Err() != nil {
			break
		}
		t0 := time.Now()
		replies := traceRound(dst, 30)
		if n := len(replies); n > 0 && replies[n-1].Reached {
			dest = n
		} else if dest > 0 && dest < n {
			replies = replies[:dest] // it missed this round: a lost reply there, not a longer route
		}
		for i, rp := range replies {
			if i >= len(hops) {
				hops = append(hops, Hop{TTL: i + 1})
			}
			if rp.OK && rp.From.IsValid() {
				ip := rp.From.String()
				hops[i].IP = ip
				hops[i].Gateway = gateways[ip]
				nmu.Lock()
				_, asked := names[ip]
				if !asked {
					names[ip] = ""
				}
				nmu.Unlock()
				if !asked {
					lookups.Add(1)
					go func(ip string) {
						defer lookups.Done()
						n := reverseDNSFn(ctx, ip)
						nmu.Lock()
						names[ip] = n
						nmu.Unlock()
					}(ip)
				}
			}
			hops[i].record(rp.Ms, rp.OK)
			if rp.Reached {
				res.Reached = true
			}
		}
		if len(replies) < len(hops) && res.Reached {
			hops = hops[:len(replies)]
		}
		res.Rounds = r + 1
		nmu.Lock()
		out := make([]Hop, len(hops))
		copy(out, hops)
		for i := range out {
			out[i].Name = names[out[i].IP]
		}
		nmu.Unlock()
		snap := *res
		snap.Hops = out
		snap.Explain = explainTrace(out, res.Reached)
		prog := float64(r+1) / float64(rounds)
		if keep {
			prog = -1
		}
		j.set(prog, "round "+itoa(r+1), &snap)
		if wait := time.Second - time.Since(t0); wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	j.mu.Lock()
	final := j.Result
	j.mu.Unlock()
	// Names still being looked up after the last round (at most 2 s; Stop ends the lookups).
	lookups.Wait()
	if last, ok := final.(*TraceResult); ok {
		done := *last
		done.Hops = append([]Hop{}, last.Hops...)
		for i := range done.Hops {
			done.Hops[i].Name = names[done.Hops[i].IP]
		}
		done.Explain = explainTrace(done.Hops, done.Reached)
		return &done, nil
	}
	return final, nil
}

// ---- DNS lookup ----

var dnsTypes = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}

// DNSRecord is one answer.
type DNSRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// DNSServerResult is one server's answer to the lookup.
type DNSServerResult struct {
	Server  string      `json:"server"`
	Label   string      `json:"label"`
	Ms      int         `json:"ms"`
	Rcode   string      `json:"rcode"`
	Records []DNSRecord `json:"records"`
	Error   string      `json:"error,omitempty"`
}

var rcodes = map[int]string{0: "OK", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused"}

func typeName(t uint16) string {
	for k, v := range dnsTypes {
		if v == t {
			return k
		}
	}
	return "TYPE" + itoa(int(t))
}

// queryName gives the question name: for PTR an IP becomes its reverse name.
func queryName(name string, qtype uint16) (string, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if qtype == 12 {
		if a, err := netip.ParseAddr(name); err == nil && a.Is4() {
			return reverseName(a), nil
		}
	}
	// Record names may have underscores (_dmarc.example.com, _sip._tcp.example.com); hosts may not.
	if name == "" || len(name) > 253 || !isHostname(strings.ReplaceAll(name, "_", "x")) {
		return "", errors.New("Enter a name such as plex.tv (or an IP address for PTR)")
	}
	return name, nil
}

// parseDNSAnswers reads the answer section with record data as text.
func parseDNSAnswers(msg []byte, id uint16) (rcode int, recs []DNSRecord, err error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id || msg[2]&0x80 == 0 {
		return 0, nil, errors.New("not an answer to our question")
	}
	rcode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readDNSName(msg, off)
		if err != nil {
			return rcode, nil, err
		}
		off = n + 4
	}
	for i := 0; i < an && i < 100; i++ {
		_, n, err := readDNSName(msg, off)
		if err != nil || n+10 > len(msg) {
			return rcode, recs, errDNS
		}
		t := binary.BigEndian.Uint16(msg[n:])
		ttl := binary.BigEndian.Uint32(msg[n+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		rd := n + 10
		if rd+rdlen > len(msg) {
			return rcode, recs, errDNS
		}
		data := msg[rd : rd+rdlen]
		val := ""
		switch t {
		case 1:
			if rdlen == 4 {
				val = netip.AddrFrom4([4]byte(data)).String()
			}
		case 28:
			if rdlen == 16 {
				val = netip.AddrFrom16([16]byte(data)).String()
			}
		case 2, 5, 12:
			val, _, _ = readDNSName(msg, rd)
		case 15:
			if rdlen > 2 {
				ex, _, _ := readDNSName(msg, rd+2)
				val = itoa(int(binary.BigEndian.Uint16(data))) + " " + ex
			}
		case 16:
			var parts []string
			for j := 0; j < len(data); {
				l := int(data[j])
				j++
				if j+l > len(data) {
					break
				}
				parts = append(parts, string(data[j:j+l]))
				j += l
			}
			val = cleanBanner(strings.Join(parts, ""))
			if len(strings.Join(parts, "")) > 80 {
				val = strings.Join(parts, "")
				val = cutBytes(val, 300)
			}
		case 6:
			mname, n1, e1 := readDNSName(msg, rd)
			rname, n2, e2 := readDNSName(msg, n1)
			if e1 == nil && e2 == nil && n2+20 <= rd+rdlen {
				val = mname + " " + rname + " serial " + strconv.FormatUint(uint64(binary.BigEndian.Uint32(msg[n2:])), 10)
			}
		}
		if val != "" {
			recs = append(recs, DNSRecord{Type: typeName(t), Value: val, TTL: ttl})
		}
		off = rd + rdlen
	}
	return rcode, recs, nil
}

// dnsLookup asks one server (ip:53) one question with recursion.
func dnsLookup(ctx context.Context, server, label, name string, qtype uint16) DNSServerResult {
	res := DNSServerResult{Server: server, Label: label, Ms: -1, Records: []DNSRecord{}}
	qn, err := queryName(name, qtype)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	id := binary.BigEndian.Uint16(randBytes(2))
	q := buildDNSQuery(id, []dnsQuestion{{qn, qtype}}, false)
	q[2] |= 0x01 // recursion desired
	var reply []byte
	check := func(r []byte) bool {
		if len(r) >= 12 && binary.BigEndian.Uint16(r) == id && r[2]&0x80 != 0 {
			reply = r
			return true
		}
		return false
	}
	t0 := time.Now()
	if _, ok := udpAskFn(ctx, net.JoinHostPort(server, "53"), q, check, 3*time.Second); !ok {
		res.Error = "No answer"
		return res
	}
	res.Ms = int(time.Since(t0).Milliseconds())
	rc, recs, err := parseDNSAnswers(reply, id)
	res.Rcode = rcodes[rc]
	if res.Rcode == "" {
		res.Rcode = "Error " + itoa(rc)
	}
	if err != nil {
		res.Error = err.Error()
	}
	if recs != nil {
		res.Records = recs
	}
	return res
}

// dnsAgree reports whether all servers that answered gave the same set of values.
func dnsAgree(rs []DNSServerResult) bool {
	var ref string
	n := 0
	for _, r := range rs {
		if r.Error != "" {
			continue
		}
		var vals []string
		for _, rec := range r.Records {
			vals = append(vals, rec.Type+" "+strings.ToLower(rec.Value))
		}
		sort.Strings(vals)
		key := r.Rcode + "|" + strings.Join(vals, ",")
		if n == 0 {
			ref = key
		} else if key != ref {
			return false
		}
		n++
	}
	return true
}

// ---- port scanner (one host) ----

type PortScanResult struct {
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Checked int    `json:"checked"`
	Total   int    `json:"total"`
	Open    []Port `json:"open"`
	UDP     bool   `json:"udp"`
}

func runPortScan(ctx context.Context, j *Job, host string, ports []int, udp bool, timeout time.Duration) (any, error) {
	ip, err := resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	res := &PortScanResult{Host: host, IP: ip.String(), Total: len(ports), Open: []Port{}, UDP: udp}
	var mu sync.Mutex
	sem := make(chan struct{}, maxSockets)
	var wg sync.WaitGroup
	done := 0
	publish := func() {
		mu.Lock()
		snap := *res
		snap.Open = append([]Port{}, res.Open...)
		snap.Checked = done
		mu.Unlock()
		sortPorts(snap.Open)
		j.set(float64(snap.Checked)/float64(max(1, snap.Total)), "", &snap)
	}
	stopTick := every(300*time.Millisecond, publish)
	defer stopTick()
loop:
	for _, p := range ports {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			ok, _ := tcpOpenFn(ctx, ip.String(), p, timeout)
			mu.Lock()
			done++
			if ok {
				sv := serviceFor(p)
				res.Open = append(res.Open, Port{Port: p, Label: sv.Label, Action: sv.Action, Risk: sv.Risk})
			}
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	if udp && ctx.Err() == nil {
		j.set(-1, "UDP services", nil)
		for _, r := range checkUDP(ctx, ip.String(), timeout*2) {
			sv := udpServiceFor(r.Port)
			mu.Lock()
			res.Open = append(res.Open, Port{Port: r.Port, Proto: "udp", Label: sv.Label, Action: actCopy})
			mu.Unlock()
		}
	}
	publish()
	j.mu.Lock()
	final := j.Result
	j.mu.Unlock()
	return final, ctx.Err()
}

// ---- subnet calculator ----

// SubnetInfo describes one IPv4 network.
type SubnetInfo struct {
	CIDR      string   `json:"cidr"`
	Network   string   `json:"network"`
	Bits      int      `json:"bits"`
	Mask      string   `json:"mask"`
	Wildcard  string   `json:"wildcard"`
	Broadcast string   `json:"broadcast"`
	First     string   `json:"first"`
	Last      string   `json:"last"`
	Usable    uint64   `json:"usable"`
	Total     uint64   `json:"total"`
	Private   bool     `json:"private"`
	Ranges    []string `json:"ranges,omitempty"` // CIDRs covering an IP range input
	Split     []string `json:"split,omitempty"`  // smaller subnets
	SplitN    uint64   `json:"splitN,omitempty"` // how many there are in total
	Note      string   `json:"note,omitempty"`
}

func maskString(bits int) string {
	m := uint32(0)
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fromU32(m).String()
}

func maskBits(s string) (int, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return 0, errors.New("bad mask")
	}
	m := ip4(a)
	bits := 0
	for bits < 32 && m&(1<<(31-bits)) != 0 {
		bits++
	}
	if bits < 32 && m<<bits != 0 {
		return 0, errors.New(s + " is not a valid subnet mask")
	}
	return bits, nil
}

func subnetOf(p netip.Prefix) SubnetInfo {
	p = p.Masked()
	bits := p.Bits()
	lo := ip4(p.Addr())
	size := uint64(1) << (32 - bits)
	hi := uint32(uint64(lo) + size - 1)
	s := SubnetInfo{CIDR: p.String(), Network: p.Addr().String(), Bits: bits, Mask: maskString(bits),
		Wildcard: fromU32(^ip4(netip.MustParseAddr(maskString(bits)))).String(), Broadcast: fromU32(hi).String(),
		Total: size, Private: p.Addr().IsPrivate()}
	switch {
	case bits == 32:
		s.First, s.Last, s.Usable = s.Network, s.Network, 1
	case bits == 31:
		s.First, s.Last, s.Usable = fromU32(lo).String(), fromU32(hi).String(), 2
	default:
		s.First, s.Last, s.Usable = fromU32(lo+1).String(), fromU32(hi-1).String(), size-2
	}
	return s
}

// rangeToCIDRs returns the smallest list of CIDRs that exactly covers lo..hi.
func rangeToCIDRs(lo, hi uint32) []string {
	var out []string
	for cur := uint64(lo); cur <= uint64(hi); {
		bits := 32
		for bits > 0 {
			size := uint64(1) << (32 - (bits - 1))
			if cur%size != 0 || cur+size-1 > uint64(hi) {
				break
			}
			bits--
		}
		out = append(out, fromU32(uint32(cur)).String()+"/"+itoa(bits))
		cur += uint64(1) << (32 - bits)
		if len(out) > 64 {
			break
		}
	}
	return out
}

// calcSubnet understands "192.168.1.0/24", "192.168.1.10 255.255.255.0", "10.0.0.5 - 10.0.0.20"
// and a single address (shown as its /24). split > bits lists the smaller subnets.
func calcSubnet(q string, split int) (SubnetInfo, error) {
	q = strings.TrimSpace(q)
	var p netip.Prefix
	note := ""
	switch {
	case strings.Contains(q, "/"):
		var err error
		p, err = netip.ParsePrefix(q)
		if err != nil || !p.Addr().Is4() {
			return SubnetInfo{}, errors.New("Enter a network such as 192.168.1.0/24")
		}
		if p.Masked() != p {
			note = q + " is an address inside " + p.Masked().String()
		}
	case strings.Contains(q, "-"):
		i := strings.Index(q, "-")
		a, err1 := parseIPv4(q[:i])
		b, err2 := parseIPv4(q[i+1:])
		if err1 != nil || err2 != nil || ip4(b) < ip4(a) {
			return SubnetInfo{}, errors.New("Enter a range such as 10.0.0.5 - 10.0.0.20")
		}
		cidrs := rangeToCIDRs(ip4(a), ip4(b))
		// The smallest single network that holds the whole range.
		bits := 32
		for bits > 0 && netip.PrefixFrom(a, bits).Masked() != netip.PrefixFrom(b, bits).Masked() {
			bits--
		}
		p = netip.PrefixFrom(a, bits).Masked()
		info := subnetOf(p)
		info.Ranges = cidrs
		info.Note = itoa(int(ip4(b)-ip4(a))+1) + " addresses; the smallest network holding them is " + p.String()
		return withSplit(info, split)
	case strings.Contains(q, " "):
		f := strings.Fields(q)
		a, err := parseIPv4(f[0])
		if err != nil || len(f) != 2 {
			return SubnetInfo{}, errors.New("Enter an address and a mask, such as 192.168.1.10 255.255.255.0")
		}
		bits, err := maskBits(f[1])
		if err != nil {
			return SubnetInfo{}, err
		}
		p = netip.PrefixFrom(a, bits)
	default:
		a, err := parseIPv4(q)
		if err != nil {
			return SubnetInfo{}, errors.New("Enter a network (CIDR), an address and mask, or a range")
		}
		p = netip.PrefixFrom(a, 24)
		note = "No mask given: shown as the /24 around " + a.String()
	}
	info := subnetOf(p)
	if note != "" {
		info.Note = note
	}
	return withSplit(info, split)
}

func withSplit(info SubnetInfo, split int) (SubnetInfo, error) {
	if split == 0 {
		return info, nil
	}
	if split <= info.Bits || split > 32 {
		return info, fmt.Errorf("Split size must be between /%d and /32", info.Bits+1)
	}
	n := uint64(1) << (split - info.Bits)
	info.SplitN = n
	step := uint64(1) << (32 - split)
	base := uint64(ip4(netip.MustParseAddr(info.Network)))
	for i := uint64(0); i < n && i < 256; i++ {
		info.Split = append(info.Split, fromU32(uint32(base+i*step)).String()+"/"+itoa(split))
	}
	return info, nil
}

// ---- MAC lookup ----

type MACInfo struct {
	MAC       string `json:"mac"`
	OUI       string `json:"oui"`
	Vendor    string `json:"vendor"`
	Private   bool   `json:"private"`
	Multicast bool   `json:"multicast"`
	Note      string `json:"note"`
}

func macLookup(q string) (MACInfo, error) {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			return r
		case r == ':' || r == '-' || r == '.' || r == ' ':
			return -1
		}
		return '!'
	}, strings.TrimSpace(q))
	if strings.Contains(clean, "!") || (len(clean) != 6 && len(clean) != 12) {
		return MACInfo{}, errors.New("Enter a MAC address (AA:BB:CC:DD:EE:FF) or its first half (AA:BB:CC)")
	}
	clean = strings.ToUpper(clean)
	full := clean
	if len(full) == 6 {
		full += "000000"
	}
	var parts []string
	for i := 0; i < 12; i += 2 {
		parts = append(parts, full[i:i+2])
	}
	mac := strings.Join(parts, ":")
	first, _ := strconv.ParseUint(full[:2], 16, 8)
	info := MACInfo{MAC: mac, OUI: strings.Join(parts[:3], ":"), Private: first&2 != 0, Multicast: first&1 != 0}
	if len(clean) == 6 {
		info.MAC = info.OUI
	}
	if !info.Multicast && !info.Private {
		v, _ := strconv.ParseUint(full[:6], 16, 32)
		info.Vendor = ouiLookup(uint32(v))
	}
	switch {
	case info.Multicast:
		info.Note = "A multicast/group address: not a single device."
	case info.Private:
		info.Note = "A private (randomised) address, as phones and laptops use per Wi-Fi network. The maker cannot be known."
	case info.Vendor == "":
		info.Note = "Not in the built-in IEEE list (it may be a newer or smaller block)."
	}
	return info, nil
}
