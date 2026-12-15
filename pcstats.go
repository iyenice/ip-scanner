package main

import (
	"bytes"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This PC (1.4): live CPU, memory and network of the PC IP Scanner runs on, and IP Scanner's
// own share, for the Health tab. Sampled only while a page asks (/api/pc, once a second);
// the last 5 minutes stay in memory, nothing is written to disk.

// Windows structures (64-bit), checked by TestPCStructLayouts.
//
// MIB_IF_ROW2 (netioapi.h), 1352 bytes: InterfaceLuid 0, InterfaceIndex 8, InterfaceGuid 12,
// Alias WCHAR[257] 28, Description WCHAR[257] 542, PhysicalAddressLength 1056,
// PhysicalAddress[32] 1060, PermanentPhysicalAddress[32] 1092, Mtu 1124, Type 1128,
// TunnelType 1132, MediaType 1136, PhysicalMediumType 1140, AccessType 1144,
// DirectionType 1148, InterfaceAndOperStatusFlags (BOOLEAN bit fields, 1 byte) 1152,
// OperStatus 1156, AdminStatus 1160, MediaConnectState 1164, NetworkGuid 1168,
// ConnectionType 1184, (4 bytes padding), TransmitLinkSpeed 1192, ReceiveLinkSpeed 1200,
// InOctets 1208, InUcastPkts 1216, InNUcastPkts 1224, InDiscards 1232, InErrors 1240,
// InUnknownProtos 1248, InUcastOctets 1256, InMulticastOctets 1264, InBroadcastOctets 1272,
// OutOctets 1280, OutUcastPkts 1288, OutNUcastPkts 1296, OutDiscards 1304, OutErrors 1312,
// OutUcastOctets 1320, OutMulticastOctets 1328, OutBroadcastOctets 1336, OutQLen 1344.
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	_                           [3]byte
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 [16]byte
	ConnectionType              uint32
	_                           [4]byte
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// MEMORYSTATUSEX, 64 bytes: dwLength 0, dwMemoryLoad 4, ullTotalPhys 8, ullAvailPhys 16, …
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// PROCESS_MEMORY_COUNTERS (psapi.h), 72 bytes on 64-bit: cb 0, PageFaultCount 4,
// PeakWorkingSetSize 8, WorkingSetSize 16, quota fields 24-48, PagefileUsage 56, PeakPagefileUsage 64.
type processMemoryCounters struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uint64
	WorkingSetSize             uint64
	QuotaPeakPagedPoolUsage    uint64
	QuotaPagedPoolUsage        uint64
	QuotaPeakNonPagedPoolUsage uint64
	QuotaNonPagedPoolUsage     uint64
	PagefileUsage              uint64
	PeakPagefileUsage          uint64
}

// IfCounters are one adapter's byte counters since boot and its link speed.
type IfCounters struct {
	Index    int    `json:"index"`
	Name     string `json:"name"`
	InBytes  uint64 `json:"inBytes"`
	OutBytes uint64 `json:"outBytes"`
	RxSpeed  uint64 `json:"rxSpeed"` // bit/s, 0 = unknown
	TxSpeed  uint64 `json:"txSpeed"`
	Up       bool   `json:"up"`
}

// cpuTimes: idle and total CPU time of all cores, in any one unit (100 ns on Windows,
// clock ticks on Linux); selfCPU is IP Scanner's own CPU time in the same unit.
type cpuTimes struct{ idle, total uint64 }

// ---- Linux readers (tests and the Linux build use them; the formats are fuzzed) ----

// parseProcStat reads the "cpu" line: user nice system idle iowait irq softirq steal …
func parseProcStat(b []byte) (cpuTimes, bool) {
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var t cpuTimes
		for i, v := range f[1:] {
			if i >= 8 { // guest times are already in user/nice
				break
			}
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			t.total += n
			if i == 3 || i == 4 {
				t.idle += n
			}
		}
		return t, t.total > 0
	}
	return cpuTimes{}, false
}

// parseMeminfo gives total and available bytes.
func parseMeminfo(b []byte) (total, avail uint64, ok bool) {
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		}
	}
	return total, avail, total > 0 && avail <= total
}

// parseNetDev reads /proc/net/dev: "  eth0: rxBytes rxPackets … (8 fields) txBytes …".
func parseNetDev(b []byte) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, line := range strings.Split(string(b), "\n") {
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if name == "" || len(f) < 9 {
			continue
		}
		rx, e1 := strconv.ParseUint(f[0], 10, 64)
		tx, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 == nil && e2 == nil {
			out[name] = [2]uint64{rx, tx}
		}
	}
	return out
}

// parseSelfStat gives utime+stime (clock ticks) from /proc/self/stat; the command name in
// parentheses may contain spaces, so fields are counted after the last ')'.
func parseSelfStat(b []byte) (uint64, bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 13 { // state is field 3; utime 14 and stime 15 are f[11], f[12]
		return 0, false
	}
	u, e1 := strconv.ParseUint(f[11], 10, 64)
	s, e2 := strconv.ParseUint(f[12], 10, 64)
	return u + s, e1 == nil && e2 == nil
}

// parseVmRSS gives the resident set in bytes from /proc/self/status.
func parseVmRSS(b []byte) (uint64, bool) {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, err := strconv.ParseUint(f[1], 10, 64)
				return n * 1024, err == nil
			}
		}
	}
	return 0, false
}

// ---- sampler ----

// PCPoint is one second of This PC.
type PCPoint struct {
	T        int64   `json:"t"`        // unix ms
	CPU      float64 `json:"cpu"`      // % of all cores
	SelfCPU  float64 `json:"selfCpu"`  // IP Scanner's part, % of all cores
	MemUsed  uint64  `json:"memUsed"`  // bytes
	MemTotal uint64  `json:"memTotal"` // bytes
	SelfMem  uint64  `json:"selfMem"`  // IP Scanner's working set
	Rx       float64 `json:"rx"`       // bit/s, selected adapters together
	Tx       float64 `json:"tx"`
}

type pcSampler struct {
	mu       sync.Mutex
	last     time.Time
	cpu      cpuTimes
	self     uint64
	counters map[int]IfCounters
	points   []PCPoint
	ifs      []IfCounters
}

const pcKeep = 300 // 5 minutes at one point a second

// delta handles counters that went backwards (adapter reset or replaced): no traffic counted.
func delta(now, before uint64) uint64 {
	if now < before {
		return 0
	}
	return now - before
}

// sample takes a point when the last one is at least 0.9 s old.
func (p *pcSampler) sample(now time.Time, indexes []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.IsZero() && now.Sub(p.last) < 900*time.Millisecond {
		return
	}
	ct, ok := cpuTimesFn()
	self, sok := selfCPUFn()
	total, avail, mok := memStatusFn()
	selfMem := selfMemFn()
	ifs := ifCountersFn(indexes)
	if !ok {
		return
	}
	pt := PCPoint{T: now.UnixMilli(), SelfMem: selfMem}
	if mok {
		pt.MemTotal, pt.MemUsed = total, total-avail
	}
	first := p.last.IsZero()
	if !first {
		dt := delta(ct.total, p.cpu.total)
		if dt > 0 {
			pt.CPU = clampPct(100 * float64(dt-min(dt, delta(ct.idle, p.cpu.idle))) / float64(dt))
			if sok {
				pt.SelfCPU = clampPct(100 * float64(delta(self, p.self)) / float64(dt))
			}
		}
		secs := now.Sub(p.last).Seconds()
		for _, c := range ifs {
			if old, ok := p.counters[c.Index]; ok && secs > 0 {
				pt.Rx += float64(delta(c.InBytes, old.InBytes)) * 8 / secs
				pt.Tx += float64(delta(c.OutBytes, old.OutBytes)) * 8 / secs
			}
		}
	}
	p.last, p.cpu, p.self = now, ct, self
	p.counters = map[int]IfCounters{}
	for _, c := range ifs {
		p.counters[c.Index] = c
	}
	p.ifs = ifs
	if first {
		return // the first reading only sets the base
	}
	p.points = append(p.points, pt)
	if len(p.points) > pcKeep {
		p.points = append(p.points[:0], p.points[len(p.points)-pcKeep:]...)
	}
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// since returns the points after t (unix ms) and the adapters' counters.
func (p *pcSampler) since(t int64) ([]PCPoint, []IfCounters) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []PCPoint{}
	for _, pt := range p.points {
		if pt.T > t {
			out = append(out, pt)
		}
	}
	ifs := append([]IfCounters{}, p.ifs...)
	return out, ifs
}

var (
	cpuTimesFn   = platformCPUTimes
	selfCPUFn    = platformSelfCPU
	memStatusFn  = platformMemStatus
	selfMemFn    = platformSelfMem
	ifCountersFn = platformIfCounters
)

// ---- self usage (About / Settings): IP Scanner's memory and CPU over the last minute ----

type selfUsage struct {
	mu   sync.Mutex
	ring []struct {
		t   time.Time
		cpu uint64 // own CPU time, 100 ns units (Windows) or ticks (Linux)
		tot uint64 // all cores' CPU time in the same unit
	}
}

// note keeps one reading every 10 s (cheap: two system calls); started with the app.
func (u *selfUsage) note(now time.Time) {
	self, ok := selfCPUFn()
	ct, ok2 := cpuTimesFn()
	if !ok || !ok2 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ring = append(u.ring, struct {
		t   time.Time
		cpu uint64
		tot uint64
	}{now, self, ct.total})
	if len(u.ring) > 8 {
		u.ring = u.ring[len(u.ring)-8:]
	}
}

// lastMinute: CPU % of the whole PC used by IP Scanner since the reading about a minute ago.
func (u *selfUsage) lastMinute(now time.Time) (float64, bool) {
	u.note(now)
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ring) < 2 {
		return 0, false
	}
	cur := u.ring[len(u.ring)-1]
	base := u.ring[0]
	for _, r := range u.ring {
		if now.Sub(r.t) <= 70*time.Second {
			base = r
			break
		}
	}
	dt := delta(cur.tot, base.tot)
	if dt == 0 || cur.t.Sub(base.t) < 900*time.Millisecond {
		return 0, false
	}
	return clampPct(100 * float64(delta(cur.cpu, base.cpu)) / float64(dt)), true
}

func (a *App) selfUsageInfo() map[string]any {
	mem := selfMemFn()
	out := map[string]any{"mem": mem, "cores": runtime.NumCPU()}
	if a.usage != nil {
		if pct, ok := a.usage.lastMinute(time.Now()); ok {
			out["cpu"] = pct
		}
	}
	return out
}

// ---- API ----

func (a *App) registerPC(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/pc", "GET", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.pc == nil {
			a.pc = &pcSampler{}
		}
		p := a.pc
		ids := a.settings.Adapters
		a.mu.Unlock()
		var idx []int
		names := map[int]string{}
		for _, ad := range selectAdapters(a.currentAdapters(false), ids) {
			idx = append(idx, ad.Index)
			names[ad.Index] = ad.ID
		}
		p.sample(time.Now(), idx)
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		pts, ifs := p.since(since)
		for i := range ifs {
			if n := names[ifs[i].Index]; n != "" {
				ifs[i].Name = n
			}
		}
		writeJSON(w, 200, map[string]any{"points": pts, "adapters": ifs, "keep": pcKeep, "self": a.selfUsageInfo()})
	})
	api("/api/self", "GET", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.selfUsageInfo())
	})
}

// linuxIfName maps an interface index to its name (Linux build).
func linuxIfName(index int) string {
	if ifc, err := net.InterfaceByIndex(index); err == nil {
		return ifc.Name
	}
	return ""
}
