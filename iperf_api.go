package main

import (
	"context"
	"net/http"
	"sort"
	"strings"
)

// iPerf3 routes: the test (a job, polled like the other tools), the server, the history and
// the list of likely servers.
func (a *App) registerIperf(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/iperf/test", "POST", func(w http.ResponseWriter, r *http.Request) {
		var q IperfRequest
		if err := readJSON(r, &q); err != nil {
			fail(w, 400, "bad request")
			return
		}
		if err := q.validate(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if _, err := resolveHost(r.Context(), q.Host); err != nil {
			fail(w, 400, err.Error())
			return
		}
		j := a.jobm().start("iperf", func(ctx context.Context, j *Job) (any, error) { return a.runIperfTest(ctx, j, q) })
		writeJSON(w, 200, j.view())
	})
	api("/api/iperf/server", "GET|POST", func(w http.ResponseWriter, r *http.Request) {
		s := a.iperfSrv()
		if r.Method == "POST" {
			var req struct {
				Action   string `json:"action"` // start | stop
				Port     int    `json:"port"`
				AutoStop *bool  `json:"autoStop"`
				Bind     string `json:"bind"` // "" = all interfaces (default), else one adapter's IPv4
			}
			if err := readJSON(r, &req); err != nil {
				fail(w, 400, "bad request")
				return
			}
			switch req.Action {
			case "start":
				auto := true
				if req.AutoStop != nil {
					auto = *req.AutoStop
				}
				if req.Port == 0 {
					req.Port = 5201
				}
				if err := s.startOn(req.Port, auto, req.Bind); err != nil {
					fail(w, 400, err.Error())
					return
				}
			case "stop":
				s.stop("Stopped.")
			case "autostop":
				s.setAutoStop(req.AutoStop != nil && *req.AutoStop)
			default:
				fail(w, 400, "bad request")
				return
			}
		}
		writeJSON(w, 200, s.status())
	})
	api("/api/iperf/history", "GET", func(w http.ResponseWriter, r *http.Request) {
		es := loadIperfHistory(a.dir())
		ip := r.URL.Query().Get("ip")
		out := make([]IperfEntry, 0, len(es))
		for i := len(es) - 1; i >= 0; i-- { // newest first
			if ip == "" || es[i].PeerIP == ip {
				out = append(out, es[i])
			}
		}
		writeJSON(w, 200, map[string]any{"entries": out})
	})
	api("/api/iperf/targets", "GET", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"targets": a.iperfTargets()})
	})
}

// IperfTarget is a device offered in the Test tab's target list.
type IperfTarget struct {
	IP     string `json:"ip"`
	Name   string `json:"name"`
	Port   int    `json:"port"`
	Reason string `json:"reason,omitempty"` // "port 5201 open" | "tested before"
}

// iperfTargets: devices with port 5201 open first, then devices tested before, then the rest.
func (a *App) iperfTargets() []IperfTarget {
	_, _, hosts := a.sc().snapshot(-1)
	tested := map[string]bool{}
	for _, e := range loadIperfHistory(a.dir()) {
		if e.Role == "client" {
			tested[e.PeerIP] = true
		}
	}
	type ranked struct {
		t    IperfTarget
		rank int
	}
	var rs []ranked
	for _, h := range hosts {
		if h.Self || h.Offline || !h.is4() {
			continue
		}
		t := IperfTarget{IP: h.IP, Name: hostLabel(h), Port: 5201}
		rank := 2
		if h.hasOpen(5201) != nil {
			t.Reason, rank = "port 5201 open", 0
		} else if tested[h.IP] {
			t.Reason, rank = "tested before", 1
		}
		rs = append(rs, ranked{t, rank})
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].rank != rs[j].rank {
			return rs[i].rank < rs[j].rank
		}
		return ipLess(rs[i].t.IP, rs[j].t.IP)
	})
	out := make([]IperfTarget, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.t)
	}
	return out
}

func ipLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if len(pa[i]) != len(pb[i]) {
			return len(pa[i]) < len(pb[i])
		}
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}
