package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func r8Runs(def int) int {
	if n, _ := strconv.Atoi(os.Getenv("IPSCANNER_RANDOM")); n > 0 {
		return n
	}
	return def
}

// Every API route gets random JSON of random shapes. No route may panic, hang, answer 5xx for
// bad input, or answer something that is not JSON.
func TestR8RandomRequests(t *testing.T) {
	f := &checkFakes{internet: true}
	app, s := setupCheck(t, f)
	trayStart, trayStop := trayStartFn, trayStopFn
	trayStartFn, trayStopFn = func(func(cmd, arg string)) error { return nil }, func() {}
	app.watcher = newWatcher(app)
	defer func() {
		_ = app.watcher.apply(Settings{})
		app.watcher.stopScan()
		for i := 0; i < 100; i++ { // nothing may outlive the test's fake network
			app.sc().Stop()
			app.sc().Wait()
			m := app.jobm()
			m.mu.Lock()
			js := []*Job{}
			for _, j := range m.jobs {
				js = append(js, j)
			}
			m.mu.Unlock()
			for _, j := range js {
				j.cancel()
			}
			app.watcher.mu.Lock()
			busy := app.watcher.scanning
			app.watcher.mu.Unlock()
			if !busy && i > 3 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		trayStartFn, trayStopFn = trayStart, trayStop
	}()
	routes := r8Routes(t)
	if len(routes) < 40 {
		t.Fatalf("only %d routes found", len(routes))
	}
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	t.Logf("seed %d, %d routes", seed, len(routes))
	keys := r8Keys(t)
	cl := &http.Client{Timeout: 20 * time.Second}
	bad := map[string]int{}
	for i := 0; i < r8Runs(1500); i++ {
		rt := routes[r.Intn(len(routes))]
		var body []byte
		if rt.method == "POST" {
			if own := rt.keys; len(own) > 0 && r.Intn(5) > 0 {
				m := map[string]any{} // the route's own fields, with values it may not expect
				for _, k := range own {
					if r.Intn(5) > 0 {
						m[k] = r8Value(r, own, 1)
					}
				}
				body, _ = json.Marshal(m)
			} else {
				body, _ = json.Marshal(r8Value(r, keys, 0))
			}
			if r.Intn(12) == 0 && len(body) > 0 {
				body = body[:r.Intn(len(body))]
			}
		}
		q := ""
		for k := 0; k < r.Intn(4); k++ {
			q += "&" + keys[r.Intn(len(keys))] + "=" + r8Escape(r8String(r))
		}
		req, err := http.NewRequest(rt.method, s.URL+rt.path+"?x=1"+q, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("X-Token", "secret-token")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("seed %d: %s %s %.300s: %v", seed, rt.method, rt.path, body, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			bad[fmt.Sprintf("%s %s %d %.120s", rt.method, rt.path, resp.StatusCode, b)]++
		}
		if len(b) > 0 && !json.Valid(b) && !strings.Contains(resp.Header.Get("Content-Type"), "text/") {
			t.Errorf("%s %s: not JSON: %.100s", rt.method, rt.path, b)
		}
	}
	for k, n := range bad {
		t.Logf("5xx %dx %s", n, k)
	}
}

type r8Route struct {
	path, method string
	keys         []string // fields its handler reads
}

func r8Routes(t *testing.T) (out []r8Route) {
	src := ""
	fs, _ := filepath.Glob("*.go")
	for _, f := range fs {
		if !strings.HasSuffix(f, "_test.go") {
			b, _ := os.ReadFile(f)
			src += string(b) + "\n"
		}
	}
	tag := regexp.MustCompile("json:\"([a-zA-Z0-9]+)")
	for _, m := range regexp.MustCompile(`\bapi\("(/api/[^"]+)", "([A-Z|]+)", (?:a\.(\w+))?`).FindAllStringSubmatch(src, -1) {
		var ks []string
		if i := strings.Index(src, "func (a *App) "+m[3]+"("); m[3] != "" && i >= 0 {
			fn := src[i:]
			if e := strings.Index(fn, "\n}\n"); e > 0 {
				fn = fn[:e]
			}
			for _, k := range tag.FindAllStringSubmatch(fn, -1) {
				ks = append(ks, k[1])
			}
		}
		for _, me := range strings.Split(m[2], "|") {
			out = append(out, r8Route{m[1], me, ks})
		}
	}
	return out
}

func r8Keys(t *testing.T) (out []string) {
	re := regexp.MustCompile("json:\"([a-zA-Z0-9]+)")
	seen := map[string]bool{}
	fs, _ := filepath.Glob("*.go")
	for _, f := range fs {
		b, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}

func r8String(r *rand.Rand) string {
	pool := []string{"", "192.0.2.1", "192.0.2.20", "192.0.2.0/24", "192.0.2.1-50", "::1", "fe80::1%3", "..", "../../x", `\\a\b`, "C:\\", "1-65535", "0", "-1", "99999999999999999999",
		"NaN", "00:11:32:7A:44:C2", "ssh", "on", "off", "trace", "A", "PTR", "tcp", "udp", "certain", "nas", "<b>", "\x00", "é", strings.Repeat("x", 5000), "new", "delete", "switch", "readonly", "start", "stop", "Default"}
	return pool[r.Intn(len(pool))]
}

func r8Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

func r8Value(r *rand.Rand, keys []string, depth int) any {
	k := r.Intn(8)
	if depth == 0 && r.Intn(10) > 0 {
		k = 7
	}
	if depth > 3 && k > 5 {
		k = 0
	}
	switch k {
	case 0, 1:
		return r8String(r)
	case 2:
		return r.Intn(70000) - 100
	case 3:
		return []float64{1e308, -1, 0.5, 1e10}[r.Intn(4)]
	case 4:
		return r.Intn(2) == 0
	case 5:
		return nil
	case 6:
		l := []any{}
		for i := 0; i < r.Intn(4); i++ {
			l = append(l, r8Value(r, keys, depth+1))
		}
		return l
	}
	m := map[string]any{}
	for i := 0; i < 1+r.Intn(8); i++ {
		m[keys[r.Intn(len(keys))]] = r8Value(r, keys, depth+1)
	}
	return m
}

// Random networks over many scans: devices join, leave, change address, answer without a MAC and
// swap addresses, with restarts in between. A custom name and a Trusted mark belong to a MAC: a
// device with another MAC must never show them.
func TestR8MetaNeverMoves(t *testing.T) {
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	t.Logf("seed %d", seed)
	for round := 0; round < r8Runs(1500)/50; round++ {
		dir := t.TempDir()
		db := loadKnown(dir)
		owner := map[string]string{} // custom name -> MAC
		for scan := 0; scan < 12; scan++ {
			if scan > 0 && r.Intn(3) == 0 {
				if err := db.save(); err != nil {
					t.Fatal(err)
				}
				db = loadKnown(dir)
			}
			s := newScanner(db)
			ips := r.Perm(8)
			for d := 0; d < 6; d++ {
				if r.Intn(4) == 0 {
					continue
				}
				h := &Host{IP: "192.0.2." + itoa(10+ips[d]), MAC: fmt.Sprintf("00:11:32:00:00:%02X", d+1), Up: true, Ports: []Port{}}
				h.finalize()
				s.hosts[h.IP] = h
			}
			s.finish(t.Context(), false)
			for ip, h := range s.hosts {
				if h.Offline {
					continue
				}
				if h.Custom != "" && owner[h.Custom] != h.MAC {
					t.Fatalf("seed %d round %d scan %d: %s (%s) shows the name %q of %s", seed, round, scan, ip, h.MAC, h.Custom, owner[h.Custom])
				}
				if want := r8NameOf(owner, h.MAC); want != "" && h.Custom != want {
					t.Fatalf("seed %d round %d scan %d: %s lost its name %q (has %q)", seed, round, scan, h.MAC, want, h.Custom)
				}
				if r.Intn(6) == 0 && r8NameOf(owner, h.MAC) == "" {
					n := fmt.Sprintf("Name %d-%d", round, len(owner))
					if err := s.SetMeta(ip, n, ""); err != nil {
						t.Fatal(err)
					}
					owner[n] = h.MAC
				}
			}
		}
	}
}

func r8NameOf(owner map[string]string, mac string) string {
	for n, m := range owner {
		if m == mac {
			return n
		}
	}
	return ""
}
