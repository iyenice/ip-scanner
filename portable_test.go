package main

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// IP Scanner is portable: the data folder is the exe folder or nothing.
func TestDataDirIsExeFolderOrNothing(t *testing.T) {
	d := t.TempDir()
	if got, ok := dataDirFor(d); !ok || got != d {
		t.Fatalf("writable folder: %q %v", got, ok)
	}
	if got, ok := dataDirFor(filepath.Join(d, "does-not-exist")); ok || got != "" {
		t.Fatalf("unwritable folder must give no folder at all, got %q %v", got, ok)
	}
}

// The source must not name any folder outside the exe folder for writing.
func TestNoWritesOutsideExeFolder(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		src := string(b)
		for _, bad := range []string{"UserConfigDir", "UserCacheDir", "UserHomeDir", "MkdirTemp", "CreateTemp", `Getenv("APPDATA")`, `Getenv("TEMP")`} {
			if strings.Contains(src, bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
		// os.TempDir is allowed in exactly one place: deleting the pre-1.3.1 Edge profile.
		if n := strings.Count(src, "os.TempDir()"); n > 0 && !(f == "main.go" && n == 1 && strings.Contains(src, "func removeLegacyTempProfile")) {
			t.Errorf("%s uses os.TempDir() %d time(s)", f, n)
		}
	}
	if args := strings.Join(edgeArgs("http://x", filepath.Join("X", windowDirName)), " "); !strings.Contains(args, "--user-data-dir="+filepath.Join("X", windowDirName)) {
		t.Errorf("edge profile not in the given folder: %s", args)
	}
}

func TestExportCSVNextToExe(t *testing.T) {
	app, srv := newTestApp(t)
	opened := ""
	old := shellOpenFn
	shellOpenFn = func(p string) error { opened = p; return nil }
	defer func() { shellOpenFn = old }()
	post := func(name, body string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/export/csv", strings.NewReader(body))
		req.Header.Set("X-Token", "secret-token")
		req.Header.Set("X-Name", name)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := post("IPScanner-2026-12-12-160501.csv", "a,b\r\n1,2\r\n"); c != 200 {
		t.Fatalf("status %d", c)
	}
	want := filepath.Join(app.topDir(), exportsDir, "IPScanner-2026-12-12-160501.csv")
	if b, err := os.ReadFile(want); err != nil || string(b) != "a,b\r\n1,2\r\n" {
		t.Fatalf("file: %q %v", b, err)
	}
	if opened != filepath.Join(app.topDir(), exportsDir) {
		t.Errorf("opened %q", opened)
	}
	for _, bad := range []string{`..\evil.csv`, "../x.csv", "IPScanner-2026-12-12-1605.exe", `C:\x.csv`, ""} {
		if c := post(bad, "x"); c != 400 {
			t.Errorf("name %q: status %d, want 400", bad, c)
		}
	}
}

// A remembered adapter that is no longer there must not leave the app without a network.
func TestSelectAdaptersStaleChoiceFallsBack(t *testing.T) {
	all := []Adapter{{ID: "Wi-Fi", IP: "192.168.2.40", Gateway: "192.168.2.1"}, {ID: "vEthernet", IP: "172.20.0.1"}}
	// the first-ranked adapter with a gateway, as the window picks; not every adapter
	// (Hyper-V, Docker, WSL, VPN would be scanned too).
	if got := selectAdapters(all, []string{"Ethernet"}); len(got) != 1 || got[0].ID != "Wi-Fi" {
		t.Fatalf("stale choice: got %+v, want only Wi-Fi", got)
	}
	ranked := []Adapter{{ID: "vEthernet (WSL)", IP: "172.20.0.1"}, {ID: "Tailscale", IP: "100.64.0.2"}, {ID: "Ethernet 2", IP: "10.0.0.5", Gateway: "10.0.0.1"}}
	if got := selectAdapters(ranked, []string{"Gone"}); len(got) != 1 || got[0].ID != "Ethernet 2" {
		t.Fatalf("stale choice prefers an adapter with a gateway: %+v", got)
	}
	if got := selectAdapters(ranked[:2], []string{"Gone"}); len(got) != 1 || got[0].ID != "vEthernet (WSL)" {
		t.Fatalf("no gateway anywhere: first-ranked: %+v", got)
	}
	for _, ids := range [][]string{nil, {"*"}, {"Ethernet", "*"}} {
		if got := selectAdapters(ranked, ids); len(got) != 3 {
			t.Fatalf("%v must mean all: %d", ids, len(got))
		}
	}
	if got := selectAdapters(all, []string{"Wi-Fi"}); len(got) != 1 || got[0].ID != "Wi-Fi" {
		t.Fatalf("valid choice: %+v", got)
	}
	if got := selectAdapters(nil, []string{"Ethernet"}); len(got) != 0 {
		t.Fatalf("no adapters at all: %+v", got)
	}
	r := judgeConnection(&selectAdapters(all, []string{"Ethernet"})[0], nil, nil)
	if r.Status == stFail {
		t.Fatalf("connection judged as failed: %+v", r)
	}
}

func TestGameConsoles(t *testing.T) {
	ps := &Host{IP: "192.168.2.19", MAC: "0C:70:43:00:00:19", Vendor: "Sony"}
	ps.finalize()
	if ps.Type != typeConsole || ps.Model != "PlayStation" {
		t.Errorf("PlayStation: type %q model %q", ps.Type, ps.Model)
	}
	tv := &Host{IP: "192.168.2.80", MAC: "AC:9B:0A:00:00:01", Vendor: "Sony"}
	tv.finalize()
	if tv.Type != typeTV {
		t.Errorf("Sony TV: type %q, want tv", tv.Type)
	}
	nin := &Host{IP: "192.168.2.81", MAC: "00:09:BF:00:00:01", Vendor: "Nintendo"}
	nin.finalize()
	xb := &Host{IP: "192.168.2.82", Names: []NameEntry{{Name: "XBOX-SeriesX", Source: "netbios"}}, Vendor: "Microsoft"}
	xb.finalize()
	if nin.Type != typeConsole || xb.Type != typeConsole {
		t.Errorf("Nintendo %q, Xbox %q", nin.Type, xb.Type)
	}
	if typeLabels[typeConsole] != "Game console" {
		t.Error("label missing")
	}
}

// A watched device must stay pingable while a new scan has emptied the device
// list; addresses outside this PC's networks stay refused.
func TestPingAllowedOnLocalNetwork(t *testing.T) {
	app, srv := newTestApp(t)
	oldA, oldI := adaptersFn, icmpFn
	defer func() { adaptersFn, icmpFn = oldA, oldI }()
	adaptersFn = func() []Adapter {
		return []Adapter{{ID: "Ethernet", IP: "192.168.2.40", Bits: 24, Prefix: "192.168.2.0/24", Gateway: "192.168.2.1"}}
	}
	icmpFn = func(netip.Addr, time.Duration) (int, bool) { return 1, true }
	app.currentAdapters(true)
	get := func(ip string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/api/ping?ip="+ip, nil)
		req.Header.Set("X-Token", "secret-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := get("192.168.2.245"); c != 200 {
		t.Errorf("LAN device not in results: status %d, want 200", c)
	}
	for _, ip := range []string{"10.9.9.9", "93.184.216.34", "not-an-ip", "fe80::1"} {
		if c := get(ip); c != 400 {
			t.Errorf("%s: status %d, want 400", ip, c)
		}
	}
}
