package main

// Windows qualification kit, shared part. Not part of the product: test code only.
//
// Build:  GOOS=windows GOARCH=amd64 go test -c -o IPScanner-qual.exe .
// Run:    set IPSCANNER_WINQUAL=1  &&  IPScanner-qual.exe -test.run "^TestQual" -test.v
//         (add IPSCANNER_WINQUAL_INTERNET=1 for the traceroute toward 1.1.1.1)
//
// Every check writes one line "PASS|FAIL|SKIPPED(reason)  name: measured values" to
// winqual-results.txt next to the test exe. Scratch files go to winqual-work\ next to it and are
// removed afterwards. Nothing is written anywhere else (no t.TempDir: that is the system temp).
// Without IPSCANNER_WINQUAL=1 every TestQual test skips. The file-safety tests in this file also
// run on Linux/macOS (useful as a dry run); the native ones are in winqual_windows_test.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var qualMu sync.Mutex

func qualOn() bool { return os.Getenv("IPSCANNER_WINQUAL") == "1" }

// qualExeDir: the folder of the running test exe.
func qualExeDir(t *testing.T) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(exe)
}

// qualLine appends one result line to winqual-results.txt next to the test exe.
func qualLine(t *testing.T, line string) {
	qualMu.Lock()
	defer qualMu.Unlock()
	p := filepath.Join(qualExeDir(t), "winqual-results.txt")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Logf("cannot write %s: %v", p, err)
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
	t.Log(line)
}

// qualCheck runs one check and records PASS / FAIL / SKIPPED(reason) with what it measured.
type qrec struct {
	t     *testing.T
	notes []string
	skip  string
}

func (r *qrec) note(format string, a ...any) { r.notes = append(r.notes, fmt.Sprintf(format, a...)) }
func (r *qrec) skipf(format string, a ...any) {
	r.skip = fmt.Sprintf(format, a...)
	r.t.Skip(r.skip)
}

func qualCheck(t *testing.T, name string, fn func(t *testing.T, r *qrec)) {
	t.Helper()
	if !qualOn() {
		t.Skip("set IPSCANNER_WINQUAL=1 to run the Windows qualification checks")
	}
	t.Run(name, func(t *testing.T) {
		r := &qrec{t: t}
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("panic: %v", p)
				r.note("panic: %v", p)
			}
			status := "PASS"
			switch {
			case t.Failed():
				status = "FAIL"
			case t.Skipped():
				status = "SKIPPED(" + r.skip + ")"
			}
			qualLine(t, fmt.Sprintf("%-8s %s: %s", status, name, strings.Join(r.notes, "; ")))
		}()
		fn(t, r)
	})
}

// qualDir makes a scratch folder under winqual-work next to the exe; removed when the test ends.
func qualDir(t *testing.T, name string) string {
	d := filepath.Join(qualExeDir(t), "winqual-work", name+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.RemoveAll(d)
		os.Remove(filepath.Join(qualExeDir(t), "winqual-work")) // only when empty
	})
	return d
}

// qualChild starts this test exe again as a helper process (see TestQualChild).
func qualChild(t *testing.T, mode, dir string, extra ...string) *exec.Cmd {
	exe, _ := os.Executable()
	c := exec.Command(exe, "-test.run", "^TestQualChild$", "-test.v")
	c.Env = append(os.Environ(), "IPSCANNER_QUAL_CHILD="+mode, "IPSCANNER_QUAL_DIR="+dir, "IPSCANNER_QUAL_PPID="+strconv.Itoa(os.Getpid()))
	c.Env = append(c.Env, extra...)
	// Q-1: never leave a helper running, whatever happens to this check.
	t.Cleanup(func() {
		if c.Process != nil {
			_ = c.Process.Kill()
			if c.ProcessState == nil {
				_ = c.Wait()
			}
		}
	})
	return c
}

// qualChildDeadline: a helper exits by itself after this long, or as soon as its parent has
// gone (Q-1), so a crashed or killed parent never leaves helpers saving or holding the lock.
const qualChildDeadline = 60 * time.Second

func qualProcessAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	defer p.Release()
	if runtime.GOOS == "windows" {
		return true // FindProcess opened the process: it is still there
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// qualResultsPath: winqual-results.txt next to the test exe ("" if unknown).
func qualResultsPath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "winqual-results.txt")
}

const qualRunHeader = "== IP Scanner " + appVersion + " qualification run "

// qualRunStart / qualRunEnd (from TestMain) frame one run in winqual-results.txt and end it
// with the totals.
func qualRunStart() {
	if !qualOn() || os.Getenv("IPSCANNER_QUAL_CHILD") != "" {
		return
	}
	if f, err := os.OpenFile(qualResultsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintln(f, qualRunHeader+time.Now().Format("2006-01-02 15:04:05"))
		f.Close()
	}
}

func qualRunEnd() {
	if !qualOn() || os.Getenv("IPSCANNER_QUAL_CHILD") != "" {
		return
	}
	p := qualResultsPath()
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	lines := strings.Split(string(b), "\n")
	start := 0
	for i, l := range lines {
		if strings.HasPrefix(l, qualRunHeader) {
			start = i
		}
	}
	var pass, fail, skip int
	for _, l := range lines[start:] {
		switch {
		case strings.HasPrefix(l, "PASS"):
			pass++
		case strings.HasPrefix(l, "FAIL"):
			fail++
		case strings.HasPrefix(l, "SKIPPED"):
			skip++
		}
	}
	if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "TOTAL: %d PASS, %d FAIL, %d SKIPPED\n", pass, fail, skip)
		f.Close()
	}
}

func qualWatchParent() {
	ppid, _ := strconv.Atoi(os.Getenv("IPSCANNER_QUAL_PPID"))
	end := time.Now().Add(qualChildDeadline)
	go func() {
		for time.Now().Before(end) {
			if ppid > 0 && !qualProcessAlive(ppid) {
				os.Exit(4)
			}
			time.Sleep(500 * time.Millisecond)
		}
		os.Exit(3)
	}()
}

// TestQualChild is the helper process: "saveloop" saves one file as fast as it can until killed;
// "lock" takes the folder lock as computer IPSCANNER_QUAL_PC, reports it and holds it until the
// file "stop" appears in the folder (clean exit) or it is killed.
func TestQualChild(t *testing.T) {
	mode, dir := os.Getenv("IPSCANNER_QUAL_CHILD"), os.Getenv("IPSCANNER_QUAL_DIR")
	if mode == "" || dir == "" {
		t.Skip("helper process for the qualification checks")
	}
	qualWatchParent()
	switch mode {
	case "saveloop":
		p := filepath.Join(dir, knownFile)
		for i := 0; ; i++ {
			_ = writeJSONAtomic(p, map[string]any{"i": i, "pad": strings.Repeat("x", 4096+i%8192)})
		}
	case "lock":
		pc := os.Getenv("IPSCANNER_QUAL_PC")
		<-time.After(time.Until(qualStartAt()))
		other, stop := acquireFolderLockAs(dir, pc, time.Now())
		role := "WRITER"
		if other != nil {
			role = "READONLY"
		}
		os.WriteFile(filepath.Join(dir, "role-"+pc), []byte(role), 0o644)
		for {
			if _, err := os.Stat(filepath.Join(dir, "stop-"+pc)); err == nil {
				if stop != nil {
					stop()
				}
				os.WriteFile(filepath.Join(dir, "done-"+pc), []byte("ok"), 0o644)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// qualStartAt: the common start moment for helper processes (IPSCANNER_QUAL_AT, unix ms).
func qualStartAt() time.Time {
	ms, _ := strconv.ParseInt(os.Getenv("IPSCANNER_QUAL_AT"), 10, 64)
	return time.UnixMilli(ms)
}

func qualWaitFile(p string, d time.Duration) (string, bool) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if b, err := os.ReadFile(p); err == nil {
			return string(b), true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "", false
}

// ---- file safety (real file system of the folder the qual exe is in)

func TestQualFiles(t *testing.T) {
	qualCheck(t, "files: 50 concurrent saves of one file", func(t *testing.T, r *qrec) {
		d := qualDir(t, "concurrent")
		p := filepath.Join(d, knownFile)
		var wg sync.WaitGroup
		var mu sync.Mutex
		var sharing, other, logged int
		var otherErrs []string
		oldLog := saveErrorFn
		saveErrorFn = func(string, error) { mu.Lock(); logged++; mu.Unlock() }
		defer func() { saveErrorFn = oldLog }()
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if err := writeJSONAtomic(p, map[string]any{"i": i, "pad": strings.Repeat("y", 1000*i)}); err != nil {
					mu.Lock()
					if renameRetryable(err) {
						sharing++ // the rename was retried and refused (another save held the file)
					} else {
						other++
						otherErrs = append(otherErrs, err.Error())
					}
					mu.Unlock()
				}
			}(i)
		}
		wg.Wait()
		var v map[string]any
		b, _ := os.ReadFile(p)
		parses := json.Unmarshal(b, &v) == nil
		tmp, _ := filepath.Glob(filepath.Join(d, "*.tmp"))
		// Q-3: counts, and FAIL unless every failure was a retried, logged sharing refusal that
		// left a whole file behind.
		r.note("saved %d/50, refused after retries (sharing) %d, other errors %d, failures logged %d, temp files left %d, final file parses %v", 50-sharing-other, sharing, other, logged, len(tmp), parses)
		if other > 0 {
			t.Errorf("saves failed for other reasons: %v", otherErrs)
		}
		if logged != sharing+other {
			t.Errorf("%d failed saves, %d logged", sharing+other, logged)
		}
		if !parses {
			t.Errorf("final file does not parse (%d bytes)", len(b))
		}
		if len(tmp) != 0 {
			t.Errorf("temp files left: %v", tmp)
		}
	})
	qualCheck(t, "files: concurrent read-modify-write through the store APIs", func(t *testing.T, r *qrec) {
		d := qualDir(t, "rmw")
		k := loadKnown(d)
		var wg sync.WaitGroup
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				h := &Host{IP: "10.1.0." + strconv.Itoa(i+1), MAC: fmt.Sprintf("00:11:22:00:01:%02X", i)}
				k.setMeta(h, "dev-"+strconv.Itoa(i), "")
				_ = k.save()
			}(i)
		}
		wg.Wait()
		_ = k.save()
		k2 := loadKnown(d)
		n := 0
		for _, dv := range k2.Devices {
			if strings.HasPrefix(dv.Custom, "dev-") {
				n++
			}
		}
		app := &App{dataDir: d}
		for i := 0; i < 30; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				app.recordIperf(IperfEntry{T: time.Now().Add(time.Duration(i) * time.Millisecond), PeerIP: "10.1.0.1", Seconds: 1, AvgMbps: float64(i + 1)})
			}(i)
		}
		wg.Wait()
		ih := loadIperfHistory(d)
		r.note("known devices kept %d/40, iPerf3 entries kept %d/30", n, len(ih))
		if n != 40 || len(ih) != 30 {
			t.Error("updates lost")
		}
	})
	qualCheck(t, "files: save loop killed mid-write (x3)", func(t *testing.T, r *qrec) {
		d := qualDir(t, "kill")
		p := filepath.Join(d, knownFile)
		for round := 0; round < 3; round++ {
			c := qualChild(t, "saveloop", d)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Duration(700+round*300) * time.Millisecond)
			c.Process.Kill()
			c.Wait()
			b, err := os.ReadFile(p)
			var v map[string]any
			if err != nil || json.Unmarshal(b, &v) != nil {
				t.Errorf("round %d: file does not parse after the kill (%d bytes, %v)", round, len(b), err)
				continue
			}
			r.note("round %d: file parses, i=%v", round, v["i"])
		}
		tmp, _ := filepath.Glob(filepath.Join(d, "*.tmp"))
		r.note("temp files left by the kills %d (removed at the next start when older than 10 min)", len(tmp))
		for _, f := range tmp {
			if !isOwnTemp(filepath.Base(f)) {
				t.Errorf("temp file the sweep would not recognise: %s", f)
			}
			os.Chtimes(f, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
		}
		if left := sweepTemps(d, time.Now()); len(left) != len(tmp) {
			t.Errorf("sweep removed %d of %d", len(left), len(tmp))
		}
	})
	qualCheck(t, "files: damaged file kept, 3 times, no copy overwritten", func(t *testing.T, r *qrec) {
		d := qualDir(t, "corrupt")
		p := filepath.Join(d, knownFile)
		for i := 0; i < 3; i++ {
			os.WriteFile(p, []byte(`{"devices":{"broken-`+strconv.Itoa(i)), 0o644)
			loadKnown(d)
		}
		m, _ := filepath.Glob(p + ".corrupt-*")
		seen := map[string]bool{}
		for _, f := range m {
			b, _ := os.ReadFile(f)
			seen[string(b)] = true
		}
		r.note("copies %d, distinct %d", len(m), len(seen))
		if len(m) != 3 || len(seen) != 3 {
			t.Error("a damaged copy was lost or overwritten")
		}
	})
	qualCheck(t, "lock: two processes at once, stale takeover after a kill, clean exit", func(t *testing.T, r *qrec) {
		d := qualDir(t, "lock")
		at := strconv.FormatInt(time.Now().Add(1500*time.Millisecond).UnixMilli(), 10)
		a := qualChild(t, "lock", d, "IPSCANNER_QUAL_PC=QUAL-A", "IPSCANNER_QUAL_AT="+at)
		b := qualChild(t, "lock", d, "IPSCANNER_QUAL_PC=QUAL-B", "IPSCANNER_QUAL_AT="+at)
		if a.Start() != nil || b.Start() != nil {
			t.Fatal("cannot start helper processes")
		}
		ra, oka := qualWaitFile(filepath.Join(d, "role-QUAL-A"), 20*time.Second)
		rb, okb := qualWaitFile(filepath.Join(d, "role-QUAL-B"), 20*time.Second)
		r.note("simultaneous start: A=%s B=%s", ra, rb)
		if !oka || !okb || (ra == "WRITER") == (rb == "WRITER") {
			t.Errorf("want exactly one writer: A=%q B=%q", ra, rb)
		}
		writer, reader, wname, rname := a, b, "QUAL-A", "QUAL-B"
		if rb == "WRITER" {
			writer, reader, wname, rname = b, a, "QUAL-B", "QUAL-A"
		}
		// Kill the writer: its lock stays; it is stale only after 3 minutes without a heartbeat.
		writer.Process.Kill()
		writer.Wait()
		l := readFolderLock(d)
		if l == nil || l.Computer != wname {
			t.Fatalf("killed writer's lock %+v", l)
		}
		if other, _ := acquireFolderLockAs(d, "QUAL-C", time.Now()); other == nil {
			t.Error("a fresh lock of a killed process was taken over before 3 minutes")
		}
		// Age it as 4 minutes without a heartbeat would (this check does not wait 3 minutes).
		l.Heartbeat = time.Now().Add(-4 * time.Minute)
		writeJSONAtomicAlways(filepath.Join(d, lockFileName), l)
		other, stop := acquireFolderLockAs(d, "QUAL-C", time.Now())
		if other != nil {
			t.Error("stale lock not taken over")
		} else {
			r.note("stale lock taken over by QUAL-C")
			stop()
		}
		if _, err := os.Stat(filepath.Join(d, lockFileName)); !os.IsNotExist(err) {
			t.Error("lock not removed after a clean exit")
		}
		// A clean exit of the read-only one leaves nothing behind either.
		os.WriteFile(filepath.Join(d, "stop-"+rname), []byte("1"), 0o644)
		if _, ok := qualWaitFile(filepath.Join(d, "done-"+rname), 10*time.Second); !ok {
			t.Error("helper did not exit cleanly")
		}
		reader.Wait()
		// And a writer that exits cleanly removes its lock.
		at = strconv.FormatInt(time.Now().UnixMilli(), 10)
		e := qualChild(t, "lock", d, "IPSCANNER_QUAL_PC=QUAL-E", "IPSCANNER_QUAL_AT="+at)
		e.Start()
		re, _ := qualWaitFile(filepath.Join(d, "role-QUAL-E"), 20*time.Second)
		os.WriteFile(filepath.Join(d, "stop-QUAL-E"), []byte("1"), 0o644)
		qualWaitFile(filepath.Join(d, "done-QUAL-E"), 10*time.Second)
		e.Wait()
		_, err := os.Stat(filepath.Join(d, lockFileName))
		r.note("clean-exit writer %s, lock removed %v", re, os.IsNotExist(err))
		if re != "WRITER" || !os.IsNotExist(err) {
			t.Error("clean exit")
		}
	})
	qualCheck(t, "profiles: A->B->A during a monitor tick and a type correction, no cross-profile files", func(t *testing.T, r *qrec) {
		root := qualDir(t, "profiles")
		oi, oa, oad, ou := icmpFn, arpFn, adaptersFn, udpAskFn
		defer func() { icmpFn, arpFn, adaptersFn, udpAskFn = oi, oa, oad, ou }()
		// Q-2: nothing leaves this PC in this check (the monitor's router DNS probe included).
		udpAskFn = func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool) {
			return nil, false
		}
		adaptersFn = func() []Adapter {
			return []Adapter{{ID: "Ethernet", Kind: "Ethernet", IP: "192.0.2.42", Bits: 24, Prefix: "192.0.2.0/24", Gateway: "192.0.2.1", Range: "192.0.2.1 - 192.0.2.3"}}
		}
		arpFn = func(netip.Addr, netip.Addr) (string, bool) { return "", false }
		icmpFn = func(netip.Addr, time.Duration) (int, bool) { time.Sleep(300 * time.Millisecond); return 1, true }
		app := &App{token: "x", dataDir: root, nextToExe: true, settings: defaultSettings()}
		pf, err := loadProfiles(root)
		if err != nil {
			t.Fatal(err)
		}
		app.rootDir, app.profiles = root, pf
		app.dataDir = profileDir(root, "home")
		app.scanner = app.newScannerFor(app.dataDir)
		app.monitor = newMonitor(app)
		app.monitor.setDir(app.dataDir)
		if _, err := app.createProfile("Office"); err != nil {
			t.Fatal(err)
		}
		app.switchProfile("home", "")
		hA := &Host{IP: "192.0.2.10", MAC: "00:11:22:00:00:0A", Vendor: "Acme", Up: true, PortsScanned: true, Ports: []Port{{Port: 80}}}
		hA.finalize()
		sA := app.sc()
		sA.mu.Lock()
		sA.hosts[hA.IP] = hA
		sA.mu.Unlock()
		done := make(chan struct{})
		go func() { app.monitor.tick(time.Now()); close(done) }()
		time.Sleep(100 * time.Millisecond)
		app.switchProfile("office", "")
		_ = sA.SetType(hA.IP, typeCamera) // a correction on home's scanner while office is active
		app.switchProfile("home", "")
		<-done
		app.switchProfile("office", "")
		app.monitor.tick(time.Now())
		officeKnown := loadKnown(profileDir(root, "office"))
		homeKnown := loadKnown(profileDir(root, "home"))
		om, _ := filepath.Glob(filepath.Join(profileDir(root, "office"), monitorDir, "*"))
		r.note("office devices %d, home devices %d, office monitor files %d", len(officeKnown.Devices), len(homeKnown.Devices), len(om))
		if officeKnown.Devices["mac:00:11:22:00:00:0A"] != nil {
			t.Error("home's device correction landed in office")
		}
		if d := homeKnown.Devices["mac:00:11:22:00:00:0A"]; d == nil || d.Type != typeCamera {
			t.Error("home's correction lost")
		}
		if len(om) != 1 {
			t.Errorf("office monitor files %d (want only its own tick)", len(om))
		}
	})
	qualCheck(t, "files: platform", func(t *testing.T, r *qrec) {
		r.note("GOOS=%s GOARCH=%s Go %s, exe folder %s", runtime.GOOS, runtime.GOARCH, runtime.Version(), qualExeDir(t))
	})
}
