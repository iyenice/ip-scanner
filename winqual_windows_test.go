//go:build windows

package main

// Windows qualification kit, native part: the REAL Windows calls of the product code,
// with what they measured and, where possible, a cross-check against Windows' own tools
// (ipconfig, arp, ver, netsh). Gated by IPSCANNER_WINQUAL=1; see winqual_test.go.

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func qualCmd(name string, args ...string) string {
	out, _ := qualCmdRC(name, args...)
	return out
}

// qualCmdRC also gives the exit code (-1 = could not run): decisions use the exit code, never
// the wording, which depends on the Windows display language (Q-3).
func qualCmdRC(name string, args ...string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	b, err := c.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(b), ee.ExitCode()
		}
		return string(b), -1
	}
	return string(b), 0
}

// qualGateway: the first-ranked adapter with a gateway.
func qualGateway(t *testing.T, r *qrec) (Adapter, netip.Addr) {
	for _, a := range platformAdapters() {
		if g, err := netip.ParseAddr(a.Gateway); err == nil && g.Is4() {
			return a, g
		}
	}
	r.skipf("no adapter with an IPv4 gateway")
	return Adapter{}, netip.Addr{}
}

func TestQualNative(t *testing.T) {
	qualCheck(t, "RtlGetVersion", func(t *testing.T, r *qrec) {
		v := platformOSVersion()
		ver := strings.TrimSpace(qualCmd("cmd", "/c", "ver"))
		r.note("%q; ver says %q", v, ver)
		i := strings.Index(v, "build ")
		if i < 0 || !strings.Contains(ver, strings.TrimSuffix(v[i+6:], ")")) {
			t.Error("build number differs from ver")
		}
	})
	qualCheck(t, "GetAdaptersInfo (adapters)", func(t *testing.T, r *qrec) {
		ads := platformAdapters()
		ipc := qualCmd("ipconfig", "/all")
		if len(ads) == 0 {
			t.Fatal("no adapters")
		}
		for _, a := range ads {
			r.note("%s [%s, exposure %s] ip %s/%d gw %q mac %s idx %d", a.ID, a.Kind, exposureKind(a), a.IP, a.Bits, a.Gateway, a.MAC, a.Index)
			if !strings.Contains(ipc, a.IP) {
				t.Errorf("%s not in ipconfig /all", a.IP)
			}
			if a.Gateway != "" && !strings.Contains(ipc, a.Gateway) {
				t.Errorf("gateway %s not in ipconfig /all", a.Gateway)
			}
		}
	})
	qualCheck(t, "SendARP to the gateway", func(t *testing.T, r *qrec) {
		a, g := qualGateway(t, r)
		mac, ok := platformARP(g, a.addr())
		arp := strings.ToLower(qualCmd("arp", "-a", g.String()))
		r.note("gateway %s -> %q ok=%v", g, mac, ok)
		if !ok {
			t.Fatal("no ARP answer from the gateway")
		}
		if !strings.Contains(arp, strings.ToLower(strings.ReplaceAll(mac, ":", "-"))) {
			t.Errorf("arp -a does not list %s", mac)
		}
	})
	qualCheck(t, "IcmpSendEcho to 127.0.0.1 and the gateway", func(t *testing.T, r *qrec) {
		ms, ok := platformPing(netip.MustParseAddr("127.0.0.1"), time.Second)
		r.note("127.0.0.1 %d ms ok=%v", ms, ok)
		if !ok {
			t.Error("loopback ping failed")
		}
		ad, g := qualGateway(t, r)
		var got []int
		for i := 0; i < 5; i++ {
			if ms, ok := platformPing(g, time.Second); ok {
				got = append(got, ms)
			}
		}
		r.note("gateway %s: %d/5 answered %v ms (compare: ping -n 5 %s)", g, len(got), got, g)
		if len(got) == 0 {
			// R3-3: a router that answers ARP but not ping blocks ping; only a gateway that
			// answers neither is a failure.
			if mac, ok := platformARP(g, ad.addr()); ok {
				r.skipf("the gateway answers ARP (%s) but blocks ping", mac)
			}
			t.Error("the gateway answered neither ARP nor ping")
		}
	})
	qualCheck(t, "IcmpSendEcho with TTL 1..3 toward 1.1.1.1 (traceroute)", func(t *testing.T, r *qrec) {
		if os.Getenv("IPSCANNER_WINQUAL_INTERNET") != "1" {
			r.skipf("internet check: set IPSCANNER_WINQUAL_INTERNET=1")
		}
		_, g := qualGateway(t, r)
		answered := 0
		for ttl := 1; ttl <= 3; ttl++ {
			from, ms, reached, ok := platformICMPTTL(netip.MustParseAddr("1.1.1.1"), ttl, 2*time.Second)
			r.note("ttl %d: %s %d ms reached=%v ok=%v", ttl, from, ms, reached, ok)
			if ok {
				answered++
			}
			if ttl == 1 && ok && from != g {
				r.note("hop 1 is not the gateway %s (compare: tracert -d -h 3 1.1.1.1)", g)
			}
		}
		if answered == 0 {
			t.Error("no hop answered (Q-3: 0 replies is a failure)")
		}
	})
	qualCheck(t, "GetIpNetTable2 IPv4 and IPv6 neighbours, Icmp6SendEcho2 to ff02::1", func(t *testing.T, r *qrec) {
		v4 := -1
		var tbl unsafe.Pointer
		if rc, _, _ := procGetIpNetTable2.Call(2, uintptr(unsafe.Pointer(&tbl))); rc == 0 && tbl != nil {
			v4 = int(*(*uint32)(tbl))
			procFreeMibTable.Call(uintptr(tbl))
		}
		before := len(platformNeighbors6())
		a, _ := qualGateway(t, r)
		platformPing6Multicast(a.Index)
		time.Sleep(time.Second)
		after := platformNeighbors6()
		r.note("IPv4 rows %d (compare: arp -a), IPv6 neighbours %d before / %d after ff02::1 on %s (compare: netsh interface ipv6 show neighbors)", v4, before, len(after), a.ID)
		for _, n := range after {
			if !n.IP.IsValid() || n.MAC == "" {
				t.Errorf("incomplete IPv6 neighbour %+v", n)
			}
		}
		if v4 < 1 {
			t.Error("no IPv4 neighbour table")
		}
	})
	qualCheck(t, "GetNetworkParams (DNS servers)", func(t *testing.T, r *qrec) {
		dns := platformDNSServers()
		ipc := qualCmd("ipconfig", "/all")
		r.note("%v", dns)
		if len(dns) == 0 {
			t.Error("no DNS servers")
		}
		for _, d := range dns {
			if !strings.Contains(ipc, d) {
				t.Errorf("%s not in ipconfig /all", d)
			}
		}
	})
	qualCheck(t, "NetShareEnum on 127.0.0.1", func(t *testing.T, r *qrec) {
		sh, err := platformShares("127.0.0.1")
		var names []string
		for _, s := range sh {
			names = append(names, s.Name)
		}
		r.note("shares %v err %v (compare: net share)", names, err)
		if err != nil && !errors.Is(err, errAccessDenied) {
			t.Error(err)
		}
	})
	qualCheck(t, "GetSystemTimes / GlobalMemoryStatusEx / GetProcessTimes / K32GetProcessMemoryInfo / GetIfEntry2", func(t *testing.T, r *qrec) {
		c1, ok1 := platformCPUTimes()
		s1, oks1 := platformSelfCPU()
		x := 0
		for end := time.Now().Add(time.Second); time.Now().Before(end); x++ {
		}
		c2, ok2 := platformCPUTimes()
		s2, oks2 := platformSelfCPU()
		if !ok1 || !ok2 || !oks1 || !oks2 {
			t.Fatal("CPU time calls failed")
		}
		dt, di := c2.total-c1.total, c2.idle-c1.idle
		busy := -1.0
		if dt > 0 && di <= dt {
			busy = 100 * float64(dt-di) / float64(dt)
		}
		r.note("system busy %.0f%% over 1 s (compare: Task Manager), own CPU +%.2f s", busy, float64(s2-s1)/1e7)
		if busy < 0 || busy > 100 || s2 <= s1 {
			t.Error("implausible CPU figures")
		}
		tot, av, ok := platformMemStatus()
		self := platformSelfMem()
		r.note("memory %.1f GB total, %.1f GB free, own working set %.1f MB", float64(tot)/1e9, float64(av)/1e9, float64(self)/1e6)
		if !ok || tot < 1<<30 || av > tot || self < 1<<20 || self > 4<<30 {
			t.Error("implausible memory figures")
		}
		a, _ := qualGateway(t, r)
		ic := platformIfCounters([]int{a.Index})
		if len(ic) != 1 || !ic[0].Up || ic[0].InBytes == 0 {
			t.Errorf("interface counters %+v", ic)
		} else {
			r.note("%s up, in %d B, out %d B, link %d bit/s (compare: Get-NetAdapterStatistics)", ic[0].Name, ic[0].InBytes, ic[0].OutBytes, ic[0].RxSpeed)
		}
	})
	qualCheck(t, "wlanapi open / enum / connection / BSS list", func(t *testing.T, r *qrec) {
		h, err := wlanOpen()
		if err != nil {
			r.skipf("no Wi-Fi service (%v)", err)
		}
		ifs := wlanInterfaces(h)
		procWlanCloseHandle.Call(h, 0)
		if len(ifs) == 0 {
			r.skipf("no Wi-Fi adapter")
		}
		w := platformWifi(false)
		// Q-3: netsh's output in the console code page mangles non-ASCII SSIDs; read it as UTF-8.
		ns := qualCmd("powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; netsh wlan show interfaces")
		r.note("adapter %q, location blocked %v, connected %v, networks seen %d", ifs[0].desc, w.LocationBlocked, w.Connected, len(w.Networks))
		if c := w.Current; c != nil {
			r.note("SSID %q BSSID %s %s ch %d %d MHz, %d dBm, %d/%d Mbit/s, %s (compare: netsh wlan show interfaces)", c.SSID, c.BSSID, c.Band, c.Channel, c.Width, c.RSSI, c.RxMbps, c.TxMbps, c.Security)
			if c.SSID != "" && !strings.Contains(ns, c.SSID) {
				ascii := strings.IndexFunc(c.SSID, func(r rune) bool { return r > 126 || r < 32 }) < 0
				if ascii {
					t.Errorf("SSID %q not in netsh output", c.SSID)
				} else {
					r.note("netsh output does not show the SSID as the WLAN API gives it (non-ASCII; compare by eye): %q", firstLineWith(ns, "SSID"))
				}
			}
		}
	})
}

func firstLineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// ---- file safety that needs Windows semantics

func TestQualWindowsFiles(t *testing.T) {
	qualCheck(t, "files: destination held open without share-delete (retry, then keep the old file)", func(t *testing.T, r *qrec) {
		d := qualDir(t, "held")
		p := filepath.Join(d, knownFile)
		if err := writeJSONAtomic(p, map[string]int{"v": 1}); err != nil {
			t.Fatal(err)
		}
		hold := func(dur time.Duration) {
			name, _ := syscall.UTF16PtrFromString(p)
			h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, 0, 0)
			if err != nil {
				t.Errorf("cannot hold the file: %v", err)
				return
			}
			go func() { time.Sleep(dur); syscall.CloseHandle(h) }()
		}
		// Held for 0.4 s: the save waits and succeeds.
		hold(400 * time.Millisecond)
		t0 := time.Now()
		err := writeJSONAtomic(p, map[string]int{"v": 2})
		r.note("held 0.4 s: err %v after %v", err, time.Since(t0).Round(time.Millisecond))
		if err != nil {
			t.Error("save did not succeed after the holder let go")
		}
		// Held for 3 s: the save gives up, the old file stays, the error is reported and logged.
		var logged error
		old := saveErrorFn
		saveErrorFn = func(_ string, e error) { logged = e }
		defer func() { saveErrorFn = old }()
		hold(3 * time.Second)
		time.Sleep(50 * time.Millisecond)
		t0 = time.Now()
		err = writeJSONAtomic(p, map[string]int{"v": 3})
		took := time.Since(t0)
		time.Sleep(3 * time.Second)
		b, _ := os.ReadFile(p)
		tmp, _ := filepath.Glob(filepath.Join(d, "*.tmp"))
		r.note("held 3 s: err %v after %v, logged %v, file %s, temp files %d", err, took.Round(time.Millisecond), logged != nil, strings.Join(strings.Fields(string(b)), ""), len(tmp))
		if err == nil || logged == nil || !strings.Contains(string(b), `"v": 2`) || len(tmp) != 0 || took > 3*time.Second {
			t.Error("a save onto a held file must fail cleanly and keep the old file")
		}
	})
	qualCheck(t, "files: read-only folder (ACL deny write)", func(t *testing.T, r *qrec) {
		d := qualDir(t, "readonly")
		p := filepath.Join(d, knownFile)
		if err := writeJSONAtomic(p, map[string]int{"v": 1}); err != nil {
			t.Fatal(err)
		}
		out, rc := qualCmdRC("icacls", d, "/deny", "*S-1-1-0:(W)")
		defer func() {
			if back, rc := qualCmdRC("icacls", d, "/remove:d", "*S-1-1-0"); rc != 0 {
				r.note("could not restore the folder ACL (exit %d): %s", rc, strings.TrimSpace(back))
			}
		}()
		if rc != 0 {
			r.skipf("icacls could not deny writes (exit %d): %s", rc, strings.TrimSpace(out))
		}
		err := writeJSONAtomic(p, map[string]int{"v": 2})
		b, _ := os.ReadFile(p)
		r.note("save into a write-denied folder: err %v, old file kept %v", err, strings.Contains(string(b), `"v": 1`))
		if err == nil || !strings.Contains(string(b), `"v": 1`) {
			t.Error("save into a read-only folder")
		}
		if _, ok := dataDirFor(d); ok {
			t.Error("the start-up check should find this folder unwritable")
		}
	})
	qualCheck(t, "files: full disk", func(t *testing.T, r *qrec) {
		r.skipf("UNVERIFIED: a full disk cannot be made safely without admin rights (a small VHD needs them)")
	})
}
