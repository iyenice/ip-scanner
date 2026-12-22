package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type r9dev struct {
	mac, name string
	ip        string // "" = away
	ports     []int
	shared    bool // behind an extender: the MAC is not its own
}

// A small network that changes from scan to scan: devices join, leave, get other addresses (also
// ones another device had), open and close ports; some answer with a Wi-Fi extender's MAC. The
// app is restarted now and then. After every scan what it says must match the network: the right
// name and ports on every address, custom names only on their device, and exactly the real changes.
func TestR9SimulatedNetwork(t *testing.T) {
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	t.Logf("seed %d", seed)
	fakeNet(t, nil)
	otcp, oudp, onb, osmb := tcpOpenFn, udpAskFn, queryNetBIOSFn, checkSMB1Fn
	t.Cleanup(func() { tcpOpenFn, udpAskFn, queryNetBIOSFn, checkSMB1Fn = otcp, oudp, onb, osmb })
	var at map[string]*r9dev
	arpFn = func(d, _ netip.Addr) (string, bool) {
		if x := at[d.String()]; x != nil {
			return x.mac, true
		}
		return "", false
	}
	icmpFn = func(d netip.Addr, _ time.Duration) (int, bool) { return 1, at[d.String()] != nil }
	tcpOpenFn = func(_ context.Context, ip string, p int, _ time.Duration) (bool, bool) {
		x := at[ip]
		return x != nil && slices.Contains(x.ports, p), x != nil
	}
	udpAskFn = func(context.Context, string, []byte, func([]byte) bool, time.Duration) ([]byte, bool) {
		return nil, false
	}
	checkSMB1Fn = func(context.Context, string, int) (bool, error) { return false, errors.New("no") }
	queryNetBIOSFn = func(_ context.Context, ip string, _ time.Duration) (nbStatus, error) {
		if x := at[ip]; x != nil {
			return nbStatus{Names: []nbName{{Name: x.name, Suffix: 0x20}}}, nil
		}
		return nbStatus{}, errors.New("no answer")
	}
	env := scanEnv{adapters: []Adapter{{ID: "Ethernet", IP: "192.0.2.254", Prefix: "192.0.2.0/27", Bits: 27}}, timeout: 5 * time.Millisecond}
	portPool := []int{139, 445, 3389, 5900, 9100}
	for round := 0; round < max(1, r8Runs(500)/500); round++ {
		dir := t.TempDir()
		a := &App{rootDir: dir, dataDir: dir}
		s := a.newScannerWith(dir, defaultSettings())
		var devs []*r9dev
		for i := 0; i < 12; i++ {
			d := &r9dev{mac: fmt.Sprintf("00:11:32:00:00:%02X", i+1), name: fmt.Sprintf("BOX%02d", i+1), shared: i >= 9}
			if d.shared {
				d.mac = "00:11:32:00:00:EE"
			}
			devs = append(devs, d)
		}
		custom := map[*r9dev]string{}
		var before map[*r9dev]r9dev
		for scan := 0; scan < 10; scan++ {
			// the network moves on
			free := r.Perm(28)
			taken := map[string]bool{}
			for _, d := range devs {
				if d.ip != "" && r.Intn(5) == 0 {
					d.ip = "" // gone
				}
				taken[d.ip] = true
			}
			for _, d := range devs {
				if move := d.ip != "" && !d.shared && r.Intn(6) == 0; d.ip == "" && r.Intn(2) == 0 || move {
					for _, f := range free {
						if ip := fmt.Sprintf("192.0.2.%d", f+1); !taken[ip] {
							taken[ip], d.ip = true, ip
							break
						}
					}
				}
				if scan == 0 || r.Intn(5) == 0 {
					d.ports = nil
					for _, p := range portPool {
						if r.Intn(3) == 0 {
							d.ports = append(d.ports, p)
						}
					}
				}
			}
			at = map[string]*r9dev{}
			for _, d := range devs {
				if d.ip != "" {
					at[d.ip] = d
				}
			}
			if scan > 0 && r.Intn(3) == 0 { // restart
				a = &App{rootDir: dir, dataDir: dir}
				s = a.newScannerWith(dir, defaultSettings())
			}
			if err := s.StartRange(ScanRequest{Range: "192.0.2.0/27", Preset: "custom", Custom: "139,445,3389,5900,9100", ScanPorts: true, TimeoutMs: 50}, env); err != nil {
				t.Fatal(err)
			}
			s.Wait()
			where := fmt.Sprintf("seed %d round %d scan %d", seed, round, scan)
			for ip, d := range at {
				h := s.host(ip)
				if h == nil || !h.Up || h.Offline {
					t.Fatalf("%s: %s (%s) is not shown online", where, ip, d.name)
				}
				if h.Name != d.name {
					t.Fatalf("%s: %s is %s but shown as %q (cached %v)", where, ip, d.name, h.Name, h.Cached)
				}
				if got := tcpPorts(h); !slices.Equal(got, d.ports) && len(got)+len(d.ports) > 0 {
					t.Fatalf("%s: %s ports %v, want %v", where, ip, got, d.ports)
				}
				if !d.shared && h.Custom != custom[d] {
					t.Fatalf("%s: %s (%s) has the custom name %q, want %q", where, ip, d.name, h.Custom, custom[d])
				}
				if !d.shared && custom[d] == "" && r.Intn(8) == 0 {
					custom[d] = "Mine " + d.name
					if err := s.SetMeta(ip, custom[d], ""); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c := s.st.Changes; before != nil {
				var app, dis, np, cp []string
				for _, d := range devs {
					b := before[d]
					switch {
					case d.shared:
						if d.ip != "" && b.ip == d.ip {
							for _, p := range d.ports {
								if !slices.Contains(b.ports, p) {
									np = append(np, d.ip+":"+itoa(p))
								}
							}
							for _, p := range b.ports {
								if !slices.Contains(d.ports, p) {
									cp = append(cp, d.ip+":"+itoa(p))
								}
							}
						}
					case b.ip == "" && d.ip != "":
						app = append(app, d.ip)
					case b.ip != "" && d.ip == "":
						dis = append(dis, b.ip)
					case d.ip != "":
						for _, p := range d.ports {
							if !slices.Contains(b.ports, p) {
								np = append(np, d.ip+":"+itoa(p))
							}
						}
						for _, p := range b.ports {
							if !slices.Contains(d.ports, p) {
								cp = append(cp, d.ip+":"+itoa(p))
							}
						}
					}
				}
				sharedIP := func(ip string) bool {
					for _, d := range devs {
						if d.shared && (d.ip == ip || before[d].ip == ip) {
							return true
						}
					}
					return false
				}
				items := func(ds []DiffItem, port bool) (out []string) {
					for _, x := range ds {
						if port {
							if d := at[x.IP]; d == nil || !d.shared || before[d].ip == d.ip {
								out = append(out, x.IP+":"+x.Port)
							}
						} else {
							out = append(out, x.IP)
						}
					}
					return
				}
				check := func(what string, got, want []string, loose bool) {
					if loose { // an address a device behind the extender has or had can be in both lists
						f := func(l []string) (o []string) {
							for _, x := range l {
								if !sharedIP(x) {
									o = append(o, x)
								}
							}
							return
						}
						got, want = f(got), f(want)
					}
					slices.Sort(got)
					slices.Sort(want)
					if strings.Join(got, " ") != strings.Join(want, " ") {
						t.Fatalf("%s: %s %v, really %v", where, what, got, want)
					}
				}
				check("appeared", items(c.Details.Appeared, false), app, true)
				check("disappeared", items(c.Details.Disappeared, false), dis, true)
				check("new ports", items(c.NewPorts, true), np, false)
				check("closed ports", items(c.ClosedPorts, true), cp, false)
			}
			before = map[*r9dev]r9dev{}
			for _, d := range devs {
				c := *d
				c.ports = slices.Clone(d.ports)
				before[d] = c
			}
		}
	}
}
