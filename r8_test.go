package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// O-5: in half-hour time zones the timeline starts on the local clock hour.
func TestR8LaneStartHalfHourZone(t *testing.T) {
	for _, off := range []int{0, 3 * 3600, 5*3600 + 1800, 5*3600 + 2700, -(3*3600 + 1800)} {
		now := time.Date(2026, 12, 22, 14, 47, 11, 5, time.FixedZone("z", off))
		if got, want := laneStart(now), time.Date(2026, 12, 21, 15, 0, 0, 0, now.Location()); !got.Equal(want) {
			t.Errorf("offset %d: %v, want %v", off, got, want)
		}
	}
}

// O-3: a device found by the background scan while another scan runs is listed afterwards.
func TestR8InjectWhileScanning(t *testing.T) {
	s := newScanner(loadKnown(t.TempDir()))
	s.mu.Lock()
	s.st.Running = true
	s.hosts["192.0.2.1"] = &Host{IP: "192.0.2.1", MAC: "00:11:32:00:00:01", Up: true}
	s.mu.Unlock()
	s.inject([]*Host{{IP: "192.0.2.7", MAC: "00:11:32:00:00:07", Up: true}, {IP: "192.0.2.1", MAC: "00:11:32:00:00:99", Up: true}})
	if s.host("192.0.2.7") != nil {
		t.Fatal("added in the middle of a scan")
	}
	s.finish(context.Background(), false)
	if s.host("192.0.2.7") == nil {
		t.Error("the announced device is not in the list")
	}
	if h := s.host("192.0.2.1"); h == nil || h.MAC != "00:11:32:00:00:01" {
		t.Errorf("the scan's own result was replaced: %+v", h)
	}
	if len(s.injected) != 0 {
		t.Error("devices left waiting")
	}
}

// O-4: two people signed in to one PC: the second copy is read-only; a leftover of the same
// user is still taken over at once.
func TestR8LockTwoUsersOnePC(t *testing.T) {
	user := "anna"
	old, oldC := lockUserFn, lockConfirm
	lockUserFn, lockConfirm = func() string { return user }, time.Millisecond
	defer func() { lockUserFn, lockConfirm = old, oldC }()
	root := t.TempDir()
	if other, _ := acquireFolderLockAs(root, "PC", time.Now()); other != nil {
		t.Fatalf("first copy refused: %+v", other)
	} // never stopped: like a crash
	user = "ben"
	other, _ := acquireFolderLockAs(root, "PC", time.Now())
	if other == nil || other.User != "anna" {
		t.Fatalf("both users write to the folder: %+v", other)
	}
	releaseFolderLockAs(root, "PC")
	if readFolderLock(root) == nil {
		t.Error("ben's copy deleted anna's lock")
	}
	if other, stop := acquireFolderLockAs(root, "PC", time.Now().Add(5*time.Minute)); other != nil {
		t.Error("a stale lock of the other user was not taken over")
	} else {
		stop()
	}
	user = "anna"
	writeFolderLockAs(root, "PC", time.Now(), time.Now())
	if other, stop := acquireFolderLockAs(root, "pc", time.Now()); other != nil {
		t.Errorf("own leftover refused: %+v", other)
	} else {
		stop()
	}
}

// O-2: no IPv4 DNS server listed, but names resolve (DNS over IPv6): no warning, and the DNS
// step tests what Windows really uses instead of blaming the router.
func TestR8DNSOnlyOverIPv6(t *testing.T) {
	for _, works := range []bool{true, false} {
		f := &checkFakes{internet: true}
		_, s := setupCheck(t, f)
		dnsServersFn = func() []string { return nil }
		old := sysResolveFn
		sysResolveFn = func(context.Context, string) error {
			if works {
				return nil
			}
			return errors.New("no such host")
		}
		ask := udpAskFn
		udpAskFn = func(ctx context.Context, addr string, req []byte, check func([]byte) bool, to time.Duration) ([]byte, bool) {
			if strings.HasPrefix(addr, "192.0.2.1:") {
				return nil, false // this router does not serve DNS over IPv4
			}
			return ask(ctx, addr, req, check, to)
		}
		_, j := s.call(t, "POST", "/api/netcheck", map[string]any{"ports": false})
		j = waitJob(t, s, j["id"].(string))
		sysResolveFn = old
		st := statusesOf(j["result"].(map[string]any))
		conn, dns := stPass, stPass
		if !works {
			conn, dns = stWarn, stFail
		}
		if st["conn"] != conn || st["dns"] != dns {
			t.Errorf("works=%v: connection %s, dns %s", works, st["conn"], st["dns"])
		}
	}
}

// Slow devices must not add up: eight that never answer take one time-out, not eight.
func TestR8UPnPSideBySide(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	good := func(name string, wait time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(wait)
			w.Write([]byte(`<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>` + name + `</friendlyName><manufacturer>Acme</manufacturer><modelName>` + name + `</modelName></device></root>`))
		}))
	}
	a, b := good("First", 150*time.Millisecond), good("Second", 0)
	defer a.Close()
	defer b.Close()
	var rs []ssdpReply
	for i := 0; i < 7; i++ {
		rs = append(rs, ssdpReply{From: "127.0.0.1", Location: slow.URL + "/" + itoa(i)})
	}
	rs = append(rs, ssdpReply{From: "127.0.0.1", Location: a.URL}, ssdpReply{From: "127.0.0.1", Location: b.URL})
	ps := newPassiveSet()
	t0 := time.Now()
	readUPnPDevices(context.Background(), rs, ps, nil)
	if el := time.Since(t0); el > 6*time.Second {
		t.Errorf("took %v", el)
	}
	pi := ps.snapshot("127.0.0.1")
	if pi == nil || len(pi.Names) == 0 {
		t.Fatalf("no names: %+v", pi)
	}
	if !strings.Contains(pi.Names[0].Name, "First") {
		t.Errorf("order depends on speed: %+v", pi.Names)
	}
}
