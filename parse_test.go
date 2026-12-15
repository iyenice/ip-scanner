package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseRange(t *testing.T) {
	cases := []struct {
		in          string
		n           int
		first, last string
	}{
		{"192.168.1.1 - 192.168.1.254", 254, "192.168.1.1", "192.168.1.254"},
		{"192.168.1.1-192.168.1.254", 254, "192.168.1.1", "192.168.1.254"},
		{"192.168.1.0/24", 254, "192.168.1.1", "192.168.1.254"},
		{"10.0.0.5/32", 1, "10.0.0.5", "10.0.0.5"},
		{"10.0.0.4/31", 2, "10.0.0.4", "10.0.0.5"},
		{"10.0.0.0/30", 2, "10.0.0.1", "10.0.0.2"},
		{"192.168.1.20", 1, "192.168.1.20", "192.168.1.20"},
		{"  192.168.1.1-254 ", 254, "192.168.1.1", "192.168.1.254"},
		{"192.168.1.10-20", 11, "192.168.1.10", "192.168.1.20"},
		{"10.0.0.0/20", 4094, "10.0.0.1", "10.0.15.254"},
		// several ranges (multiple networks), overlapping ones counted once
		{"192.168.1.1-254, 192.168.50.0/24", 508, "192.168.1.1", "192.168.50.254"},
		{"192.168.1.1-10, 192.168.1.5-15", 15, "192.168.1.1", "192.168.1.15"},
		{"192.168.50.1; 192.168.1.1", 2, "192.168.1.1", "192.168.50.1"},
		{"192.168.1.255 - 192.168.2.1", 3, "192.168.1.255", "192.168.2.1"},
	}
	for _, c := range cases {
		got, err := parseRange(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if len(got) != c.n || got[0].String() != c.first || got[len(got)-1].String() != c.last {
			t.Errorf("%q: got %d [%s..%s], want %d [%s..%s]", c.in, len(got), got[0], got[len(got)-1], c.n, c.first, c.last)
		}
	}
}

func TestParseRangeErrors(t *testing.T) {
	for _, in := range []string{"", "abc", "192.168.1", "192.168.1.300", "192.168.1.20 - 192.168.1.10",
		"10.0.0.0/16", "10.0.0.0/8", "10.0.0.0/19", "10.0.0.1 - 10.0.16.255", "fe80::1", "192.168.1.1-256",
		"192.168.1.0/24, 192.168.2.0/24, 10.0.0.0/20", "1.2.3.4/33", ",,,"} {
		if _, err := parseRange(in); err == nil {
			t.Errorf("%q: expected an error", in)
		}
	}
	_, err := parseRange("10.0.0.0/16")
	if err == nil || !strings.Contains(err.Error(), "4096") {
		t.Errorf("cap message should name the limit: %v", err)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("22, 80 8000-8002;443,80")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 443, 8000, 8001, 8002}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	all, err := parsePorts("1-65535")
	if err != nil || len(all) != 65535 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	for _, bad := range []string{"", "0", "65536", "80-70", "a", "80-", "-5", "1-2-3", " , "} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestPresets(t *testing.T) {
	c, _ := portsFor("common", "")
	if len(c) < 30 {
		t.Errorf("common has %d ports", len(c))
	}
	top, _ := portsFor("top1000", "")
	if len(top) != 1000 {
		t.Errorf("top1000 has %d", len(top))
	}
	seen := map[int]bool{}
	for _, p := range top {
		if p < 1 || p > 65535 || seen[p] {
			t.Fatalf("bad/duplicate port %d", p)
		}
		seen[p] = true
	}
	for _, p := range []int{22, 80, 443, 445, 3389} {
		if !seen[p] {
			t.Errorf("top1000 lacks %d", p)
		}
	}
	all, _ := portsFor("all", "")
	if len(all) != 65535 || all[0] != 1 || all[65534] != 65535 {
		t.Error("all preset wrong")
	}
	if _, err := portsFor("custom", "x"); err == nil {
		t.Error("custom should validate")
	}
	if _, err := portsFor("nope", ""); err == nil {
		t.Error("unknown preset accepted")
	}
}

func TestSuggestRange(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.42")
	if s := suggestRange(ip, 24); s != "192.168.1.1 - 192.168.1.254" {
		t.Error(s)
	}
	if s := suggestRange(netip.MustParseAddr("10.1.2.3"), 16); s != "10.1.2.1 - 10.1.2.254" {
		t.Error("big networks fall back to /24:", s)
	}
	if s := suggestRange(netip.MustParseAddr("10.1.2.3"), 22); s != "10.1.0.1 - 10.1.3.254" {
		t.Error(s)
	}
	if _, err := parseRange(suggestRange(ip, 20)); err != nil {
		t.Error("a /20 suggestion must be scannable:", err)
	}
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"192.168.1.1 - 192.168.1.254", "10.0.0.0/24", "1.2.3.4", "1.2.3.4-9", "1.1.1.1,2.2.2.2/30", "0.0.0.0/20", "255.255.255.255-255"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ips, err := parseRange(s)
		if err != nil {
			return
		}
		if len(ips) == 0 || len(ips) > maxHosts {
			t.Fatalf("%q gave %d addresses", s, len(ips))
		}
		for i, a := range ips {
			if !a.Is4() {
				t.Fatalf("non-IPv4 %v", a)
			}
			if i > 0 && !ips[i-1].Less(a) {
				t.Fatalf("not sorted/unique at %d", i)
			}
		}
	})
}

func FuzzParsePorts(f *testing.F) {
	for _, s := range []string{"22, 80, 8000-8100", "1-65535", "443", "0", "70-80;90"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ps, err := parsePorts(s)
		if err != nil {
			return
		}
		if len(ps) == 0 {
			t.Fatal("empty without error")
		}
		for i, p := range ps {
			if p < 1 || p > 65535 || (i > 0 && ps[i-1] >= p) {
				t.Fatalf("bad list for %q", s)
			}
		}
	})
}
