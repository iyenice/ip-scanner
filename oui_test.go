package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// readOUISource reads res/oui.txt.gz, the list oui.bin is made from.
func readOUISource(t testing.TB) map[uint32]string {
	b, err := os.ReadFile("res/oui.txt.gz")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	m := map[uint32]string{}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		l := sc.Text()
		if len(l) < 8 || l[6] != '\t' {
			continue
		}
		v, err := strconv.ParseUint(l[:6], 16, 32)
		if err == nil {
			m[uint32(v)] = l[7:]
		}
	}
	return m
}

// encodeOUI builds oui.bin from the source list (see the layout in oui.go).
func encodeOUI(src map[uint32]string) []byte {
	set := map[string]bool{}
	var prefixes []uint32
	for p, n := range src {
		set[n] = true
		prefixes = append(prefixes, p)
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i] < prefixes[j] })
	index := map[string]int{}
	var raw bytes.Buffer
	raw.WriteString("OUI1")
	raw.Write(binary.AppendUvarint(nil, uint64(len(names))))
	prev := ""
	for i, n := range names {
		index[n] = i
		k := 0
		for k < len(n) && k < len(prev) && k < 255 && n[k] == prev[k] {
			k++
		}
		raw.WriteByte(byte(k))
		raw.WriteString(n[k:])
		raw.WriteByte('\n')
		prev = n
	}
	raw.Write(binary.AppendUvarint(nil, uint64(len(prefixes))))
	last := uint32(0)
	for _, p := range prefixes {
		raw.Write(binary.AppendUvarint(nil, uint64(p-last)))
		last = p
	}
	for _, p := range prefixes {
		i := index[src[p]]
		raw.WriteByte(byte(i >> 8))
		raw.WriteByte(byte(i))
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	zw.Write(raw.Bytes())
	zw.Close()
	return gz.Bytes()
}

// IPSCANNER_GEN_OUI=1 go test -run TestGenerateOUI . rewrites oui.bin from res/oui.txt.gz.
func TestGenerateOUI(t *testing.T) {
	if os.Getenv("IPSCANNER_GEN_OUI") == "" {
		t.Skip("set IPSCANNER_GEN_OUI=1 to rewrite oui.bin")
	}
	b := encodeOUI(readOUISource(t))
	if err := os.WriteFile("oui.bin", b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("oui.bin: %d bytes", len(b))
}

// Every entry of the source list comes back from the packed table, and nothing else does.
func TestOUIMatchesSource(t *testing.T) {
	src := readOUISource(t)
	tab, err := decodeOUI(ouiBin)
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.prefixes) != len(src) {
		t.Fatalf("%d entries, source has %d", len(tab.prefixes), len(src))
	}
	for p, n := range src {
		if got := tab.lookup(p); got != n {
			t.Fatalf("%06X: %q want %q", p, got, n)
		}
	}
	for _, p := range []uint32{0xFFFFFF, 0x000000 + 0xABCDEF, 0x123456} {
		if _, ok := src[p]; !ok && tab.lookup(p) != "" {
			t.Errorf("%06X found", p)
		}
	}
	if !bytes.Equal(encodeOUI(src), ouiBin) {
		t.Log("note: oui.bin differs byte-wise from a fresh encode (gzip version); content checked above")
	}
	if !strings.Contains(vendorFor("00:11:32:01:02:03"), "Synology") {
		t.Error("Synology")
	}
}

func FuzzDecodeOUI(f *testing.F) {
	f.Add(ouiBin[:200])
	var raw bytes.Buffer
	raw.WriteString("OUI1\x01\x00a\n\x01\x05\x00\x00")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	f.Add(gz.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		tab, err := decodeOUI(b)
		if err == nil {
			_ = tab.lookup(5)
		}
	})
}
