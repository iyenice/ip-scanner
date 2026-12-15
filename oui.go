package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
)

// oui.bin: the IEEE MA-L list (via netaddr 1.3.0, vendor names shortened: "Synology
// Incorporated" -> "Synology"), packed for size (1.4). It is made from res/oui.txt.gz
// ("AABBCC<TAB>Vendor" lines) by TestGenerateOUI; TestOUIMatchesSource checks every entry.
// Layout, gzip-compressed: "OUI1", varint name count, names sorted and front-coded
// (shared-prefix byte, rest, '\n'), varint entry count, prefix deltas as varints (prefixes
// sorted), then one 2-byte big-endian name index per entry.
//
//go:embed oui.bin
var ouiBin []byte

type ouiTable struct {
	prefixes []uint32
	names    []string
	idx      []uint16
}

var (
	ouiOnce sync.Once
	ouiTab  ouiTable
)

func loadOUI() {
	t, err := decodeOUI(ouiBin)
	if err == nil {
		ouiTab = t
	}
}

func readUvarint(b []byte, i *int) (uint64, bool) {
	var v uint64
	for s := uint(0); *i < len(b) && s < 64; s += 7 {
		c := b[*i]
		*i++
		v |= uint64(c&0x7f) << s
		if c < 0x80 {
			return v, true
		}
	}
	return 0, false
}

func decodeOUI(gz []byte) (ouiTable, error) {
	var t ouiTable
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return t, err
	}
	b, err := io.ReadAll(io.LimitReader(zr, 4<<20))
	if err != nil {
		return t, err
	}
	bad := errors.New("bad OUI table")
	if len(b) < 4 || string(b[:4]) != "OUI1" {
		return t, bad
	}
	i := 4
	nn, ok := readUvarint(b, &i)
	if !ok || nn > 65535 {
		return t, bad
	}
	t.names = make([]string, 0, nn)
	prev := ""
	for k := uint64(0); k < nn; k++ {
		if i >= len(b) {
			return t, bad
		}
		share := int(b[i])
		i++
		j := bytes.IndexByte(b[i:], '\n')
		if j < 0 || share > len(prev) {
			return t, bad
		}
		name := prev[:share] + string(b[i:i+j])
		i += j + 1
		t.names = append(t.names, name)
		prev = name
	}
	ne, ok := readUvarint(b, &i)
	if !ok || ne > 1<<20 {
		return t, bad
	}
	t.prefixes = make([]uint32, ne)
	var p uint64
	for k := range t.prefixes {
		d, ok := readUvarint(b, &i)
		if !ok {
			return t, bad
		}
		p += d
		if p > 0xFFFFFF {
			return t, bad
		}
		t.prefixes[k] = uint32(p)
	}
	if len(b)-i != int(ne)*2 {
		return t, bad
	}
	t.idx = make([]uint16, ne)
	for k := range t.idx {
		t.idx[k] = uint16(b[i])<<8 | uint16(b[i+1])
		i += 2
		if int(t.idx[k]) >= len(t.names) {
			return t, bad
		}
	}
	return t, nil
}

// lookup finds the maker for a 24-bit prefix.
func (t *ouiTable) lookup(p uint32) string {
	k := sort.Search(len(t.prefixes), func(i int) bool { return t.prefixes[i] >= p })
	if k < len(t.prefixes) && t.prefixes[k] == p {
		return t.names[t.idx[k]]
	}
	return ""
}

func ouiLookup(p uint32) string {
	ouiOnce.Do(loadOUI)
	return ouiTab.lookup(p)
}

// normalizeMAC gives "AA:BB:CC:DD:EE:FF" or "" for anything that is not a 6-byte MAC.
func normalizeMAC(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return ""
	}
	return strings.ToUpper(hw.String())
}

// isPrivateMAC reports a locally administered (randomised) address, as phones use per network.
func isPrivateMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) == 0 {
		return false
	}
	return hw[0]&0x02 != 0
}

// vendorFor returns the maker for a MAC, "Private address" for randomised ones, or "".
func vendorFor(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return ""
	}
	if hw[0]&0x01 != 0 {
		return "" // multicast, not a device
	}
	if hw[0]&0x02 != 0 {
		return "Private address"
	}
	return ouiLookup(uint32(hw[0])<<16 | uint32(hw[1])<<8 | uint32(hw[2]))
}
