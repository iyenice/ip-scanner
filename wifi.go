package main

import (
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"strings"
	"unicode/utf8"
)

// Wi-Fi tab (1.2): data comes from wlanapi.dll on Windows (wlan_windows.go). The raw buffers
// are parsed here so the parsing can be tested and fuzzed on any OS.

// WifiBSS is one nearby access point (one BSSID).
type WifiBSS struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid"`
	Vendor   string `json:"vendor,omitempty"`
	RSSI     int    `json:"rssi"` // dBm
	FreqMHz  int    `json:"freq"`
	Band     string `json:"band"` // "2.4 GHz", "5 GHz", "6 GHz"
	Channel  int    `json:"channel"`
	Width    int    `json:"width,omitempty"` // MHz, from HT/VHT/HE operation elements
	Security string `json:"security"`        // Open, WEP, WPA, WPA2, WPA3, WPA2/WPA3, WPA2-Enterprise...
	Own      bool   `json:"own,omitempty"`   // same SSID as the current connection
	Current  bool   `json:"current,omitempty"`
}

// WifiConn is the current connection.
type WifiConn struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid"`
	Profile  string `json:"profile"`
	Quality  int    `json:"quality"` // 0-100
	RSSI     int    `json:"rssi"`    // dBm (from the BSS list when found, else estimated)
	RxMbps   int    `json:"rx"`
	TxMbps   int    `json:"tx"`
	Security string `json:"security"`
	PhyType  string `json:"phy,omitempty"`
	Band     string `json:"band,omitempty"`
	Channel  int    `json:"channel,omitempty"`
	Width    int    `json:"width,omitempty"`
	APName   string `json:"apName,omitempty"`
}

// WifiInfo is what /api/wifi returns.
type WifiInfo struct {
	Available       bool           `json:"available"` // a Wi-Fi adapter exists
	Interface       string         `json:"interface,omitempty"`
	LocationBlocked bool           `json:"locationBlocked"` // Windows 11 24H2+: Location is off for desktop apps
	Connected       bool           `json:"connected"`
	Current         *WifiConn      `json:"current,omitempty"`
	Networks        []WifiBSS      `json:"networks"`
	Suggestion      string         `json:"suggestion,omitempty"`
	Advice          *ChannelAdvice `json:"advice,omitempty"` // 1.3: per band and per own access point
	Error           string         `json:"error,omitempty"`
}

var errLocationBlocked = errors.New("location access is off")

// freqToChannel converts a centre frequency (MHz) to band and channel number.
func freqToChannel(mhz int) (band string, ch int) {
	switch {
	case mhz == 2484:
		return "2.4 GHz", 14
	case mhz >= 2412 && mhz <= 2472:
		return "2.4 GHz", (mhz - 2407) / 5
	case mhz >= 5150 && mhz <= 5895:
		return "5 GHz", (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115:
		return "6 GHz", (mhz - 5950) / 5
	}
	return "", 0
}

// parseIEs reads security and channel width from the information elements of a beacon.
func parseIEs(ies []byte, privacy bool) (security string, width int) {
	var rsnAKM []uint32
	wpa := false
	hasRSN := false
	width = 20
	for off := 0; off+2 <= len(ies); {
		id, l := ies[off], int(ies[off+1])
		off += 2
		if off+l > len(ies) {
			break
		}
		v := ies[off : off+l]
		off += l
		switch id {
		case 48: // RSN
			hasRSN = true
			// version(2) group(4) pairwise count(2) + 4*n, AKM count(2) + 4*n
			if len(v) < 8 {
				continue
			}
			p := 6
			if p+2 > len(v) {
				continue
			}
			n := int(binary.LittleEndian.Uint16(v[p:]))
			p += 2 + 4*n
			if p+2 > len(v) {
				continue
			}
			m := int(binary.LittleEndian.Uint16(v[p:]))
			p += 2
			for i := 0; i < m && p+4 <= len(v); i++ {
				rsnAKM = append(rsnAKM, binary.BigEndian.Uint32(v[p:]))
				p += 4
			}
		case 221: // vendor specific: WPA1 is 00:50:F2 type 1
			if len(v) >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xF2 && v[3] == 1 {
				wpa = true
			}
		case 61: // HT operation: secondary channel offset
			if len(v) >= 2 && v[1]&0x03 != 0 && width < 40 {
				width = 40
			}
		case 192: // VHT operation: channel width
			if len(v) >= 3 {
				switch v[0] {
				case 1:
					width = 80
					if v[2] != 0 && absInt(int(v[2])-int(v[1])) == 8 {
						width = 160
					}
				case 2, 3:
					width = 160
				}
			}
		case 255: // element ID extension 36, HE operation: the only place a 6 GHz radio tells its width
			if len(v) < 7 || v[0] != 36 {
				continue
			}
			p := 7 // extension ID, parameters (3), colour (1), basic MCS set (2)
			if v[2]&0x40 != 0 {
				p += 3 // VHT operation information
			}
			if v[2]&0x80 != 0 {
				p++ // co-hosted BSSID indicator
			}
			if v[3]&0x02 != 0 && p+1 < len(v) { // 6 GHz information: primary channel, control
				width = 20 << (v[p+1] & 0x03)
			}
		}
	}
	sae, psk, ent, owe := false, false, false, false
	for _, a := range rsnAKM {
		switch a {
		case 0x000FAC08, 0x000FAC09, 0x000FAC18: // SAE, FT-SAE, SAE-EXT
			sae = true
		case 0x000FAC02, 0x000FAC04, 0x000FAC06: // PSK, FT-PSK, PSK-SHA256
			psk = true
		case 0x000FAC01, 0x000FAC03, 0x000FAC05, 0x000FAC0B, 0x000FAC0C: // 802.1X variants
			ent = true
		case 0x000FAC12: // OWE
			owe = true
		}
	}
	switch {
	case sae && psk:
		security = "WPA2/WPA3"
	case sae:
		security = "WPA3"
	case ent:
		security = "WPA2-Enterprise"
	case owe:
		security = "Enhanced Open"
	case psk || hasRSN:
		security = "WPA2"
	case wpa:
		security = "WPA"
	case privacy:
		security = "WEP"
	default:
		security = "Open"
	}
	return security, width
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// Layout of WLAN_BSS_ENTRY (wlanapi.h, 64-bit): SSID length at 0, SSID[32] at 4, PhyId at 36,
// BSSID at 40, BssType at 48, PhyType at 52, RSSI at 56, LinkQuality at 60, InRegDomain at 64,
// BeaconPeriod at 66, Timestamp at 72, HostTimestamp at 80, Capability at 88, ChCenterFrequency
// (kHz) at 92, rate set at 96..352, IeOffset at 352, IeSize at 356; 360 bytes.
// WLAN_BSS_LIST: TotalSize at 0, NumberOfItems at 4, entries from 8.
const bssEntrySize = 360

func ssidString(b []byte) string {
	if utf8.Valid(b) {
		return strings.TrimRight(string(b), "\x00")
	}
	return strings.ToValidUTF8(string(b), "?")
}

// parseBssList reads the bytes of a WLAN_BSS_LIST.
func parseBssList(b []byte) []WifiBSS {
	if len(b) < 8 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b[4:]))
	var out []WifiBSS
	for i := 0; i < n && i < 1000; i++ {
		off := 8 + i*bssEntrySize
		if off+bssEntrySize > len(b) {
			break
		}
		e := b[off : off+bssEntrySize]
		sl := int(binary.LittleEndian.Uint32(e))
		if sl > 32 {
			sl = 32
		}
		bss := WifiBSS{
			SSID:  ssidString(e[4 : 4+sl]),
			BSSID: strings.ToUpper(net.HardwareAddr(e[40:46]).String()),
			RSSI:  int(int32(binary.LittleEndian.Uint32(e[56:]))),
		}
		khz := int(binary.LittleEndian.Uint32(e[92:]))
		bss.FreqMHz = khz / 1000
		bss.Band, bss.Channel = freqToChannel(bss.FreqMHz)
		capab := binary.LittleEndian.Uint16(e[88:])
		ieOff := int(binary.LittleEndian.Uint32(e[352:]))
		ieSize := int(binary.LittleEndian.Uint32(e[356:]))
		var ies []byte
		if ieOff > 0 && ieSize > 0 && off+ieOff+ieSize <= len(b) && ieSize < 8192 {
			ies = b[off+ieOff : off+ieOff+ieSize]
		}
		bss.Security, bss.Width = parseIEs(ies, capab&0x0010 != 0)
		bss.Vendor = vendorFor(bss.BSSID)
		out = append(out, bss)
	}
	return out
}

// Layout of WLAN_CONNECTION_ATTRIBUTES (64-bit): isState 0, mode 4, profile name WCHAR[256] at 8,
// association attributes at 520 (SSID len 520, SSID 524, BssType 556, BSSID 560, PhyType 568,
// PhyIndex 572, SignalQuality 576, RxRate 580, TxRate 584), security attributes at 588
// (SecurityEnabled 588, OneX 592, AuthAlgorithm 596, CipherAlgorithm 600); 604 bytes.
const connAttrSize = 604

var authNames = map[uint32]string{1: "Open", 2: "WEP (shared key)", 3: "WPA-Enterprise", 4: "WPA-Personal", 6: "WPA2-Enterprise",
	7: "WPA2-Personal", 8: "WPA3-Enterprise (192-bit)", 9: "WPA3-Personal", 10: "Enhanced Open", 11: "WPA3-Enterprise"}

var phyNames = map[uint32]string{4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "Wi-Fi 4 (802.11n)", 8: "Wi-Fi 5 (802.11ac)",
	10: "Wi-Fi 6 (802.11ax)", 11: "Wi-Fi 7 (802.11be)"}

func parseConnAttrs(b []byte) (*WifiConn, error) {
	if len(b) < connAttrSize {
		return nil, errors.New("short connection attributes")
	}
	u16 := make([]uint16, 0, 256)
	for i := 0; i < 256; i++ {
		c := binary.LittleEndian.Uint16(b[8+2*i:])
		if c == 0 {
			break
		}
		u16 = append(u16, c)
	}
	sl := int(binary.LittleEndian.Uint32(b[520:]))
	if sl > 32 {
		sl = 32
	}
	c := &WifiConn{
		Profile: string(utf16Decode(u16)),
		SSID:    ssidString(b[524 : 524+sl]),
		BSSID:   strings.ToUpper(net.HardwareAddr(b[560:566]).String()),
		Quality: int(binary.LittleEndian.Uint32(b[576:])),
		RxMbps:  int(binary.LittleEndian.Uint32(b[580:]) / 1000),
		TxMbps:  int(binary.LittleEndian.Uint32(b[584:]) / 1000),
	}
	c.PhyType = phyNames[binary.LittleEndian.Uint32(b[568:])]
	c.Security = authNames[binary.LittleEndian.Uint32(b[596:])]
	if c.Security == "" {
		c.Security = "Unknown"
	}
	if c.Quality > 100 {
		c.Quality = 100
	}
	c.RSSI = c.Quality/2 - 100 // Windows' own mapping; replaced by the BSS entry's RSSI when found
	return c, nil
}

func utf16Decode(u []uint16) []rune {
	var out []rune
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if r >= 0xD800 && r < 0xDC00 && i+1 < len(u) {
			r = (r-0xD800)<<10 + (rune(u[i+1]) - 0xDC00) + 0x10000
			i++
		}
		out = append(out, r)
	}
	return out
}

// combineWifi marks own networks, fills the current connection from the BSS list and adds
// a channel suggestion.
func combineWifi(info *WifiInfo) {
	if info.Current != nil {
		for i := range info.Networks {
			n := &info.Networks[i]
			if info.Current.SSID != "" && n.SSID == info.Current.SSID {
				n.Own = true
			}
			if n.BSSID == info.Current.BSSID {
				n.Current = true
				info.Current.RSSI = n.RSSI
				info.Current.Band, info.Current.Channel, info.Current.Width = n.Band, n.Channel, n.Width
			}
		}
	}
	sort.SliceStable(info.Networks, func(i, j int) bool {
		a, b := info.Networks[i], info.Networks[j]
		if a.Own != b.Own {
			return a.Own
		}
		return a.RSSI > b.RSSI
	})
	info.Suggestion = channelSuggestion(info.Networks, nil)
}

var (
	channels24 = []int{1, 6, 11}
	channels5  = []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165}
)

// channelSuggestion speaks only when one of the user's own APs (same SSID) shares a busy channel
// and a free channel exists in that band. apNames maps BSSID to a friendly AP name (optional).
func channelSuggestion(nets []WifiBSS, apNames map[string]string) string {
	for _, band := range []string{"5 GHz", "2.4 GHz"} {
		used := map[int]int{}
		for _, n := range nets {
			if n.Band == band && n.RSSI >= -90 {
				used[n.Channel]++
			}
		}
		cands := channels5
		if band == "2.4 GHz" {
			cands = channels24
		}
		var free []int
		for _, c := range cands {
			if used[c] == 0 {
				// On 2.4 GHz neighbours on overlapping channels count too.
				if band == "2.4 GHz" {
					busy := false
					for ch := range used {
						if absInt(ch-c) < 5 {
							busy = true
						}
					}
					if busy {
						continue
					}
				}
				free = append(free, c)
			}
		}
		if len(free) == 0 {
			continue
		}
		// Own APs on a shared channel, strongest first.
		var own []WifiBSS
		for _, n := range nets {
			if n.Own && n.Band == band {
				own = append(own, n)
			}
		}
		sort.Slice(own, func(i, j int) bool { return own[i].RSSI > own[j].RSSI })
		for _, ap := range own {
			others, ownOthers := 0, 0
			for _, n := range nets {
				if n.Band != band || n.BSSID == ap.BSSID || n.RSSI < -90 {
					continue
				}
				if n.Channel == ap.Channel || (band == "2.4 GHz" && absInt(n.Channel-ap.Channel) < 5) {
					if n.Own {
						ownOthers++
					} else {
						others++
					}
				}
			}
			if others+ownOthers == 0 {
				continue
			}
			name := apNames[ap.BSSID]
			if name == "" {
				name = "your access point " + ap.BSSID
			}
			who := ""
			switch {
			case others > 0 && ownOthers > 0:
				who = plural(others, "neighbour") + " and another of your access points"
			case others > 0:
				who = plural(others, "neighbour")
			default:
				who = "another of your access points"
			}
			freeTxt := "Channel " + itoa(free[0]) + " is free."
			if len(free) > 1 {
				freeTxt = "Channels " + itoa(free[0]) + " and " + itoa(free[1]) + " are free."
			}
			why := "would give it the channel to itself"
			if ownOthers > 0 {
				why = "would stop your access points competing"
			}
			return "Channel " + itoa(ap.Channel) + " (" + band + ") is shared with " + who + ". " + freeTxt +
				" Moving " + name + " there " + why + "."
		}
	}
	return ""
}

func plural(n int, word string) string {
	if n == 1 {
		return "one " + word
	}
	return itoa(n) + " " + word + "s"
}
