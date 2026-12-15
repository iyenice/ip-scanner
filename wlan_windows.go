//go:build windows

package main

import (
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// wlanapi.dll for the Wi-Fi tab, and ICMP with a TTL for traceroute.

var (
	wlanapi                   = syscall.NewLazyDLL("wlanapi.dll")
	procWlanOpenHandle        = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle       = wlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces    = wlanapi.NewProc("WlanEnumInterfaces")
	procWlanScan              = wlanapi.NewProc("WlanScan")
	procWlanGetNetworkBssList = wlanapi.NewProc("WlanGetNetworkBssList")
	procWlanQueryInterface    = wlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory        = wlanapi.NewProc("WlanFreeMemory")
)

const (
	wlanIfaceInfoSize       = 532 // GUID 16 + WCHAR[256] + state 4
	wlanOpCurrentConnection = 7
	errAccessDeniedWin      = 5
)

type wlanIface struct {
	guid [16]byte
	desc string
}

func wlanOpen() (uintptr, error) {
	if err := wlanapi.Load(); err != nil {
		return 0, err
	}
	var neg uint32
	var h uintptr
	r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&neg)), uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return h, nil
}

func wlanInterfaces(h uintptr) []wlanIface {
	var p unsafe.Pointer
	r, _, _ := procWlanEnumInterfaces.Call(h, 0, uintptr(unsafe.Pointer(&p)))
	if r != 0 || p == nil {
		return nil
	}
	defer procWlanFreeMemory.Call(uintptr(p))
	n := *(*uint32)(p)
	if n > 16 {
		n = 16
	}
	b := unsafe.Slice((*byte)(p), 8+int(n)*wlanIfaceInfoSize)
	var out []wlanIface
	for i := 0; i < int(n); i++ {
		e := b[8+i*wlanIfaceInfoSize:]
		var it wlanIface
		copy(it.guid[:], e[:16])
		u := make([]uint16, 0, 256)
		for k := 0; k < 256; k++ {
			c := uint16(e[16+2*k]) | uint16(e[17+2*k])<<8
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		it.desc = syscall.UTF16ToString(u)
		out = append(out, it)
	}
	return out
}

var (
	wifiAvailMu   sync.Mutex
	wifiAvailAt   time.Time
	wifiAvailLast bool
)

func platformWifiAvailable() bool {
	wifiAvailMu.Lock()
	defer wifiAvailMu.Unlock()
	if time.Since(wifiAvailAt) < 30*time.Second {
		return wifiAvailLast
	}
	wifiAvailAt = time.Now()
	h, err := wlanOpen()
	if err != nil {
		wifiAvailLast = false
		return false
	}
	defer procWlanCloseHandle.Call(h, 0)
	wifiAvailLast = len(wlanInterfaces(h)) > 0
	return wifiAvailLast
}

func platformWifi(scan bool) WifiInfo {
	info := WifiInfo{Networks: []WifiBSS{}}
	h, err := wlanOpen()
	if err != nil {
		info.Error = "Wi-Fi service not available"
		return info
	}
	defer procWlanCloseHandle.Call(h, 0)
	ifs := wlanInterfaces(h)
	if len(ifs) == 0 {
		return info
	}
	info.Available = true
	it := ifs[0]
	info.Interface = it.desc
	if scan {
		procWlanScan.Call(h, uintptr(unsafe.Pointer(&it.guid[0])), 0, 0, 0)
		time.Sleep(3500 * time.Millisecond) // scans take a few seconds; results are read afterwards
	}
	// Current connection.
	var size uint32
	var cp unsafe.Pointer
	r, _, _ := procWlanQueryInterface.Call(h, uintptr(unsafe.Pointer(&it.guid[0])), wlanOpCurrentConnection, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&cp)), 0)
	if r == errAccessDeniedWin {
		info.LocationBlocked = true
	}
	if r == 0 && cp != nil {
		if size >= connAttrSize {
			if c, err := parseConnAttrs(append([]byte(nil), unsafe.Slice((*byte)(cp), size)...)); err == nil {
				info.Current, info.Connected = c, true
			}
		}
		procWlanFreeMemory.Call(uintptr(cp))
	}
	// Nearby networks.
	var lp unsafe.Pointer
	r, _, _ = procWlanGetNetworkBssList.Call(h, uintptr(unsafe.Pointer(&it.guid[0])), 0, 3, 0, 0, uintptr(unsafe.Pointer(&lp)))
	switch {
	case r == errAccessDeniedWin:
		info.LocationBlocked = true
	case r == 0 && lp != nil:
		total := *(*uint32)(lp)
		if total >= 8 && total < 8<<20 {
			info.Networks = parseBssList(append([]byte(nil), unsafe.Slice((*byte)(lp), total)...))
		}
		procWlanFreeMemory.Call(uintptr(lp))
	default:
		info.Error = "Windows could not list nearby networks (error " + itoa(int(r)) + ")"
	}
	if info.Networks == nil {
		info.Networks = []WifiBSS{}
	}
	combineWifi(&info)
	return info
}

// ipOptionInformation is IP_OPTION_INFORMATION (16 bytes on 64-bit).
type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

func platformICMPTTL(dst netip.Addr, ttl int, timeout time.Duration) (netip.Addr, int, bool, bool) {
	if !dst.Is4() {
		return netip.Addr{}, -1, false, false
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return netip.Addr{}, -1, false, false
	}
	defer procIcmpCloseHandle.Call(h)
	opt := ipOptionInformation{Ttl: uint8(ttl)}
	payload := []byte("IPScanner-trace-0123456789abcdef")
	reply := make([]byte, 512)
	procIcmpSendEcho.Call(h, uintptr(ipAddrDWORD(dst)),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), uintptr(unsafe.Pointer(&opt)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout/time.Millisecond))
	// The reply buffer is filled even when the call reports TTL expiry as an error.
	addr := *(*uint32)(unsafe.Pointer(&reply[0]))
	status := *(*uint32)(unsafe.Pointer(&reply[4]))
	rtt := *(*uint32)(unsafe.Pointer(&reply[8]))
	if addr == 0 {
		return netip.Addr{}, -1, false, false
	}
	from := netip.AddrFrom4([4]byte{byte(addr), byte(addr >> 8), byte(addr >> 16), byte(addr >> 24)})
	switch status {
	case 0: // IP_SUCCESS
		return from, int(rtt), from == dst, true
	case 11013, 11014: // IP_TTL_EXPIRED_TRANSIT / REASSEM
		return from, int(rtt), false, true
	}
	return from, int(rtt), false, true // e.g. destination unreachable from a router
}
