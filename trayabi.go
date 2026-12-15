package main

// Windows structures used by the tray (tray_windows.go). Kept in an untagged file so the
// tests can check their size and field offsets on any 64-bit build.

// notifyIconData is NOTIFYICONDATAW (shellapi.h, Vista+ layout, 976 bytes on 64-bit).
type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GUIDItem         [16]byte
	HBalloonIcon     uintptr
}

// wndClassEx is WNDCLASSEXW (80 bytes on 64-bit).
type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

// winMsg is MSG (48 bytes on 64-bit).
type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	PtX     int32
	PtY     int32
	Private uint32
}

// shareInfo1 is SHARE_INFO_1 (24 bytes on 64-bit).
type shareInfo1 struct {
	Netname *uint16
	Type    uint32
	Remark  *uint16
}

// copyUTF16 fills a fixed WCHAR array, always leaving a terminating zero.
func copyUTF16(dst []uint16, s string) {
	i := 0
	for _, r := range s {
		if i >= len(dst)-1 {
			break
		}
		if r > 0xFFFF {
			r = '?'
		}
		dst[i] = uint16(r)
		i++
	}
	for ; i < len(dst); i++ {
		dst[i] = 0
	}
}
