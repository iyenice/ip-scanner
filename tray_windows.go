//go:build windows

package main

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Tray icon for watch mode: a hidden message-only window owns a Shell_NotifyIconW icon.
// All icon changes happen on the window's own thread (requests are posted to it).

var (
	procRegisterClassExW       = user32.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32.NewProc("CreateWindowExW")
	procDefWindowProcW         = user32.NewProc("DefWindowProcW")
	procGetMessageW            = user32.NewProc("GetMessageW")
	procTranslateMessage       = user32.NewProc("TranslateMessage")
	procDispatchMessageW       = user32.NewProc("DispatchMessageW")
	procPostMessageW           = user32.NewProc("PostMessageW")
	procPostQuitMessage        = user32.NewProc("PostQuitMessage")
	procDestroyWindow          = user32.NewProc("DestroyWindow")
	procCreatePopupMenu        = user32.NewProc("CreatePopupMenu")
	procAppendMenuW            = user32.NewProc("AppendMenuW")
	procTrackPopupMenu         = user32.NewProc("TrackPopupMenu")
	procDestroyMenu            = user32.NewProc("DestroyMenu")
	procGetCursorPos           = user32.NewProc("GetCursorPos")
	procRegisterWindowMessageW = user32.NewProc("RegisterWindowMessageW")
	procLoadIconW              = user32.NewProc("LoadIconW")
	procShellNotifyIconW       = shell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW         = shell32.NewProc("ExtractIconExW")
	procGetModuleHandleW       = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmNull              = 0x0000
	wmDestroy           = 0x0002
	wmContextMenu       = 0x007B
	wmLButtonUp         = 0x0202
	wmLButtonDblClk     = 0x0203
	wmRButtonUp         = 0x0205
	wmApp               = 0x8000
	wmTrayCallback      = wmApp + 1
	wmTrayStop          = wmApp + 2
	wmTrayBalloon       = wmApp + 3
	ninBalloonUserClick = 0x0405
	nimAdd              = 0
	nimModify           = 1
	nimDelete           = 2
	nifMessage          = 0x01
	nifIcon             = 0x02
	nifTip              = 0x04
	nifInfo             = 0x10
	niifInfo            = 0x01
	tpmRightButton      = 0x0002
	tpmNoNotify         = 0x0080
	tpmReturnCmd        = 0x0100
	mfSeparator         = 0x0800
)

type trayState struct {
	mu             sync.Mutex
	hwnd           uintptr
	icon           uintptr
	onCmd          func(cmd, arg string)
	paused         bool
	monitoring     bool
	balloonTitle   string
	balloonText    string
	balloonArg     string
	lastArg        string
	gone           chan struct{} // closed when the icon is removed and the window's thread has ended
	taskbarCreated uintptr
}

var (
	trayMu     sync.Mutex
	theTray    *trayState
	trayProcCB uintptr
	trayOnce   sync.Once
)

func currentTray() *trayState {
	trayMu.Lock()
	defer trayMu.Unlock()
	return theTray
}

func (t *trayState) nid(flags uint32) notifyIconData {
	var n notifyIconData
	n.CbSize = uint32(unsafe.Sizeof(n))
	n.HWnd = t.hwnd
	n.UID = 1
	n.UFlags = flags
	n.UCallbackMessage = wmTrayCallback
	n.HIcon = t.icon
	copyUTF16(n.SzTip[:], "IP Scanner: watching for new devices")
	return n
}

func (t *trayState) add() bool {
	n := t.nid(nifMessage | nifIcon | nifTip)
	r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&n)))
	return r != 0
}

func (t *trayState) remove() {
	n := t.nid(0)
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&n)))
}

func (t *trayState) balloon() {
	t.mu.Lock()
	title, text, arg := t.balloonTitle, t.balloonText, t.balloonArg
	t.lastArg = arg
	t.mu.Unlock()
	n := t.nid(nifInfo | nifIcon | nifTip | nifMessage)
	copyUTF16(n.SzInfoTitle[:], title)
	copyUTF16(n.SzInfo[:], text)
	n.DwInfoFlags = niifInfo
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&n)))
}

func (t *trayState) menu() {
	m, _, _ := procCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer procDestroyMenu.Call(m)
	t.mu.Lock()
	paused, monitoring := t.paused, t.monitoring
	t.mu.Unlock()
	mon := "Start monitoring"
	if monitoring {
		mon = "Stop monitoring"
	}
	pause := "Pause watching"
	if paused {
		pause = "Resume watching"
	}
	procAppendMenuW.Call(m, 0, 1, uintptr(unsafe.Pointer(utf16p("Open IP Scanner"))))
	procAppendMenuW.Call(m, 0, 2, uintptr(unsafe.Pointer(utf16p("Scan now"))))
	procAppendMenuW.Call(m, 0, 3, uintptr(unsafe.Pointer(utf16p(pause))))
	procAppendMenuW.Call(m, 0, 5, uintptr(unsafe.Pointer(utf16p(mon))))
	procAppendMenuW.Call(m, mfSeparator, 0, 0)
	procAppendMenuW.Call(m, 0, 4, uintptr(unsafe.Pointer(utf16p("Exit"))))
	var pt [2]int32
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt[0])))
	procSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(m, tpmReturnCmd|tpmNoNotify|tpmRightButton,
		uintptr(int64(pt[0])), uintptr(int64(pt[1])), 0, t.hwnd, 0)
	procPostMessageW.Call(t.hwnd, wmNull, 0, 0)
	names := map[uintptr]string{1: "open", 2: "scan", 3: "pause", 4: "exit", 5: "monitor"}
	if c, ok := names[cmd]; ok && t.onCmd != nil {
		go t.onCmd(c, "")
	}
}

func trayWndProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	t := currentTray()
	if t != nil {
		switch {
		case msg == wmTrayCallback:
			switch lparam & 0xFFFF {
			case wmLButtonUp, wmLButtonDblClk:
				go t.onCmd("open", "")
			case wmRButtonUp, wmContextMenu:
				t.menu()
			case ninBalloonUserClick:
				t.mu.Lock()
				arg := t.lastArg
				t.mu.Unlock()
				go t.onCmd("open", arg)
			}
			return 0
		case msg == wmTrayBalloon:
			t.balloon()
			return 0
		case msg == wmTrayStop:
			t.remove()
			procDestroyWindow.Call(hwnd)
			return 0
		case t.taskbarCreated != 0 && msg == t.taskbarCreated:
			t.add() // Explorer restarted
			return 0
		}
	}
	if msg == wmDestroy {
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

func loadAppIcon() uintptr {
	if exe, err := os.Executable(); err == nil {
		var small uintptr
		n, _, _ := procExtractIconExW.Call(uintptr(unsafe.Pointer(utf16p(exe))), 0, 0, uintptr(unsafe.Pointer(&small)), 1)
		if n != 0 && small != 0 {
			return small
		}
	}
	h, _, _ := procLoadIconW.Call(0, 32512) // IDI_APPLICATION
	return h
}

func platformTrayStart(onCmd func(cmd, arg string)) error {
	if t := currentTray(); t != nil {
		t.onCmd = onCmd
		return nil
	}
	trayOnce.Do(func() { trayProcCB = syscall.NewCallback(trayWndProc) })
	ready := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		trayMu.Lock()
		t := &trayState{onCmd: onCmd, monitoring: trayMonitoring, gone: make(chan struct{})}
		trayMu.Unlock()
		hinst, _, _ := procGetModuleHandleW.Call(0)
		cls := utf16p("IPScannerTrayWindow")
		wc := wndClassEx{LpfnWndProc: trayProcCB, HInstance: hinst, LpszClassName: cls}
		wc.CbSize = uint32(unsafe.Sizeof(wc))
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))) // fails harmlessly if already registered
		const hwndMessage = ^uintptr(2)                         // (HWND)-3
		hwnd, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(utf16p("IP Scanner tray"))),
			0, 0, 0, 0, 0, hwndMessage, 0, hinst, 0)
		if hwnd == 0 {
			ready <- errors.New("could not create the tray window: " + err.Error())
			return
		}
		t.hwnd = hwnd
		t.icon = loadAppIcon()
		t.taskbarCreated, _, _ = procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16p("TaskbarCreated"))))
		trayMu.Lock()
		theTray = t
		trayMu.Unlock()
		if !t.add() {
			trayMu.Lock()
			theTray = nil
			trayMu.Unlock()
			procDestroyWindow.Call(hwnd)
			ready <- errors.New("Windows refused the tray icon")
			return
		}
		ready <- nil
		var m winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if r == 0 || r == ^uintptr(0) {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		trayMu.Lock()
		if theTray == t {
			theTray = nil
		}
		trayMu.Unlock()
		close(t.gone)
	}()
	return <-ready
}

func platformTrayNotify(title, text, arg string) {
	t := currentTray()
	if t == nil {
		return
	}
	t.mu.Lock()
	t.balloonTitle, t.balloonText, t.balloonArg = title, text, arg
	t.mu.Unlock()
	procPostMessageW.Call(t.hwnd, wmTrayBalloon, 0, 0)
}

func platformTraySetPaused(p bool) {
	if t := currentTray(); t != nil {
		t.mu.Lock()
		t.paused = p
		t.mu.Unlock()
	}
}

// trayMonitoring is remembered even before the tray exists, so a later tray shows the right item.
var trayMonitoring bool

func platformTraySetMonitoring(on bool) {
	trayMu.Lock()
	trayMonitoring = on
	t := theTray
	trayMu.Unlock()
	if t != nil {
		t.mu.Lock()
		t.monitoring = on
		t.mu.Unlock()
	}
}

func platformTrayStop() {
	if t := currentTray(); t != nil {
		procPostMessageW.Call(t.hwnd, wmTrayStop, 0, 0)
		// Wait until the icon is gone: the exe may end right after this (a dead icon would stay
		// in the tray), or watching may be turned on again at once (it needs a new icon).
		select {
		case <-t.gone:
		case <-time.After(2 * time.Second): // its menu is open
		}
	}
}
