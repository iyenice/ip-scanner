//go:build windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	procSendARP          = iphlpapi.NewProc("SendARP")
	procGetNetworkParams = iphlpapi.NewProc("GetNetworkParams")
	procIcmpCreateFile   = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho     = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle  = iphlpapi.NewProc("IcmpCloseHandle")

	procCreateMutexW        = kernel32.NewProc("CreateMutexW")
	procCreateEventW        = kernel32.NewProc("CreateEventW")
	procOpenEventW          = kernel32.NewProc("OpenEventW")
	procSetEvent            = kernel32.NewProc("SetEvent")
	procWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")

	procFindWindowW         = user32.NewProc("FindWindowW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procIsIconic            = user32.NewProc("IsIconic")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procMessageBoxW         = user32.NewProc("MessageBoxW")

	procShellExecuteW = shell32.NewProc("ShellExecuteW")
)

// ipAddrDWORD gives the IPAddr value Windows expects (network byte order in memory).
func ipAddrDWORD(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func platformAdapters() []Adapter {
	extra := map[int]adapterExtra{}
	size := uint32(16 * 1024)
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		ai := (*syscall.IpAdapterInfo)(unsafe.Pointer(&buf[0]))
		err := syscall.GetAdaptersInfo(ai, &size)
		if err == syscall.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			break
		}
		for p := ai; p != nil; p = p.Next {
			ex := adapterExtra{Desc: cstr(p.Description[:])}
			switch p.Type {
			case 6:
				ex.Kind = "Ethernet"
			case 71:
				ex.Kind = "Wi-Fi"
			case 23, 131: // IF_TYPE_PPP, IF_TYPE_TUNNEL: a VPN (R2-9)
				ex.Kind, ex.Tunnel = "Other", true
			default:
				ex.Kind = "Other"
			}
			for g := &p.GatewayList; g != nil; g = g.Next {
				s := cstr(g.IpAddress.String[:])
				if s != "" && s != "0.0.0.0" {
					ex.Gateway = s
					break
				}
			}
			extra[int(p.Index)] = ex
		}
		break
	}
	return listAdaptersGeneric(extra)
}

func platformARP(dst, src netip.Addr) (string, bool) {
	if !dst.Is4() || (src.IsValid() && !src.Is4()) {
		return "", false
	}
	var mac [8]byte
	l := uint32(len(mac))
	var s uint32
	if src.IsValid() {
		s = ipAddrDWORD(src)
	}
	r, _, _ := procSendARP.Call(uintptr(ipAddrDWORD(dst)), uintptr(s), uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&l)))
	if r != 0 || l < 6 {
		return "", false
	}
	m := normalizeMAC(net.HardwareAddr(mac[:6]).String())
	if m == "" || m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF" {
		return "", false
	}
	return m, true
}

func platformPing(dst netip.Addr, timeout time.Duration) (int, bool) {
	if !dst.Is4() {
		return -1, false
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return -1, false
	}
	defer procIcmpCloseHandle.Call(h)
	payload := []byte("IPScanner-ping-0123456789abcdef!")
	reply := make([]byte, 256)
	ms := uint32(timeout / time.Millisecond)
	if ms < 100 {
		ms = 100
	}
	n, _, _ := procIcmpSendEcho.Call(h, uintptr(ipAddrDWORD(dst)),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(ms))
	if n == 0 {
		return -1, false
	}
	// ICMP_ECHO_REPLY: Address, Status, RoundTripTime (all ULONG) come first.
	addr := *(*uint32)(unsafe.Pointer(&reply[0]))
	status := *(*uint32)(unsafe.Pointer(&reply[4]))
	rtt := *(*uint32)(unsafe.Pointer(&reply[8]))
	if status != 0 || addr != ipAddrDWORD(dst) {
		return -1, false
	}
	return int(rtt), true
}

func platformSetMulticastIF(c *net.UDPConn, local netip.Addr) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	b := local.As4()
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.Setsockopt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &b[0], 4)
	})
}

func utf16p(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func platformShellOpen(target string) error {
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(utf16p("open"))), uintptr(unsafe.Pointer(utf16p(target))), 0, 0, 1)
	if r <= 32 {
		return errors.New("Windows could not open " + target)
	}
	return nil
}

func platformRDP(target string) error {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "mstsc.exe")
	if _, err := os.Stat(exe); err != nil {
		exe = "mstsc.exe"
	}
	return exec.Command(exe, "/v:"+target).Start()
}

func findEdge() string {
	var cands []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if d := os.Getenv(env); d != "" {
			cands = append(cands, filepath.Join(d, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("msedge.exe"); err == nil {
		return p
	}
	return ""
}

func platformLaunchWindow(url, profileDir string) (func(), string, error) {
	if edge := findEdge(); edge != "" {
		cmd := exec.Command(edge, edgeArgs(url, profileDir)...)
		if err := cmd.Start(); err == nil {
			return func() { _ = cmd.Wait() }, "edge", nil
		}
	}
	if err := platformShellOpen(url); err != nil {
		return nil, "", err
	}
	return nil, "browser", nil
}

const instanceMutex = `Local\IPScanner-Ilker-SingleInstance`
const instanceEvent = `Local\IPScanner-Ilker-Show`

// platformSingleInstance holds a named mutex for the life of the process. A second copy
// brings the existing window to the front (or asks the first copy to reopen it) and exits.
func platformSingleInstance(onShow func()) bool {
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(utf16p(instanceMutex))))
	if h != 0 && err != syscall.Errno(183) { // ERROR_ALREADY_EXISTS
		ev, _, _ := procCreateEventW.Call(0, 0, 0, uintptr(unsafe.Pointer(utf16p(instanceEvent))))
		if ev != 0 {
			go func() {
				for {
					r, _, _ := procWaitForSingleObject.Call(ev, 0xFFFFFFFF)
					if r != 0 {
						return
					}
					onShow()
				}
			}()
		}
		return true
	}
	// Second copy: focus the window if it is there, otherwise ask the first copy to reopen it.
	if focusWindow("IP Scanner") {
		return false
	}
	const eventModifyState = 0x0002
	ev, _, _ := procOpenEventW.Call(eventModifyState, 0, uintptr(unsafe.Pointer(utf16p(instanceEvent))))
	if ev != 0 {
		procSetEvent.Call(ev)
		syscall.CloseHandle(syscall.Handle(ev))
	}
	return false
}

func focusWindow(title string) bool {
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(utf16p("Chrome_WidgetWin_1"))), uintptr(unsafe.Pointer(utf16p(title))))
	if hwnd == 0 {
		return false
	}
	if r, _, _ := procIsIconic.Call(hwnd); r != 0 {
		procShowWindow.Call(hwnd, 9) // SW_RESTORE
	}
	procSetForegroundWindow.Call(hwnd)
	return true
}

func platformMessageBox(title, text string) {
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(utf16p(text))), uintptr(unsafe.Pointer(utf16p(title))), 0x10)
}

// ---- 1.1: IPv6 neighbours, IPv6 multicast ping, shared folders ----

var (
	netapi32             = syscall.NewLazyDLL("netapi32.dll")
	procGetIpNetTable2   = iphlpapi.NewProc("GetIpNetTable2")
	procFreeMibTable     = iphlpapi.NewProc("FreeMibTable")
	procIcmp6CreateFile  = iphlpapi.NewProc("Icmp6CreateFile")
	procIcmp6SendEcho2   = iphlpapi.NewProc("Icmp6SendEcho2")
	procNetShareEnum     = netapi32.NewProc("NetShareEnum")
	procNetApiBufferFree = netapi32.NewProc("NetApiBufferFree")
)

func platformNeighbors6() []Neighbor {
	var tbl unsafe.Pointer
	r, _, _ := procGetIpNetTable2.Call(afInet6Windows, uintptr(unsafe.Pointer(&tbl)))
	if r != 0 || tbl == nil {
		return nil
	}
	defer procFreeMibTable.Call(uintptr(tbl))
	n := *(*uint32)(tbl)
	if n > 100000 {
		return nil
	}
	b := unsafe.Slice((*byte)(tbl), 8+int(n)*ipnetRowSize)
	return parseIPNetTable2(append([]byte(nil), b...))
}

func sockaddrIn6(a netip.Addr, scope int) [28]byte {
	var b [28]byte
	b[0] = afInet6Windows
	x := a.As16()
	copy(b[8:24], x[:])
	b[24], b[25], b[26], b[27] = byte(scope), byte(scope>>8), byte(scope>>16), byte(scope>>24)
	return b
}

func platformPing6Multicast(ifIndex int) {
	ifc, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return
	}
	addrs, _ := ifc.Addrs()
	var src netip.Addr
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() == nil && ipn.IP.IsLinkLocalUnicast() {
			src = netip.AddrFrom16([16]byte(ipn.IP.To16()))
			break
		}
	}
	if !src.IsValid() {
		return
	}
	h, _, _ := procIcmp6CreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return
	}
	defer procIcmpCloseHandle.Call(h)
	s := sockaddrIn6(src, ifIndex)
	d := sockaddrIn6(netip.MustParseAddr("ff02::1"), ifIndex)
	payload := []byte("IPScanner-ping6")
	reply := make([]byte, 1024)
	procIcmp6SendEcho2.Call(h, 0, 0, 0, uintptr(unsafe.Pointer(&s[0])), uintptr(unsafe.Pointer(&d[0])),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), 1000)
}

func utf16At(p *uint16) string {
	if p == nil {
		return ""
	}
	var u []uint16
	for i := 0; i < 1024; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return syscall.UTF16ToString(u)
}

func platformShares(ip string) ([]Share, error) {
	server := utf16p(`\\` + uncHost(ip))
	var out []Share
	var resume uint32
	for round := 0; round < 20; round++ {
		var buf unsafe.Pointer
		var read, total uint32
		r, _, _ := procNetShareEnum.Call(uintptr(unsafe.Pointer(server)), 1, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != 0 && r != 234 { // 234 = ERROR_MORE_DATA
			if buf != nil {
				procNetApiBufferFree.Call(uintptr(buf))
			}
			if r == 5 || r == 1326 || r == 86 { // access denied, logon failure, bad password
				return nil, errAccessDenied
			}
			return nil, errors.New("Windows could not list the shared folders (error " + itoa(int(r)) + ")")
		}
		if buf != nil && read > 0 {
			rows := unsafe.Slice((*shareInfo1)(buf), read)
			for _, row := range rows {
				name := utf16At(row.Netname)
				out = append(out, Share{Name: name, Type: row.Type, Remark: utf16At(row.Remark),
					Hidden: strings.HasSuffix(name, "$") || row.Type&0x80000000 != 0, Disk: row.Type&0xFF == 0})
			}
		}
		if buf != nil {
			procNetApiBufferFree.Call(uintptr(buf))
		}
		if r != 234 {
			break
		}
	}
	return out, nil
}

func platformFocusWindow(title string) bool { return focusWindow(title) }

// platformDNSServers lists the DNS servers Windows uses (GetNetworkParams).
func platformDNSServers() []string {
	size := uint32(2048)
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r, _, _ := procGetNetworkParams.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		if r == 111 { // ERROR_BUFFER_OVERFLOW: size now holds what is needed
			continue
		}
		if r != 0 {
			return nil
		}
		return parseFixedInfo(buf, uint64(uintptr(unsafe.Pointer(&buf[0]))))
	}
	return nil
}
