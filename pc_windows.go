//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// This PC readers on Windows (no admin needed): GetSystemTimes, GlobalMemoryStatusEx,
// GetIfEntry2 per adapter, GetProcessTimes and K32GetProcessMemoryInfo for IP Scanner itself.

var (
	procGetSystemTimes          = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetProcessTimes         = kernel32.NewProc("GetProcessTimes")
	procK32GetProcessMemoryInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
	procGetIfEntry2             = iphlpapi.NewProc("GetIfEntry2")
)

func ft64(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func platformCPUTimes() (cpuTimes, bool) {
	var idle, kernel, user syscall.Filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return cpuTimes{}, false
	}
	// Kernel time includes idle time.
	return cpuTimes{idle: ft64(idle), total: ft64(kernel) + ft64(user)}, true
}

func platformSelfCPU() (uint64, bool) {
	var c, e, k, u syscall.Filetime
	h, _ := syscall.GetCurrentProcess()
	r, _, _ := procGetProcessTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	if r == 0 {
		return 0, false
	}
	return ft64(k) + ft64(u), true
}

func platformMemStatus() (total, avail uint64, ok bool) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return 0, 0, false
	}
	return m.TotalPhys, m.AvailPhys, true
}

func platformSelfMem() uint64 {
	var c processMemoryCounters
	c.Cb = uint32(unsafe.Sizeof(c))
	h, _ := syscall.GetCurrentProcess()
	r, _, _ := procK32GetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(c.Cb))
	if r == 0 {
		return 0
	}
	return c.WorkingSetSize
}

func platformIfCounters(indexes []int) []IfCounters {
	var out []IfCounters
	for _, i := range indexes {
		var row mibIfRow2
		row.InterfaceIndex = uint32(i)
		if r, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row))); r != 0 {
			continue
		}
		out = append(out, IfCounters{Index: i, Name: syscall.UTF16ToString(row.Alias[:]), InBytes: row.InOctets, OutBytes: row.OutOctets,
			RxSpeed: row.ReceiveLinkSpeed, TxSpeed: row.TransmitLinkSpeed, Up: row.OperStatus == 1})
	}
	return out
}

var procRtlGetVersion = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")

// osVersionInfo is OSVERSIONINFOW (276 bytes): size, major, minor, build, platform, CSD[128].
type osVersionInfo struct {
	Size, Major, Minor, Build, Platform uint32
	CSD                                 [128]uint16
}

// platformOSVersion: "Windows 11 (10.0 build 22631)". RtlGetVersion tells the truth even
// without a compatibility manifest entry.
func platformOSVersion() string {
	var v osVersionInfo
	v.Size = uint32(unsafe.Sizeof(v))
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); r != 0 {
		return "Windows"
	}
	name := "Windows " + itoa(int(v.Major))
	if v.Major == 10 && v.Build >= 22000 {
		name = "Windows 11"
	}
	return name + " (" + itoa(int(v.Major)) + "." + itoa(int(v.Minor)) + " build " + itoa(int(v.Build)) + ")"
}
