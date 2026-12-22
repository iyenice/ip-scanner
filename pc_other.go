//go:build !windows

package main

import (
	"net"
	"os"
	"strconv"
	"strings"
)

// This PC readers on Linux (development and tests): /proc/stat, /proc/meminfo,
// /proc/net/dev, /sys/class/net/*/speed and /proc/self.

func platformCPUTimes() (cpuTimes, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	return parseProcStat(b)
}

func platformSelfCPU() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	return parseSelfStat(b)
}

func platformMemStatus() (uint64, uint64, bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	return parseMeminfo(b)
}

func platformSelfMem() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	n, _ := parseVmRSS(b)
	return n
}

func platformIfCounters(indexes []int) []IfCounters {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil
	}
	all := parseNetDev(b)
	var out []IfCounters
	for _, i := range indexes {
		name := linuxIfName(i)
		c, ok := all[name]
		if name == "" || !ok {
			continue
		}
		ic := IfCounters{Index: i, Name: name, InBytes: c[0], OutBytes: c[1], Up: true}
		if s, err := os.ReadFile("/sys/class/net/" + name + "/speed"); err == nil {
			if mb, err := strconv.ParseInt(strings.TrimSpace(string(s)), 10, 64); err == nil && mb > 0 {
				ic.RxSpeed, ic.TxSpeed = uint64(mb)*1e6, uint64(mb)*1e6
			}
		}
		out = append(out, ic)
	}
	return out
}

func platformOSVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "Linux"
	}
	return "Linux " + strings.TrimSpace(string(b))
}

// linuxIfName maps an interface index to its name.
func linuxIfName(index int) string {
	if ifc, err := net.InterfaceByIndex(index); err == nil {
		return ifc.Name
	}
	return ""
}
