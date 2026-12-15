//go:build !windows

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Linux/macOS equivalents, used for development and tests. The real target is Windows.

func platformAdapters() []Adapter {
	extra := map[int]adapterExtra{}
	// /proc/net/route: Iface Destination Gateway ... (hex, little endian)
	if f, err := os.Open("/proc/net/route"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 3 || fs[1] != "00000000" {
				continue
			}
			b, err := hex.DecodeString(fs[2])
			if err != nil || len(b) != 4 {
				continue
			}
			if ifc, err := net.InterfaceByName(fs[0]); err == nil {
				extra[ifc.Index] = adapterExtra{Gateway: netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String()}
			}
		}
	}
	return listAdaptersGeneric(extra)
}

// platformARP reads the kernel ARP cache (filled by the ping/TCP probes); it sends nothing.
func platformARP(dst, _ netip.Addr) (string, bool) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 4 && fs[0] == dst.String() && fs[2] != "0x0" {
			if mac := normalizeMAC(fs[3]); mac != "" && mac != "00:00:00:00:00:00" {
				return mac, true
			}
		}
	}
	return "", false
}

func platformPing(netip.Addr, time.Duration) (int, bool) { return -1, false }

func platformSetMulticastIF(c *net.UDPConn, local netip.Addr) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, local.As4())
	})
}

func platformShellOpen(target string) error {
	if strings.HasPrefix(target, `\\`) {
		return errors.New("opening shared folders is only available on Windows")
	}
	return exec.Command("xdg-open", target).Start()
}

func platformRDP(string) error { return errors.New("Remote Desktop is only available on Windows") }

func platformLaunchWindow(url, _ string) (func(), string, error) {
	if err := exec.Command("xdg-open", url).Start(); err != nil {
		return nil, "", err
	}
	return nil, "browser", nil
}

func platformSingleInstance(func()) bool { return true }

func platformMessageBox(title, text string) { fmt.Fprintln(os.Stderr, title+": "+text) }

func platformNeighbors6() []Neighbor { return nil }

func platformPing6Multicast(int) {}

func platformShares(string) ([]Share, error) {
	return nil, errors.New("listing shared folders is only available on Windows")
}

func platformFocusWindow(string) bool { return false }

func platformTrayStart(func(cmd, arg string)) error {
	return errors.New("the tray icon is only available on Windows")
}

func platformTrayNotify(title, text, _ string) { fmt.Fprintln(os.Stderr, title+": "+text) }

func platformTraySetPaused(bool) {}

func platformTraySetMonitoring(bool) {}

// platformDNSServers reads the nameservers from /etc/resolv.conf.
func platformDNSServers() []string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return parseResolvConf(string(b))
}

func platformTrayStop() {}

func platformICMPTTL(netip.Addr, int, time.Duration) (netip.Addr, int, bool, bool) {
	return netip.Addr{}, -1, false, false
}

func platformWifi(bool) WifiInfo { return WifiInfo{Networks: []WifiBSS{}} }

func platformWifiAvailable() bool { return false }
