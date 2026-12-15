package main

import (
	"net"
	"net/netip"
	"time"
)

// Windows-specific calls go through these variables, so tests can replace them and the
// Linux build (sys_other.go) can supply simple equivalents.
var (
	// adaptersFn lists this PC's network connections with IPv4 (GetAdaptersInfo + net.Interfaces).
	adaptersFn func() []Adapter = platformAdapters
	// arpFn asks dst for its MAC address from src's interface (SendARP). Same subnet only.
	arpFn func(dst, src netip.Addr) (mac string, ok bool) = platformARP
	// icmpFn pings dst (IcmpSendEcho, no admin needed); returns round-trip ms.
	icmpFn func(dst netip.Addr, timeout time.Duration) (ms int, ok bool) = platformPing
	// setMulticastIFFn sends a socket's multicast out of the given local address.
	setMulticastIFFn func(c *net.UDPConn, local netip.Addr) = platformSetMulticastIF
	// shellOpenFn opens a URL or \\server path with the default handler (ShellExecuteW).
	shellOpenFn func(target string) error = platformShellOpen
	// rdpFn starts Remote Desktop (mstsc /v:target).
	rdpFn func(target string) error = platformRDP
	// launchWindowFn opens the app window; returns a wait function (nil if unknown) and mode.
	launchWindowFn func(url, profileDir string) (wait func(), mode string, err error) = platformLaunchWindow
	// singleInstanceFn: true when this is the first copy. onShow runs when a second copy starts.
	singleInstanceFn func(onShow func()) bool = platformSingleInstance
	// messageBoxFn shows an error when there is no window yet.
	messageBoxFn func(title, text string) = platformMessageBox

	// 1.1
	// neighbors6Fn reads the IPv6 neighbour table (GetIpNetTable2, AF_INET6).
	neighbors6Fn func() []Neighbor = platformNeighbors6
	// ping6MulticastFn pings ff02::1 on an adapter (Icmp6SendEcho2) so neighbours show up.
	ping6MulticastFn func(ifIndex int) = platformPing6Multicast
	// sharesFn lists shared folders (NetShareEnum level 1, current Windows sign-in).
	sharesFn func(ip string) ([]Share, error) = platformShares
	// focusWindowFn brings the app window to the front if it is open.
	focusWindowFn func(title string) bool = platformFocusWindow
	// Tray icon for watch mode (Shell_NotifyIconW on a message-only window).
	trayStartFn     func(onCmd func(cmd, arg string)) error = platformTrayStart
	trayNotifyFn    func(title, text, arg string)           = platformTrayNotify
	traySetPausedFn func(paused bool)                       = platformTraySetPaused
	trayStopFn      func()                                  = platformTrayStop

	// 1.2
	// icmpTTLFn sends one echo with a TTL (IcmpSendEcho + IP_OPTION_INFORMATION) for traceroute.
	// It returns who answered, the time, whether that was the destination, and whether anyone answered.
	icmpTTLFn func(dst netip.Addr, ttl int, timeout time.Duration) (from netip.Addr, ms int, reached, ok bool) = platformICMPTTL
	// wifiFn reads Wi-Fi state from wlanapi.dll; scan asks the adapter for a fresh scan first.
	wifiFn func(scan bool) WifiInfo = platformWifi
	// wifiAvailableFn: is there a Wi-Fi adapter at all (the tab is hidden otherwise).
	wifiAvailableFn func() bool = platformWifiAvailable
	// openSettingsFn opens a Windows Settings page (ms-settings:privacy-location).
	openSettingsFn func(uri string) error = platformShellOpen
	// discoverMNDPFn listens for MikroTik announcements during a scan.
	discoverMNDPFn = discoverMNDP
	// sendWakeToFn sends a magic packet to one broadcast address and port.
	sendWakeToFn = sendWakeTo

	// 1.3
	// traySetMonitoringFn tells the tray menu whether monitoring is on ("Start/Stop monitoring").
	traySetMonitoringFn func(on bool) = platformTraySetMonitoring

	// 1.4
	// queryNetBIOSFn asks a device for its NetBIOS names (tests count how often).
	queryNetBIOSFn = queryNetBIOS
)
