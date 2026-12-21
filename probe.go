package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// tcpOpen tries a TCP connection. open: the port accepted. alive: the host answered at all
// (accepted or actively refused), which also proves the device exists.
func tcpOpen(ctx context.Context, ip string, port int, timeout time.Duration) (open, alive bool) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err == nil {
		c.Close()
		return true, true
	}
	return false, isRefused(err)
}

func isRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var se syscall.Errno
	if errors.As(err, &se) && uint(se) == 10061 { // WSAECONNREFUSED
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "refused")
}

// Hook so tests can replace the dial.
var tcpOpenFn = tcpOpen

// Ports tried during discovery when ARP and ping get no answer.
var discoveryPorts = []int{80, 443, 22, 445, 139, 135, 3389, 8080, 62078, 554}

// httpInfo fetches "/" once and returns the page title and Server header.
func httpInfo(ctx context.Context, ip string, port int, https bool) (title, server string, ok bool) {
	scheme := "http"
	if https {
		scheme = "https"
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // devices on the LAN use self-signed certificates; nothing is sent
		ResponseHeaderTimeout: 2 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		DialContext:           (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+net.JoinHostPort(ip, strconv.Itoa(port))+"/", nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("User-Agent", "IPScanner/"+appVersion)
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()
	server = strings.TrimSpace(resp.Header.Get("Server"))
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return extractTitle(body), cleanBanner(server), true
}

func extractTitle(body []byte) string {
	m, ok := htmlTitle(body)
	if !ok {
		return ""
	}
	t := html.UnescapeString(strings.Join(strings.Fields(m), " "))
	return cleanBanner(t)
}

func cleanBanner(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	return cutBytes(s, 80)
}

// sshBanner reads the first line an SSH server sends ("SSH-2.0-OpenSSH_8.2p1 Ubuntu").
func sshBanner(ctx context.Context, ip string, port int) string {
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	line, err := bufio.NewReaderSize(io.LimitReader(c, 256), 256).ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return prettySSH(line)
}

// prettySSH: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4" -> "OpenSSH 8.2p1".
func prettySSH(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "SSH-") {
		return ""
	}
	parts := strings.SplitN(line, "-", 3)
	if len(parts) < 3 {
		return ""
	}
	sw := strings.Fields(parts[2])
	if len(sw) == 0 {
		return ""
	}
	return cleanBanner(strings.Replace(sw[0], "_", " ", 1))
}

var reverseDNSFn = reverseDNS // hook for tests

// reverseDNS asks the system resolver for the PTR name.
func reverseDNS(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	n := strings.TrimSuffix(names[0], ".")
	if strings.HasSuffix(n, ".in-addr.arpa") {
		return ""
	}
	return n
}

// ---- Public IP (the only automatic request that leaves the local network, can be turned off) ----

var publicIPServices = []string{"https://api.ipify.org", "https://checkip.amazonaws.com"}

func fetchPublicIP(ctx context.Context) (string, error) {
	// No redirects: only the two documented hosts are ever asked.
	cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var lastErr error
	for _, u := range publicIPServices {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return "", err
		}
		resp, err := cl.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
		if err != nil {
			lastErr = errors.New("unexpected answer from " + u)
			continue
		}
		return a.String(), nil
	}
	if lastErr == nil {
		lastErr = errors.New("no answer")
	}
	return "", lastErr
}

var fetchPublicIPFn = fetchPublicIP
