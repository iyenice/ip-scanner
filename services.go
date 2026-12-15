package main

import "strconv"

// Action kinds for an open port. The server decides the action from the port number
// (and banner); the page only says which ip:port it wants to act on.
const (
	actOpenHTTP  = "http"  // open http://ip:port in the default browser
	actOpenHTTPS = "https" // open https://ip:port
	actBrowseSMB = "smb"   // explorer.exe \\ip
	actRDP       = "rdp"   // mstsc /v:ip:port
	actCopySSH   = "ssh"   // copy "ssh ip" (done in the browser)
	actCopy      = "copy"  // copy "ip:port" (done in the browser)
)

type service struct {
	Label  string
	Action string
	Risk   string // non-empty: shown in amber with this one-line reason
	Path   string // path appended to the web URL (e.g. /web for Plex)
}

// services lists what is known about common ports. Add a line here to label a new port.
var services = map[int]service{
	21:    {"File transfer (FTP)", actCopy, "FTP sends passwords in plain text. Prefer SFTP or turn it off.", ""},
	22:    {"SSH", actCopySSH, "", ""},
	23:    {"Telnet", actCopy, "Telnet sends passwords in plain text and often has a default login (cameras, routers). Turn it off.", ""},
	25:    {"Mail server (SMTP)", actCopy, "", ""},
	53:    {"DNS", actCopy, "", ""},
	80:    {"Web interface (HTTP)", actOpenHTTP, "", ""},
	81:    {"Web interface (HTTP)", actOpenHTTP, "", ""},
	110:   {"Mail (POP3)", actCopy, "", ""},
	111:   {"RPC portmapper (NFS)", actCopy, "", ""},
	135:   {"Windows RPC", actCopy, "", ""},
	139:   {"Shared folders (NetBIOS)", actBrowseSMB, "", ""},
	143:   {"Mail (IMAP)", actCopy, "", ""},
	443:   {"Web interface (HTTPS)", actOpenHTTPS, "", ""},
	445:   {"Shared folders (SMB)", actBrowseSMB, "", ""},
	512:   {"rexec", actCopy, "Old remote-execution service without encryption. Turn it off.", ""},
	513:   {"rlogin", actCopy, "Old remote-login service without encryption. Turn it off.", ""},
	514:   {"rsh", actCopy, "Old remote-shell service without encryption. Turn it off.", ""},
	548:   {"Apple file sharing (AFP)", actCopy, "", ""},
	554:   {"RTSP video stream", actCopy, "", ""},
	591:   {"Web interface (HTTP)", actOpenHTTP, "", ""},
	631:   {"Printer (IPP)", actOpenHTTP, "", ""},
	873:   {"rsync", actCopy, "", ""},
	1883:  {"MQTT (smart home)", actCopy, "MQTT without TLS; brokers often allow anonymous access to smart-home messages.", ""},
	1900:  {"UPnP", actCopy, "", ""},
	2049:  {"NFS shared folders", actCopy, "", ""},
	2323:  {"Telnet (alternate)", actCopy, "Telnet sends passwords in plain text; port 2323 is a favourite of IoT malware.", ""},
	2375:  {"Docker API (no TLS)", actCopy, "Unencrypted Docker API gives full control of the host to anyone on the network.", ""},
	3000:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	3306:  {"MySQL database", actCopy, "", ""},
	3389:  {"Remote Desktop", actRDP, "Remote Desktop is a common attack target. Keep it off the internet and use strong passwords.", ""},
	5000:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	5001:  {"Web interface (HTTPS)", actOpenHTTPS, "", ""},
	5353:  {"Bonjour (mDNS)", actCopy, "", ""},
	5432:  {"PostgreSQL database", actCopy, "", ""},
	5555:  {"Android debugging (ADB)", actCopy, "Android debug bridge over the network gives full control of the device.", ""},
	5201:  {"iperf3 speed test server", actCopy, "", ""},
	5900:  {"Screen sharing (VNC)", actCopy, "VNC is often set up without a password or with weak encryption.", ""},
	5901:  {"Screen sharing (VNC)", actCopy, "VNC is often set up without a password or with weak encryption.", ""},
	6379:  {"Redis database", actCopy, "Redis often runs without a password; anyone on the network can read or change it.", ""},
	7000:  {"AirPlay", actCopy, "", ""},
	8000:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	8001:  {"TV remote API", actCopy, "", ""},
	8006:  {"Web interface (HTTPS)", actOpenHTTPS, "", ""},
	8008:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	8009:  {"Chromecast / Cast", actCopy, "", ""},
	8060:  {"Roku remote API", actCopy, "", ""},
	8080:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	8081:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	8088:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	8096:  {"Jellyfin / Emby", actOpenHTTP, "", ""},
	8123:  {"Home Assistant", actOpenHTTP, "", ""},
	8443:  {"Web interface (HTTPS)", actOpenHTTPS, "", ""},
	8888:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	9000:  {"Web interface (HTTP)", actOpenHTTP, "", ""},
	9100:  {"Printer (raw printing)", actCopy, "", ""},
	9200:  {"Elasticsearch", actCopy, "Elasticsearch without a password exposes all stored data to the network.", ""},
	9443:  {"Web interface (HTTPS)", actOpenHTTPS, "", ""},
	11211: {"Memcached", actCopy, "Memcached has no password; anyone on the network can read it.", ""},
	27017: {"MongoDB database", actCopy, "MongoDB is often left without a password.", ""},
	32400: {"Plex Media Server", actOpenHTTP, "", "/web"},
	49152: {"UPnP device", actCopy, "", ""},
	62078: {"iPhone / iPad sync", actCopy, "", ""},
}

// serviceFor returns the label, action and risk for a port; unknown ports get a generic entry.
func serviceFor(port int) service {
	if s, ok := services[port]; ok {
		return s
	}
	return service{Label: "Port " + strconv.Itoa(port), Action: actCopy}
}

// isWebAction reports whether an action opens a web page (used for double-click).
func isWebAction(a string) bool { return a == actOpenHTTP || a == actOpenHTTPS }
