package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Read-only weak-spot checks: TLS versions and certificates, SMBv1, VNC without password.
// None of them logs in, changes anything, or goes beyond the first handshake message.

// TLSInfo describes what an HTTPS port accepts.
type TLSInfo struct {
	Oldest     string    `json:"oldest"`     // oldest version accepted: "TLS 1.0" ... "TLS 1.3"
	Newest     string    `json:"newest"`     // version agreed in a normal handshake
	Issuer     string    `json:"issuer"`     // certificate issuer (CN or O)
	Subject    string    `json:"subject"`    // certificate subject CN
	Expires    time.Time `json:"expires"`    // NotAfter
	SelfSigned bool      `json:"selfSigned"` // issuer == subject and signed by itself
	Expired    bool      `json:"expired"`
	// when this was observed, and whether it came from the device cache (an earlier look)
	// instead of this scan. A cached result is shown with its age, never as a fresh check.
	CheckedAt time.Time `json:"checkedAt,omitempty"`
	Cached    bool      `json:"cached,omitempty"`
}

// tlsAge: "checked 3 days ago" for a cached TLS result ("" when it is from this scan).
func tlsAge(t *TLSInfo, now time.Time) string {
	if t == nil || !t.Cached {
		return ""
	}
	if t.CheckedAt.IsZero() {
		return "checked at an earlier scan"
	}
	return "checked " + ageText(now.Sub(t.CheckedAt)) + " ago"
}

// ageText: "5 minutes", "1 hour", "3 days".
func ageText(d time.Duration) string {
	n, unit := 0, ""
	switch {
	case d < time.Hour:
		n, unit = int(d/time.Minute), "minute"
	case d < 48*time.Hour:
		n, unit = int(d/time.Hour), "hour"
	default:
		n, unit = int(d/(24*time.Hour)), "day"
	}
	if n < 1 {
		n = 1
	}
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

var tlsNames = map[uint16]string{tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}

// allSuites lets old devices (RSA key exchange, 3DES) finish a handshake so they can be judged.
func allSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func tlsHandshake(ctx context.Context, addr string, minV, maxV uint16) (*tls.ConnectionState, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	cfg := &tls.Config{
		InsecureSkipVerify: true, // we inspect the certificate ourselves; nothing is sent after the handshake
		MinVersion:         minV,
		MaxVersion:         maxV,
		CipherSuites:       allSuites(),
	}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return &st, nil
}

// checkTLS finds the newest and oldest TLS version a port accepts and reads its certificate.
func checkTLS(ctx context.Context, ip string, port int) *TLSInfo {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	st, err := tlsHandshake(ctx, addr, tls.VersionTLS10, tls.VersionTLS13)
	if err != nil {
		return nil
	}
	info := &TLSInfo{Newest: tlsNames[st.Version], Oldest: tlsNames[st.Version], CheckedAt: time.Now()}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		if v >= st.Version {
			break
		}
		if _, err := tlsHandshake(ctx, addr, v, v); err == nil {
			info.Oldest = tlsNames[v]
			break
		}
	}
	if len(st.PeerCertificates) > 0 {
		fillCertInfo(info, st.PeerCertificates[0], time.Now())
	}
	return info
}

func fillCertInfo(info *TLSInfo, c *x509.Certificate, now time.Time) {
	info.Issuer = c.Issuer.CommonName
	if info.Issuer == "" && len(c.Issuer.Organization) > 0 {
		info.Issuer = c.Issuer.Organization[0]
	}
	info.Subject = c.Subject.CommonName
	info.Expires = c.NotAfter
	info.Expired = now.After(c.NotAfter)
	if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
		info.SelfSigned = true
	}
}

// ---- SMBv1 ----

// buildSMB1Negotiate makes an SMB1 NEGOTIATE request offering only "NT LM 0.12",
// wrapped in the 4-byte NetBIOS session header used on port 445.
func buildSMB1Negotiate() []byte {
	smb := []byte{0xFF, 'S', 'M', 'B', 0x72, // command NEGOTIATE
		0, 0, 0, 0, // status
		0x18,       // flags: case-insensitive, canonicalised paths
		0x01, 0xC0, // flags2: long names, NT status codes, Unicode
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // PID high, signature
		0, 0, // reserved
		0, 0, // TID
		0x2F, 0x4B, // PID
		0, 0, // UID
		0, 0, // MID
		0, // word count
	}
	dialect := append([]byte{0x02}, "NT LM 0.12\x00"...)
	smb = binary.LittleEndian.AppendUint16(smb, uint16(len(dialect)))
	smb = append(smb, dialect...)
	out := []byte{0, 0, 0, 0}
	binary.BigEndian.PutUint32(out, uint32(len(smb)))
	return append(out, smb...)
}

// parseSMBNegotiateReply: true when the server answered in SMB1 and accepted the dialect.
func parseSMBNegotiateReply(b []byte) (smb1 bool, err error) {
	if len(b) < 4+33 {
		return false, errors.New("short SMB reply")
	}
	if b[0] != 0 {
		return false, errors.New("not a session message")
	}
	p := b[4:]
	switch {
	case bytes.HasPrefix(p, []byte{0xFE, 'S', 'M', 'B'}):
		return false, nil // answered in SMB2: no SMBv1
	case bytes.HasPrefix(p, []byte{0xFF, 'S', 'M', 'B'}):
	default:
		return false, errors.New("not SMB")
	}
	if p[4] != 0x72 {
		return false, errors.New("not a negotiate reply")
	}
	if binary.LittleEndian.Uint32(p[5:]) != 0 {
		return false, nil // error status: SMB1 refused
	}
	if p[32] == 0 || len(p) < 35 {
		return false, nil
	}
	idx := binary.LittleEndian.Uint16(p[33:])
	return idx != 0xFFFF, nil
}

// checkSMB1 sends one NEGOTIATE to port 445 and closes. No session setup, no login.
func checkSMB1(ctx context.Context, ip string, port int) (bool, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if port == 139 {
		if err := nbSessionRequest(c); err != nil {
			return false, err
		}
	}
	if _, err := c.Write(buildSMB1Negotiate()); err != nil {
		return false, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return false, nil // connection dropped: SMB1 refused
	}
	n := int(binary.BigEndian.Uint32(hdr) & 0x00FFFFFF)
	if n > 4096 {
		n = 4096
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return false, nil
	}
	return parseSMBNegotiateReply(append(hdr, body...))
}

// nbSessionRequest opens a NetBIOS session on port 139 (called name *SMBSERVER).
func nbSessionRequest(c net.Conn) error {
	enc := func(name string, suffix byte) []byte {
		var raw [16]byte
		copy(raw[:], fmt.Sprintf("%-15s", name))
		raw[15] = suffix
		out := []byte{0x20}
		for _, ch := range raw {
			out = append(out, 'A'+(ch>>4), 'A'+(ch&0x0F))
		}
		return append(out, 0)
	}
	body := append(enc("*SMBSERVER", 0x20), enc("IPSCANNER", 0x00)...)
	pkt := []byte{0x81, 0, byte(len(body) >> 8), byte(len(body))}
	if _, err := c.Write(append(pkt, body...)); err != nil {
		return err
	}
	r := make([]byte, 4)
	if _, err := io.ReadFull(c, r); err != nil {
		return err
	}
	if r[0] != 0x82 {
		return errors.New("NetBIOS session refused")
	}
	return nil
}

// ---- VNC ----

// parseRFBSecurity reads the server's security types after the version exchange.
// version is the minor version agreed (3, 7 or 8). It reports whether type 1 (None) is offered.
func parseRFBSecurity(minor int, b []byte) (none bool, err error) {
	if minor < 7 {
		if len(b) < 4 {
			return false, errors.New("short")
		}
		return binary.BigEndian.Uint32(b) == 1, nil
	}
	if len(b) < 1 {
		return false, errors.New("short")
	}
	n := int(b[0])
	if n == 0 {
		return false, nil // connection failed (reason follows)
	}
	if len(b) < 1+n {
		return false, errors.New("short")
	}
	for _, t := range b[1 : 1+n] {
		if t == 1 {
			return true, nil
		}
	}
	return false, nil
}

var vncNoAuthFn = checkVNCNoAuth

// checkVNCNoAuth reads the VNC greeting and security types, then hangs up without choosing one.
// ok is false when the port gave no usable answer: then nothing is known.
func checkVNCNoAuth(ctx context.Context, ip string, port int) (none, ok bool) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	ver := make([]byte, 12)
	if _, err := io.ReadFull(c, ver); err != nil || !bytes.HasPrefix(ver, []byte("RFB ")) {
		return false, false
	}
	minor, _ := strconv.Atoi(strings.TrimLeft(string(ver[8:11]), "0"))
	if minor > 8 || minor == 0 {
		minor = 8
	}
	if minor != 7 && minor != 8 {
		minor = 3
	}
	if _, err := c.Write([]byte(fmt.Sprintf("RFB 003.%03d\n", minor))); err != nil {
		return false, false
	}
	buf := make([]byte, 64)
	n, _ := io.ReadAtLeast(c, buf, 1)
	none, err = parseRFBSecurity(minor, buf[:n])
	return none, err == nil
}

// ---- weak spot list ----

// computeWeak turns the findings on a device into plain sentences.
func computeWeak(h *Host) []Weak {
	var out []Weak
	for _, p := range h.Ports {
		pn := strconv.Itoa(p.Port)
		if p.Proto == "udp" {
			pn += "/udp"
		}
		switch {
		case p.NoAuth:
			out = append(out, Weak{p.Port, p.Proto, "vnc-noauth", "Screen sharing (VNC) on port " + pn + " lets anyone see and control the screen without a password. Set a password or turn VNC off."})
		case p.Risk != "":
			out = append(out, Weak{p.Port, p.Proto, "port", p.Risk})
		}
		if t := p.TLS; t != nil {
			// A result from an earlier look says so, with its age.
			when, whenIn := "", ""
			if a := tlsAge(t, time.Now()); a != "" {
				when, whenIn = " ("+a+")", "; "+a
			}
			if t.Oldest == "TLS 1.0" || t.Oldest == "TLS 1.1" {
				out = append(out, Weak{p.Port, p.Proto, "tls-old", "HTTPS on port " + pn + " still accepts " + t.Oldest + ", which is outdated" + when + ". Turn off TLS 1.0 and 1.1 in the device's settings or update its firmware."})
			}
			// Expiry from the date itself, as of now (a cached result may have expired since; RV-tls).
			if t.Expired || (!t.Expires.IsZero() && time.Now().After(t.Expires)) {
				out = append(out, Weak{p.Port, p.Proto, "cert-expired", "The certificate on port " + pn + " expired on " + t.Expires.Format("2 Jan 2006") + when + ". Renew it in the device's settings."})
			}
			if t.SelfSigned {
				iss := t.Issuer
				if iss == "" {
					iss = "the device itself"
				}
				out = append(out, Weak{p.Port, p.Proto, "cert-self", "The certificate on port " + pn + " is self-signed (issued by " + iss + whenIn + "), so the browser cannot confirm it is really this device. Install a proper certificate, or accept it knowingly on your home network."})
			}
		}
	}
	if h.SMB1 {
		out = append(out, Weak{445, "", "smb1", "Shared folders on this device still accept SMBv1, the old protocol abused by WannaCry. Turn SMBv1 off in the device's file-sharing settings."})
	}
	if h.SNMP != nil && h.SNMP.Public {
		out = append(out, Weak{161, "udp", "snmp-public", "SNMP answers with the default 'public' community, so anyone on the network can read the device's details. Change the community name or turn SNMP off."})
	}
	return out
}
