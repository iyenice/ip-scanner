package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// NetBIOS node status query (RFC 1002, 4.2.17): asks a Windows PC or NAS for its names on UDP 137.

func buildNBStatRequest(id uint16) []byte {
	b := make([]byte, 0, 50)
	b = binary.BigEndian.AppendUint16(b, id)
	b = append(b, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) // flags 0, QDCOUNT 1
	// Name "*" padded with zero bytes to 16, first-level encoded to 32 letters.
	name := [16]byte{'*'}
	b = append(b, 0x20)
	for _, c := range name {
		b = append(b, 'A'+(c>>4), 'A'+(c&0x0F))
	}
	b = append(b, 0)
	b = append(b, 0, 0x21, 0, 1) // NBSTAT, IN
	return b
}

type nbName struct {
	Name   string
	Suffix byte
	Group  bool
}

type nbStatus struct {
	Names []nbName
	MAC   string
}

// Host returns the computer name (unique name with suffix 0x00, else 0x20) and workgroup.
func (s nbStatus) Host() (host, group string) {
	for _, n := range s.Names {
		if !n.Group && n.Suffix == 0x00 && host == "" {
			host = n.Name
		}
		if n.Group && n.Suffix == 0x00 && group == "" {
			group = n.Name
		}
	}
	if host == "" {
		for _, n := range s.Names {
			if !n.Group && n.Suffix == 0x20 {
				host = n.Name
				break
			}
		}
	}
	return
}

func parseNBStatResponse(b []byte, id uint16) (nbStatus, error) {
	var st nbStatus
	if len(b) < 12 {
		return st, errors.New("short NetBIOS reply")
	}
	if binary.BigEndian.Uint16(b) != id {
		return st, errors.New("NetBIOS reply id mismatch")
	}
	if b[2]&0x80 == 0 {
		return st, errors.New("not a NetBIOS reply")
	}
	if binary.BigEndian.Uint16(b[6:]) < 1 {
		return st, errors.New("NetBIOS reply without answer")
	}
	off := 12
	// Answer name: either a full name or a compression pointer.
	if off >= len(b) {
		return st, errors.New("short NetBIOS reply")
	}
	if b[off]&0xC0 == 0xC0 {
		off += 2
	} else {
		for off < len(b) && b[off] != 0 {
			off += int(b[off]) + 1
		}
		off++
	}
	off += 2 + 2 + 4 // type, class, TTL
	if off+3 > len(b) {
		return st, errors.New("short NetBIOS reply")
	}
	rdlen := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	end := off + rdlen
	if end > len(b) {
		end = len(b)
	}
	n := int(b[off])
	off++
	for i := 0; i < n; i++ {
		if off+18 > end {
			break
		}
		raw := b[off : off+15]
		name := strings.TrimRight(string(raw), " \x00")
		name = strings.Map(func(r rune) rune {
			if r < 32 || r > 126 {
				return -1
			}
			return r
		}, name)
		flags := binary.BigEndian.Uint16(b[off+16:])
		st.Names = append(st.Names, nbName{Name: name, Suffix: b[off+15], Group: flags&0x8000 != 0})
		off += 18
	}
	if off+6 <= end {
		mac := net.HardwareAddr(b[off : off+6])
		if mac.String() != "00:00:00:00:00:00" {
			st.MAC = strings.ToUpper(mac.String())
		}
	}
	if len(st.Names) == 0 {
		return st, errors.New("NetBIOS reply without names")
	}
	return st, nil
}

// queryNetBIOS asks ip for its NetBIOS names. Short timeout; most phones and IoT never answer.
func queryNetBIOS(ctx context.Context, ip string, timeout time.Duration) (nbStatus, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "137"))
	if err != nil {
		return nbStatus{}, err
	}
	defer c.Close()
	id := uint16(time.Now().UnixNano())
	req := buildNBStatRequest(id)
	buf := make([]byte, 1500)
	deadline := time.Now().Add(timeout)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := c.Write(req); err != nil {
			return nbStatus{}, err
		}
		_ = c.SetReadDeadline(minTime(deadline, time.Now().Add(timeout/2)))
		n, err := c.Read(buf)
		if err == nil {
			return parseNBStatResponse(buf[:n], id)
		}
		if ctx.Err() != nil {
			return nbStatus{}, ctx.Err()
		}
	}
	return nbStatus{}, fmt.Errorf("no NetBIOS reply from %s", ip)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
