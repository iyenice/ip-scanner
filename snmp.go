package main

import (
	"errors"
	"strconv"
	"strings"
)

// SNMPv2c GET with the community "public", hand-built BER. Only GET; never SET, never other communities.

// SNMPInfo is what the system group says about a device.
type SNMPInfo struct {
	Descr      string `json:"descr,omitempty"`    // sysDescr: model / firmware
	ObjectID   string `json:"objectID,omitempty"` // sysObjectID
	Enterprise string `json:"enterprise,omitempty"`
	UpTime     int64  `json:"upTime,omitempty"` // seconds
	Contact    string `json:"contact,omitempty"`
	Name       string `json:"name,omitempty"`
	Location   string `json:"location,omitempty"`
	Public     bool   `json:"public"` // answered with community "public"
}

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysContact  = "1.3.6.1.2.1.1.4.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysLocation = "1.3.6.1.2.1.1.6.0"
)

var snmpSystemOIDs = []string{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation}

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func berTLV(tag byte, v []byte) []byte {
	out := append([]byte{tag}, berLen(len(v))...)
	return append(out, v...)
}

func berInt(v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		if (v >= -128 && v < 128) || len(b) == 8 {
			break
		}
		v >>= 8
	}
	return berTLV(0x02, b)
}

func encodeOID(oid string) ([]byte, error) {
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return nil, errors.New("short OID")
	}
	var arcs []uint64
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, err
		}
		arcs = append(arcs, n)
	}
	if arcs[0] > 2 || arcs[1] >= 40 {
		return nil, errors.New("bad OID")
	}
	out := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, a := range arcs[2:] {
		var tmp []byte
		tmp = append(tmp, byte(a&0x7F))
		for a >>= 7; a > 0; a >>= 7 {
			tmp = append([]byte{byte(a&0x7F) | 0x80}, tmp...)
		}
		out = append(out, tmp...)
	}
	return berTLV(0x06, out), nil
}

func decodeOID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := []string{strconv.Itoa(int(b[0]) / 40), strconv.Itoa(int(b[0]) % 40)}
	var v uint64
	for _, c := range b[1:] {
		v = v<<7 | uint64(c&0x7F)
		if v > 1<<32 {
			return ""
		}
		if c&0x80 == 0 {
			parts = append(parts, strconv.FormatUint(v, 10))
			v = 0
		}
	}
	return strings.Join(parts, ".")
}

// buildSNMPGet makes a v2c GetRequest for the given OIDs.
func buildSNMPGet(reqID int32, community string, oids []string) ([]byte, error) {
	var vbs []byte
	for _, o := range oids {
		enc, err := encodeOID(o)
		if err != nil {
			return nil, err
		}
		vbs = append(vbs, berTLV(0x30, append(enc, 0x05, 0x00))...)
	}
	pdu := append(berInt(int64(reqID)), berInt(0)...)
	pdu = append(pdu, berInt(0)...)
	pdu = append(pdu, berTLV(0x30, vbs)...)
	msg := append(berInt(1), berTLV(0x04, []byte(community))...) // version 1 = v2c
	msg = append(msg, berTLV(0xA0, pdu)...)
	return berTLV(0x30, msg), nil
}

// readTLV reads one BER element at b[off:].
func readTLV(b []byte, off int) (tag byte, val []byte, next int, err error) {
	if off+2 > len(b) {
		return 0, nil, 0, errors.New("short BER")
	}
	tag = b[off]
	l := int(b[off+1])
	off += 2
	if l&0x80 != 0 {
		n := l & 0x7F
		if n == 0 || n > 3 || off+n > len(b) {
			return 0, nil, 0, errors.New("bad BER length")
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[off+i])
		}
		off += n
	}
	if l < 0 || off+l > len(b) {
		return 0, nil, 0, errors.New("BER value out of range")
	}
	return tag, b[off : off+l], off + l, nil
}

func berToInt(v []byte) int64 {
	if len(v) == 0 || len(v) > 8 {
		return 0
	}
	n := int64(int8(v[0]))
	for _, c := range v[1:] {
		n = n<<8 | int64(c)
	}
	return n
}

// parseSNMPResponse reads a GetResponse; values are keyed by OID (strings; TimeTicks as decimal).
func parseSNMPResponse(b []byte, reqID int32) (map[string]string, error) {
	return parseSNMP(b, reqID, true)
}

// parseSNMPAny parses a reply that was already matched to its request.
func parseSNMPAny(b []byte) (map[string]string, error) { return parseSNMP(b, 0, false) }

func parseSNMP(b []byte, reqID int32, checkID bool) (map[string]string, error) {
	tag, msg, _, err := readTLV(b, 0)
	if err != nil || tag != 0x30 {
		return nil, errors.New("not SNMP")
	}
	_, _, off, err := readTLV(msg, 0) // version
	if err != nil {
		return nil, err
	}
	_, _, off, err = readTLV(msg, off) // community
	if err != nil {
		return nil, err
	}
	tag, pdu, _, err := readTLV(msg, off)
	if err != nil || tag != 0xA2 {
		return nil, errors.New("not a GetResponse")
	}
	tag, idb, off, err := readTLV(pdu, 0)
	if err != nil || tag != 0x02 || (checkID && int32(berToInt(idb)) != reqID) {
		return nil, errors.New("request id mismatch")
	}
	_, est, off, err := readTLV(pdu, off)
	if err != nil {
		return nil, err
	}
	if berToInt(est) != 0 {
		return nil, errors.New("SNMP error status " + strconv.FormatInt(berToInt(est), 10))
	}
	_, _, off, err = readTLV(pdu, off) // error index
	if err != nil {
		return nil, err
	}
	tag, list, _, err := readTLV(pdu, off)
	if err != nil || tag != 0x30 {
		return nil, errors.New("no varbinds")
	}
	out := map[string]string{}
	for o := 0; o < len(list) && len(out) < 64; {
		tag, vb, next, err := readTLV(list, o)
		if err != nil || tag != 0x30 {
			break
		}
		o = next
		t1, oid, n2, err := readTLV(vb, 0)
		if err != nil || t1 != 0x06 {
			continue
		}
		t2, val, _, err := readTLV(vb, n2)
		if err != nil {
			continue
		}
		key := decodeOID(oid)
		switch t2 {
		case 0x04:
			out[key] = cleanBanner(strings.ToValidUTF8(string(val), "?"))
		case 0x06:
			out[key] = decodeOID(val)
		case 0x02, 0x41, 0x42, 0x43:
			out[key] = strconv.FormatInt(berToInt(val), 10)
		}
	}
	return out, nil
}

// snmpInfoFrom turns the response values into SNMPInfo.
func snmpInfoFrom(v map[string]string) *SNMPInfo {
	info := &SNMPInfo{Public: true, Descr: v[oidSysDescr], ObjectID: v[oidSysObjectID], Contact: v[oidSysContact],
		Name: v[oidSysName], Location: v[oidSysLocation]}
	if len(info.Descr) > 200 {
		info.Descr = info.Descr[:200]
	}
	if t, err := strconv.ParseInt(v[oidSysUpTime], 10, 64); err == nil && t > 0 {
		info.UpTime = t / 100
	}
	if strings.HasPrefix(info.ObjectID, "1.3.6.1.4.1.") {
		rest := strings.TrimPrefix(info.ObjectID, "1.3.6.1.4.1.")
		num, _, _ := strings.Cut(rest, ".")
		info.Enterprise = snmpEnterprises[num]
	}
	return info
}

// A few IANA enterprise numbers seen on home and office networks.
var snmpEnterprises = map[string]string{
	"9": "Cisco", "11": "HP", "171": "D-Link", "311": "Microsoft", "674": "Dell", "1248": "Epson",
	"1347": "Kyocera", "1602": "Canon", "2011": "Huawei", "2435": "Brother", "2636": "Juniper",
	"3955": "Linksys", "4413": "Broadcom", "4526": "Netgear", "6574": "Synology", "8072": "Net-SNMP (Linux)",
	"11863": "TP-Link", "12356": "Fortinet", "14988": "MikroTik", "24681": "QNAP", "25506": "H3C",
	"41112": "Ubiquiti", "253": "Xerox", "367": "Ricoh", "641": "Lexmark", "2620": "Check Point",
	"10002": "Ubiquiti", "8691": "Moxa", "5624": "Enterasys", "1916": "Extreme", "890": "Zyxel",
	"8741": "SonicWall", "30065": "Arista", "50536": "Hikvision", "39165": "Dahua", "33360": "AVM",
}
