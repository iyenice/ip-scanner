package main

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Devices with a private (randomised, rotating) MAC. Phones and laptops change their
// Wi-Fi address now and then; without help they come back as NEW and lose their name, trust and
// type. For them known-devices.json is also keyed by a distinctive name: the device's own host
// name from Bonjour, NetBIOS, LLMNR, the router's DNS or Ubiquiti discovery, normalised. Generic
// names (a model or product word such as "iPhone", "Galaxy-S23", "MacBook-Pro", "localhost",
// "espressif", digits only, or under 4 characters) never count. A name matches only when
// exactly one known entry has it and that entry's device is not online at the same time.

// nameSources: where a name comes from the device itself (not a web title or a guess).
var nameSources = []string{"mdns", "netbios", "llmnr", "dns-router", "ubiquiti"}

// genericNameWords: words that only say what kind of device it is. A name made only of these
// (and model codes like "s23", "14", "7a") is not distinctive.
var genericNameWords = map[string]bool{
	"iphone": true, "ipad": true, "ipod": true, "android": true, "galaxy": true, "macbook": true, "imac": true, "mac": true,
	"mini": true, "pro": true, "air": true, "max": true, "plus": true, "ultra": true, "note": true, "lite": true, "se": true,
	"fe": true, "tab": true, "pad": true, "localhost": true, "espressif": true, "esp": true, "pixel": true, "redmi": true,
	"xiaomi": true, "poco": true, "samsung": true, "huawei": true, "honor": true, "oneplus": true, "oppo": true, "vivo": true,
	"realme": true, "nokia": true, "motorola": true, "moto": true, "nothing": true, "phone": true, "tablet": true,
	"laptop": true, "notebook": true, "desktop": true, "pc": true, "watch": true, "tv": true, "apple": true, "google": true,
	"amazon": true, "kindle": true, "fire": true, "surface": true, "windows": true, "linux": true, "unknown": true,
	"device": true, "host": true, "client": true, "wlan": true, "wifi": true, "mobile": true, "the": true, "s": true,
	// review RV10: more product and place words; concatenations ("iphone15", "macbookpro",
	// "galaxys23", "xboxone") are split into these by modelish.
	"homepod": true, "chromecast": true, "echo": true, "dot": true, "show": true, "studio": true, "spot": true,
	"thinkpad": true, "ideapad": true, "yoga": true, "slim": true, "xps": true, "inspiron": true, "latitude": true,
	"elitebook": true, "probook": true, "pavilion": true, "zenbook": true, "vivobook": true, "matebook": true,
	"xbox": true, "one": true, "series": true, "playstation": true, "ps": true, "nintendo": true, "switch": true,
	"steamdeck": true, "deck": true, "nest": true, "hub": true, "home": true, "speaker": true, "nord": true,
	"mi": true, "pocophone": true, "edge": true, "razr": true, "fold": true, "flip": true, "book": true,
	"living": true, "room": true, "kitchen": true, "bedroom": true, "office": true, "bathroom": true, "hall": true,
	"garage": true, "den": true, "study": true, "lounge": true, "dining": true, "guest": true,
	// R2-10: the room words complete ("hallway" like "hall", and the other rooms of a home).
	"hallway": true, "corridor": true, "entry": true, "entrance": true, "foyer": true, "lobby": true,
	"bath": true, "bed": true, "kids": true, "nursery": true, "playroom": true, "attic": true, "basement": true,
	"cellar": true, "loft": true, "laundry": true, "utility": true, "pantry": true, "workshop": true,
	"balcony": true, "terrace": true, "patio": true, "porch": true, "garden": true, "yard": true,
	"backyard": true, "upstairs": true, "downstairs": true, "master": true, "family": true,
	"apple-watch": true, "appletv": true, "ipadair": true, "ipadpro": true,
}

// modelish: the word is made only of generic words and model codes ("iphone15" = iphone + 15,
// "macbookpro" = macbook + pro, "galaxys23" = galaxy + s23, "xboxone" = xbox + one).
func modelish(w string) bool {
	if w == "" || genericNameWords[w] || isModelCode(w) {
		return true
	}
	for i := len(w) - 1; i >= 2; i-- {
		if genericNameWords[w[:i]] && modelish(w[i:]) {
			return true
		}
	}
	return false
}

// isModelCode: "s23", "a54", "14", "7a", "x1" — numbers and short letter+number codes.
func isModelCode(t string) bool {
	if t == "" {
		return true
	}
	digits := 0
	for _, r := range t {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits == len(t) || (digits > 0 && len(t) <= 4)
}

var nameSuffixes = []string{".home.arpa", ".localdomain", ".fritz.box", ".local", ".lan", ".home", ".internal", ".router", ".domain", ".localnet"}

// normName: lower case, no trailing dot, no local domain, first label only.
func normName(n string) string {
	n = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(n), ".")))
	for _, suf := range nameSuffixes {
		if strings.HasSuffix(n, suf) && len(n) > len(suf) {
			n = n[:len(n)-len(suf)]
			break
		}
	}
	if i := strings.IndexByte(n, '.'); i > 0 {
		n = n[:i]
	}
	return strings.TrimSpace(n)
}

// nameIsGeneric: the name says only what kind of device it is.
func nameIsGeneric(n string) bool {
	if len([]rune(n)) < 4 {
		return true
	}
	words := strings.FieldsFunc(n, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127) })
	for _, w := range words {
		if !modelish(w) {
			return false
		}
	}
	return true
}

// nameFamily: names are only matched within one source family (RV10): a host name announced
// over mDNS/LLMNR, a NetBIOS name, a router DNS name and a UniFi name are not compared.
func nameFamily(src string) string {
	switch src {
	case "mdns", "llmnr":
		return "mdns"
	case "dns-router":
		return "dns"
	case "ubiquiti":
		return "ubnt"
	}
	return src
}

// indexOnline lists the names and MACs of the devices online, once per state of the results
// (s.mu held): matching every device against every other one froze big scans at the end.
func (s *Scanner) indexOnline() {
	if s.onNames != nil && s.onRev == s.rev && s.onCount == len(s.hosts) {
		return
	}
	s.onRev, s.onCount = s.rev, len(s.hosts)
	s.onNames, s.onMACs = map[string][]string{}, make(map[string]bool, len(s.hosts))
	for _, o := range s.hosts {
		if !o.Up || o.Offline || o.MAC == "" {
			continue
		}
		s.onMACs[o.MAC] = true
		if n := distinctiveName(o); n != "" {
			s.onNames[n] = append(s.onNames[n], o.MAC)
		}
	}
}

// distinctiveName: the device's own distinctive name, normalised ("" = none). Only for devices
// with a private MAC: a real MAC is identity enough.
func distinctiveName(h *Host) string {
	if h == nil || h.MAC == "" || !isPrivateMAC(h.MAC) {
		return ""
	}
	for _, src := range nameSources {
		for _, n := range h.Names {
			if n.Source != src {
				continue
			}
			if nn := normName(n.Name); nn != "" && !nameIsGeneric(nn) {
				return nameFamily(src) + ":" + nn // the key carries the family
			}
		}
	}
	return ""
}

// byNameLocked: the one live (not merged) entry with this name whose device is not online now
// (online: MACs of devices up at the same time). Several, or none: no match.
func (k *KnownDB) byNameLocked(name string, online map[string]bool, h *Host) (string, *KnownDevice) {
	if name == "" {
		return "", nil
	}
	var key string
	var found *KnownDevice
	n := 0
	for kk, d := range k.Devices {
		if d.NameKey != name || d.MergedInto != "" {
			continue
		}
		n++
		key, found = kk, d
	}
	if n != 1 || (found.MAC != "" && online[found.MAC]) {
		return "", nil
	}
	if h != nil && h.MAC != "" && slices.Contains(found.NotSame, h.MAC) {
		return "", nil // the user said this is a different device (R2-4)
	}
	// The same kind of device from the same maker (RV10): a laptop's name on a phone is not a match.
	if h != nil {
		known := func(t string) bool { return t != "" && t != typeUnknown }
		if known(found.LastType) && known(h.Type) && found.LastType != h.Type {
			return "", nil
		}
		if found.Vendor != "" && h.Vendor != "" && found.Vendor != h.Vendor {
			return "", nil
		}
	}
	return key, found
}

// mergeLocked moves a device's entry to its new (private) MAC: name, notes, trust, watch, type
// and first-seen go along; the old entry stays for the history, marked as merged.
func (k *KnownDB) mergeLocked(oldKey string, h *Host) *KnownDevice {
	old := k.Devices[oldKey]
	newKey := deviceKey(h)
	if old == nil || old.MergedInto != "" || oldKey == newKey {
		return k.Devices[newKey]
	}
	nd := *old
	nd.IP, nd.MAC, nd.Vendor = h.IP, h.MAC, h.Vendor
	nd.IPs = append([]IPSeen(nil), old.IPs...)
	// Trust is never carried over by a name (anyone can announce a name): the user confirms by
	// ticking Trusted again (RV10). Name, notes, type and watch carry over.
	nd.Trusted, nd.TrustPending = false, old.Trusted
	nd.MatchPending = true // NEW until the user confirms it is the same device (R2-5)
	nd.MergedFrom = append(append([]string(nil), old.MergedFrom...), oldKey)
	now := time.Now()
	nd.MergedAt = &now
	if old.Watch != nil {
		w := *old.Watch
		nd.Watch = &w
	}
	k.Devices[newKey] = &nd
	old.MergedInto = newKey
	return &nd
}

// confirmMatch: the user's answer to "matched by name". same: the match stands (and a trust
// that was withheld comes back, the user has now confirmed). Not same: the merge is undone,
// the old entry is the old device again and this MAC is never matched to it by name; h is
// then an unknown device (R2-4).
func (k *KnownDB) confirmMatch(h *Host, same bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := deviceKey(h)
	d := k.Devices[key]
	if d == nil {
		// Not merged yet (matched for display only): answer on the old entry.
		old := k.Devices[h.nameMatchKey]
		if h.nameMatchKey == "" || old == nil {
			return errors.New("This device was not matched by name")
		}
		if same {
			d = k.mergeLocked(h.nameMatchKey, h)
		} else {
			old.NotSame = appendCapped(old.NotSame, h.MAC, 10)
			return nil
		}
	}
	if !d.MatchPending {
		// Only an unconfirmed name match can be answered: a confirmed device is never taken
		// apart or deleted this way (R3-2).
		return errors.New("This device has no unconfirmed name match")
	}
	if same {
		if d.TrustPending {
			d.Trusted = true
		}
		d.MatchPending, d.TrustPending = false, false
		return nil
	}
	if len(d.MergedFrom) == 0 {
		return errors.New("This device was not matched by name")
	}
	oldKey := d.MergedFrom[len(d.MergedFrom)-1]
	if old := k.Devices[oldKey]; old != nil && old.MergedInto == key {
		old.MergedInto = ""
		old.NotSame = appendCapped(old.NotSame, h.MAC, 10)
	}
	delete(k.Devices, key)
	return nil
}

func appendCapped(xs []string, x string, n int) []string {
	if x == "" || slices.Contains(xs, x) {
		return xs
	}
	xs = append(xs, x)
	if len(xs) > n {
		xs = xs[len(xs)-n:]
	}
	return xs
}

// findOrMergeLocked: the entry for h; a device recognised by name this scan (h.nameMatchKey)
// gets its old entry moved over first.
func (k *KnownDB) findOrMergeLocked(h *Host) *KnownDevice {
	if d := k.lookupLocked(h); d != nil {
		return d
	}
	if h.nameMatchKey != "" {
		if old := k.Devices[h.nameMatchKey]; old != nil && old.MergedInto == "" {
			return k.mergeLocked(h.nameMatchKey, h)
		}
	}
	return nil
}

// nameMatch (s.mu held): the known entry a private-MAC device matches by name, if any.
func (s *Scanner) nameMatch(h *Host) (string, *KnownDevice) {
	if s.st.Running && !s.listDone {
		return "", nil // only after discovery: "two online at once" needs the whole list (RV-nm2)
	}
	name := distinctiveName(h)
	if name == "" {
		return "", nil
	}
	s.known.mu.Lock()
	defer s.known.mu.Unlock()
	if s.known.lookupLocked(h) != nil {
		return "", nil
	}
	key, d := s.known.byNameLocked(name, nil, h)
	if d == nil {
		return "", nil
	}
	s.indexOnline()
	if d.MAC != "" && d.MAC != h.MAC && s.onMACs[d.MAC] {
		return "", nil // the known device is online itself
	}
	for _, mac := range s.onNames[name] {
		if mac != h.MAC {
			return "", nil // two devices online with this name: they are different devices
		}
	}
	cp := *d
	return key, &cp
}

// isNew (s.mu held): not known, and not a known device recognised by its name.
func (s *Scanner) isNew(h *Host) bool {
	if !s.known.isNew(h) {
		return false
	}
	// A device recognised only by its name stays new (badge and notification) until the user
	// confirms it, trusted or not: anyone can announce a name (RV10, R2-5).
	return true
}
