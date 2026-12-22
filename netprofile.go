package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// Unknown networks. When the gateway's MAC belongs to no profile and the active profile
// already knows another gateway, the PC is on a network it has not seen: instead of filling the
// current profile with "new" devices, IP Scanner creates a profile for it (named after the Wi-Fi
// network, else "<gateway maker> · <subnet>"), switches to it and shows a banner with Rename and
// "Use '<previous>' instead". At most one profile is ever created per gateway MAC; at the cap of
// 20 profiles it stays and the banner only offers to use the current profile for this network.

const maxProfiles = 20

// NetBanner is the banner shown after an unknown network was seen.
type NetBanner struct {
	Kind         string    `json:"kind"` // new: a profile was created | cap: 20 profiles, stayed
	MAC          string    `json:"mac"`
	Profile      string    `json:"profile,omitempty"` // the created profile's id
	Name         string    `json:"name,omitempty"`
	Previous     string    `json:"previous"`
	PreviousName string    `json:"previousName"`
	Since        time.Time `json:"since"`
}

// onGateway decides what a gateway MAC means for the active profile: switch to the profile that
// knows it, learn it (the profile knows no gateway yet), or treat it as a new network.
func (a *App) onGateway(mac string) {
	mac = normalizeMAC(mac)
	if mac == "" {
		return
	}
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return
	}
	cur := a.profiles.active()
	target := a.profiles.byGatewayMAC(mac)
	var curCopy, to Profile // copies: the list may change once the lock is released
	if cur != nil {
		curCopy = *cur
	}
	if target != nil {
		to = *target
	}
	a.mu.Unlock()
	if cur == nil {
		return
	}
	if target != nil {
		if to.ID != curCopy.ID && !a.sc().snapshotRunning() {
			_ = a.switchProfile(to.ID, "Switched to profile "+to.Name+" (its router answered)")
		}
		return
	}
	if curCopy.GatewayMAC == "" && len(curCopy.OtherGateways) == 0 {
		a.learnGateway(mac) // the first network this profile sees
		return
	}
	a.unknownNetwork(curCopy, mac)
}

func (a *App) unknownNetwork(cur Profile, mac string) {
	if !writesAllowed() {
		return // read-only: no new profiles in the shared folder
	}
	if a.sc().snapshotRunning() {
		return // never switch in the middle of a scan; the next look decides
	}
	a.mu.Lock()
	if a.netSeen == nil {
		a.netSeen = map[string]bool{}
	}
	if a.netSeen[mac] || containsFold(a.profiles.AutoCreated, mac) {
		a.mu.Unlock()
		return // handled once already (created, refused at the cap, or the banner was answered)
	}
	a.netSeen[mac] = true
	if len(a.profiles.Profiles) >= maxProfiles {
		a.netBanner = &NetBanner{Kind: "cap", MAC: mac, Previous: cur.ID, PreviousName: cur.Name, Since: time.Now()}
		a.mu.Unlock()
		a.logEvent(Event{Kind: "profile", Text: "Unknown network (router " + mac + "): stayed in " + cur.Name + ", there are already 20 profiles"})
		return
	}
	a.mu.Unlock()
	name := a.networkName(mac)
	a.mu.Lock()
	name = uniqueProfileName(name, a.profiles.Profiles)
	p := Profile{ID: newProfileID(a.rootDir, name, a.profiles.Profiles), Name: name, GatewayMAC: mac, Created: time.Now(), Auto: true}
	a.profiles.Profiles = append(a.profiles.Profiles, p)
	a.profiles.AutoCreated = append(a.profiles.AutoCreated, mac)
	root := a.rootDir
	a.mu.Unlock()
	_ = a.persistProfiles()
	a.dropStores(profileDir(root, p.ID))
	if err := mkdirAll(profileDir(root, p.ID)); err != nil {
		return
	}
	if err := a.switchProfile(p.ID, "New network (router "+mac+"): created profile "+name+" and switched to it"); err != nil {
		return
	}
	a.mu.Lock()
	a.netBanner = &NetBanner{Kind: "new", MAC: mac, Profile: p.ID, Name: name, Previous: cur.ID, PreviousName: cur.Name, Since: time.Now()}
	a.mu.Unlock()
}

// networkName: the Wi-Fi network's name when the gateway is reached over Wi-Fi, else
// "<gateway maker> · <subnet>".
func (a *App) networkName(mac string) string {
	var ad *Adapter
	for _, x := range a.currentAdapters(false) {
		if x.Gateway != "" {
			x := x
			ad = &x
			break
		}
	}
	if ad != nil && ad.Kind == "Wi-Fi" {
		if w := wifiFn(false); w.Current != nil {
			if n, ok := ssidProfileName(w.Current.SSID); ok {
				return n
			}
		}
	}
	maker := vendorFor(mac)
	if maker == "" || maker == "Private address" {
		maker = "Network"
	}
	if ad != nil && ad.Prefix != "" {
		return clip(maker+" · "+ad.Prefix, 40)
	}
	return clip(maker, 40)
}

// ssidProfileName: an SSID is chosen by whoever runs the access point, so it is cleaned before
// it becomes a profile name (RV-ssid): no control characters, no bidi overrides (which can make
// a name read differently from what it is), valid UTF-8, at most 40 bytes, and then the same
// validProfileName check as a typed name.
func ssidProfileName(ssid string) (string, bool) {
	ssid = strings.ToValidUTF8(ssid, "")
	ssid = strings.Map(func(r rune) rune {
		switch {
		case r < 32, r >= 0x7f && r <= 0x9f, r == 0x200e, r == 0x200f, r == 0x061c,
			r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return -1
		}
		return r
	}, ssid)
	ssid = strings.TrimSpace(ssid)
	for len(ssid) > 40 { // cut on a character boundary
		_, sz := utf8.DecodeLastRuneInString(ssid)
		ssid = strings.TrimSpace(ssid[:len(ssid)-sz])
	}
	n, err := validProfileName(ssid)
	return n, err == nil
}

// cutBytes shortens s to at most n bytes without cutting inside a character.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func uniqueProfileName(name string, ps []Profile) string {
	taken := func(n string) bool {
		for _, p := range ps {
			if strings.EqualFold(p.Name, n) {
				return true
			}
		}
		return false
	}
	if !taken(name) {
		return name
	}
	for i := 2; ; i++ {
		n := clip(name, 36) + " " + itoa(i)
		if !taken(n) {
			return n
		}
	}
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// profileUntouched: the folder holds only what creating and switching to a profile writes
// (settings, the event log). Read-only, no side effects (RV12).
func profileUntouched(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.IsDir() || (e.Name() != settingsFile && e.Name() != eventsFile) {
			return false
		}
	}
	return true
}

// apiNetBanner answers the banner: dismiss, rename the new profile, or use the previous one.
func (a *App) apiNetBanner(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // dismiss | rename | use
		Name   string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	a.mu.Lock()
	b := a.netBanner
	a.mu.Unlock()
	if b == nil {
		fail(w, 400, "There is nothing to answer")
		return
	}
	switch req.Action {
	case "dismiss":
	case "rename":
		if err := a.renameProfile(b.Profile, req.Name); err != nil {
			fail(w, 400, err.Error())
			return
		}
	case "use":
		if !writesAllowed() {
			fail(w, 400, errReadOnly.Error())
			return
		}
		if err := a.useProfileFor(b); err != nil {
			fail(w, 400, err.Error())
			return
		}
	default:
		fail(w, 400, "bad request")
		return
	}
	a.mu.Lock()
	if a.netBanner == b {
		a.netBanner = nil
	}
	a.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) renameProfile(id, name string) error {
	name, err := validProfileName(name)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.profiles == nil {
		a.mu.Unlock()
		return errors.New("profiles are not available")
	}
	p := a.profiles.find(id)
	if p == nil {
		a.mu.Unlock()
		return errors.New("That profile no longer exists")
	}
	for _, q := range a.profiles.Profiles {
		if q.ID != id && strings.EqualFold(q.Name, name) {
			a.mu.Unlock()
			return errors.New("A profile with that name already exists")
		}
	}
	p.Name = name
	a.mu.Unlock()
	return a.persistProfiles()
}

// useProfileFor gives the banner's gateway to the previous profile and switches back to it. The
// profile created for the network is deleted if nothing was scanned or named in it yet.
// renameDirFn moves a removed profile's folder aside (a hook so tests can make it fail).
var renameDirFn = os.Rename

func (a *App) useProfileFor(b *NetBanner) error {
	a.mu.Lock()
	prev := a.profiles.find(b.Previous)
	if prev == nil {
		a.mu.Unlock()
		return errors.New("That profile no longer exists")
	}
	if !containsFold(prev.OtherGateways, b.MAC) && !strings.EqualFold(prev.GatewayMAC, b.MAC) {
		prev.OtherGateways = append(prev.OtherGateways, b.MAC)
	}
	prevName := prev.Name
	if np := a.profiles.find(b.Profile); np != nil && strings.EqualFold(np.GatewayMAC, b.MAC) {
		np.GatewayMAC = ""
	}
	root := a.rootDir
	active := a.profiles.Active
	a.mu.Unlock()
	if err := a.persistProfiles(); err != nil {
		return err
	}
	if active != b.Previous {
		if err := a.switchProfile(b.Previous, "This network (router "+b.MAC+") now uses profile "+prevName); err != nil {
			return err
		}
	} else {
		a.logEvent(Event{Kind: "profile", Text: "This network (router " + b.MAC + ") now uses profile " + prevName})
	}
	if b.Profile != "" && b.Profile != b.Previous {
		dir := profileDir(root, b.Profile)
		if filepath.Dir(filepath.Dir(dir)) == filepath.Clean(root) { // only inside our profiles folder
			// The folder goes first; the profile is taken off the list only when that worked, so a
			// failed rename (a file held open, a sync client) leaves it listed and says why (R2-3).
			if profileUntouched(dir) {
				if err := os.RemoveAll(dir); err != nil {
					return fmt.Errorf("Could not remove the profile folder: %v", err)
				}
			} else {
				// Something was saved in it (a scan, iPerf3 results, monitoring): keep the folder,
				// renamed so it is no longer a profile, and only take it off the list (RV12).
				var rnd [3]byte
				_, _ = rand.Read(rnd[:])
				to := filepath.Join(filepath.Dir(dir), "removed-"+time.Now().Format("20060102-150405")+"-"+hex.EncodeToString(rnd[:])+"-"+b.Profile)
				if err := renameDirFn(dir, to); err != nil {
					return fmt.Errorf("Could not put the profile folder aside (it stays in the list): %v", err)
				}
			}
			a.dropStores(dir)
			a.mu.Lock()
			keep := a.profiles.Profiles[:0]
			for _, p := range a.profiles.Profiles {
				if p.ID != b.Profile {
					keep = append(keep, p)
				}
			}
			a.profiles.Profiles = keep
			a.mu.Unlock()
			if err := a.persistProfiles(); err != nil {
				return err
			}
		}
	}
	return nil
}
