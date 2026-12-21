package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Network profiles (1.2): Home, Office, ... Each profile has its own folder with settings,
// last result, known devices (names, notes, trust), history, events and monitor data:
//
//	<data dir>/IPScanner-profiles.json        list of profiles, active one, app-wide settings
//	<data dir>/IPScanner-profiles/<id>/       IPScanner-settings.json, IPScanner-last.json,
//	                                          known-devices.json, IPScanner-history/,
//	                                          IPScanner-events.jsonl, IPScanner-monitor/
//
// 1.0/1.1 files lying next to the exe are moved into a "Home" profile on first start.

const (
	profilesFile = "IPScanner-profiles.json"
	profilesDir  = "IPScanner-profiles"
)

// Profile is one network the user works in.
type Profile struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	GatewayMAC string    `json:"gatewayMAC,omitempty"` // learned; used to switch automatically
	Created    time.Time `json:"created"`
	// more routers that mean this profile ("Use … instead" on the new-network banner),
	// and whether IP Scanner created it for a network it had not seen.
	OtherGateways []string `json:"otherGateways,omitempty"`
	Auto          bool     `json:"auto,omitempty"`
}

// GlobalPrefs are app-wide settings (not per profile).
type GlobalPrefs struct {
	PublicIP        bool `json:"publicIP"`
	Watch           bool `json:"watch"`
	WatchMinutes    int  `json:"watchMinutes"`
	MonitorInternet bool `json:"monitorInternet"` // ping 1.1.1.1 every minute (opt-in)
}

// ProfilesFile is IPScanner-profiles.json.
type ProfilesFile struct {
	App      string      `json:"app"`
	Active   string      `json:"active"`
	Profiles []Profile   `json:"profiles"`
	Global   GlobalPrefs `json:"global"`
	// gateway MACs a profile was ever created for automatically (never twice).
	AutoCreated []string `json:"autoCreated,omitempty"`
}

func profileDir(root, id string) string { return filepath.Join(root, profilesDir, id) }

func (pf *ProfilesFile) find(id string) *Profile {
	for i := range pf.Profiles {
		if pf.Profiles[i].ID == id {
			return &pf.Profiles[i]
		}
	}
	return nil
}

func (pf *ProfilesFile) active() *Profile {
	if p := pf.find(pf.Active); p != nil {
		return p
	}
	if len(pf.Profiles) > 0 {
		pf.Active = pf.Profiles[0].ID
		return &pf.Profiles[0]
	}
	return nil
}

// byGatewayMAC finds the profile that learned this gateway.
func (pf *ProfilesFile) byGatewayMAC(mac string) *Profile {
	if mac == "" {
		return nil
	}
	for i := range pf.Profiles {
		if strings.EqualFold(pf.Profiles[i].GatewayMAC, mac) || containsFold(pf.Profiles[i].OtherGateways, mac) {
			return &pf.Profiles[i]
		}
	}
	return nil
}

// profileID makes a folder-safe id from a name, unique among existing ones.
func profileID(name string, existing []Profile) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
		if b.Len() >= 24 {
			break
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "network"
	}
	id := base
	for n := 2; ; n++ {
		taken := false
		for _, p := range existing {
			if p.ID == id {
				taken = true
			}
		}
		if !taken {
			return id
		}
		id = base + "-" + itoa(n)
	}
}

func validProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return "", errors.New("Give the profile a name of 1 to 40 characters")
	}
	if strings.ContainsFunc(name, func(r rune) bool { return r < 32 }) {
		return "", errors.New("bad profile name")
	}
	return name, nil
}

func saveProfiles(root string, pf *ProfilesFile) error {
	pf.App = "IP Scanner " + appVersion
	return writeJSONAtomic(filepath.Join(root, profilesFile), pf)
}

// loadProfiles reads the profile list, creating it (and moving old files into "Home") if needed.
func loadProfiles(root string) (*ProfilesFile, error) {
	p := filepath.Join(root, profilesFile)
	b, err := readStoreReplacing(p) // read once at start; this becomes the list that is saved
	if err != nil && !os.IsNotExist(err) {
		// Unreadable right now (RV-read): work with the folders that exist; nothing is saved
		// over the file this session.
		if rb := profilesFromFolders(root); rb != nil {
			return rb, nil
		}
		return &ProfilesFile{Active: "home", Profiles: []Profile{{ID: "home", Name: "Home", Created: time.Now()}}, Global: GlobalPrefs{PublicIP: true, WatchMinutes: 15}}, nil
	}
	if err == nil {
		var pf ProfilesFile
		if json.Unmarshal(b, &pf) == nil && len(pf.Profiles) > 0 {
			pf.active()
			for _, p := range pf.Profiles {
				if writesAllowed() {
					_ = os.MkdirAll(profileDir(root, p.ID), 0o755)
				}
			}
			if pf.Global.WatchMinutes == 0 {
				pf.Global.WatchMinutes = 15
			}
			return &pf, nil
		}
		// Damaged, empty (0 bytes after a crash or a sync conflict) or without profiles: keep a
		// copy if there is anything to keep, and rebuild the list from the profile folders that
		// exist, so no profile disappears.
		if len(b) > 0 {
			keepCorrupt(p)
		}
		if rb := profilesFromFolders(root); rb != nil {
			return rb, saveProfiles(root, rb)
		}
	} else if rb := profilesFromFolders(root); rb != nil {
		// The list is gone but its profiles are there: list them again instead of starting over.
		_ = saveProfiles(root, rb) // read-only or a full disk: this session works all the same
		return rb, nil
	}
	return migrateToProfiles(root)
}

// profilesFromFolders rebuilds the profile list from IPScanner-profiles\<id>\ folders
// (names from the ids; gateways are learned again). nil when there are none.
func profilesFromFolders(root string) *ProfilesFile {
	ents, err := os.ReadDir(filepath.Join(root, profilesDir))
	if err != nil {
		return nil
	}
	pf := &ProfilesFile{Global: GlobalPrefs{PublicIP: true, WatchMinutes: 15}}
	for _, e := range ents {
		if !e.IsDir() || e.Name() != profileID(e.Name(), nil) || strings.HasPrefix(e.Name(), "removed-") {
			continue // only folder names IP Scanner itself makes
		}
		name := e.Name()
		if name == "home" {
			name = "Home"
		}
		pf.Profiles = append(pf.Profiles, Profile{ID: e.Name(), Name: name, Created: time.Now()})
	}
	if len(pf.Profiles) == 0 {
		return nil
	}
	pf.Active = pf.Profiles[0].ID
	if pf.find("home") != nil {
		pf.Active = "home"
	}
	return pf
}

// migrateToProfiles creates the "Home" profile and moves 1.0/1.1 files into it.
func migrateToProfiles(root string) (*ProfilesFile, error) {
	pf := &ProfilesFile{Active: "home", Profiles: []Profile{{ID: "home", Name: "Home", Created: time.Now()}}}
	old := loadSettings(root) // defaults when there is no old file
	pf.Global = GlobalPrefs{PublicIP: old.PublicIP, Watch: old.Watch, WatchMinutes: old.WatchMinutes}
	dir := profileDir(root, "home")
	if !writesAllowed() {
		return pf, nil // read-only: the other PC's copy owns the folder
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	for _, name := range []string{settingsFile, lastFile, knownFile, historyDir} {
		src := filepath.Join(root, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(dir, name)
		if _, err := os.Stat(dst); err == nil {
			continue // never overwrite
		}
		_ = os.Rename(src, dst)
	}
	return pf, saveProfiles(root, pf)
}
