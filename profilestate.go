package main

import (
	"os"
	"path/filepath"
	"sync"
)

// One set of stores per profile folder. Every scanner of a profile
// (the main one, a tray watch scan, a scan started before an A->B->A switch) shares the same
// known-devices list, learned types, device cache and event log, so a save through one can
// never overwrite a change made through another.
type profileStores struct {
	known   *KnownDB
	learned *LearnedDB
	cache   *DeviceCache
	ev      *EventLog
}

type storeRegistry struct {
	mu sync.Mutex
	m  map[string]*profileStores
}

func (a *App) storesFor(dir string) *profileStores {
	a.storeReg.mu.Lock()
	defer a.storeReg.mu.Unlock()
	if a.storeReg.m == nil {
		a.storeReg.m = map[string]*profileStores{}
	}
	k := filepath.Clean(dir)
	if st := a.storeReg.m[k]; st != nil {
		return st
	}
	st := &profileStores{known: loadKnown(dir), learned: loadLearned(dir), cache: loadDeviceCache(dir), ev: newEventLog(dir)}
	a.storeReg.m[k] = st
	return st
}

// dropStores forgets a profile folder's stores: a profile that was removed, or a new profile
// that gets a folder name used before, starts from what is on disk (R2-2).
func (a *App) dropStores(dir string) {
	a.storeReg.mu.Lock()
	defer a.storeReg.mu.Unlock()
	delete(a.storeReg.m, filepath.Clean(dir))
}

// newProfileID: an id not used by a listed profile, and whose folder does not exist yet (an
// unlisted folder left behind is never taken over by a new profile; R2-2).
func newProfileID(root, name string, existing []Profile) string {
	ex := append([]Profile(nil), existing...)
	for i := 0; i < 100; i++ {
		id := profileID(name, ex)
		if _, err := os.Lstat(profileDir(root, id)); os.IsNotExist(err) {
			return id
		}
		ex = append(ex, Profile{ID: id})
	}
	return profileID(name, ex)
}

// clone is a deep copy of the profile list (saved outside the lock: RV4).
func (pf *ProfilesFile) clone() *ProfilesFile {
	c := *pf
	c.Profiles = make([]Profile, len(pf.Profiles))
	for i, p := range pf.Profiles {
		p.OtherGateways = append([]string(nil), p.OtherGateways...)
		c.Profiles[i] = p
	}
	c.AutoCreated = append([]string(nil), pf.AutoCreated...)
	return &c
}

// persistProfiles saves the profile list. Saves are serialised and each takes its copy when its
// turn comes, so the file always ends with the latest state (RV1/RV4).
func (a *App) persistProfiles() error {
	a.profMu.Lock()
	defer a.profMu.Unlock()
	a.mu.Lock()
	if a.profiles == nil || a.rootDir == "" {
		a.mu.Unlock()
		return nil
	}
	pf, root := a.profiles.clone(), a.rootDir
	a.mu.Unlock()
	return saveProfiles(root, pf)
}
