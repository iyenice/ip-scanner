package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// R2-1: one transient read failure (any time, not only at start) blocks every later save of
// that file for the whole session, even after it was read fine again.
func TestR2TransientReadBlocksForever(t *testing.T) {
	app, _ := newTestApp(t)
	dir := app.dir()
	p := filepath.Join(dir, iperfHistoryFile)
	app.recordIperf(IperfEntry{T: time.Now(), Seconds: 10, AvgMbps: 100})
	var fail atomic.Bool
	old := readFileFn
	t.Cleanup(func() { readFileFn = old; unreadable.Delete(filepath.Clean(p)) })
	readFileFn = func(name string) ([]byte, error) {
		if fail.Load() && strings.HasSuffix(name, iperfHistoryFile) {
			return nil, errors.New("The process cannot access the file because it is being used by another process.")
		}
		return os.ReadFile(name)
	}
	fail.Store(true)
	loadIperfHistory(dir) // e.g. the History view while Defender scans the file
	fail.Store(false)
	if n := len(loadIperfHistory(dir)); n != 1 {
		t.Fatalf("re-read %d", n)
	}
	app.recordIperf(IperfEntry{T: time.Now(), Seconds: 10, AvgMbps: 200})
	if n := len(loadIperfHistory(dir)); n != 2 {
		t.Errorf("after a later good read, new results are still not saved (%d entries): %v", n, unreadableErr(p))
	}
}

// R2-2: the store registry outlives a removed profile: a new profile that gets the same id
// starts with the removed one's devices in memory (and writes them into its new folder).
func TestR2RegistryOutlivesRemovedProfile(t *testing.T) {
	rvNet(t)
	app, _ := newProfileApp(t)
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	h := &Host{IP: "192.0.2.9", MAC: "10:20:30:40:50:69", Up: true}
	app.sc().known.add([]*Host{h}, false)
	app.sc().known.setMeta(h, "Old office NAS", "")
	_ = app.sc().known.save()
	_ = app.switchProfile("home", "")
	// Office goes away the way "Use … instead" removes a profile with data: renamed, off the list.
	dir := profileDir(app.rootDir, "office")
	if err := os.Rename(dir, filepath.Join(filepath.Dir(dir), "removed-20261215-000000-office")); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	keep := app.profiles.Profiles[:0]
	for _, p := range app.profiles.Profiles {
		if p.ID != "office" {
			keep = append(keep, p)
		}
	}
	app.profiles.Profiles = keep
	app.mu.Unlock()
	if _, err := app.createProfile("Office"); err != nil {
		t.Fatal(err)
	}
	if c, _ := app.sc().known.meta(h); c != "" {
		t.Errorf("new 'Office' profile inherited the removed profile's device %q from the registry", c)
	}
}
