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

// R3-1: settings unreadable for ~200 ms at start: App.load keeps defaults in memory, then
// newScannerFor reads the file fine, which clears the "unreadable" flag; the next settings
// save writes the defaults over the user's real settings.
func TestR3SettingsDefaultsSavedOverReal(t *testing.T) {
	rvNet(t)
	root := t.TempDir()
	pf, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := profileDir(root, pf.active().ID)
	s := defaultSettings()
	s.Range, s.Preset, s.TimeoutMs = "10.9.8.1-5", "all", 1234
	if err := saveSettings(dir, s); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	old := readFileFn
	t.Cleanup(func() { readFileFn = old; unreadable.Delete(filepath.Clean(filepath.Join(dir, settingsFile))) })
	readFileFn = func(name string) ([]byte, error) {
		if strings.HasSuffix(name, settingsFile) && n.Add(1) <= 3 {
			return nil, errors.New("sharing violation")
		}
		return os.ReadFile(name)
	}
	app := &App{token: "x", rootDir: root, nextToExe: true, ready: make(chan struct{})}
	app.load(root)
	// Added: stop the monitor loop load() started (setMonitoring kicks it into autoSwitch and a
	// profiles save), so it does not outlive this test's folder and log into another test.
	t.Cleanup(func() {
		app.monitor.mu.Lock()
		close(app.monitor.stop)
		app.monitor.mu.Unlock()
		time.Sleep(300 * time.Millisecond)
	})
	_ = app.setMonitoring(true)
	got := loadSettings(dir)
	if got.Range != "10.9.8.1-5" || got.TimeoutMs != 1234 {
		t.Errorf("user's settings overwritten by defaults: range %q preset %q timeout %d", got.Range, got.Preset, got.TimeoutMs)
	}
}
