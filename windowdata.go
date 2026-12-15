package main

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Window data (1.4): the Edge profile in IPScanner-window\ next to the exe. Edge fills it
// with caches, downloaded components, crash reports and metrics; IP Scanner trims it at
// start (before Edge opens it) and after the window closes, keeping only what remembers
// the window's size and place (Local State, Default\Preferences).
//
// Safety: only names read from the folder itself are deleted, so every path stays under it;
// links and junctions are removed as links (never followed into their target).

// Kept when Edge is not running; everything else in the folder goes.
var (
	keepTop     = map[string]bool{"Local State": true, "Default": true, "First Run": true, "Last Version": true, "Last Browser": true}
	keepDefault = map[string]bool{"Preferences": true, "Secure Preferences": true}
)

// Caches Edge recreates, removed even while it runs (best effort: files it holds open stay).
var cacheNames = []string{
	"Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "GrShaderCache",
	"GraphiteDawnCache", "ShaderCache", "Service Worker", "Crashpad", "BrowserMetrics", "BrowserMetrics-spare.pma",
	"OptimizationHints", "OptimizationGuidePredictionModels", "Safe Browsing", "SafetyTips", "Subresource Filter",
	"CertificateRevocation", "FileTypePolicies", "MEIPreload", "OriginTrials", "PKIMetadata", "SSLErrorAssistant",
	"TrustTokenKeyCommitments", "ZxcvbnData", "hyphen-data", "WidevineCdm", "component_crx_cache", "extensions_crx_cache",
	"Crowd Deny", "FirstPartySetsPreloaded", "Edge Shopping", "Edge Wallet", "EdgeEDrop", "Speech Recognition", "Trust Protection Lists",
}

var windowMu sync.Mutex // one trim at a time

// edgeRunning: Edge holds "lockfile" (Windows) or "SingletonLock" (Linux) in its profile.
// Removing a stale lock is harmless; failing to remove it means Edge is running.
func edgeRunning(dir string) bool {
	p := filepath.Join(dir, "lockfile") // Windows: held open by Edge, so it cannot be deleted
	if _, err := os.Lstat(p); err == nil {
		if err := os.Remove(p); err != nil {
			return true
		}
	}
	// Chromium on Linux (tests): SingletonLock is a link to "host-pid".
	if t, err := os.Readlink(filepath.Join(dir, "SingletonLock")); err == nil {
		if i := strings.LastIndexByte(t, '-'); i >= 0 {
			if _, err := os.Stat("/proc/" + t[i+1:]); err == nil {
				return true
			}
		}
	}
	return false
}

// isLinkLike: symlinks, junctions and other reparse points are deleted as links, never followed.
func isLinkLike(m fs.FileMode) bool {
	return m&(fs.ModeSymlink|fs.ModeIrregular|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0
}

// removeUnder deletes name inside dir without following links out of dir.
func removeUnder(dir, name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return errors.New("bad name")
	}
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if isLinkLike(fi.Mode()) || !fi.IsDir() {
		return os.Remove(p) // a link is removed itself, its target is left alone
	}
	ents, err := os.ReadDir(p)
	var first error
	if err != nil {
		first = err
	}
	for _, e := range ents {
		if err := removeUnder(p, e.Name()); err != nil && first == nil {
			first = err
		}
	}
	if err := os.Remove(p); err != nil && first == nil {
		first = err
	}
	return first
}

// trimWindowData trims the folder. With Edge closed everything but the keep lists goes;
// while it runs (or when onlyCaches) only the cache names are tried. Returns bytes freed.
func trimWindowData(dir string, onlyCaches bool) int64 {
	windowMu.Lock()
	defer windowMu.Unlock()
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || isLinkLike(fi.Mode()) {
		return 0
	}
	before := dirSize(dir)
	running := onlyCaches || edgeRunning(dir)
	sub := filepath.Join(dir, "Default")
	if running {
		for _, d := range []string{dir, sub} {
			for _, n := range cacheNames {
				if _, err := os.Lstat(filepath.Join(d, n)); err == nil {
					_ = removeUnder(d, n)
				}
			}
		}
	} else {
		if ents, err := os.ReadDir(dir); err == nil {
			for _, e := range ents {
				if !keepTop[e.Name()] {
					_ = removeUnder(dir, e.Name())
				}
			}
		}
		if di, err := os.Lstat(sub); err == nil && di.IsDir() && !isLinkLike(di.Mode()) {
			if ents, err := os.ReadDir(sub); err == nil {
				for _, e := range ents {
					if !keepDefault[e.Name()] {
						_ = removeUnder(sub, e.Name())
					}
				}
			}
		}
	}
	return before - dirSize(dir)
}

// trimWindowDataAfterExit waits briefly for Edge's processes to let go of the folder.
func trimWindowDataAfterExit(dir string) {
	for i := 0; i < 10; i++ {
		if !edgeRunning(dir) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	trimWindowData(dir, false)
}

// dirSize adds up file sizes under dir without following links.
func dirSize(dir string) int64 {
	var n int64
	var walk func(string, int)
	walk = func(p string, depth int) {
		if depth > 32 {
			return
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, e := range ents {
			fi, err := e.Info()
			if err != nil || isLinkLike(fi.Mode()) {
				continue
			}
			if fi.IsDir() {
				walk(filepath.Join(p, e.Name()), depth+1)
			} else {
				n += fi.Size()
			}
		}
	}
	walk(dir, 0)
	return n
}

func (a *App) windowDir() string { return filepath.Join(a.topDir(), windowDirName) }

func (a *App) registerWindowData(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/window", "GET|POST", func(w http.ResponseWriter, r *http.Request) {
		dir := a.windowDir()
		freed := int64(0)
		if r.Method == "POST" { // "Clear window data": caches now, the rest when the window closes
			freed = trimWindowData(dir, true)
		}
		writeJSON(w, 200, map[string]any{"size": dirSize(dir), "freed": freed, "folder": dir})
	})
}
