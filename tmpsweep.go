package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Stale temp files. replaceFile writes "<name>.<12 hex>.tmp" next to the file and renames
// it into place; a crash in between leaves the temp file. At start these are removed, but only
// when positively ours: one of the files IP Scanner saves this way, exactly that pattern, a
// regular file (never a link), in the top folder or a profile folder, older than 10 minutes
// (a second copy running from the same folder may be saving right now).

const tmpSweepAge = 10 * time.Minute

// replacedFiles: the files saved through replaceFile.
var replacedFiles = map[string]bool{
	settingsFile: true, lastFile: true, knownFile: true, learnedFile: true, iperfHistoryFile: true,
	deviceCacheFile: true, profilesFile: true, lockFileName: true, eventsFile: true,
}

// isOwnTemp: "<known name>.<12 lower-case hex>.tmp".
func isOwnTemp(name string) bool {
	if !strings.HasSuffix(name, ".tmp") {
		return false
	}
	rest := strings.TrimSuffix(name, ".tmp")
	i := strings.LastIndexByte(rest, '.')
	if i <= 0 {
		return false
	}
	base, hx := rest[:i], rest[i+1:]
	if !replacedFiles[base] || len(hx) != 12 {
		return false
	}
	for _, c := range hx {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// sweepTemps removes stale own temp files in root and its profile folders; it returns what it removed.
func sweepTemps(root string, now time.Time) []string {
	if root == "" || !writesAllowed() {
		return nil
	}
	dirs := []string{root}
	if ents, err := os.ReadDir(filepath.Join(root, profilesDir)); err == nil {
		for _, e := range ents {
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 && e.Name() == profileID(e.Name(), nil) {
				dirs = append(dirs, filepath.Join(root, profilesDir, e.Name()))
			}
		}
	}
	var out []string
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !isOwnTemp(e.Name()) {
				continue
			}
			p := filepath.Join(d, e.Name())
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) < tmpSweepAge {
				continue // a link, a folder, or possibly a save in progress
			}
			if os.Remove(p) == nil {
				out = append(out, p)
			}
		}
	}
	return out
}
