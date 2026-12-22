package main

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Short forms of the program's own functions that only the tests use.

// newScannerFor builds the scanner for a profile folder and loads its last result.
func (a *App) newScannerFor(dir string) *Scanner {
	return a.newScannerWith(dir, loadSettings(dir))
}

// classify returns only the type (older callers and tests).
func classify(h *Host) string { return classifyFull(h).Type }

// writeFolderLock writes or refreshes our lock.
func writeFolderLock(root string, started, now time.Time) error {
	return writeFolderLockAs(root, computerNameFn(), started, now)
}

// releaseFolderLock deletes the lock if it is still ours.
func releaseFolderLock(root string) { releaseFolderLockAs(root, computerNameFn()) }

// startFolderLock takes the lock and keeps its heartbeat; stop ends that and releases it.
func startFolderLock(root string) (stop func()) {
	started := time.Now()
	_ = writeFolderLock(root, started, started)
	return heartbeatFolderLock(root, computerNameFn(), started)
}

// lastHistoryFor returns the newest saved scan of the same range (skipping excludeID).
func lastHistoryFor(dir, rng, excludeID string) *HistEntry {
	ids := historyIDs(filepath.Join(dir, historyDir))
	for i := len(ids) - 1; i >= 0; i-- {
		if ids[i] == excludeID {
			continue
		}
		e, err := loadHistory(dir, ids[i])
		if err == nil && strings.TrimSpace(e.Range) == strings.TrimSpace(rng) {
			return e
		}
	}
	return nil
}

// start binds TCP and UDP on the port of every IPv4 address.
func (s *iperfServer) start(port int, autoStop bool) error { return s.startOn(port, autoStop, "") }

// recordIperf appends a finished test (oldest dropped beyond 500).
func (a *App) recordIperf(e IperfEntry) { a.recordIperfIn(a.dir(), e) }

func (l *LearnedDB) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.Rules)
}

func writeSessionFile(dir, url string) string {
	return writeSessionFileNamed(dir, sessionFileName, url)
}

// unavailable: the known-devices file could not be read (nothing counts as new).
func (k *KnownDB) unavailable() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.retryLocked()
	return k.unavail
}

func (k *KnownDB) meta(h *Host) (string, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if d := k.lookupLocked(h); d != nil {
		return d.Custom, d.Notes
	}
	return "", ""
}

// newKeys lists the keys of up devices not in known (sorted), the "diff" behind the NEW badges.
func newKeys(known map[string]*KnownDevice, hosts []*Host) []string {
	var out []string
	for _, h := range hosts {
		if h.Up && newDevice(known, h) {
			out = append(out, deviceKey(h))
		}
	}
	sort.Strings(out)
	return out
}

// readStore reads a stored file. os.IsNotExist(err) is the normal "no file"; any other error
// is retried a few times (antivirus or a sync client often holds a file for a moment) and then
// marks the file unavailable. A good read does NOT make it available again: only a reader
// whose result replaces the state that will be saved may do that (readStoreReplacing), else a
// second, independent reader would let stand-in defaults be saved over the real file (R3-1).
func readStore(path string) ([]byte, error) {
	return readStoreOpt(path, false)
}

// isPSC: 6 GHz preferred scanning channels 5, 21, 37, …
func isPSC(ch int) bool { return ch >= 5 && (ch-5)%16 == 0 }
