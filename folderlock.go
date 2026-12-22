package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Folder lock. IP Scanner keeps everything in its own folder, and that folder may be
// synced (Dropbox, OneDrive, Google Drive). Running it from the same folder on two PCs at once
// makes the sync service create conflicting copies of the settings, known devices and history.
// So the copy that starts first writes IPScanner-lock.json in the top folder (computer name,
// process id, start time) and refreshes its heartbeat every minute. A copy that starts on
// another computer (or under another Windows user) while that heartbeat is fresh (under 3 minutes) asks: Quit, or run anyway
// read-only (nothing is saved to the shared files). A lock without a fresh heartbeat is stale
// and taken over; the lock is deleted on exit. A second start on the same PC keeps the
// single-instance behaviour (the running copy's window comes up).

// lockBeat: heartbeat interval; lockConfirm: how long after writing the lock it is read back
// (a sync service may deliver another PC's lock a moment later). Variables for tests.
var (
	lockBeat    = 60 * time.Second
	lockConfirm = 300 * time.Millisecond
	// lockLostFn is called when another computer's live lock replaces ours (RV7); main sets it
	// to switch the running copy to read-only and tell the page.
	lockLostFn = func(l *FolderLock) { readOnlyMode.Store(true) }
)

const (
	lockFileName = "IPScanner-lock.json"
	lockStale    = 3 * time.Minute
)

type FolderLock struct {
	Computer  string    `json:"computer"`
	User      string    `json:"user,omitempty"` // two people signed in to one PC are two copies
	PID       int       `json:"pid"`
	Started   time.Time `json:"started"`
	Heartbeat time.Time `json:"heartbeat"`
	// Unreadable (R2-8, never in the file): the lock file exists but could not be read, so
	// whether another copy uses the folder is unknown: this copy runs read-only and says why.
	Unreadable string `json:"unreadable,omitempty"`
}

var computerNameFn = func() string {
	if n := os.Getenv("COMPUTERNAME"); n != "" {
		return n
	}
	n, _ := os.Hostname()
	return n
}

// lockUserFn: the signed-in user ("" when unknown).
var lockUserFn = func() string { return os.Getenv("USERNAME") }

// ours: the lock belongs to this user on this computer. The single-instance check lets only one
// copy run per signed-in user, so such a lock is a leftover. Another user's lock is not: Windows
// lets both copies run, and they would write the same files.
func (l *FolderLock) ours(me string) bool {
	return strings.EqualFold(l.Computer, me) && (l.User == "" || strings.EqualFold(l.User, lockUserFn()))
}

// readOnlyMode: no writes to the shared files (settings, known devices, history, monitor,
// events, cache, profiles). Exports and saved reports are new files and still allowed.
var readOnlyMode atomic.Bool

func writesAllowed() bool { return !readOnlyMode.Load() }

var errReadOnly = errors.New("Read-only: IP Scanner is also running from this folder on another PC or under another Windows user, so nothing is saved here")

func readFolderLock(root string) *FolderLock {
	b, err := os.ReadFile(filepath.Join(root, lockFileName))
	if err != nil {
		return nil
	}
	var l FolderLock
	if json.Unmarshal(b, &l) != nil || l.Computer == "" {
		return nil
	}
	return &l
}

// otherLiveLock: the lock of IP Scanner running from this folder on another computer, if its
// heartbeat is fresh. Our own computer's lock (a crash, or the copy this one replaces) is not.
func otherLiveLock(root string, now time.Time) *FolderLock {
	return otherLiveLockFor(root, computerNameFn(), now)
}

func otherLiveLockFor(root, me string, now time.Time) *FolderLock {
	l := readFolderLock(root)
	if l == nil || l.ours(me) {
		return nil
	}
	if age := now.Sub(l.Heartbeat); age > lockStale || age < -lockStale {
		return nil // stale (or a clock far off): taken over
	}
	return l
}

// writeFolderLock writes or refreshes our lock.
func writeFolderLock(root string, started, now time.Time) error {
	return writeFolderLockAs(root, computerNameFn(), started, now)
}

func writeFolderLockAs(root, me string, started, now time.Time) error {
	l := FolderLock{Computer: me, User: lockUserFn(), PID: os.Getpid(), Started: started, Heartbeat: now}
	return writeJSONAtomicAlways(filepath.Join(root, lockFileName), l)
}

// acquireFolderLock takes the lock atomically: of two copies starting at the same moment
// exactly one becomes the writer. The lock file is created with O_EXCL; a stale lock (or one
// this computer left behind) is removed first. It returns the other computer's live lock (run
// read-only), or a stop function for our heartbeat. Across PCs a sync service adds its own delay,
// so there the heartbeat check is what counts.
func acquireFolderLock(root string, now time.Time) (*FolderLock, func()) {
	return acquireFolderLockAs(root, computerNameFn(), now)
}

func acquireFolderLockAs(root, me string, now time.Time) (*FolderLock, func()) {
	p := filepath.Join(root, lockFileName)
	var readErr error
	for try := 0; try < 50; try++ {
		// Judge the lock from one read of the file, so the decision and a removal concern the
		// same content.
		b, err := readLockFn(p)
		readErr = nil
		if err != nil && !os.IsNotExist(err) {
			readErr = err // held by antivirus or a sync client for a moment: try again
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if err == nil {
			var l FolderLock
			parsed := json.Unmarshal(b, &l) == nil && l.Computer != ""
			if parsed && !l.ours(me) {
				if age := now.Sub(l.Heartbeat); age <= lockStale && age >= -lockStale {
					return &l, nil // live lock of another copy: read-only
				}
			}
			if !parsed {
				if fi, err := os.Lstat(p); err == nil && time.Since(fi.ModTime()) < 5*time.Second {
					time.Sleep(20 * time.Millisecond) // brand new: another copy is writing it right now
					continue
				}
			}
			// Stale, old and damaged, or our own leftover: remove it if it is still that file.
			if again, _ := os.ReadFile(p); string(again) == string(b) {
				_ = os.Remove(p)
			}
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if os.IsExist(err) {
				time.Sleep(20 * time.Millisecond) // another copy created it just now: look again
				continue
			}
			return nil, func() {} // the folder check at start decides about unwritable folders
		}
		b, _ = json.Marshal(FolderLock{Computer: me, User: lockUserFn(), PID: os.Getpid(), Started: now, Heartbeat: now})
		_, werr := f.Write(b)
		f.Close()
		if werr != nil {
			os.Remove(p)
			return nil, func() {}
		}
		// Read it back a moment later: keep it only if it is still ours (RV7).
		time.Sleep(lockConfirm)
		if l := readFolderLock(root); l != nil && !l.ours(me) {
			return l, nil
		}
		return nil, heartbeatFolderLock(root, me, now)
	}
	if readErr != nil {
		// Still unreadable after about a second: never take the folder over blind (R2-8).
		return &FolderLock{Unreadable: readErr.Error()}, nil
	}
	if l := readFolderLock(root); l != nil && !l.ours(me) {
		return l, nil
	}
	return nil, func() {}
}

// readLockFn reads the lock file (a hook so tests can simulate a file held by another program).
var readLockFn = os.ReadFile

// releaseFolderLock deletes the lock if it is still ours.
func releaseFolderLock(root string) { releaseFolderLockAs(root, computerNameFn()) }

func releaseFolderLockAs(root, me string) {
	if l := readFolderLock(root); l != nil && l.ours(me) && l.PID == os.Getpid() {
		_ = os.Remove(filepath.Join(root, lockFileName))
	}
}

// startFolderLock takes the lock and keeps its heartbeat; stop ends that and releases it.
func startFolderLock(root string) (stop func()) {
	started := time.Now()
	_ = writeFolderLock(root, started, started)
	return heartbeatFolderLock(root, computerNameFn(), started)
}

// heartbeatFolderLock refreshes our lock every minute; stop ends that and releases it.
func heartbeatFolderLock(root, me string, started time.Time) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(lockBeat)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case now := <-t.C:
				// Another computer's live lock replaced ours (simultaneous start, a stale takeover
				// after sleep, a late sync): leave it and become read-only (RV7).
				if l := readFolderLock(root); l != nil && !l.ours(me) {
					if age := now.Sub(l.Heartbeat); age <= lockStale && age >= -lockStale {
						lockLostFn(l)
						return
					}
				}
				_ = writeFolderLockAs(root, me, started, now)
			}
		}
	}()
	return func() {
		close(quit)
		<-done
		releaseFolderLockAs(root, me)
	}
}

// apiLock answers the "already running on another PC" question: quit, or run read-only.
func (a *App) apiLock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // quit | readonly
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, "bad request")
		return
	}
	switch req.Action {
	case "readonly":
		a.mu.Lock()
		a.lockAnswered = true
		a.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true})
	case "quit":
		writeJSON(w, 200, map[string]bool{"ok": true})
		if a.exit != nil {
			go func() { time.Sleep(200 * time.Millisecond); a.exit() }()
		}
	default:
		fail(w, 400, "bad request")
	}
}

// syncServiceOf: the sync service whose folder holds dir ("" = none found). By the path
// (\Dropbox\, \OneDrive, \Google Drive\ or \My Drive\) or a marker in a parent folder
// (.dropbox, or a desktop.ini that names the service).
func syncServiceOf(dir string) string {
	p := strings.ToLower(filepath.ToSlash(dir)) + "/"
	switch {
	case strings.Contains(p, "/dropbox/") || strings.Contains(p, "/dropbox ("):
		return "Dropbox"
	case strings.Contains(p, "/onedrive"):
		return "OneDrive"
	case strings.Contains(p, "/google drive/") || strings.Contains(p, "/my drive/") || strings.Contains(p, "/googledrive/"):
		return "Google Drive"
	}
	d := filepath.Clean(dir)
	for i := 0; i < 12; i++ {
		if _, err := os.Stat(filepath.Join(d, ".dropbox")); err == nil {
			return "Dropbox"
		}
		if b, err := os.ReadFile(filepath.Join(d, "desktop.ini")); err == nil && len(b) < 64<<10 {
			s := strings.ToLower(strings.ReplaceAll(string(b), "\x00", "")) // desktop.ini is often UTF-16
			switch {
			case strings.Contains(s, "dropbox"):
				return "Dropbox"
			case strings.Contains(s, "onedrive"):
				return "OneDrive"
			case strings.Contains(s, "google drive") || strings.Contains(s, "googledrive"):
				return "Google Drive"
			}
		}
		up := filepath.Dir(d)
		if up == d {
			break
		}
		d = up
	}
	return ""
}

// safeFileName keeps letters, digits, '-' and '_' (a computer name in a folder name).
func safeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "pc"
	}
	return clip(b.String(), 32)
}

// watchOtherLock (read-only mode) checks every heartbeat whether the other computer's lock is
// gone or stale, and calls gone once when it is (RV-ro). This copy stays read-only: its data in
// memory may be older than the folder, so the page asks to restart it.
func watchOtherLock(root string, quit <-chan struct{}, gone func()) {
	t := time.NewTicker(lockBeat)
	defer t.Stop()
	for {
		select {
		case <-quit:
			return
		case now := <-t.C:
			if otherLiveLock(root, now) == nil {
				gone()
				return
			}
		}
	}
}
