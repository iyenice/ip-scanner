package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Unreadable files. Only "does not exist" means "no file yet". Any other
// read error (a sharing violation while antivirus or Dropbox holds the file, an online-only
// placeholder that cannot be downloaded, a permission problem) marks the file unavailable until
// it reads again: it loads as empty, is never saved over (replaceFile refuses), the error goes
// to the error log once, and /api/info lists it so the page can say so.

var unreadable sync.Map // clean path -> error

var readFileFn = os.ReadFile // a hook so tests can simulate a sharing violation

// readStore reads a stored file. os.IsNotExist(err) is the normal "no file"; any other error
// is retried a few times (antivirus or a sync client often holds a file for a moment) and then
// marks the file unavailable. A good read does NOT make it available again: only a reader
// whose result replaces the state that will be saved may do that (readStoreReplacing), else a
// second, independent reader would let stand-in defaults be saved over the real file (R3-1).
func readStore(path string) ([]byte, error) {
	return readStoreOpt(path, false)
}

// readStoreReplacing is readStore for a loader whose result becomes the state that is saved
// later (it replaces whatever stood in while the file could not be read): a good read makes
// the file available for saving again (R2-1).
func readStoreReplacing(path string) ([]byte, error) {
	return readStoreOpt(path, true)
}

func readStoreOpt(path string, replacing bool) ([]byte, error) {
	var b []byte
	var err error
	for i := 0; i < readTries; i++ {
		if i > 0 {
			time.Sleep(readRetryGap)
		}
		if b, err = readFileFn(path); err == nil || os.IsNotExist(err) {
			if replacing {
				unreadable.Delete(filepath.Clean(path))
			}
			return b, err
		}
	}
	if _, seen := unreadable.LoadOrStore(filepath.Clean(path), err); !seen && saveErrorFn != nil {
		saveErrorFn(path, fmt.Errorf("could not read it (%v); it is not saved over until it can be read again", err))
	}
	return b, err
}

// Read retries: bounded and short (hooks for tests).
var (
	readTries    = 3
	readRetryGap = 100 * time.Millisecond
)

// unreadableErr: why path must not be saved (nil = it may).
func unreadableErr(path string) error {
	if v, ok := unreadable.Load(filepath.Clean(path)); ok {
		return fmt.Errorf("not saved: %s could not be read (%v); it is saved again once it can be read", filepath.Base(path), v)
	}
	return nil
}

// unreadableFiles lists the unavailable files (for the page).
func unreadableFiles() []string {
	out := []string{}
	unreadable.Range(func(k, v any) bool {
		out = append(out, filepath.Base(k.(string))+": "+fmt.Sprint(v))
		return true
	})
	sort.Strings(out)
	return out
}
