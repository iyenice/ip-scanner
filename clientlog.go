package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const clientLogName = "IPScanner-errors.log"
const clientLogMax = 256 << 10

// apiClientLog appends a script error from the window to IPScanner-errors.log
// in the data folder (next to the exe), so a problem seen on the user's PC can
// be read back. The file is capped; when it is full, older text is dropped.
func (a *App) apiClientLog(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Msg string `json:"msg"`
		UA  string `json:"ua"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	writeClientLog(a.baseDir(), req.Msg, req.UA, time.Now())
	writeJSON(w, 200, map[string]any{"ok": true})
}

func writeClientLog(dir, msg, ua string, now time.Time) {
	if dir == "" {
		return
	}
	clip := func(s string, n int) string {
		s = strings.ToValidUTF8(s, "?")
		if len(s) > n {
			s = s[:n]
		}
		return s
	}
	msg = redactToken(msg)
	line := fmt.Sprintf("%s  IP Scanner %s\n%s\n%s\n\n", now.Format("2006-01-02 15:04:05"), appVersion, clip(msg, 4000), clip(ua, 300))
	if !writesAllowed() {
		return
	}
	p := filepath.Join(dir, clientLogName)
	if fi, err := os.Stat(p); err == nil && fi.Size() > clientLogMax {
		if b, err := os.ReadFile(p); err == nil {
			_ = os.WriteFile(p, b[len(b)/2:], 0o644)
		}
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

// baseDir is the top data folder (next to the exe when it is writable),
// not the active profile's subfolder.
func (a *App) baseDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rootDir != "" {
		return a.rootDir
	}
	return a.dataDir
}
