package main

import (
	"net/http"
	"os"
	"path/filepath"
)

// About (1.4): version, build date, who made it, IP Scanner's own memory/CPU and its folder.

// buildDate is set by hand for each release (a link-time value would change the
// reproducible build command).
const buildDate = "22 Dec 2026, build 3"

func (a *App) registerAbout(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/about", "GET", func(w http.ResponseWriter, r *http.Request) {
		top := a.topDir()
		_, err := os.Stat(filepath.Join(top, clientLogName))
		writeJSON(w, 200, map[string]any{"version": appVersion, "buildDate": buildDate, "os": osVersionFn(),
			"folder": top, "errorLog": err == nil, "self": a.selfUsageInfo(), "author": "Ilker Yenice"})
	})
	// Opens only the data folder or the error log in it; nothing else can be named.
	api("/api/about/open", "POST", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			What string `json:"what"`
		}
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, "bad request")
			return
		}
		top := a.topDir()
		var target string
		switch req.What {
		case "folder":
			target = top
		case "errorlog":
			target = filepath.Join(top, clientLogName)
			if _, err := os.Stat(target); err != nil {
				fail(w, 404, "There is no error log.")
				return
			}
		default:
			fail(w, 400, "bad request")
			return
		}
		if err := shellOpenFn(target); err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}

var osVersionFn = platformOSVersion
