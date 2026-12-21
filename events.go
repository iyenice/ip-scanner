package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event log (1.2): unknown device joined, offline/online, IP conflict, internet down/back,
// new port opened, profile switched. One JSON line per event in the profile folder; the
// newest 1000 are kept.

const (
	eventsFile = "IPScanner-events.jsonl"
	eventsKeep = 1000
)

// Event is one line in the Health tab's event list.
type Event struct {
	T    time.Time `json:"t"`
	Kind string    `json:"kind"` // new, offline, online, conflict, inet-down, inet-up, gw-down, gw-up, port, profile
	IP   string    `json:"ip,omitempty"`
	Text string    `json:"text"`

	device string // "new" events: the device's key, not saved
}

// Level for the coloured dot: "bad", "warn" or "good".
func (e Event) Level() string {
	switch e.Kind {
	case "offline", "conflict", "inet-down", "gw-down", "check-bad":
		return "bad"
	case "new", "port", "check-warn", "monitor-off":
		return "warn"
	}
	return "good"
}

type EventLog struct {
	mu   sync.Mutex
	path string
	n    int     // lines written since the last trim
	mem  []Event // read-only mode: events of this session, not written
}

func newEventLog(dir string) *EventLog {
	if dir == "" {
		return &EventLog{}
	}
	return &EventLog{path: filepath.Join(dir, eventsFile)}
}

func (l *EventLog) add(e Event) {
	if l == nil || l.path == "" {
		return
	}
	if e.T.IsZero() {
		e.T = time.Now()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !writesAllowed() {
		l.mem = append(l.mem, e) // read-only: kept for this session only
		if len(l.mem) > eventsKeep {
			l.mem = l.mem[len(l.mem)-eventsKeep:]
		}
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		logSaveError(l.path, err) // never silent (RV-errs)
		return
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		logSaveError(l.path, err)
	}
	f.Close()
	l.n++
	if l.n >= 100 {
		l.n = 0
		l.trimLocked()
	}
}

func (l *EventLog) readLocked() []Event {
	f, err := os.Open(l.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Text != "" {
			out = append(out, e)
		}
	}
	return out
}

func (l *EventLog) trimLocked() {
	evs := l.readLocked()
	if len(evs) <= eventsKeep {
		return
	}
	evs = evs[len(evs)-eventsKeep:]
	var buf bytes.Buffer
	for _, e := range evs {
		b, _ := json.Marshal(e)
		buf.Write(append(b, '\n'))
	}
	// The same safe replace as every other file (RV-ev): unique temp, fsync, retried
	// rename; on failure the old log stays and the error is logged by replaceFile.
	_ = replaceFile(l.path, buf.Bytes())
}

// recent returns the newest events first.
func (l *EventLog) recent(limit int) []Event {
	if l == nil || l.path == "" {
		return []Event{}
	}
	l.mu.Lock()
	evs := append(l.readLocked(), l.mem...)
	l.mu.Unlock()
	out := []Event{}
	for i := len(evs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, evs[i])
	}
	return out
}

// fmtDuration: "6 min", "2 h 05 min", "3 days 4 h".
func fmtDuration(d time.Duration) string {
	if d < time.Minute {
		return itoa(int(d.Seconds())) + " s"
	}
	m := int(d.Minutes())
	switch {
	case m < 60:
		return itoa(m) + " min"
	case m < 24*60:
		mm := m % 60
		s := itoa(mm)
		if mm < 10 {
			s = "0" + s
		}
		return itoa(m/60) + " h " + s + " min"
	}
	return itoa(m/(24*60)) + " days " + itoa(m%(24*60)/60) + " h"
}
