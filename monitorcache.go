package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

// sampleStore (1.4) keeps the monitor's day files parsed, so the Health tab and the device
// history do not re-read up to 30 files on every request.
//   - The last two days are kept as samples. Day files only grow, so each request reads just
//     the lines added since the last one (by file offset).
//   - Older days are kept as per-key totals (samples, up, outages, first/last down), enough
//     for the 30-day uptime; recomputed only when a file's size changes.
// Memory is bounded: two days of samples plus 30 small tables.

type dayRaw struct {
	offset  int64
	samples []Sample
}

type keyAgg struct {
	Total, Up, Outages   int
	StartsDown, EndsDown bool
}

type dayAgg struct {
	size int64
	keys map[string]*keyAgg
}

type sampleStore struct {
	mu  sync.Mutex
	raw map[string]*dayRaw
	agg map[string]*dayAgg
}

func newSampleStore() *sampleStore {
	return &sampleStore{raw: map[string]*dayRaw{}, agg: map[string]*dayAgg{}}
}

// rawDay brings one day file's samples up to date (reading only what was appended).
func (st *sampleStore) rawDay(path string) []Sample {
	d := st.raw[path]
	fi, err := os.Stat(path)
	if err != nil {
		delete(st.raw, path)
		return nil
	}
	if d == nil || fi.Size() < d.offset {
		d = &dayRaw{}
		st.raw[path] = d
	}
	if fi.Size() == d.offset {
		return d.samples
	}
	f, err := os.Open(path)
	if err != nil {
		return d.samples
	}
	defer f.Close()
	if _, err := f.Seek(d.offset, io.SeekStart); err != nil {
		return d.samples
	}
	b, _ := io.ReadAll(io.LimitReader(f, 64<<20))
	end := bytes.LastIndexByte(b, '\n') // a half-written last line waits for the next read
	if end < 0 {
		return d.samples
	}
	for _, line := range bytes.Split(b[:end], []byte{'\n'}) {
		var s Sample
		if len(line) > 0 && json.Unmarshal(line, &s) == nil && s.S != nil {
			d.samples = append(d.samples, s)
		}
	}
	d.offset += int64(end + 1)
	return d.samples
}

// window returns the samples between from and to, oldest first (for the 24 h timeline).
func (st *sampleStore) window(dir string, from, to time.Time) []Sample {
	st.mu.Lock()
	defer st.mu.Unlock()
	keep := map[string]bool{}
	var out []Sample
	for d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location()); !d.After(to); d = d.AddDate(0, 0, 1) {
		p := dayFile(dir, d)
		keep[p] = true
		for _, s := range st.rawDay(p) {
			if s.T >= from.Unix() && s.T <= to.Unix() {
				out = append(out, s)
			}
		}
	}
	for p := range st.raw { // only the days asked for stay in memory
		if !keep[p] {
			delete(st.raw, p)
		}
	}
	if !sort.SliceIsSorted(out, func(i, j int) bool { return out[i].T < out[j].T }) {
		sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	}
	return out
}

func aggregate(samples []Sample) map[string]*keyAgg {
	m := map[string]*keyAgg{}
	sorted := samples
	if !sort.SliceIsSorted(samples, func(i, j int) bool { return samples[i].T < samples[j].T }) {
		sorted = append([]Sample(nil), samples...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].T < sorted[j].T })
	}
	for _, s := range sorted {
		for k, ms := range s.S {
			a := m[k]
			if a == nil {
				a = &keyAgg{StartsDown: ms < 0}
				m[k] = a
			}
			a.Total++
			if ms >= 0 {
				a.Up++
				a.EndsDown = false
			} else {
				if !a.EndsDown {
					a.Outages++
				}
				a.EndsDown = true
			}
		}
	}
	return m
}

// dayTotals: per-key totals of one day file (cached by file size).
func (st *sampleStore) dayTotals(path string) map[string]*keyAgg {
	if _, ok := st.raw[path]; ok {
		return aggregate(st.rawDay(path))
	}
	fi, err := os.Stat(path)
	if err != nil {
		delete(st.agg, path)
		return nil
	}
	if a := st.agg[path]; a != nil && a.size == fi.Size() {
		return a.keys
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ss []Sample
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		var s Sample
		if len(line) > 0 && json.Unmarshal(line, &s) == nil && s.S != nil {
			ss = append(ss, s)
		}
	}
	a := &dayAgg{size: fi.Size(), keys: aggregate(ss)}
	st.agg[path] = a
	return a.keys
}

// uptime over whole days from..to for one key, like uptimeStats over those samples:
// an outage that runs over midnight counts once.
func (st *sampleStore) uptime(dir, key string, from, to time.Time) (pct float64, outages int, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	total, up := 0, 0
	prevDown := false
	keep := map[string]bool{}
	for d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location()); !d.After(to); d = d.AddDate(0, 0, 1) {
		p := dayFile(dir, d)
		keep[p] = true
		a := st.dayTotals(p)[key]
		if a == nil {
			continue
		}
		total += a.Total
		up += a.Up
		outages += a.Outages
		if prevDown && a.StartsDown {
			outages-- // the outage started the day before
		}
		prevDown = a.EndsDown
	}
	for p := range st.agg {
		if !keep[p] {
			delete(st.agg, p)
		}
	}
	if total < 360 {
		return 0, outages, false
	}
	return float64(up) * 100 / float64(total), outages, true
}
