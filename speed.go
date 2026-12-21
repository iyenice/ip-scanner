package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Internet speed test (on demand only): Cloudflare's speed endpoints
// (speed.cloudflare.com/__down and /__up), the same ones speed.cloudflare.com uses.

var speedBaseURL = "https://speed.cloudflare.com"

// SpeedResult is shown in the Internet speed card.
type SpeedResult struct {
	DownMbps     float64 `json:"down"`
	UpMbps       float64 `json:"up"`
	IdleMs       float64 `json:"idle"`
	LoadedMs     float64 `json:"loaded"`
	JitterMs     float64 `json:"jitter"`
	Server       string  `json:"server"`
	BytesDown    int64   `json:"bytesDown"`
	BytesUp      int64   `json:"bytesUp"`
	Phase        string  `json:"phase"`
	ServerColo   string  `json:"colo,omitempty"`
	DownloadSecs float64 `json:"downSecs"`
	UploadSecs   float64 `json:"upSecs"`
}

type speedCfg struct {
	Pings     int
	Streams   int
	DownSecs  time.Duration
	UpSecs    time.Duration
	DownChunk int
	UpChunk   int
}

var defaultSpeedCfg = speedCfg{Pings: 12, Streams: 4, DownSecs: 8 * time.Second, UpSecs: 7 * time.Second, DownChunk: 25_000_000, UpChunk: 8_000_000}

func speedClient() *http.Client {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 16, ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}
}

// serverTimingMs reads Cloudflare's "Server-Timing: cfRequestDuration;dur=12.3".
func serverTimingMs(h http.Header) float64 {
	for _, part := range strings.Split(h.Get("Server-Timing"), ",") {
		if i := strings.Index(part, "dur="); i >= 0 {
			if v, err := strconv.ParseFloat(strings.TrimSpace(part[i+4:]), 64); err == nil {
				return v
			}
		}
	}
	return 0
}

// latencyOnce measures the time to first byte of an empty download, minus server time.
func latencyOnce(ctx context.Context, cl *http.Client) (float64, string, error) {
	var sent, first time.Time
	trace := &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { sent = time.Now() },
		GotFirstResponseByte: func() { first = time.Now() },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", speedBaseURL+"/__down?bytes=0", nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, "", errors.New("speed server answered " + resp.Status)
	}
	ms := float64(first.Sub(sent).Microseconds())/1000 - serverTimingMs(resp.Header)
	if ms < 0 {
		ms = 0
	}
	return ms, resp.Header.Get("Cf-Meta-Colo"), nil
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// jitter: mean absolute difference between consecutive latency samples.
func jitter(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	sum := 0.0
	for i := 1; i < len(v); i++ {
		sum += math.Abs(v[i] - v[i-1])
	}
	return sum / float64(len(v)-1)
}

type countingReader struct {
	n    *atomic.Int64
	left int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, io.EOF
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	for i := range p {
		p[i] = '0'
	}
	c.left -= len(p)
	c.n.Add(int64(len(p)))
	return len(p), nil
}

func runSpeedTest(ctx context.Context, j *Job, cfg speedCfg) (any, error) {
	cl := speedClient()
	defer cl.CloseIdleConnections()
	// Loaded latency is measured on a connection of its own each time, closed right after.
	pingCl := speedClient()
	pingCl.Transport.(*http.Transport).DisableKeepAlives = true
	var failMu sync.Mutex
	var refused, lastErr error
	failed := func(resp *http.Response, err error) {
		failMu.Lock()
		defer failMu.Unlock()
		if err != nil {
			lastErr = err
		} else {
			refused = errors.New("The speed test server refused the test (" + resp.Status + "). Try again in a few minutes.")
		}
	}
	// problem: the server turned a stream away, or nothing at all came through.
	problem := func(bytes int64) error {
		failMu.Lock()
		defer failMu.Unlock()
		if refused == nil && bytes == 0 && lastErr != nil {
			return errors.New("The speed test did not get through: " + shortNetErr(lastErr))
		}
		return refused
	}
	res := &SpeedResult{Server: "Cloudflare (" + strings.TrimPrefix(speedBaseURL, "https://") + ")"}
	publish := func(p float64, phase string) {
		cp := *res
		cp.Phase = phase
		j.set(p, phase, &cp)
	}
	// 1. Idle latency (the first request also opens the connection; it is not counted).
	publish(0.02, "Latency")
	var lat []float64
	for i := 0; i < cfg.Pings+1 && ctx.Err() == nil; i++ {
		ms, colo, err := latencyOnce(ctx, cl)
		if err != nil {
			return nil, errors.New("Could not reach the speed test server: " + err.Error())
		}
		if colo != "" {
			res.ServerColo = colo
		}
		if i > 0 {
			lat = append(lat, ms)
		}
	}
	res.IdleMs = math.Round(median(lat)*10) / 10
	res.JitterMs = math.Round(jitter(lat)*10) / 10
	// 2. Download with parallel streams; loaded latency measured meanwhile.
	var loaded []float64
	var lmu sync.Mutex
	measure := func(dctx context.Context) {
		for dctx.Err() == nil {
			if ms, _, err := latencyOnce(dctx, pingCl); err == nil {
				lmu.Lock()
				loaded = append(loaded, ms)
				lmu.Unlock()
			}
			select {
			case <-dctx.Done():
			case <-time.After(400 * time.Millisecond):
			}
		}
	}
	var down atomic.Int64
	dctx, dcancel := context.WithTimeout(ctx, cfg.DownSecs)
	t0 := time.Now()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); measure(dctx) }()
	for s := 0; s < cfg.Streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for dctx.Err() == nil {
				req, _ := http.NewRequestWithContext(dctx, "GET", speedBaseURL+"/__down?bytes="+itoa(cfg.DownChunk), nil)
				resp, err := cl.Do(req)
				if err != nil {
					failed(nil, err)
					return
				}
				if resp.StatusCode != 200 {
					failed(resp, nil)
					resp.Body.Close()
					return
				}
				for {
					n, err := resp.Body.Read(buf)
					down.Add(int64(n))
					if err != nil {
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	stopProgress := every(300*time.Millisecond, func() {
		el := time.Since(t0).Seconds()
		res.DownMbps = math.Round(float64(down.Load())*8/el/1e5) / 10
		publish(0.1+0.45*math.Min(1, el/cfg.DownSecs.Seconds()), "Download")
	})
	wg.Wait()
	dcancel()
	stopProgress()
	el := time.Since(t0).Seconds()
	res.BytesDown = down.Load()
	res.DownloadSecs = math.Round(el*10) / 10
	res.DownMbps = math.Round(float64(res.BytesDown)*8/el/1e5) / 10
	lmu.Lock()
	res.LoadedMs = math.Round(median(loaded)*10) / 10
	lmu.Unlock()
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if err := problem(res.BytesDown); err != nil {
		return res, err
	}
	// 3. Upload with parallel streams.
	var up atomic.Int64
	uctx, ucancel := context.WithTimeout(ctx, cfg.UpSecs)
	t1 := time.Now()
	for s := 0; s < cfg.Streams; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for uctx.Err() == nil {
				body := &countingReader{n: &up, left: cfg.UpChunk}
				req, _ := http.NewRequestWithContext(uctx, "POST", speedBaseURL+"/__up", body)
				req.ContentLength = int64(cfg.UpChunk)
				req.Header.Set("Content-Type", "text/plain")
				resp, err := cl.Do(req)
				if err != nil {
					failed(nil, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode/100 != 2 {
					failed(resp, nil)
					return
				}
			}
		}()
	}
	stop2 := every(300*time.Millisecond, func() {
		e := time.Since(t1).Seconds()
		res.UpMbps = math.Round(float64(up.Load())*8/e/1e5) / 10
		publish(0.55+0.45*math.Min(1, e/cfg.UpSecs.Seconds()), "Upload")
	})
	wg.Wait()
	ucancel()
	stop2()
	e := time.Since(t1).Seconds()
	res.BytesUp = up.Load()
	res.UploadSecs = math.Round(e*10) / 10
	res.UpMbps = math.Round(float64(res.BytesUp)*8/e/1e5) / 10
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if err := problem(res.BytesUp); err != nil {
		return res, err
	}
	res.Phase = "Done"
	return res, nil
}

// every runs fn periodically until the returned stop function is called; stop waits for it.
func every(d time.Duration, fn func()) func() {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				fn()
			}
		}
	}()
	return func() { close(quit); <-done }
}
