// Package metrics keeps a small set of operational counters in memory and writes them in the Prometheus text format.
// It records only what an operator needs to see that the service is healthy: request counts and latencies per route
// pattern (never per URL, so the label set is bounded and carries no ids, emails or tokens), requests in flight, and
// database pool usage. It has no dependencies and is served on a separate, private listener (see cmd/api): the public
// routes never expose it.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// buckets are upper bounds in seconds.
var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type routeKey struct {
	route, method string
	class         string // 2xx, 3xx, 4xx, 5xx
}

type hist struct {
	counts [11]uint64 // per bucket, non-cumulative
	over   uint64
	sum    float64
}

// Registry holds the counters. The zero value is not usable; call New.
type Registry struct {
	mu       sync.Mutex
	requests map[routeKey]uint64
	latency  map[string]*hist
	inflight atomic.Int64
	gauges   []func() map[string]float64
	version  string
}

// New returns an empty registry. version is exported as the vel_build_info label.
func New(version string) *Registry {
	return &Registry{requests: map[routeKey]uint64{}, latency: map[string]*hist{}, version: version}
}

// AddGauges registers a function that returns extra gauge values (name -> value), evaluated at scrape time.
// Register before serving.
func (r *Registry) AddGauges(f func() map[string]float64) { r.gauges = append(r.gauges, f) }

type recorder struct {
	http.ResponseWriter
	status int
}

func (w *recorder) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *recorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer (flushing, deadlines).
func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Middleware records every request that passes through h. The route label is the matched mux pattern ("GET /v1/me"),
// or "unmatched" when no route matched, so hostile URLs cannot create new label values.
func (r *Registry) Middleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.inflight.Add(1)
		defer r.inflight.Add(-1)
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		h.ServeHTTP(rec, req)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		route := req.Pattern
		if route == "" {
			route = "unmatched"
		}
		r.observe(route, req.Method, rec.status, time.Since(start))
	})
}

func (r *Registry) observe(route, method string, status int, d time.Duration) {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		method = "other"
	}
	k := routeKey{route: route, method: method, class: strconv.Itoa(status/100) + "xx"}
	sec := d.Seconds()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests[k]++
	h := r.latency[route]
	if h == nil {
		h = &hist{}
		r.latency[route] = h
	}
	h.sum += sec
	for i, b := range buckets {
		if sec <= b {
			h.counts[i]++
			return
		}
	}
	h.over++
}

func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// Write renders the Prometheus text exposition format.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	reqs := make([]routeKey, 0, len(r.requests))
	for k := range r.requests {
		reqs = append(reqs, k)
	}
	sort.Slice(reqs, func(i, j int) bool {
		a, b := reqs[i], reqs[j]
		if a.route != b.route {
			return a.route < b.route
		}
		if a.method != b.method {
			return a.method < b.method
		}
		return a.class < b.class
	})
	counts := make([]uint64, len(reqs))
	for i, k := range reqs {
		counts[i] = r.requests[k]
	}
	routes := make([]string, 0, len(r.latency))
	for k := range r.latency {
		routes = append(routes, k)
	}
	sort.Strings(routes)
	hs := make([]hist, len(routes))
	for i, k := range routes {
		hs[i] = *r.latency[k]
	}
	r.mu.Unlock()

	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	p("# HELP vel_build_info Build information.\n# TYPE vel_build_info gauge\nvel_build_info{version=\"%s\"} 1\n", esc(r.version))
	p("# HELP vel_http_requests_total Requests by route pattern, method and status class.\n# TYPE vel_http_requests_total counter\n")
	for i, k := range reqs {
		p("vel_http_requests_total{route=\"%s\",method=\"%s\",class=\"%s\"} %d\n", esc(k.route), k.method, k.class, counts[i])
	}
	p("# HELP vel_http_request_duration_seconds Request latency by route pattern.\n# TYPE vel_http_request_duration_seconds histogram\n")
	for i, route := range routes {
		h := hs[i]
		var cum uint64
		for j, b := range buckets {
			cum += h.counts[j]
			p("vel_http_request_duration_seconds_bucket{route=\"%s\",le=\"%s\"} %d\n", esc(route), strconv.FormatFloat(b, 'g', -1, 64), cum)
		}
		cum += h.over
		p("vel_http_request_duration_seconds_bucket{route=\"%s\",le=\"+Inf\"} %d\n", esc(route), cum)
		p("vel_http_request_duration_seconds_sum{route=\"%s\"} %g\n", esc(route), h.sum)
		p("vel_http_request_duration_seconds_count{route=\"%s\"} %d\n", esc(route), cum)
	}
	p("# HELP vel_http_in_flight_requests Requests being served now.\n# TYPE vel_http_in_flight_requests gauge\nvel_http_in_flight_requests %d\n", r.inflight.Load())
	extra := map[string]float64{}
	for _, g := range r.gauges {
		for k, v := range g() {
			extra[k] = v
		}
	}
	names := make([]string, 0, len(extra))
	for k := range extra {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, n := range names {
		p("# TYPE %s gauge\n%s %g\n", n, n, extra[n])
	}
}

// Handler serves the metrics. Mount it on a private listener only.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/metrics" || req.Method != http.MethodGet {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		r.Write(w)
	})
}
