package site

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/httpsec"
	"github.com/vel-app/vel/pkg/ratelimit"
)

// PageSource is what the server needs from the database layer (the Store, or a fake in tests).
type PageSource interface {
	PageBySlug(ctx context.Context, slug string) (*PageRef, error)
	PageByHost(ctx context.Context, host string) (*PageRef, error)
	Load(ctx context.Context, ref PageRef, now time.Time) (*View, error)
}

// Config configures the public server.
type Config struct {
	// SharedHost serves pages by slug (status.example.com/<slug>). Requests for any other Host are looked up as
	// verified custom domains.
	SharedHost string
	// CacheTTL is how long a loaded page is reused. It bounds database load per page, not per visitor.
	CacheTTL time.Duration
	// StaleFor is how long an expired cached page may still be served when the database is failing.
	StaleFor time.Duration
	// TrustedProxies are the reverse proxies whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// PerIPRate and PerIPBurst throttle one client address (requests per second).
	PerIPRate, PerIPBurst float64
	Now                   func() time.Time
	Log                   *slog.Logger
}

// ContentSecurityPolicy: pages have no scripts, no inline styles, no fonts, no frames and no outbound requests.
const ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var (
	slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)
	hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

const maxCacheEntries = 2000

// refEntry remembers which page a slug or hostname belongs to, so a database outage does not take the lookup down
// together with the (still cached) page.
type refEntry struct {
	ref PageRef
	at  time.Time
}

type cacheEntry struct {
	view *View
	at   time.Time
	mu   sync.Mutex // serialises reloads of this page: a stampede becomes one query
}

// Server is the public HTTP handler.
type Server struct {
	src     PageSource
	cfg     Config
	limiter *ratelimit.Limiter

	mu    sync.Mutex
	cache map[uuid.UUID]*cacheEntry
	refs  map[string]*refEntry
}

// NewServer applies defaults and returns the server.
func NewServer(src PageSource, cfg Config) *Server {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 15 * time.Second
	}
	if cfg.StaleFor <= 0 {
		cfg.StaleFor = 10 * time.Minute
	}
	if cfg.PerIPRate <= 0 {
		cfg.PerIPRate = 20
	}
	if cfg.PerIPBurst <= 0 {
		cfg.PerIPBurst = 60
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.SharedHost = strings.ToLower(cfg.SharedHost)
	return &Server{src: src, cfg: cfg, limiter: ratelimit.New(cfg.PerIPRate, cfg.PerIPBurst, 50000), cache: map[uuid.UUID]*cacheEntry{}, refs: map[string]*refEntry{}}
}

// Handler returns the server wrapped in the shared hardening middleware. It reads no request bodies and sets no
// cookies.
func (s *Server) Handler() http.Handler {
	return httpsec.Chain(http.HandlerFunc(s.serve),
		httpsec.SecureHeaders(ContentSecurityPolicy),
		httpsec.MaxBody(0),
	)
}

func (s *Server) plain(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg + "\n"))
}

// notFound is identical for unknown, private and unverified pages.
func (s *Server) notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=30")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Not found\n"))
}

// requestHost lower-cases the Host header and removes the port and a trailing dot. Anything that is not a plain DNS
// name yields "".
func requestHost(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 253 || !hostRE.MatchString(h) {
		return ""
	}
	return h
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.plain(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	switch r.URL.Path {
	case "/healthz":
		s.plain(w, http.StatusOK, "ok")
		return
	case "/_static/status.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(css)
		return
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte("User-agent: *\nAllow: /\n"))
		return
	}
	if ok, wait := s.limiter.Allow(httpsec.ClientIP(r, s.cfg.TrustedProxies)); !ok {
		w.Header().Set("Retry-After", itoa(int(wait.Seconds())+1))
		s.plain(w, http.StatusTooManyRequests, "Too many requests")
		return
	}

	host := requestHost(r)
	if host == "" {
		s.notFound(w)
		return
	}
	path := r.URL.Path
	var (
		ref  *PageRef
		link Link
		err  error
	)
	if host == s.cfg.SharedHost {
		slug, rest, ok := splitSlug(path)
		if !ok {
			s.notFound(w)
			return
		}
		if ref, err = s.lookup(r.Context(), "slug:"+slug, func() (*PageRef, error) { return s.src.PageBySlug(r.Context(), slug) }); err == nil {
			link = Link{Base: "/" + slug, Origin: "https://" + s.cfg.SharedHost}
			path = rest
		}
	} else if ref, err = s.lookup(r.Context(), "host:"+host, func() (*PageRef, error) { return s.src.PageByHost(r.Context(), host) }); err == nil {
		link = Link{Origin: "https://" + host}
	}
	switch {
	case errors.Is(err, ErrNotFound):
		s.notFound(w)
		return
	case err != nil:
		s.cfg.Log.Error("page lookup failed", "err", err)
		s.plain(w, http.StatusServiceUnavailable, "Temporarily unavailable")
		return
	}

	view, stale, err := s.view(r.Context(), *ref)
	if err != nil {
		s.cfg.Log.Error("page load failed", "page", ref.ID, "err", err)
		s.plain(w, http.StatusServiceUnavailable, "Temporarily unavailable")
		return
	}
	s.respond(w, r, view, link, path, stale)
}

// splitSlug turns "/acme/history" into ("acme", "/history").
func splitSlug(p string) (slug, rest string, ok bool) {
	p = strings.TrimPrefix(p, "/")
	slug, rest, _ = strings.Cut(p, "/")
	if !slugRE.MatchString(slug) {
		return "", "", false
	}
	return slug, "/" + rest, true
}

func (s *Server) respond(w http.ResponseWriter, r *http.Request, v *View, l Link, path string, stale bool) {
	var (
		body []byte
		ct   string
		err  error
	)
	switch {
	case path == "/" || path == "":
		body, err = RenderPage(v, l)
		ct = "text/html; charset=utf-8"
	case path == "/history":
		body, err = RenderHistory(v, l)
		ct = "text/html; charset=utf-8"
	case path == "/feed.atom":
		body, err = RenderAtom(v, l)
		ct = "application/atom+xml; charset=utf-8"
	case path == "/api/v1/summary.json":
		body, err = RenderJSON(v)
		ct = "application/json; charset=utf-8"
	case strings.HasPrefix(path, "/incidents/"):
		raw := strings.TrimPrefix(path, "/incidents/")
		id, perr := uuid.Parse(raw)
		inc, found := v.FindIncident(id)
		if perr != nil || id.String() != raw || !found {
			s.notFound(w)
			return
		}
		body, err = RenderIncident(v, l, inc)
		ct = "text/html; charset=utf-8"
	default:
		s.notFound(w)
		return
	}
	if err != nil {
		s.cfg.Log.Error("render failed", "err", err)
		s.plain(w, http.StatusInternalServerError, "Internal error")
		return
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	etag := ETag(body)
	h.Set("ETag", etag)
	max := int(s.cfg.CacheTTL.Seconds())
	if stale {
		h.Set("Warning", `110 - "Response is stale"`)
		max = 0
	}
	h.Set("Cache-Control", "public, max-age="+itoa(max)+", stale-while-revalidate=30")
	if strings.Contains(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if ct == "application/json; charset=utf-8" {
		h.Set("Access-Control-Allow-Origin", "*") // public, read-only, credential-free data
	}
	if r.Method == http.MethodHead {
		return
	}
	// Bodies come from html/template (contextually escaped), json.Marshal or xml.Marshal, never from raw input.
	_, _ = w.Write(body) // #nosec G705 -- escaped by html/template / encoding packages
}

// lookup resolves a slug or hostname to its page. Found pages are remembered for CacheTTL; when the database fails a
// remembered answer no older than StaleFor is used, exactly as for the page content, so a database outage leaves
// already-known pages up. "Not found" is never cached (a page that is created, or a domain that is verified, appears
// at once) and a revoked page or domain keeps resolving only while the database is unreachable.
func (s *Server) lookup(_ context.Context, key string, fetch func() (*PageRef, error)) (*PageRef, error) {
	now := s.cfg.Now()
	s.mu.Lock()
	e := s.refs[key]
	s.mu.Unlock()
	if e != nil && now.Sub(e.at) < s.cfg.CacheTTL {
		r := e.ref
		return &r, nil
	}
	ref, err := fetch()
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err == nil:
		if len(s.refs) >= maxCacheEntries {
			for k := range s.refs { // full: drop arbitrary entries rather than refuse to serve
				delete(s.refs, k)
				if len(s.refs) < maxCacheEntries*9/10 {
					break
				}
			}
		}
		s.refs[key] = &refEntry{ref: *ref, at: now}
		return ref, nil
	case errors.Is(err, ErrNotFound):
		delete(s.refs, key)
		return nil, err
	}
	if e != nil && now.Sub(e.at) < s.cfg.StaleFor {
		r := e.ref
		return &r, nil
	}
	return nil, err
}

// view returns the cached view for a page, reloading when it is older than CacheTTL. If the reload fails and a
// previous view is no older than StaleFor, that one is served and flagged stale.
func (s *Server) view(ctx context.Context, ref PageRef) (v *View, stale bool, err error) {
	s.mu.Lock()
	e := s.cache[ref.ID]
	if e == nil {
		if len(s.cache) >= maxCacheEntries {
			s.evictLocked()
		}
		e = &cacheEntry{}
		s.cache[ref.ID] = e
	}
	s.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := s.cfg.Now()
	if e.view != nil && now.Sub(e.at) < s.cfg.CacheTTL {
		return e.view, false, nil
	}
	fresh, err := s.src.Load(ctx, ref, now)
	if err != nil {
		if e.view != nil && now.Sub(e.at) < s.cfg.StaleFor {
			return e.view, true, nil
		}
		return nil, false, err
	}
	e.view, e.at = fresh, now
	return fresh, false, nil
}

func (s *Server) evictLocked() {
	now := s.cfg.Now()
	for id, e := range s.cache {
		if e.mu.TryLock() {
			old := e.view == nil || now.Sub(e.at) > s.cfg.StaleFor
			e.mu.Unlock()
			if old {
				delete(s.cache, id)
			}
		}
	}
	// Still full of fresh entries: drop arbitrary ones rather than refuse to serve.
	for id := range s.cache {
		if len(s.cache) < maxCacheEntries*9/10 {
			break
		}
		delete(s.cache, id)
	}
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// AskHandler answers Caddy's on-demand TLS "ask" request: 200 only for hostnames that are verified custom domains
// of a public page, so certificates are never issued for arbitrary names pointed at the server. Serve it on a
// loopback or private listener only.
func (s *Server) AskHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ask", func(w http.ResponseWriter, r *http.Request) {
		d := strings.ToLower(strings.TrimSuffix(r.URL.Query().Get("domain"), "."))
		if len(d) > 253 || !hostRE.MatchString(d) || d == s.cfg.SharedHost {
			s.plain(w, http.StatusNotFound, "no")
			return
		}
		switch _, err := s.src.PageByHost(r.Context(), d); {
		case err == nil:
			s.plain(w, http.StatusOK, "yes")
		case errors.Is(err, ErrNotFound):
			s.plain(w, http.StatusNotFound, "no")
		default:
			s.plain(w, http.StatusServiceUnavailable, "error")
		}
	})
	return httpsec.Chain(mux, httpsec.SecureHeaders(ContentSecurityPolicy), httpsec.MaxBody(0))
}
