package watch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/vel-app/vel/pkg/safenet"
)

// MaxPageBytes caps how much of a page is read and hashed.
const MaxPageBytes = 1 << 20

// Page is a fingerprint of one fetched URL. The body itself is never stored.
type Page struct {
	Status        int      `json:"status"`
	Size          int      `json:"size"`
	Truncated     bool     `json:"truncated,omitempty"`
	SHA256        []byte   `json:"-"`
	Title         string   `json:"title"`
	ExternalHosts []string `json:"external_hosts"` // hosts of <script src> and <iframe src> that are not the site's own
	Phrases       []string `json:"phrases"`        // defacement phrases found in the text
}

// defacementPhrases are lower-case phrases that defacers commonly leave behind. A match is an indicator, not
// proof: a security blog may legitimately write "hacked by", which is why indicators need a change to fire.
var defacementPhrases = []string{
	"hacked by", "defaced by", "pwned by", "owned by", "your site has been hacked", "this site has been hacked",
	"website has been hacked", "greetz to", "we are anonymous", "security breach by",
}

var spaceRe = regexp.MustCompile(`\s+`)

// ParsePage extracts the title, external script/iframe hosts and defacement phrases from HTML.
func ParsePage(body []byte, host string) (title string, external []string, phrases []string) {
	ext := map[string]bool{}
	z := html.NewTokenizer(bytes.NewReader(body))
	var text strings.Builder
	inTitle, inScriptOrStyle := false, false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			n := string(name)
			switch n {
			case "title":
				inTitle = true
			case "script", "style":
				inScriptOrStyle = n == "script" || n == "style"
			}
			if hasAttr && (n == "script" || n == "iframe") {
				for {
					k, v, more := z.TagAttr()
					if string(k) == "src" {
						if h := externalHost(string(v), host); h != "" {
							ext[h] = true
						}
					}
					if !more {
						break
					}
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "title":
				inTitle = false
			case "script", "style":
				inScriptOrStyle = false
			}
		case html.TextToken:
			t := string(z.Text())
			if inTitle && title == "" {
				title = truncate(strings.TrimSpace(spaceRe.ReplaceAllString(t, " ")), 200)
			}
			if !inScriptOrStyle && text.Len() < 200_000 {
				text.WriteString(t)
				text.WriteByte(' ')
			}
		}
	}
	flat := strings.ToLower(spaceRe.ReplaceAllString(text.String(), " "))
	for _, p := range defacementPhrases {
		if strings.Contains(flat, p) {
			phrases = append(phrases, p)
		}
	}
	for h := range ext {
		external = append(external, h)
	}
	sort.Strings(external)
	if len(external) > 50 {
		external = external[:50]
	}
	if external == nil {
		external = []string{}
	}
	if phrases == nil {
		phrases = []string{}
	}
	return title, external, phrases
}

// externalHost returns the host of a src attribute when it points off the site ("" for same-site or relative).
func externalHost(src, host string) string {
	src = strings.TrimSpace(src)
	if strings.HasPrefix(src, "//") {
		src = "https:" + src
	}
	u, err := url.Parse(src)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if h == host || strings.HasSuffix(h, "."+host) {
		return ""
	}
	return h
}

// ValidPath reports whether p is an acceptable watched path: absolute, no query or fragment, no dot segments.
func ValidPath(p string) bool {
	if len(p) < 1 || len(p) > 200 || p[0] != '/' || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("/-._~%", r):
		default:
			return false
		}
	}
	return true
}

// FetchPage downloads host+path over HTTPS (same-host redirects only, via the safe client) and fingerprints it.
func FetchPage(ctx context.Context, client *http.Client, host, path string) (*Page, error) {
	if !ValidPath(path) {
		return nil, fmt.Errorf("invalid path")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept-Encoding", "identity") // no decompression: the byte cap is a real cap
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if !strings.EqualFold(resp.Request.URL.Hostname(), host) {
		return nil, fmt.Errorf("redirected off the verified host")
	}
	body, truncated, err := safenet.ReadLimited(resp.Body, MaxPageBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	p := &Page{Status: resp.StatusCode, Size: len(body), Truncated: truncated, SHA256: sum[:]}
	p.Title, p.ExternalHosts, p.Phrases = ParsePage(body, host)
	return p, nil
}

// Indicator is one rule hit when comparing a page with its previous fingerprint.
type Indicator struct {
	ID       string         `json:"id"`
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Evidence map[string]any `json:"evidence,omitempty"`
}

// Mode of a watched URL.
const (
	ModeStatic  = "static"  // any change is reported (a script file, a policy page)
	ModeDynamic = "dynamic" // only indicators of tampering are reported (a news home page)
)

// Compare lists indicators of unexpected change. Nothing is raised when either fetch was not a plain 200 (the
// uptime monitors own availability) or when previous is nil (the first fingerprint is the baseline).
func Compare(prev, cur *Page, mode string) []Indicator {
	if prev == nil || cur == nil || prev.Status != 200 || cur.Status != 200 {
		return nil
	}
	var out []Indicator
	prevExt := map[string]bool{}
	for _, h := range prev.ExternalHosts {
		prevExt[h] = true
	}
	var added []string
	for _, h := range cur.ExternalHosts {
		if !prevExt[h] {
			added = append(added, h)
		}
	}
	if len(added) > 0 {
		out = append(out, Indicator{ID: "content.new_external_host", Severity: SevHigh,
			Title:    "The page now loads scripts or frames from a new external host",
			Evidence: map[string]any{"hosts": added}})
	}
	prevPhrase := map[string]bool{}
	for _, p := range prev.Phrases {
		prevPhrase[p] = true
	}
	var newPhrases []string
	for _, p := range cur.Phrases {
		if !prevPhrase[p] {
			newPhrases = append(newPhrases, p)
		}
	}
	if len(newPhrases) > 0 {
		out = append(out, Indicator{ID: "content.defacement_phrase", Severity: SevHigh,
			Title:    "The page contains wording typical of a defacement",
			Evidence: map[string]any{"phrases": newPhrases}})
	}
	if prev.Size >= 1024 && cur.Size*10 < prev.Size*3 {
		out = append(out, Indicator{ID: "content.shrunk", Severity: SevMedium,
			Title:    "The page became much smaller",
			Evidence: map[string]any{"previous_bytes": prev.Size, "current_bytes": cur.Size}})
	}
	if mode == ModeStatic && !bytes.Equal(prev.SHA256, cur.SHA256) {
		out = append(out, Indicator{ID: "content.changed", Severity: SevLow,
			Title:    "The content of a watched file or page changed",
			Evidence: map[string]any{"previous_bytes": prev.Size, "current_bytes": cur.Size}})
		if prev.Title != cur.Title {
			out = append(out, Indicator{ID: "content.title_changed", Severity: SevMedium,
				Title:    "The page title changed",
				Evidence: map[string]any{"previous": prev.Title, "current": cur.Title}})
		}
	}
	return out
}
