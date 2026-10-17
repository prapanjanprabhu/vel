package site

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/google/uuid"
)

//go:embed assets/status.css
var css []byte

// CSS is the stylesheet served at /_static/status.css (no inline styles anywhere: style-src 'self').
func CSS() []byte { return css }

// Link is where a page lives: Base is "" on a custom domain and "/<slug>" on the shared host.
type Link struct {
	Base   string // path prefix, no trailing slash
	Origin string // scheme://host, for absolute URLs in feeds
}

func (l Link) path(rest string) string {
	if l.Base == "" && rest == "" {
		return "/"
	}
	return l.Base + rest
}

// Root, History, Feed, JSON and Incident build page-local URLs.
func (l Link) Root() string    { return l.path("") }
func (l Link) History() string { return l.path("/history") }
func (l Link) Feed() string    { return l.path("/feed.atom") }
func (l Link) JSON() string    { return l.path("/api/v1/summary.json") }
func (l Link) Incident(id uuid.UUID) string {
	return l.path("/incidents/" + id.String())
}

type incidentContext struct {
	Link     Link
	Incident Incident
	Updates  bool
}

var funcs = template.FuncMap{
	"incidentCtx": func(l Link, i Incident, updates bool) incidentContext {
		return incidentContext{Link: l, Incident: i, Updates: updates}
	},
	"statusText": func(s Status) string {
		switch s {
		case StatusOperational:
			return "Operational"
		case StatusOutage:
			return "Outage"
		case StatusIncident:
			return "Incident in progress"
		}
		return "No data yet"
	},
	"bannerText": BannerText,
	"dayClass": func(d Day) string {
		p, ok := d.Pct()
		switch {
		case !ok:
			return "d-none"
		case p >= 99.9:
			return "d-ok"
		case p >= 95:
			return "d-warn"
		}
		return "d-bad"
	},
	"dayTitle": func(d Day) string {
		p, ok := d.Pct()
		if !ok {
			return d.Date.Format("2006-01-02") + ": no data"
		}
		return fmt.Sprintf("%s: %s uptime", d.Date.Format("2006-01-02"), pct(p))
	},
	"pct":   func(p float64) string { return pct(p) },
	"stamp": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"iso":   func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
}

// BannerText is the headline sentence for the page status.
func BannerText(s Status) string {
	switch s {
	case StatusOperational:
		return "All systems operational"
	case StatusOutage:
		return "Some systems are experiencing an outage"
	case StatusIncident:
		return "We are working on an incident"
	}
	return "Status is being determined"
}

// pct prints an uptime percentage without rounding a miss up to 100.
func pct(p float64) string {
	if p >= 100 {
		return "100%"
	}
	// Truncate, never round up: 99.996 must not read as 100.
	t := float64(int(p*100)) / 100
	return fmt.Sprintf("%.2f%%", t)
}

const layout = `{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.Title}}</title>
<link rel="stylesheet" href="/_static/status.css">
<link rel="alternate" type="application/atom+xml" title="Incident updates" href="{{.Link.Feed}}">
</head>
<body>
<header class="wrap"><h1><a href="{{.Link.Root}}">{{.View.Page.Title}}</a></h1></header>
<main class="wrap">{{end}}
{{define "foot"}}</main>
<footer class="wrap muted">Updated <time datetime="{{iso .View.GeneratedAt}}">{{stamp .View.GeneratedAt}}</time> ·
<a href="{{.Link.History}}">Incident history</a> · <a href="{{.Link.Feed}}">Feed</a> · <a href="{{.Link.JSON}}">JSON</a></footer>
</body>
</html>{{end}}
{{define "incident"}}<article class="incident">
<h3><a href="{{.Link.Incident .Incident.ID}}">{{.Incident.Headline}}</a> <span class="tag t-{{.Incident.Latest}}">{{.Incident.Latest.Label}}</span></h3>
{{if .Updates}}<ol class="updates">{{range .Incident.Updates}}
<li><strong>{{.Status.Label}}</strong> <time class="muted" datetime="{{iso .PublishedAt}}">{{stamp .PublishedAt}}</time>
<p class="pre">{{.Body}}</p></li>{{end}}</ol>{{end}}
</article>{{end}}`

const pageTmpl = `{{template "head" .}}
<div class="banner b-{{.View.Overall}}" role="status"><strong>{{bannerText .View.Overall}}</strong></div>

{{if .View.Active}}<section aria-labelledby="active"><h2 id="active">Active incidents</h2>
{{range .View.Active}}{{template "incident" (incidentCtx $.Link . true)}}{{end}}</section>{{end}}

<section aria-labelledby="components"><h2 id="components">Components</h2>
{{if not .View.Components}}<p class="muted">Nothing is listed on this page yet.</p>{{end}}
<ul class="components">{{range .View.Components}}
<li class="component">
<div class="row"><span class="name">{{.Name}}</span><span class="st s-{{.Status}}">{{statusText .Status}}</span></div>
{{if .Days}}<div class="strip" role="img" aria-label="{{.Name}}: {{if .HasData}}{{pct .Uptime}} uptime over the last 90 days{{else}}no uptime data yet{{end}}">{{range .Days}}<span class="day {{dayClass .}}" title="{{dayTitle .}}"></span>{{end}}</div>
<div class="row muted small"><span>90 days ago</span><span>{{if .HasData}}{{pct .Uptime}} uptime{{else}}no data yet{{end}}</span><span>Today</span></div>{{end}}
</li>{{end}}</ul></section>

<section aria-labelledby="past"><h2 id="past">Past incidents</h2>
{{if not .View.Past}}<p class="muted">No incidents in the last 90 days.</p>{{end}}
{{range .View.Past}}{{template "incident" (incidentCtx $.Link . false)}}{{end}}</section>
{{template "foot" .}}`

const historyTmpl = `{{template "head" .}}
<h2>Incident history</h2>
{{if and (not .View.Active) (not .View.Past)}}<p class="muted">No incidents in the last 90 days.</p>{{end}}
{{range .View.Active}}{{template "incident" (incidentCtx $.Link . true)}}{{end}}
{{range .View.Past}}{{template "incident" (incidentCtx $.Link . true)}}{{end}}
<p><a href="{{.Link.Root}}">← Current status</a></p>
{{template "foot" .}}`

const incidentTmpl = `{{template "head" .}}
{{template "incident" (incidentCtx .Link .Incident true)}}
<p><a href="{{.Link.Root}}">← Current status</a> · <a href="{{.Link.History}}">Incident history</a></p>
{{template "foot" .}}`

var (
	pageT     = template.Must(template.Must(template.New("layout").Funcs(funcs).Parse(layout)).Clone())
	historyT  = mustTmpl(historyTmpl)
	pageMainT = mustTmpl(pageTmpl)
	incT      = mustTmpl(incidentTmpl)
)

func mustTmpl(body string) *template.Template {
	t := template.Must(pageT.Clone())
	return template.Must(t.New("main").Parse(body))
}

type pageData struct {
	Title    string
	View     *View
	Link     Link
	Incident Incident
}

func exec(t *template.Template, d pageData) ([]byte, error) {
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, "main", d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// RenderPage renders the status page.
func RenderPage(v *View, l Link) ([]byte, error) {
	return exec(pageMainT, pageData{Title: v.Page.Title + " status", View: v, Link: l})
}

// RenderHistory renders the incident history.
func RenderHistory(v *View, l Link) ([]byte, error) {
	return exec(historyT, pageData{Title: v.Page.Title + " incident history", View: v, Link: l})
}

// RenderIncident renders one incident.
func RenderIncident(v *View, l Link, i Incident) ([]byte, error) {
	return exec(incT, pageData{Title: i.Headline + " · " + v.Page.Title, View: v, Link: l, Incident: i})
}

// ETag is a strong validator derived from the body.
func ETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}

// ---- JSON ---------------------------------------------------------------------------------------

type jsonUpdate struct {
	Status      string `json:"status"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
}

type jsonIncident struct {
	ID        string       `json:"id"`
	Headline  string       `json:"headline"`
	Status    string       `json:"status"`
	StartedAt string       `json:"started_at"`
	UpdatedAt string       `json:"updated_at"`
	Updates   []jsonUpdate `json:"updates"`
}

type jsonComponent struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Since    *string  `json:"since"`
	Uptime90 *float64 `json:"uptime_90d"`
}

type jsonSummary struct {
	Page struct {
		Title string `json:"title"`
	} `json:"page"`
	GeneratedAt string `json:"generated_at"`
	Status      struct {
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
	} `json:"status"`
	Components []jsonComponent `json:"components"`
	Incidents  []jsonIncident  `json:"incidents"`
}

func toJSONIncident(i Incident) jsonIncident {
	out := jsonIncident{ID: i.ID.String(), Headline: i.Headline, Status: string(i.Latest), StartedAt: i.StartedAt.UTC().Format(time.RFC3339), UpdatedAt: i.Updates[0].PublishedAt.UTC().Format(time.RFC3339), Updates: []jsonUpdate{}}
	for _, u := range i.Updates {
		out.Updates = append(out.Updates, jsonUpdate{Status: string(u.Status), Body: u.Body, PublishedAt: u.PublishedAt.UTC().Format(time.RFC3339)})
	}
	return out
}

// RenderJSON renders the machine-readable summary. It exposes the same data as the HTML page and nothing else.
func RenderJSON(v *View) ([]byte, error) {
	var s jsonSummary
	s.Page.Title = v.Page.Title
	s.GeneratedAt = v.GeneratedAt.Format(time.RFC3339)
	s.Status.Indicator, s.Status.Description = string(v.Overall), BannerText(v.Overall)
	s.Components = []jsonComponent{}
	for _, c := range v.Components {
		jc := jsonComponent{ID: c.ID.String(), Name: c.Name, Status: string(c.Status)}
		if c.Since != nil {
			t := c.Since.UTC().Format(time.RFC3339)
			jc.Since = &t
		}
		if c.HasData {
			u := float64(int(c.Uptime*1000)) / 1000
			jc.Uptime90 = &u
		}
		s.Components = append(s.Components, jc)
	}
	s.Incidents = []jsonIncident{}
	for _, i := range append(append([]Incident(nil), v.Active...), v.Past...) {
		s.Incidents = append(s.Incidents, toJSONIncident(i))
	}
	return json.MarshalIndent(s, "", "  ")
}

// ---- Atom ---------------------------------------------------------------------------------------

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
}

type atomText struct {
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

type atomEntry struct {
	ID      string   `xml:"id"`
	Title   string   `xml:"title"`
	Updated string   `xml:"updated"`
	Link    atomLink `xml:"link"`
	Content atomText `xml:"content"`
}

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	Title   string      `xml:"title"`
	ID      string      `xml:"id"`
	Updated string      `xml:"updated"`
	Link    []atomLink  `xml:"link"`
	Entries []atomEntry `xml:"entry"`
}

// xmlSafe drops characters XML 1.0 cannot carry (the Char production of the specification).
func xmlSafe(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0x9 || r == 0xA || r == 0xD,
			r >= 0x20 && r <= 0xD7FF,
			r >= 0xE000 && r <= 0xFFFD,
			r >= 0x10000 && r <= 0x10FFFF:
			return r
		}
		return -1
	}, s)
}

const maxFeedEntries = 50

// RenderAtom renders incident updates as an Atom feed.
func RenderAtom(v *View, l Link) ([]byte, error) {
	type item struct {
		i Incident
		u Update
	}
	var items []item
	for _, i := range append(append([]Incident(nil), v.Active...), v.Past...) {
		for _, u := range i.Updates {
			items = append(items, item{i, u})
		}
	}
	// Newest first across incidents.
	for a := 1; a < len(items); a++ {
		for b := a; b > 0 && items[b].u.PublishedAt.After(items[b-1].u.PublishedAt); b-- {
			items[b], items[b-1] = items[b-1], items[b]
		}
	}
	if len(items) > maxFeedEntries {
		items = items[:maxFeedEntries]
	}
	feed := atomFeed{
		Title:   xmlSafe(v.Page.Title + " incident updates"),
		ID:      "urn:uuid:" + v.Page.ID.String(),
		Updated: v.GeneratedAt.UTC().Format(time.RFC3339),
		Link:    []atomLink{{Href: l.Origin + l.Root(), Rel: "alternate"}, {Href: l.Origin + l.Feed(), Rel: "self"}},
	}
	if len(items) > 0 {
		feed.Updated = items[0].u.PublishedAt.UTC().Format(time.RFC3339)
	}
	for _, it := range items {
		feed.Entries = append(feed.Entries, atomEntry{
			ID:      "urn:uuid:" + it.u.ID.String(),
			Title:   xmlSafe(it.i.Headline + " (" + it.u.Status.Label() + ")"),
			Updated: it.u.PublishedAt.UTC().Format(time.RFC3339),
			Link:    atomLink{Href: l.Origin + l.Incident(it.i.ID), Rel: "alternate"},
			Content: atomText{Type: "text", Text: xmlSafe(it.u.Body)},
		})
	}
	out, err := xml.MarshalIndent(feed, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}
