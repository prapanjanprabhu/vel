// Package postmortem builds a postmortem draft from an incident's timeline with a fixed template (no AI): key
// facts, a summary, impact, the timeline, and empty sections for root cause and action items that people fill in.
package postmortem

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// Event is one timeline entry.
type Event struct {
	At        time.Time
	ActorKind string
	Kind      string
	Body      string
}

// Source is everything the template needs.
type Source struct {
	ID             uuid.UUID
	Title          string
	Severity       string
	Source         string // "monitor" or "manual"
	MonitorName    string
	OpenedAt       time.Time
	AcknowledgedAt *time.Time
	MitigatedAt    *time.Time
	ResolvedAt     *time.Time
	Events         []Event
}

// md neutralises Markdown and control characters in untrusted text so a monitor or incident title cannot inject
// headings, links or HTML into the generated document.
func md(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r):
		case strings.ContainsRune("\\`*_{}[]()#+-.!|<>~&", r):
			b.WriteRune('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if r := []rune(out); len(r) > max {
		out = string(r[:max-1]) + "…"
	}
	return out
}

// Duration renders d compactly ("2h 5m", "45s").
func Duration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < 0 {
		d = 0
	}
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh", h)
	case m > 0 && s > 0 && m < 10:
		return fmt.Sprintf("%dm %ds", m, s)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%ds", s)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") + " UTC" }

func since(from time.Time, to *time.Time) string {
	if to == nil {
		return "not reached"
	}
	return Duration(to.Sub(from))
}

// Generate renders the Markdown draft.
func Generate(src Source) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	w("# Postmortem: %s", md(src.Title, 300))
	w("")
	w("| | |")
	w("|---|---|")
	w("| Severity | %s |", md(src.Severity, 20))
	detected := "reported manually"
	if src.Source == "monitor" {
		detected = "detected automatically by monitoring"
		if src.MonitorName != "" {
			detected += " (monitor: " + md(src.MonitorName, 200) + ")"
		}
	} else if src.MonitorName != "" {
		detected += " (related monitor: " + md(src.MonitorName, 200) + ")"
	}
	w("| Detection | %s |", detected)
	w("| Started | %s |", stamp(src.OpenedAt))
	if src.ResolvedAt != nil {
		w("| Resolved | %s |", stamp(*src.ResolvedAt))
		w("| Duration | %s |", Duration(src.ResolvedAt.Sub(src.OpenedAt)))
	} else {
		w("| Resolved | not yet |")
	}
	w("| Time to acknowledge | %s |", since(src.OpenedAt, src.AcknowledgedAt))
	w("| Time to mitigate | %s |", since(src.OpenedAt, src.MitigatedAt))
	w("| Time to resolve | %s |", since(src.OpenedAt, src.ResolvedAt))
	w("")

	w("## Summary")
	w("")
	sum := fmt.Sprintf("On %s, \"%s\" was %s.", src.OpenedAt.UTC().Format("2006-01-02"), md(src.Title, 200), detected)
	if src.ResolvedAt != nil {
		sum += fmt.Sprintf(" The incident lasted %s", Duration(src.ResolvedAt.Sub(src.OpenedAt)))
		if src.AcknowledgedAt != nil {
			sum += fmt.Sprintf(" and was acknowledged after %s", Duration(src.AcknowledgedAt.Sub(src.OpenedAt)))
		}
		sum += "."
	}
	w("%s", sum)
	w("")

	w("## Impact")
	w("")
	for _, e := range src.Events {
		if e.Kind == "opened" && strings.TrimSpace(e.Body) != "" {
			w("%s", md(e.Body, 1000))
			w("")
			break
		}
	}
	w("_Describe who and what was affected, and for how long._")
	w("")

	w("## Timeline (UTC)")
	w("")
	for _, e := range src.Events {
		who := e.ActorKind
		if who == "" {
			who = "system"
		}
		line := fmt.Sprintf("- %s — **%s** (%s)", e.At.UTC().Format("15:04:05"), md(strings.ReplaceAll(e.Kind, "_", " "), 40), md(who, 20))
		if strings.TrimSpace(e.Body) != "" {
			line += ": " + md(e.Body, 500)
		}
		w("%s", line)
	}
	w("")

	w("## Root cause")
	w("")
	w("_To be filled in._")
	w("")
	w("## What went well")
	w("")
	w("_To be filled in._")
	w("")
	w("## What went poorly")
	w("")
	w("_To be filled in._")
	w("")
	w("## Action items")
	w("")
	w("_Add concrete, owned follow-ups in the action items list._")
	return b.String()
}
