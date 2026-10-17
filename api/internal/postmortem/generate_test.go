package postmortem_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/postmortem"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

func sample() postmortem.Source {
	return postmortem.Source{
		ID: uuid.New(), Title: "Checkout is down", Severity: "critical", Source: "monitor", MonitorName: "checkout",
		OpenedAt: t0, AcknowledgedAt: ptr(t0.Add(4*time.Minute + 30*time.Second)), MitigatedAt: ptr(t0.Add(40 * time.Minute)), ResolvedAt: ptr(t0.Add(95 * time.Minute)),
		Events: []postmortem.Event{
			{At: t0, ActorKind: "system", Kind: "opened", Body: "Confirmed down by quorum. Failing regions: eu (timeout), us (status)."},
			{At: t0.Add(time.Minute), ActorKind: "system", Kind: "escalated", Body: "Escalation step 1: paged user abc."},
			{At: t0.Add(4*time.Minute + 30*time.Second), ActorKind: "link", Kind: "acknowledged", Body: "Via signed link from an alert message."},
			{At: t0.Add(95 * time.Minute), ActorKind: "user", Kind: "resolved", Body: "rolled back the deploy"},
		},
	}
}

func TestDraftContainsTheKeyFacts(t *testing.T) {
	d := postmortem.Generate(sample())
	for _, want := range []string{
		"# Postmortem: Checkout is down", "| Severity | critical |", "detected automatically by monitoring (monitor: checkout)",
		"| Started | 2026-10-01 12:00:00 UTC |", "| Resolved | 2026-10-01 13:35:00 UTC |", "| Duration | 1h 35m |",
		"| Time to acknowledge | 4m 30s |", "| Time to mitigate | 40m |", "| Time to resolve | 1h 35m |",
		"## Summary", "The incident lasted 1h 35m and was acknowledged after 4m 30s.",
		"## Impact", "Failing regions: eu \\(timeout\\), us \\(status\\)\\.",
		"## Timeline (UTC)", "- 12:00:00 — **opened** (system)", "- 12:04:30 — **acknowledged** (link)", "- 13:35:00 — **resolved** (user): rolled back the deploy",
		"## Root cause", "## What went well", "## What went poorly", "## Action items",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("draft lacks %q\n---\n%s", want, d)
		}
	}
	if strings.Index(d, "12:00:00") > strings.Index(d, "13:35:00") {
		t.Error("timeline is not chronological")
	}
}

func TestUntrustedTextCannotInjectMarkdownOrHTML(t *testing.T) {
	s := sample()
	s.Title = "# Fake heading\n[click](https://evil.example) <script>alert(1)</script> `code` | pipe"
	s.MonitorName = "mon\n## injected"
	s.Events[3].Body = "![img](https://evil.example/x.png) **bold**\n\n# another heading"
	d := postmortem.Generate(s)
	for _, bad := range []string{"\n# Fake heading", "\n## injected", "\n# another heading", "[click](https://evil.example)", "<script>", "![img](", "**bold**"} {
		if strings.Contains(d, bad) {
			t.Errorf("unescaped markup %q survived:\n%s", bad, d)
		}
	}
	lines := strings.Split(d, "\n")
	headings := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "# ") {
			headings++
		}
	}
	if headings != 1 {
		t.Errorf("document has %d level-1 headings", headings)
	}
	if strings.ContainsAny(d, "\x00\x07") {
		t.Error("control characters survived")
	}
}

func TestUnresolvedAndManualIncidents(t *testing.T) {
	s := sample()
	s.ResolvedAt, s.AcknowledgedAt, s.MitigatedAt, s.Source, s.MonitorName = nil, nil, nil, "manual", ""
	d := postmortem.Generate(s)
	for _, want := range []string{"| Resolved | not yet |", "| Time to acknowledge | not reached |", "reported manually"} {
		if !strings.Contains(d, want) {
			t.Errorf("draft lacks %q", want)
		}
	}
	if strings.Contains(d, "Duration |") {
		t.Error("an unresolved incident has no duration")
	}
}

func TestDuration(t *testing.T) {
	cases := map[time.Duration]string{
		0: "0s", 45 * time.Second: "45s", 90 * time.Second: "1m 30s", 5 * time.Minute: "5m", 12*time.Minute + 20*time.Second: "12m",
		time.Hour: "1h", 2*time.Hour + 5*time.Minute: "2h 5m", -time.Minute: "0s", 26 * time.Hour: "26h",
	}
	for d, want := range cases {
		if got := postmortem.Duration(d); got != want {
			t.Errorf("Duration(%v) = %q, want %q", d, got, want)
		}
	}
}
