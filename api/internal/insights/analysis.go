// Package insights turns the monitoring data Vel already holds into reliability reports: availability, latency
// trends, recurring problems, correlated failures, expiry timelines and exportable timelines (ADR-0028).
//
// Everything here is rule-based and explainable: each finding carries the numbers that triggered it and the
// threshold it crossed. There is no model, no scoring black box, and no claim about causes Vel cannot see (for
// example deployments: Vel receives no deployment events, so it never says a deploy caused an incident).
package insights

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Rule thresholds. They are constants on purpose: the same inputs always give the same findings, and the
// documentation (docs/insights.md) lists them.
const (
	RecurringMinIncidents   = 3
	RecurringWindowHours    = 2
	FlappingMinIncidents    = 5
	FlappingShortMinutes    = 10
	SlowRecoveryMinutes     = 60
	LatencyRegressionRatio  = 1.5
	LatencyRegressionMinMS  = 100
	LatencyMinSamples       = 24
	CorrelationGapMinutes   = 10
	ExpiryWarnDays          = 30
	SyntheticMinRuns        = 5
	SyntheticFailRate       = 0.2
	DefaultSLO              = 99.9
	CriticalAvailabilityPct = 99.0
)

// Interval is a half-open time span [Start, End).
type Interval struct{ Start, End time.Time }

// Incident is the part of an incident the analysis needs.
type Incident struct {
	ID         string
	MonitorID  string
	Title      string
	Severity   string
	State      string
	OpenedAt   time.Time
	AckedAt    *time.Time
	ResolvedAt *time.Time
}

// MergeIntervals returns the union of the intervals, sorted, with overlaps and touching spans joined.
func MergeIntervals(in []Interval) []Interval {
	if len(in) == 0 {
		return nil
	}
	s := append([]Interval(nil), in...)
	sort.Slice(s, func(i, j int) bool { return s[i].Start.Before(s[j].Start) })
	out := []Interval{s[0]}
	for _, iv := range s[1:] {
		last := &out[len(out)-1]
		if !iv.Start.After(last.End) {
			if iv.End.After(last.End) {
				last.End = iv.End
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

// Downtime is the total time the incidents were open inside [from, to), counting overlapping incidents once.
// Unresolved incidents count until now.
func Downtime(incidents []Incident, from, to, now time.Time) time.Duration {
	var spans []Interval
	for _, in := range incidents {
		end := now
		if in.ResolvedAt != nil {
			end = *in.ResolvedAt
		}
		start := in.OpenedAt
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		if end.After(start) {
			spans = append(spans, Interval{start, end})
		}
	}
	var total time.Duration
	for _, iv := range MergeIntervals(spans) {
		total += iv.End.Sub(iv.Start)
	}
	return total
}

// Uptime is the confirmed uptime percentage over the period: 100% minus incident downtime.
func Uptime(down, period time.Duration) float64 {
	if period <= 0 {
		return 100
	}
	p := 100 * (1 - float64(down)/float64(period))
	if p < 0 {
		return 0
	}
	return p
}

// MeanTimeToResolve averages resolution time over incidents that were opened inside [from, to) and resolved.
func MeanTimeToResolve(incidents []Incident, from, to time.Time) (time.Duration, int) {
	var sum time.Duration
	n := 0
	for _, in := range incidents {
		if in.ResolvedAt == nil || in.OpenedAt.Before(from) || !in.OpenedAt.Before(to) {
			continue
		}
		sum += in.ResolvedAt.Sub(in.OpenedAt)
		n++
	}
	if n == 0 {
		return 0, 0
	}
	return sum / time.Duration(n), n
}

// Median returns the median of values (the lower middle for an even count), or ok=false when empty.
func Median(values []int) (int, bool) {
	if len(values) == 0 {
		return 0, false
	}
	s := append([]int(nil), values...)
	sort.Ints(s)
	return s[(len(s)-1)/2], true
}

// Insight is one explainable finding.
type Insight struct {
	ID        string         `json:"id"`
	Severity  string         `json:"severity"` // info, low, medium, high
	MonitorID string         `json:"monitor_id,omitempty"`
	Monitor   string         `json:"monitor,omitempty"`
	Title     string         `json:"title"`
	Detail    string         `json:"detail"`
	Inputs    map[string]any `json:"inputs"`
}

// MonitorFacts is everything the per-monitor rules read.
type MonitorFacts struct {
	ID, Name string
	Paused   bool
	Created  time.Time
	Checks   int
	Incident []Incident
	Uptime   float64
	// Median hourly p95 over the last 7 days and the 7 days before that; samples are the hourly values used.
	P95Recent, P95Prior         int
	SamplesRecent, SamplesPrior int
	From, To                    time.Time
	SLO                         float64
}

// MonitorInsights applies the per-monitor rules.
func MonitorInsights(m MonitorFacts) []Insight {
	var out []Insight
	add := func(id, sev, title, detail string, inputs map[string]any) {
		out = append(out, Insight{ID: id, Severity: sev, MonitorID: m.ID, Monitor: m.Name, Title: title, Detail: detail, Inputs: inputs})
	}
	opened := 0
	var short []Incident
	for _, in := range m.Incident {
		if in.OpenedAt.Before(m.From) || !in.OpenedAt.Before(m.To) {
			continue
		}
		opened++
		if in.ResolvedAt != nil && in.ResolvedAt.Sub(in.OpenedAt) < FlappingShortMinutes*time.Minute {
			short = append(short, in)
		}
	}

	if m.Checks == 0 && !m.Paused && m.Created.Before(m.From) {
		add("no_data", "medium", "No checks were recorded", "This monitor is not paused but produced no results in the period. Check that it is scheduled and that workers are running.",
			map[string]any{"checks": 0})
	}
	if m.Checks > 0 && m.Uptime < m.SLO {
		sev := "medium"
		if m.Uptime < CriticalAvailabilityPct {
			sev = "high"
		}
		add("below_slo", sev, fmt.Sprintf("Confirmed uptime was %.3f%%, below the %.2f%% target", m.Uptime, m.SLO),
			"Uptime counts the time incidents were open (two regions agreeing), not individual failed checks.",
			map[string]any{"uptime_percent": round3(m.Uptime), "target_percent": m.SLO, "incidents": opened})
	}
	if opened >= RecurringMinIncidents {
		if start, n, d := densestWindow(m.Incident, m.From, m.To); n >= RecurringMinIncidents && d >= RecurringMinIncidents {
			add("recurring_time", "medium", fmt.Sprintf("Incidents tend to start between %02d:00 and %02d:00 UTC", start, (start+RecurringWindowHours)%24),
				fmt.Sprintf("%d incidents on %d different days began inside the same %d-hour window. Look for a scheduled job, backup or traffic pattern at that time.", n, d, RecurringWindowHours),
				map[string]any{"incidents_in_window": n, "distinct_days": d, "window_start_utc_hour": start, "window_hours": RecurringWindowHours})
		} else {
			add("recurring", "low", fmt.Sprintf("%d incidents in the period", opened), "This monitor has failed repeatedly, without a clear time-of-day pattern.",
				map[string]any{"incidents": opened, "threshold": RecurringMinIncidents})
		}
	}
	if len(short) >= FlappingMinIncidents {
		add("flapping", "medium", fmt.Sprintf("%d incidents resolved within %d minutes", len(short), FlappingShortMinutes),
			"Many brief failures often mean an unstable dependency or a timeout set too tight. Consider a longer timeout or more retries before alerting.",
			map[string]any{"short_incidents": len(short), "threshold": FlappingMinIncidents, "short_means_under_minutes": FlappingShortMinutes})
	}
	if mttr, n := MeanTimeToResolve(m.Incident, m.From, m.To); n > 0 && mttr > SlowRecoveryMinutes*time.Minute {
		add("slow_recovery", "medium", fmt.Sprintf("Incidents took %d minutes to resolve on average", int(mttr.Minutes())),
			"A long mean time to resolve points at slow detection or response rather than the failures themselves.",
			map[string]any{"mean_minutes": int(mttr.Minutes()), "resolved_incidents": n, "threshold_minutes": SlowRecoveryMinutes})
	}
	if m.SamplesRecent >= LatencyMinSamples && m.SamplesPrior >= LatencyMinSamples && m.P95Prior > 0 {
		ratio := float64(m.P95Recent) / float64(m.P95Prior)
		if ratio >= LatencyRegressionRatio && m.P95Recent-m.P95Prior >= LatencyRegressionMinMS {
			add("latency_regression", "medium", fmt.Sprintf("Typical p95 latency rose from %d ms to %d ms", m.P95Prior, m.P95Recent),
				"Compares the median hourly p95 of the last 7 days with the 7 days before. Vel has no deployment data, so it cannot say whether a release caused this.",
				map[string]any{"recent_p95_ms": m.P95Recent, "prior_p95_ms": m.P95Prior, "ratio": round3(ratio), "threshold_ratio": LatencyRegressionRatio, "samples_recent": m.SamplesRecent, "samples_prior": m.SamplesPrior})
		}
	}
	return out
}

// densestWindow finds the RecurringWindowHours-hour (circular) window of UTC start hours that holds the most
// incidents, and how many distinct days they fall on.
func densestWindow(incidents []Incident, from, to time.Time) (start, count, distinctDays int) {
	best, bestStarts := -1, false
	for s := 0; s < 24; s++ {
		n := 0
		startsHere := false
		d := map[string]bool{}
		for _, in := range incidents {
			if in.OpenedAt.Before(from) || !in.OpenedAt.Before(to) {
				continue
			}
			h := in.OpenedAt.UTC().Hour()
			if (h-s+24)%24 < RecurringWindowHours {
				n++
				startsHere = startsHere || h == s
				d[in.OpenedAt.UTC().Format("2006-01-02")] = true
			}
		}
		// Among equally good windows prefer one that begins at an hour an incident actually started in.
		if n > best || (n == best && startsHere && !bestStarts) {
			best, start, count, distinctDays, bestStarts = n, s, n, len(d), startsHere
		}
	}
	return start, count, distinctDays
}

// Cluster is a group of incidents on different monitors that began close together.
type Cluster struct {
	Start      time.Time  `json:"start"`
	End        *time.Time `json:"end"`
	Incidents  []string   `json:"incident_ids"`
	Monitors   []string   `json:"monitors"`
	SharedHost string     `json:"shared_host,omitempty"`
	Detail     string     `json:"detail"`
}

// MonitorRef names a monitor and its target (for the shared-host hint).
type MonitorRef struct{ ID, Name, Target string }

// Correlate groups incidents that opened within CorrelationGapMinutes of the previous one in the group and
// involve at least two monitors. It reports facts (timing, a shared host name) and no cause.
func Correlate(incidents []Incident, monitors map[string]MonitorRef) []Cluster {
	s := append([]Incident(nil), incidents...)
	sort.Slice(s, func(i, j int) bool { return s[i].OpenedAt.Before(s[j].OpenedAt) })
	var groups [][]Incident
	for _, in := range s {
		if in.MonitorID == "" {
			continue
		}
		if n := len(groups); n > 0 {
			last := groups[n-1][len(groups[n-1])-1]
			if in.OpenedAt.Sub(last.OpenedAt) <= CorrelationGapMinutes*time.Minute {
				groups[n-1] = append(groups[n-1], in)
				continue
			}
		}
		groups = append(groups, []Incident{in})
	}
	var out []Cluster
	for _, g := range groups {
		names := map[string]bool{}
		hosts := map[string]int{}
		var ids []string
		var end *time.Time
		allResolved := true
		for _, in := range g {
			ids = append(ids, in.ID)
			ref := monitors[in.MonitorID]
			names[ref.Name] = true
			if h := hostOf(ref.Target); h != "" {
				hosts[h]++
			}
			if in.ResolvedAt == nil {
				allResolved = false
			} else if end == nil || in.ResolvedAt.After(*end) {
				t := *in.ResolvedAt
				end = &t
			}
		}
		if len(names) < 2 {
			continue
		}
		if !allResolved {
			end = nil
		}
		var mons []string
		for n := range names {
			mons = append(mons, n)
		}
		sort.Strings(mons)
		c := Cluster{Start: g[0].OpenedAt, End: end, Incidents: ids, Monitors: mons}
		for h, n := range hosts {
			if n >= 2 && n == len(g) {
				c.SharedHost = h
			}
		}
		c.Detail = fmt.Sprintf("%d monitors opened incidents within %d minutes of each other.", len(mons), CorrelationGapMinutes)
		if c.SharedHost != "" {
			c.Detail += " They all check " + c.SharedHost + ", so a problem with that host is the likeliest common factor."
		}
		out = append(out, c)
	}
	return out
}

func hostOf(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if !strings.Contains(t, "://") {
		t = "tcp://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Expiry is one certificate or domain expiry on the timeline.
type Expiry struct {
	Kind      string    `json:"kind"` // certificate or domain
	Subject   string    `json:"subject"`
	ExpiresAt time.Time `json:"expires_at"`
	DaysLeft  int       `json:"days_left"`
	Severity  string    `json:"severity"` // info, low, medium, high
}

// ExpirySeverity rates the time left: expired or 7 days is high, 14 medium, 30 low.
func ExpirySeverity(daysLeft int) string {
	switch {
	case daysLeft <= 7:
		return "high"
	case daysLeft <= 14:
		return "medium"
	case daysLeft <= ExpiryWarnDays:
		return "low"
	}
	return "info"
}

// ExpiryInsights turns the soon-to-expire entries into findings.
func ExpiryInsights(list []Expiry) []Insight {
	var out []Insight
	for _, e := range list {
		if e.Severity == "info" {
			continue
		}
		what := "certificate"
		if e.Kind == "domain" {
			what = "registration"
		}
		title := fmt.Sprintf("The %s of %s expires in %d days", what, e.Subject, e.DaysLeft)
		if e.DaysLeft < 0 {
			title = fmt.Sprintf("The %s of %s expired %d days ago", what, e.Subject, -e.DaysLeft)
		}
		out = append(out, Insight{ID: "expiry_" + e.Kind, Severity: e.Severity, Title: title, Detail: "Expires " + e.ExpiresAt.UTC().Format("2006-01-02") + ".",
			Inputs: map[string]any{"days_left": e.DaysLeft, "expires_at": e.ExpiresAt.UTC(), "warn_within_days": ExpiryWarnDays}})
	}
	return out
}

// SyntheticInsight flags a browser check that fails often.
func SyntheticInsight(id, name string, runs, failures int) *Insight {
	if runs < SyntheticMinRuns {
		return nil
	}
	rate := float64(failures) / float64(runs)
	if rate < SyntheticFailRate {
		return nil
	}
	sev := "medium"
	if rate >= 0.5 {
		sev = "high"
	}
	return &Insight{ID: "synthetic_failing", Severity: sev, MonitorID: id, Monitor: name, Title: fmt.Sprintf("Browser check failed %d of %d runs", failures, runs),
		Detail: "A flow that customers use is failing repeatedly. Open the check to see which step breaks and the failure screenshots.",
		Inputs: map[string]any{"runs": runs, "failures": failures, "fail_rate": round3(rate), "threshold": SyntheticFailRate}}
}

var severityOrder = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// SortInsights orders findings by severity, then monitor name, then id, so output is stable.
func SortInsights(in []Insight) {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		if a.Monitor != b.Monitor {
			return a.Monitor < b.Monitor
		}
		return a.ID < b.ID
	})
}

func round3(f float64) float64 { return float64(int(f*1000+0.5)) / 1000 }
