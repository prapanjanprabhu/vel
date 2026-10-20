package insights

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

func at(h float64) time.Time     { return t0.Add(time.Duration(h * float64(time.Hour))) }
func ptr(t time.Time) *time.Time { return &t }

func inc(id, mon string, open float64, resolveAfterMin int) Incident {
	i := Incident{ID: id, MonitorID: mon, Title: "down", Severity: "major", State: "resolved", OpenedAt: at(open)}
	if resolveAfterMin >= 0 {
		i.ResolvedAt = ptr(i.OpenedAt.Add(time.Duration(resolveAfterMin) * time.Minute))
	} else {
		i.State = "open"
	}
	return i
}

func TestMergeAndDowntime(t *testing.T) {
	// Two overlapping incidents count once; one touching incident joins them; a separate one adds.
	ins := []Incident{inc("a", "m1", 1, 60), inc("b", "m2", 1.5, 60), inc("c", "m3", 3, 30), inc("d", "m1", 10, 30)}
	// a 1:00-2:00 and b 1:30-2:30 overlap (1.5h once), c 3:00-3:30 and d 10:00-10:30 add 30 minutes each: 2.5h.
	if got := Downtime(ins, at(0), at(24), at(24)); got != 150*time.Minute {
		t.Fatalf("downtime %v", got)
	}
	// Clipped to the window.
	if got := Downtime([]Incident{inc("a", "m", -2, 240)}, at(0), at(24), at(24)); got != 2*time.Hour {
		t.Fatalf("clip start: %v", got)
	}
	if got := Downtime([]Incident{inc("a", "m", 23, 240)}, at(0), at(24), at(30)); got != time.Hour {
		t.Fatalf("clip end: %v", got)
	}
	// Unresolved counts until now, never past the window.
	if got := Downtime([]Incident{inc("a", "m", 20, -1)}, at(0), at(24), at(22)); got != 2*time.Hour {
		t.Fatalf("open incident: %v", got)
	}
	if got := Downtime(nil, at(0), at(24), at(24)); got != 0 {
		t.Fatal("no incidents")
	}
	if got := Uptime(30*time.Minute, 24*time.Hour); got < 97.9 || got > 98.0 {
		t.Fatalf("uptime %v", got)
	}
	if Uptime(48*time.Hour, 24*time.Hour) != 0 || Uptime(0, 0) != 100 {
		t.Fatal("uptime bounds")
	}
	if iv := MergeIntervals(nil); iv != nil {
		t.Fatal("empty merge")
	}
}

func TestMeanTimeToResolve(t *testing.T) {
	ins := []Incident{inc("a", "m", 1, 10), inc("b", "m", 2, 30), inc("c", "m", 3, -1), inc("old", "m", -5, 600)}
	d, n := MeanTimeToResolve(ins, at(0), at(24))
	if n != 2 || d != 20*time.Minute {
		t.Fatalf("%v %d", d, n)
	}
	if _, n := MeanTimeToResolve(nil, at(0), at(1)); n != 0 {
		t.Fatal("none")
	}
}

func TestMedian(t *testing.T) {
	if _, ok := Median(nil); ok {
		t.Fatal("empty")
	}
	if v, _ := Median([]int{7}); v != 7 {
		t.Fatal("single")
	}
	if v, _ := Median([]int{9, 1, 5}); v != 5 {
		t.Fatal("odd")
	}
	if v, _ := Median([]int{4, 1, 3, 2}); v != 2 {
		t.Fatal("even takes the lower middle")
	}
}

func facts() MonitorFacts {
	return MonitorFacts{ID: "m1", Name: "Shop", Created: at(-1000), Checks: 5000, Uptime: 100, From: at(0), To: at(24 * 30), SLO: 99.9}
}

func find(in []Insight, id string) *Insight {
	for i := range in {
		if in[i].ID == id {
			return &in[i]
		}
	}
	return nil
}

func TestHealthyMonitorHasNoFindings(t *testing.T) {
	if got := MonitorInsights(facts()); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestBelowSLOAndSeverity(t *testing.T) {
	f := facts()
	f.Uptime = 99.5
	i := find(MonitorInsights(f), "below_slo")
	if i == nil || i.Severity != "medium" || i.Inputs["target_percent"] != 99.9 || i.Inputs["uptime_percent"] != 99.5 {
		t.Fatalf("%+v", i)
	}
	f.Uptime = 98
	if i := find(MonitorInsights(f), "below_slo"); i == nil || i.Severity != "high" {
		t.Fatalf("%+v", i)
	}
	f.Uptime, f.Checks = 50, 0
	if find(MonitorInsights(f), "below_slo") != nil {
		t.Fatal("no checks means no uptime claim")
	}
	if find(MonitorInsights(f), "no_data") == nil {
		t.Fatal("no data should be reported")
	}
	f.Paused = true
	if find(MonitorInsights(f), "no_data") != nil {
		t.Fatal("paused monitors have no data by design")
	}
	f.Paused, f.Created = false, at(10)
	if find(MonitorInsights(f), "no_data") != nil {
		t.Fatal("a monitor created inside the period cannot be blamed for missing earlier data")
	}
}

func TestRecurringAtTheSameTimeOfDay(t *testing.T) {
	f := facts()
	for d := 0; d < 4; d++ { // 03:10, 03:40, 04:05, 03:50 on four different days
		f.Incident = append(f.Incident, inc("i", "m1", float64(24*d)+[]float64{3.17, 3.67, 4.08, 3.83}[d], 20))
	}
	i := find(MonitorInsights(f), "recurring_time")
	if i == nil || i.Inputs["window_start_utc_hour"] != 3 || i.Inputs["distinct_days"] != 4 || !strings.Contains(i.Title, "03:00 and 05:00 UTC") {
		t.Fatalf("%+v", i)
	}
	// The same incidents spread across the day are "recurring" without a time pattern.
	g := facts()
	for d, h := range []float64{1, 7, 13, 19} {
		g.Incident = append(g.Incident, inc("i", "m1", float64(24*d)+h, 20))
	}
	if find(MonitorInsights(g), "recurring_time") != nil || find(MonitorInsights(g), "recurring") == nil {
		t.Fatalf("%+v", MonitorInsights(g))
	}
	// Two incidents are not a pattern.
	h := facts()
	h.Incident = []Incident{inc("a", "m1", 3, 20), inc("b", "m1", 27, 20)}
	if got := MonitorInsights(h); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	// The window wraps around midnight.
	w := facts()
	for d, hh := range []float64{23.2, 0.4, 23.7} {
		w.Incident = append(w.Incident, inc("i", "m1", float64(24*d)+hh, 20))
	}
	if i := find(MonitorInsights(w), "recurring_time"); i == nil || i.Inputs["window_start_utc_hour"] != 23 {
		t.Fatalf("wrap: %+v", i)
	}
}

func TestFlappingAndSlowRecovery(t *testing.T) {
	f := facts()
	for i := 0; i < 5; i++ {
		f.Incident = append(f.Incident, inc("s", "m1", float64(i*30)+1, 5))
	}
	if i := find(MonitorInsights(f), "flapping"); i == nil || i.Inputs["short_incidents"] != 5 {
		t.Fatalf("%+v", i)
	}
	g := facts()
	g.Incident = []Incident{inc("a", "m1", 1, 90), inc("b", "m1", 50, 120)}
	if i := find(MonitorInsights(g), "slow_recovery"); i == nil || i.Inputs["mean_minutes"] != 105 {
		t.Fatalf("%+v", i)
	}
	h := facts()
	h.Incident = []Incident{inc("a", "m1", 1, 30)}
	if find(MonitorInsights(h), "slow_recovery") != nil {
		t.Fatal("30 minutes is not slow")
	}
}

func TestLatencyRegression(t *testing.T) {
	f := facts()
	f.P95Prior, f.P95Recent, f.SamplesPrior, f.SamplesRecent = 200, 450, 160, 160
	i := find(MonitorInsights(f), "latency_regression")
	if i == nil || i.Inputs["ratio"] != 2.25 || !strings.Contains(i.Detail, "no deployment data") {
		t.Fatalf("%+v", i)
	}
	for name, mut := range map[string]func(*MonitorFacts){
		"small ratio":      func(m *MonitorFacts) { m.P95Recent = 290 },
		"small difference": func(m *MonitorFacts) { m.P95Prior, m.P95Recent = 40, 80 },
		"few samples":      func(m *MonitorFacts) { m.SamplesRecent = 10 },
		"no baseline":      func(m *MonitorFacts) { m.P95Prior, m.SamplesPrior = 0, 0 },
		"improvement":      func(m *MonitorFacts) { m.P95Prior, m.P95Recent = 900, 200 },
	} {
		g := f
		mut(&g)
		if find(MonitorInsights(g), "latency_regression") != nil {
			t.Errorf("%s raised a finding", name)
		}
	}
}

func TestCorrelation(t *testing.T) {
	mons := map[string]MonitorRef{
		"a": {ID: "a", Name: "Web", Target: "https://shop.example.com/"},
		"b": {ID: "b", Name: "API", Target: "https://shop.example.com:8443/v1"},
		"c": {ID: "c", Name: "Other", Target: "https://elsewhere.example.org/"},
	}
	ins := []Incident{inc("1", "a", 5, 30), inc("2", "b", 5.05, 40), inc("3", "a", 50, 10), inc("4", "c", 50.05, 10), inc("5", "c", 90, 10), inc("6", "a", 200, -1), inc("7", "b", 200.1, 5)}
	cl := Correlate(ins, mons)
	if len(cl) != 3 {
		t.Fatalf("clusters: %+v", cl)
	}
	if cl[0].SharedHost != "shop.example.com" || len(cl[0].Monitors) != 2 || cl[0].End == nil || !strings.Contains(cl[0].Detail, "likeliest common factor") {
		t.Fatalf("first: %+v", cl[0])
	}
	if cl[1].SharedHost != "" || strings.Contains(cl[1].Detail, "likeliest") {
		t.Fatalf("different hosts must not be tied together: %+v", cl[1])
	}
	if cl[2].End != nil {
		t.Fatalf("an unresolved incident leaves the cluster open: %+v", cl[2])
	}
	// One monitor failing repeatedly is not a correlation.
	if got := Correlate([]Incident{inc("1", "a", 1, 5), inc("2", "a", 1.05, 5)}, mons); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	// Chain: each incident within the gap of the previous joins the cluster.
	chain := []Incident{inc("1", "a", 0, 5), inc("2", "b", 0.15, 5), inc("3", "c", 0.3, 5)}
	if got := Correlate(chain, mons); len(got) != 1 || len(got[0].Monitors) != 3 {
		t.Fatalf("%+v", got)
	}
	if got := Correlate(nil, mons); len(got) != 0 {
		t.Fatal("empty")
	}
	for in, want := range map[string]string{"https://A.Example.com:443/x": "a.example.com", "db.internal:5432": "db.internal", "": "", "://": ""} {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExpiryAndSyntheticRules(t *testing.T) {
	for days, want := range map[int]string{-3: "high", 0: "high", 7: "high", 8: "medium", 14: "medium", 15: "low", 30: "low", 31: "info", 400: "info"} {
		if got := ExpirySeverity(days); got != want {
			t.Errorf("%d days: %s, want %s", days, got, want)
		}
	}
	list := []Expiry{{Kind: "certificate", Subject: "shop.example.com", ExpiresAt: at(100), DaysLeft: 5, Severity: "high"}, {Kind: "domain", Subject: "example.com", ExpiresAt: at(900), DaysLeft: 90, Severity: "info"},
		{Kind: "certificate", Subject: "old.example.com", ExpiresAt: at(-50), DaysLeft: -2, Severity: "high"}}
	got := ExpiryInsights(list)
	if len(got) != 2 || !strings.Contains(got[0].Title, "expires in 5 days") || !strings.Contains(got[1].Title, "expired 2 days ago") {
		t.Fatalf("%+v", got)
	}
	if SyntheticInsight("c", "Login", 4, 4) != nil || SyntheticInsight("c", "Login", 20, 3) != nil {
		t.Fatal("too few runs or too few failures")
	}
	if i := SyntheticInsight("c", "Login", 10, 3); i == nil || i.Severity != "medium" || i.Inputs["fail_rate"] != 0.3 {
		t.Fatalf("%+v", i)
	}
	if i := SyntheticInsight("c", "Login", 10, 6); i == nil || i.Severity != "high" {
		t.Fatalf("%+v", i)
	}
}

func TestSortIsStable(t *testing.T) {
	in := []Insight{{ID: "b", Severity: "low", Monitor: "z"}, {ID: "a", Severity: "high", Monitor: "z"}, {ID: "c", Severity: "high", Monitor: "a"}, {ID: "d", Severity: "info"}}
	SortInsights(in)
	var ids []string
	for _, i := range in {
		ids = append(ids, i.ID)
	}
	if strings.Join(ids, "") != "cabd" {
		t.Fatal(ids)
	}
}

func TestExpandWindow(t *testing.T) {
	start := time.Date(2026, 9, 1, 2, 0, 0, 0, time.UTC) // a Tuesday, 02:00-03:00
	end := start.Add(time.Hour)
	from, to := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	got := ExpandWindow(start, end, "weekly", from, to)
	if len(got) != 2 || got[0].Start != time.Date(2026, 10, 6, 2, 0, 0, 0, time.UTC) || got[1].Start != time.Date(2026, 10, 13, 2, 0, 0, 0, time.UTC) || got[0].End.Sub(got[0].Start) != time.Hour {
		t.Fatalf("%+v", got)
	}
	// An occurrence that began before the period but runs into it is included.
	if got := ExpandWindow(start, start.Add(48*time.Hour), "weekly", time.Date(2026, 9, 9, 1, 0, 0, 0, time.UTC), time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)); len(got) != 1 {
		t.Fatalf("overlap: %+v", got)
	}
	if got := ExpandWindow(start, end, "none", from, to); len(got) != 0 {
		t.Fatalf("one-off in the past: %+v", got)
	}
	if got := ExpandWindow(from.Add(time.Hour), from.Add(2*time.Hour), "none", from, to); len(got) != 1 {
		t.Fatalf("one-off inside: %+v", got)
	}
	if got := ExpandWindow(end, start, "weekly", from, to); got != nil {
		t.Fatal("inverted window")
	}
}
