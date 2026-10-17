package quorum_test

import (
	"math/rand"
	"testing"
	"time"

	"github.com/vel-app/vel/api/internal/quorum"
)

var (
	now      = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	interval = 5 * time.Minute
	three    = []string{"eu", "in", "us"}
)

func res(region string, ok bool, age time.Duration) quorum.Result {
	return quorum.Result{Region: region, OK: ok, At: now.Add(-age)}
}

func TestTwoOfThree(t *testing.T) {
	const fresh = time.Minute
	stale := 11 * time.Minute
	cases := []struct {
		name    string
		prev    quorum.Status
		results []quorum.Result
		want    quorum.Status
		changed bool
	}{
		{"all up from unknown", quorum.Unknown, []quorum.Result{res("eu", true, fresh), res("in", true, fresh), res("us", true, fresh)}, quorum.Up, true},
		{"two up one down", quorum.Unknown, []quorum.Result{res("eu", true, fresh), res("in", true, fresh), res("us", false, fresh)}, quorum.Up, true},
		{"one region failing cannot open an incident", quorum.Up, []quorum.Result{res("eu", true, fresh), res("in", true, fresh), res("us", false, fresh)}, quorum.Up, false},
		{"two regions failing opens", quorum.Up, []quorum.Result{res("eu", false, fresh), res("in", false, fresh), res("us", true, fresh)}, quorum.Down, true},
		{"all down", quorum.Up, []quorum.Result{res("eu", false, fresh), res("in", false, fresh), res("us", false, fresh)}, quorum.Down, true},
		{"recovery needs two", quorum.Down, []quorum.Result{res("eu", true, fresh), res("in", false, fresh), res("us", false, fresh)}, quorum.Down, false},
		{"recovery confirmed", quorum.Down, []quorum.Result{res("eu", true, fresh), res("in", true, fresh), res("us", false, fresh)}, quorum.Up, true},
		{"one fresh result only", quorum.Up, []quorum.Result{res("eu", false, fresh)}, quorum.Up, false},
		{"unknown stays unknown without agreement", quorum.Unknown, []quorum.Result{res("eu", false, fresh), res("in", true, fresh)}, quorum.Unknown, false},
		{"no results", quorum.Down, nil, quorum.Down, false},
		{"stale failures do not count", quorum.Up, []quorum.Result{res("eu", false, stale), res("in", false, stale), res("us", true, fresh)}, quorum.Up, false},
		{"one stale one fresh failure is not agreement", quorum.Up, []quorum.Result{res("eu", false, stale), res("in", false, fresh), res("us", true, fresh)}, quorum.Up, false},
		{"exactly at the window edge is still fresh", quorum.Up, []quorum.Result{res("eu", false, 10*time.Minute), res("in", false, 10*time.Minute)}, quorum.Down, true},
		{"just past the window edge is stale", quorum.Up, []quorum.Result{res("eu", false, 10*time.Minute+time.Second), res("in", false, 10*time.Minute+time.Second)}, quorum.Up, false},
		{"results from unconfigured regions are ignored", quorum.Up, []quorum.Result{res("xx", false, fresh), res("yy", false, fresh), res("eu", true, fresh)}, quorum.Up, false},
		{"newest result per region wins", quorum.Up, []quorum.Result{res("eu", true, 4*time.Minute), res("eu", false, fresh), res("in", false, fresh)}, quorum.Down, true},
		{"future-dated results are not evidence", quorum.Up, []quorum.Result{{Region: "eu", OK: false, At: now.Add(time.Hour)}, {Region: "in", OK: false, At: now.Add(time.Hour)}}, quorum.Up, false},
	}
	for _, c := range cases {
		d := quorum.Evaluate(c.prev, three, c.results, now, interval)
		if d.Status != c.want || d.Changed != c.changed {
			t.Errorf("%s: got %s changed=%v (up=%d down=%d stale=%d), want %s changed=%v", c.name, d.Status, d.Changed, d.Up, d.Down, d.Stale, c.want, c.changed)
		}
	}
}

func TestTwoRegionMonitorsNeedBoth(t *testing.T) {
	two := []string{"eu", "us"}
	one := quorum.Evaluate(quorum.Up, two, []quorum.Result{res("eu", false, time.Minute), res("us", true, time.Minute)}, now, interval)
	if one.Status != quorum.Up {
		t.Fatalf("split vote must not flip a 2-region monitor: %+v", one)
	}
	both := quorum.Evaluate(quorum.Up, two, []quorum.Result{res("eu", false, time.Minute), res("us", false, time.Minute)}, now, interval)
	if both.Status != quorum.Down || !both.Changed {
		t.Fatalf("both failing must flip: %+v", both)
	}
}

func TestFewerThanTwoRegionsCanNeverBeConfirmed(t *testing.T) {
	for _, regions := range [][]string{nil, {"eu"}} {
		d := quorum.Evaluate(quorum.Unknown, regions, []quorum.Result{res("eu", false, time.Second)}, now, interval)
		if d.Status != quorum.Unknown || d.Changed {
			t.Fatalf("%v: %+v", regions, d)
		}
	}
}

func TestInvalidPreviousStatusIsTreatedAsUnknown(t *testing.T) {
	d := quorum.Evaluate("garbage", three, nil, now, interval)
	if d.Status != quorum.Unknown || d.Changed {
		t.Fatalf("%+v", d)
	}
}

// Property: input order never matters, counts cover every region, and a status never changes without two
// fresh agreeing results.
func TestPropertiesOverRandomInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	statuses := []quorum.Status{quorum.Unknown, quorum.Up, quorum.Down}
	for i := 0; i < 5000; i++ {
		prev := statuses[rng.Intn(3)]
		var rs []quorum.Result
		for _, r := range three {
			if rng.Intn(4) == 0 {
				continue // missing
			}
			age := time.Duration(rng.Intn(15)) * time.Minute
			rs = append(rs, quorum.Result{Region: r, OK: rng.Intn(2) == 0, At: now.Add(-age)})
		}
		want := quorum.Evaluate(prev, three, rs, now, interval)
		rng.Shuffle(len(rs), func(a, b int) { rs[a], rs[b] = rs[b], rs[a] })
		if got := quorum.Evaluate(prev, three, rs, now, interval); got != want {
			t.Fatalf("order-dependent: %+v vs %+v", got, want)
		}
		if want.Status != prev && want.Down+want.Up < 2 {
			t.Fatalf("status changed without two fresh results: %+v", want)
		}
		if want.Up+want.Down+want.Stale != len(three) {
			t.Fatalf("counts must cover every region: %+v", want)
		}
	}
}
