package rollup_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
	"github.com/vel-app/vel/api/internal/rollup"
)

var ctx = context.Background()

type fixture struct {
	h       *apitest.Harness
	tenant  uuid.UUID
	monitor uuid.UUID
	svc     *rollup.Service
}

func setup(t *testing.T) fixture {
	t.Helper()
	h := apitest.New(t)
	c := h.User("owner@example.test", "Acme")
	_, tenantID := c.IDs()
	id := c.Do("POST", "/v1/monitors", map[string]any{"name": "web", "type": "http", "target": "https://example.com"}).Str("id")
	if _, err := h.Env.Admin.Exec(ctx, `SELECT vel_ensure_daily_partitions('check_results', ($1::timestamptz AT TIME ZONE 'UTC')::date - 10, ($1::timestamptz AT TIME ZONE 'UTC')::date + 1)`, h.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	svc := rollup.NewService(h.Env.System)
	svc.SetClock(h.Clock.Now)
	return fixture{h: h, tenant: tenantID, monitor: uuid.MustParse(id), svc: svc}
}

func (f fixture) result(t *testing.T, region string, at time.Time, ok bool, latency int) {
	t.Helper()
	var lat any
	if ok {
		lat = latency
	}
	if _, err := f.h.Env.Admin.Exec(ctx, `INSERT INTO check_results (tenant_id, monitor_id, region, checked_at, ok, latency_ms) VALUES ($1, $2, $3, $4, $5, $6)`, f.tenant, f.monitor, region, at, ok, lat); err != nil {
		t.Fatal(err)
	}
}

type rolled struct {
	up, total int
	p50, p95  *int
}

func (f fixture) rollups(t *testing.T) map[string]rolled {
	t.Helper()
	rows, err := f.h.Env.Admin.Query(ctx, `SELECT region, hour, up_count, total_count, p50_ms, p95_ms FROM check_rollups_hourly WHERE monitor_id = $1`, f.monitor)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]rolled{}
	for rows.Next() {
		var region string
		var hour time.Time
		var r rolled
		if err := rows.Scan(&region, &hour, &r.up, &r.total, &r.p50, &r.p95); err != nil {
			t.Fatal(err)
		}
		out[region+"@"+hour.UTC().Format("2006-01-02T15:04")] = r
	}
	return out
}

func TestRollupCountsAndPercentiles(t *testing.T) {
	f := setup(t)
	base := f.h.Clock.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour) // a whole hour in the past
	for i, lat := range []int{100, 200, 300, 400, 500} {
		f.result(t, "eu", base.Add(time.Duration(i)*5*time.Minute), true, lat)
	}
	f.result(t, "eu", base.Add(40*time.Minute), false, 0)
	f.result(t, "us", base.Add(10*time.Minute), true, 50)
	f.result(t, "eu", base.Add(time.Hour+time.Minute), true, 70) // next hour

	n, err := f.svc.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("rows written = %d, want 3", n)
	}
	got := f.rollups(t)
	h0 := base.Format("2006-01-02T15:04")
	h1 := base.Add(time.Hour).Format("2006-01-02T15:04")
	eu := got["eu@"+h0]
	if eu.up != 5 || eu.total != 6 {
		t.Fatalf("eu counts: %+v", eu)
	}
	if eu.p50 == nil || *eu.p50 != 300 || eu.p95 == nil || *eu.p95 != 500 {
		t.Fatalf("eu percentiles ignore failed checks (no latency): p50=%v p95=%v", eu.p50, eu.p95)
	}
	if us := got["us@"+h0]; us.up != 1 || us.total != 1 {
		t.Fatalf("us: %+v", us)
	}
	if next := got["eu@"+h1]; next.up != 1 || next.total != 1 {
		t.Fatalf("next hour: %+v", next)
	}
}

func TestRollupIsIdempotentAndPicksUpLateResults(t *testing.T) {
	f := setup(t)
	base := f.h.Clock.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	f.result(t, "in", base.Add(time.Minute), true, 10)
	if _, err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	key := "in@" + base.Format("2006-01-02T15:04")
	if r := f.rollups(t)[key]; r.up != 1 || r.total != 1 {
		t.Fatalf("after two runs: %+v (must not double count)", r)
	}
	f.result(t, "in", base.Add(2*time.Minute), false, 0) // arrives late
	if _, err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if r := f.rollups(t)[key]; r.up != 1 || r.total != 2 {
		t.Fatalf("late result: %+v", r)
	}
}

func TestRollupBucketsAreUTCHoursEvenWithAHalfHourSessionZone(t *testing.T) {
	f := setup(t)
	if _, err := f.h.Env.Admin.Exec(ctx, `ALTER DATABASE `+f.h.Env.DBName+` SET timezone = 'Asia/Kolkata'`); err != nil {
		t.Fatal(err)
	}
	f.h.Env.System.Reset() // new connections pick up the zone
	base := f.h.Clock.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	f.result(t, "in", base.Add(10*time.Minute), true, 10)
	f.result(t, "in", base.Add(50*time.Minute), true, 20)
	if _, err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	got := f.rollups(t)
	if len(got) != 1 {
		t.Fatalf("one UTC hour expected, got %v", got)
	}
	if r := got["in@"+base.Format("2006-01-02T15:04")]; r.total != 2 {
		t.Fatalf("both checks belong to the same UTC hour: %v", got)
	}
}

func TestFirstRunBackfillsLaterRunsOnlyRecomputeRecentHours(t *testing.T) {
	f := setup(t)
	old := f.h.Clock.Now().Add(-3 * 24 * time.Hour)
	f.result(t, "eu", old, true, 10)
	if _, err := f.svc.Run(ctx); err != nil { // first run: backfill
		t.Fatal(err)
	}
	if len(f.rollups(t)) != 1 {
		t.Fatalf("backfill missed old data: %v", f.rollups(t))
	}
	f.result(t, "eu", old.Add(time.Minute), false, 0) // changes an old hour
	if _, err := f.svc.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.rollups(t) {
		if r.total != 1 {
			t.Fatalf("a regular run must not rescan old hours: %+v", r)
		}
	}
	// An explicit recompute does.
	if _, err := f.svc.Recompute(ctx, old); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.rollups(t) {
		if r.total != 2 {
			t.Fatalf("explicit recompute: %+v", r)
		}
	}
}

func TestOnlyTheSystemRoleCanWriteRollups(t *testing.T) {
	f := setup(t)
	_, err := f.h.Env.API.Exec(ctx, `INSERT INTO check_rollups_hourly (tenant_id, monitor_id, region, hour, up_count, total_count) VALUES ($1, $2, 'eu', now(), 1, 1)`, f.tenant, f.monitor)
	if err == nil {
		t.Fatal("the tenant API role must not write rollups")
	}
	_, err = f.h.Env.StatusPage.Exec(ctx, `DELETE FROM check_rollups_hourly`)
	if err == nil {
		t.Fatal("the status page role must not write rollups")
	}
}
