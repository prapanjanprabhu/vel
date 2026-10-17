package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/dbtest"
	"github.com/vel-app/vel/api/internal/jobs"
	"github.com/vel-app/vel/pkg/checks"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fixture struct {
	t      *testing.T
	env    *dbtest.Env
	store  *jobs.Store
	clock  *clock
	tenant uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := dbtest.New(t)
	f := &fixture{t: t, env: env, store: jobs.NewStore(env.System), clock: &clock{t: time.Now().UTC().Truncate(time.Second)}, tenant: uuid.Must(uuid.NewV7())}
	f.store.SetClock(f.clock.Now)
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'T', 'tenant-one')`, f.tenant)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.env.Admin.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) monitor(name string, regions ...string) uuid.UUID {
	f.t.Helper()
	if len(regions) == 0 {
		regions = []string{"in", "eu", "us"}
	}
	id := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO monitors (id, tenant_id, name, type, target, interval_s, timeout_s, config, regions, next_run_at)
		VALUES ($1, $2, $3, 'http', 'https://example.test/', 60, 10, '{"status_min":200,"status_max":399,"max_redirects":5,"method":"GET"}', $4, $5)`,
		id, f.tenant, name, regions, f.clock.Now())
	return id
}

func (f *fixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.env.Admin.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func (f *fixture) state(m uuid.UUID) string {
	f.t.Helper()
	var s string
	err := f.env.Admin.QueryRow(context.Background(), `SELECT status FROM monitor_state WHERE monitor_id = $1`, m).Scan(&s)
	if err != nil {
		return "(none)"
	}
	return s
}

var ctx = context.Background()

func TestEnqueueCreatesOneJobPerRegionAndAdvancesWithoutDrift(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("a")
	start := f.clock.Now()

	n, err := f.store.Enqueue(ctx, 100)
	if err != nil || n != 3 {
		t.Fatalf("enqueue: n=%d err=%v", n, err)
	}
	if got := f.count(`SELECT count(DISTINCT region) FROM jobs WHERE monitor_id = $1 AND status = 'queued'`, m); got != 3 {
		t.Fatalf("regions: %d", got)
	}
	var next time.Time
	if err := f.env.Admin.QueryRow(ctx, `SELECT next_run_at FROM monitors WHERE id = $1`, m).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if !next.Equal(start.Add(60 * time.Second)) {
		t.Fatalf("next_run_at = %v, want start+60s (%v)", next, start.Add(60*time.Second))
	}
	// Not due again yet, and a second pass creates nothing.
	if n, _ := f.store.Enqueue(ctx, 100); n != 0 {
		t.Fatalf("enqueued again before due: %d", n)
	}
	// Due again but the previous jobs are still pending: the unique index prevents a backlog.
	f.clock.Advance(61 * time.Second)
	if n, _ := f.store.Enqueue(ctx, 100); n != 0 {
		t.Fatalf("backlog created while jobs pending: %d", n)
	}
	if got := f.count(`SELECT count(*) FROM jobs WHERE monitor_id = $1`, m); got != 3 {
		t.Fatalf("jobs = %d, want 3", got)
	}
	// After a long outage the schedule resumes from now, not from the distant past (no catch-up storm).
	f.clock.Advance(3 * time.Hour)
	f.exec(`UPDATE jobs SET status = 'done'`)
	if n, _ := f.store.Enqueue(ctx, 100); n != 3 {
		t.Fatalf("enqueue after outage: %d", n)
	}
	if err := f.env.Admin.QueryRow(ctx, `SELECT next_run_at FROM monitors WHERE id = $1`, m).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if next.Before(f.clock.Now()) {
		t.Fatalf("next_run_at %v is in the past (now %v)", next, f.clock.Now())
	}
}

func TestEnqueueSkipsPausedMonitorsAndInactiveTenants(t *testing.T) {
	f := newFixture(t)
	paused := f.monitor("paused")
	f.exec(`UPDATE monitors SET paused = true WHERE id = $1`, paused)
	other := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO tenants (id, name, slug, status) VALUES ($1, 'S', 'suspended-one', 'suspended')`, other)
	sid := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO monitors (id, tenant_id, name, type, target, next_run_at) VALUES ($1, $2, 's', 'tcp', 'example.test:22', $3)`, sid, other, f.clock.Now())
	active := f.monitor("active")

	if n, err := f.store.Enqueue(ctx, 100); err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if got := f.count(`SELECT count(*) FROM jobs WHERE monitor_id = $1`, active); got != 3 {
		t.Fatalf("active monitor jobs: %d", got)
	}
	if got := f.count(`SELECT count(*) FROM jobs WHERE monitor_id = ANY($1)`, []uuid.UUID{paused, sid}); got != 0 {
		t.Fatalf("paused/suspended monitors were scheduled: %d", got)
	}
}

func TestEnqueueRespectsBatchLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 10; i++ {
		f.monitor(fmt.Sprintf("m%d", i))
	}
	if n, _ := f.store.Enqueue(ctx, 4); n != 12 {
		t.Fatalf("a batch of 4 monitors makes 12 jobs, got %d", n)
	}
	if n, _ := f.store.Enqueue(ctx, 100); n != 18 {
		t.Fatalf("remaining 6 monitors make 18 jobs, got %d", n)
	}
}

func TestClaimIsRegionScopedAndLeasesJobs(t *testing.T) {
	f := newFixture(t)
	f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck

	eu, err := f.store.Claim(ctx, "eu", 10)
	if err != nil || len(eu) != 1 {
		t.Fatalf("eu claim: %v %v", eu, err)
	}
	c := eu[0]
	if c.Type != checks.HTTP || c.Target != "https://example.test/" || c.TimeoutS != 10 || c.LeaseID == uuid.Nil {
		t.Fatalf("claimed job: %+v", c)
	}
	if !c.LeaseExpires.Equal(f.clock.Now().Add(jobs.DefaultLease)) {
		t.Fatalf("lease expiry: %v", c.LeaseExpires)
	}
	var cfg map[string]any
	if err := json.Unmarshal(c.Config, &cfg); err != nil || cfg["status_max"] != float64(399) {
		t.Fatalf("config: %s %v", c.Config, err)
	}
	if again, _ := f.store.Claim(ctx, "eu", 10); len(again) != 0 {
		t.Fatalf("job claimed twice: %v", again)
	}
	if other, _ := f.store.Claim(ctx, "in", 10); len(other) != 1 {
		t.Fatalf("region 'in' should still have its own job: %v", other)
	}
	if none, _ := f.store.Claim(ctx, "mars", 10); len(none) != 0 {
		t.Fatalf("unknown region claimed jobs: %v", none)
	}
	if none, _ := f.store.Claim(ctx, "us", 0); len(none) != 0 {
		t.Fatalf("max=0 returned jobs")
	}
}

func TestClaimSkipsMonitorsPausedAfterEnqueue(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck
	f.exec(`UPDATE monitors SET paused = true WHERE id = $1`, m)
	if got, _ := f.store.Claim(ctx, "eu", 10); len(got) != 0 {
		t.Fatalf("claimed a paused monitor's job: %v", got)
	}
}

func TestConcurrentClaimersNeverShareAJob(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 60; i++ {
		f.monitor(fmt.Sprintf("m%d", i), "eu", "us")
	}
	if n, err := f.store.Enqueue(ctx, 1000); err != nil || n != 120 {
		t.Fatalf("enqueue: %d %v", n, err)
	}
	var mu sync.Mutex
	seen := map[uuid.UUID]int{}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				got, err := f.store.Claim(ctx, "eu", 7)
				if err != nil {
					t.Error(err)
					return
				}
				if len(got) == 0 {
					return
				}
				mu.Lock()
				for _, c := range got {
					seen[c.LeaseID]++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(seen) != 60 {
		t.Fatalf("claimed %d distinct jobs, want 60", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("lease %s handed out %d times", id, n)
		}
	}
	if left := f.count(`SELECT count(*) FROM jobs WHERE region = 'eu' AND status = 'queued'`); left != 0 {
		t.Fatalf("%d eu jobs still queued", left)
	}
}

func claimOne(t *testing.T, f *fixture, region string) jobs.Claimed {
	t.Helper()
	got, err := f.store.Claim(ctx, region, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("claim %s: %v %v", region, got, err)
	}
	return got[0]
}

func report(t *testing.T, f *fixture, region string, ok bool) *jobs.Outcome {
	t.Helper()
	c := claimOne(t, f, region)
	res := checks.Result{OK: ok, StatusCode: 200, LatencyMS: 42}
	if !ok {
		res = checks.Result{ErrorClass: "status", StatusCode: 500, LatencyMS: 40}
	}
	out, err := f.store.Complete(ctx, region, c.LeaseID, res)
	if err != nil {
		t.Fatalf("complete %s: %v", region, err)
	}
	return out
}

// next starts a fresh round: the clock moves past the 2 x interval freshness window so earlier results are
// stale, and the monitor is scheduled again.
func (f *fixture) next(m uuid.UUID) {
	f.t.Helper()
	f.clock.Advance(125 * time.Second)
	if _, err := f.store.Enqueue(ctx, 100); err != nil {
		f.t.Fatal(err)
	}
}

func TestCompleteStoresResultsAndRunsQuorum(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck

	// One region reports success: no agreement yet, state stays unknown.
	if out := report(t, f, "eu", true); out.Decision.Changed || f.state(m) != "unknown" {
		t.Fatalf("a single result must not confirm anything: %+v / %s", out, f.state(m))
	}
	// Second region agrees: UP is confirmed and an event is queued.
	if out := report(t, f, "in", true); !out.Decision.Changed || f.state(m) != "up" {
		t.Fatalf("two regions up: %+v / %s", out, f.state(m))
	}
	// Third region failing cannot flip a confirmed monitor.
	if out := report(t, f, "us", false); out.Decision.Changed || f.state(m) != "up" {
		t.Fatalf("one failing region flipped the monitor: %+v / %s", out, f.state(m))
	}

	// Next round: two regions fail -> DOWN.
	f.next(m)
	report(t, f, "eu", false)
	if f.state(m) != "up" {
		t.Fatalf("a single failure must not open an incident")
	}
	if out := report(t, f, "us", false); !out.Decision.Changed || f.state(m) != "down" {
		t.Fatalf("two failures must confirm DOWN: %+v / %s", out, f.state(m))
	}
	// Recovery needs two regions as well.
	f.next(m)
	report(t, f, "in", true)
	if f.state(m) != "down" {
		t.Fatalf("one success must not close the incident")
	}
	report(t, f, "eu", true)
	if f.state(m) != "up" {
		t.Fatalf("two successes must recover")
	}

	// Outbox: unknown->up, up->down, down->up, in order, all unprocessed.
	rows, err := f.env.Admin.Query(ctx, `SELECT from_status || '>' || to_status FROM monitor_events WHERE monitor_id = $1 AND processed_at IS NULL ORDER BY at, id`, m)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		got = append(got, s)
	}
	if fmt.Sprint(got) != "[unknown>up up>down down>up]" {
		t.Fatalf("events: %v", got)
	}
	if n := f.count(`SELECT count(*) FROM check_results WHERE monitor_id = $1`, m); n != 7 {
		t.Fatalf("check_results rows: %d", n)
	}
	var snap string
	if err := f.env.Admin.QueryRow(ctx, `SELECT region_results::text FROM monitor_state WHERE monitor_id = $1`, m).Scan(&snap); err != nil || len(snap) < 20 {
		t.Fatalf("region snapshot: %q %v", snap, err)
	}
}

func TestStaleResultsDoNotCountAsAgreement(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck
	report(t, f, "eu", true)
	report(t, f, "in", true) // confirmed UP

	f.clock.Advance(3 * time.Minute) // results are now older than 2 x 60s
	f.exec(`UPDATE jobs SET status = 'done'`)
	f.exec(`UPDATE monitors SET next_run_at = $1 WHERE id = $2`, f.clock.Now(), m)
	f.store.Enqueue(ctx, 10) //nolint:errcheck
	// Only one region reports a failure; the other region's old success is stale, but a single fresh failure
	// is not agreement either.
	report(t, f, "us", false)
	if f.state(m) != "up" {
		t.Fatalf("state = %s; one fresh failure plus stale successes must keep the previous status", f.state(m))
	}
}

func TestCompleteRejectsBadLeasesAndResults(t *testing.T) {
	f := newFixture(t)
	f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck
	c := claimOne(t, f, "eu")
	ok := checks.Result{OK: true, StatusCode: 200}

	if _, err := f.store.Complete(ctx, "in", c.LeaseID, ok); !errors.Is(err, jobs.ErrUnknownLease) {
		t.Fatalf("another region answered my lease: %v", err)
	}
	if _, err := f.store.Complete(ctx, "eu", uuid.New(), ok); !errors.Is(err, jobs.ErrUnknownLease) {
		t.Fatalf("random lease accepted: %v", err)
	}
	for _, bad := range []checks.Result{
		{ErrorClass: "rm -rf"}, {OK: true, ErrorClass: "status"}, {ErrorClass: "x" + string(make([]byte, 300))},
	} {
		if _, err := f.store.Complete(ctx, "eu", c.LeaseID, bad); err == nil || errors.Is(err, jobs.ErrUnknownLease) {
			t.Fatalf("invalid result %+v accepted: %v", bad, err)
		}
	}
	// The lease survived the invalid attempts and is consumed exactly once.
	if _, err := f.store.Complete(ctx, "eu", c.LeaseID, checks.Result{OK: true, StatusCode: 99999, LatencyMS: -5, Bytes: -1}); err != nil {
		t.Fatalf("valid completion: %v", err)
	}
	var code, lat int
	if err := f.env.Admin.QueryRow(ctx, `SELECT coalesce(status_code, 0), latency_ms FROM check_results`).Scan(&code, &lat); err != nil || code != 599 || lat != 0 {
		t.Fatalf("values must be clamped: status=%d latency=%d err=%v", code, lat, err)
	}
	if _, err := f.store.Complete(ctx, "eu", c.LeaseID, ok); !errors.Is(err, jobs.ErrUnknownLease) {
		t.Fatalf("lease replay accepted: %v", err)
	}
	if n := f.count(`SELECT count(*) FROM check_results`); n != 1 {
		t.Fatalf("rows: %d", n)
	}
}

func TestReaperRequeuesThenKillsAndFreesTheSlot(t *testing.T) {
	f := newFixture(t)
	m := f.monitor("a", "eu", "us")
	f.store.Enqueue(ctx, 10) //nolint:errcheck

	for attempt := 1; attempt <= jobs.MaxAttempts; attempt++ {
		got, _ := f.store.Claim(ctx, "eu", 1)
		if len(got) != 1 {
			t.Fatalf("attempt %d: nothing to claim", attempt)
		}
		// Not yet expired: the reaper leaves it alone.
		if rq, dd, err := f.store.Reap(ctx); err != nil || rq != 0 || dd != 0 {
			t.Fatalf("premature reap: %d %d %v", rq, dd, err)
		}
		f.clock.Advance(jobs.DefaultLease + time.Second)
		rq, dd, err := f.store.Reap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The us job is also leased? It was never claimed, so only the eu job is affected.
		wantRq, wantDd := 1, 0
		if attempt == jobs.MaxAttempts {
			wantRq, wantDd = 0, 1
		}
		if rq != wantRq || dd != wantDd {
			t.Fatalf("attempt %d: requeued=%d dead=%d", attempt, rq, dd)
		}
	}
	if got, _ := f.store.Claim(ctx, "eu", 1); len(got) != 0 {
		t.Fatalf("a dead job was claimed: %v", got)
	}
	// The slot is free again: the next scheduling round creates a fresh eu job.
	f.exec(`UPDATE monitors SET next_run_at = $1 WHERE id = $2`, f.clock.Now(), m)
	f.exec(`DELETE FROM jobs WHERE region = 'us'`)
	if n, _ := f.store.Enqueue(ctx, 10); n != 2 {
		t.Fatalf("expected a fresh pair of jobs after the dead one, got %d", n)
	}
}

func TestPruneAndMaintain(t *testing.T) {
	f := newFixture(t)
	f.monitor("a")
	f.store.Enqueue(ctx, 10) //nolint:errcheck
	f.exec(`UPDATE jobs SET status = 'done', created_at = $1`, f.clock.Now().Add(-2*time.Hour))
	if n, err := f.store.Prune(ctx); err != nil || n != 3 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if err := f.store.Maintain(ctx); err != nil {
		t.Fatalf("maintain: %v", err)
	}
	if err := f.store.Maintain(ctx); err != nil {
		t.Fatalf("maintain must be idempotent: %v", err)
	}
}
