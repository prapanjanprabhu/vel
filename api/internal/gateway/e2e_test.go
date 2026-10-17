package gateway_test

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/safenet"
	"github.com/vel-app/vel/pkg/workerclient"
)

// regionResolver gives each simulated region its own view of the network: the same hostname resolves to a
// different address per region, so one region can be "cut off" from the target while the others reach it.
type regionResolver struct{ answers map[string]netip.Addr }

func (r regionResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r.answers[host]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func runnerFor(target netip.Addr) *checks.Runner {
	r := checks.NewRunner()
	r.Dialer = &safenet.Dialer{
		Policy:      safenet.UnsafeTestPolicy(netip.MustParsePrefix("127.0.0.0/8")),
		Resolver:    regionResolver{answers: map[string]netip.Addr{"site.test": target}},
		DialTimeout: time.Second,
	}
	return r
}

func waitFor(t *testing.T, what string, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestThreeRegionSimulation runs three real workers (own certificate each) against the gateway and a real
// Postgres, with a target whose health we control and one region that cannot reach it at all.
func TestThreeRegionSimulation(t *testing.T) {
	f := newFixture(t)

	var healthy atomic.Bool
	healthy.Store(true)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(target.Close)
	url := "http://site.test:" + strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port) + "/"

	mid := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO monitors (id, tenant_id, name, type, target, interval_s, timeout_s, config, regions, next_run_at)
		VALUES ($1, $2, 'site', 'http', $3, 60, 5, '{"status_min":200,"status_max":399,"max_redirects":5,"method":"GET"}', '{in,eu,us}', $4)`,
		mid, f.tenant, url, time.Now().Add(-time.Minute))

	// eu and in reach the target on 127.0.0.1; us resolves it to 127.0.0.2, where nothing listens.
	reach, cutOff := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	regions := map[string]netip.Addr{"eu": reach, "in": reach, "us": cutOff}

	wctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, len(regions))
	for region, addr := range regions {
		c := f.clientFor(f.worker(region, "sim-"+region, true), nil)
		go func() {
			_ = workerclient.Loop(wctx, c, runnerFor(addr), workerclient.Options{Concurrency: 4, PollInterval: 100 * time.Millisecond, Heartbeat: time.Hour, Drain: 5 * time.Second}, slog.New(slog.DiscardHandler))
			done <- struct{}{}
		}()
	}
	t.Cleanup(func() {
		cancel()
		for range regions {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
			}
		}
	})

	state := func() string {
		var s string
		if err := f.env.Admin.QueryRow(ctx, `SELECT status FROM monitor_state WHERE monitor_id = $1`, mid).Scan(&s); err != nil {
			return "(none)"
		}
		return s
	}
	round := func() { // schedule a new check round now
		f.exec(`UPDATE monitors SET next_run_at = $2 WHERE id = $1`, mid, time.Now().Add(-time.Minute))
		if _, err := f.store.Enqueue(ctx, 10); err != nil {
			t.Fatal(err)
		}
	}
	resultsSince := func(n int) bool {
		var c int
		_ = f.env.Admin.QueryRow(ctx, `SELECT count(*) FROM check_results WHERE monitor_id = $1`, mid).Scan(&c)
		return c >= n
	}
	events := func() []string {
		rows, err := f.env.Admin.Query(ctx, `SELECT from_status || '>' || to_status FROM monitor_events WHERE monitor_id = $1 ORDER BY at, id`, mid)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			out = append(out, s)
		}
		return out
	}

	// Round 1: the target is healthy. us fails (cut off) but eu and in agree -> UP, despite one dissenting region.
	round()
	waitFor(t, "round 1 results", 15*time.Second, func() bool { return resultsSince(3) })
	waitFor(t, "UP confirmation", 5*time.Second, func() bool { return state() == "up" })
	var usOK bool
	if err := f.env.Admin.QueryRow(ctx, `SELECT ok FROM check_results WHERE monitor_id = $1 AND region = 'us'`, mid).Scan(&usOK); err != nil || usOK {
		t.Fatalf("the cut-off region should have reported a failure (ok=%v err=%v)", usOK, err)
	}

	// Round 2: the target goes down. eu and in now fail too: 3 of 3 failing -> DOWN.
	healthy.Store(false)
	f.exec(`DELETE FROM jobs`) // finished jobs would otherwise be pruned later; make the slot free right now
	round()
	waitFor(t, "round 2 results", 15*time.Second, func() bool { return resultsSince(6) })
	waitFor(t, "DOWN confirmation", 5*time.Second, func() bool { return state() == "down" })

	// Round 3: recovery. eu and in succeed; us is still cut off -> two agree -> UP again.
	healthy.Store(true)
	f.exec(`DELETE FROM jobs`)
	round()
	waitFor(t, "round 3 results", 15*time.Second, func() bool { return resultsSince(9) })
	waitFor(t, "recovery", 5*time.Second, func() bool { return state() == "up" })

	got := events()
	want := []string{"unknown>up", "up>down", "down>up"}
	if len(got) != len(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events = %v, want %v", got, want)
		}
	}
	// Every worker kept its own identity: results carry exactly the three regions.
	var distinct int
	if err := f.env.Admin.QueryRow(ctx, `SELECT count(DISTINCT region) FROM check_results WHERE monitor_id = $1`, mid).Scan(&distinct); err != nil || distinct != 3 {
		t.Fatalf("regions in results: %d %v", distinct, err)
	}
}

// TestOneRegionOutageNeverOpensAnIncident cuts off a single region for several rounds while the target stays
// healthy; the monitor must stay UP the whole time.
func TestOneRegionOutageNeverOpensAnIncident(t *testing.T) {
	f := newFixture(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(target.Close)
	url := "http://site.test:" + strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port) + "/"
	mid := uuid.Must(uuid.NewV7())
	f.exec(`INSERT INTO monitors (id, tenant_id, name, type, target, interval_s, timeout_s, config, regions, next_run_at)
		VALUES ($1, $2, 'site', 'http', $3, 60, 5, '{"status_min":200,"status_max":399,"max_redirects":5,"method":"GET"}', '{in,eu,us}', $4)`,
		mid, f.tenant, url, time.Now().Add(-time.Minute))

	reach, cutOff := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	wctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for region, addr := range map[string]netip.Addr{"eu": reach, "in": cutOff, "us": reach} {
		c := f.clientFor(f.worker(region, "sim-"+region, true), nil)
		go func() {
			_ = workerclient.Loop(wctx, c, runnerFor(addr), workerclient.Options{Concurrency: 2, PollInterval: 100 * time.Millisecond, Heartbeat: time.Hour, Drain: time.Second}, slog.New(slog.DiscardHandler))
		}()
	}
	for r := 1; r <= 3; r++ {
		f.exec(`DELETE FROM jobs`)
		f.exec(`UPDATE monitors SET next_run_at = $2 WHERE id = $1`, mid, time.Now().Add(-time.Minute))
		if _, err := f.store.Enqueue(ctx, 10); err != nil {
			t.Fatal(err)
		}
		want := r * 3
		waitFor(t, "round results", 15*time.Second, func() bool {
			var c int
			_ = f.env.Admin.QueryRow(ctx, `SELECT count(*) FROM check_results WHERE monitor_id = $1`, mid).Scan(&c)
			return c >= want
		})
	}
	var down int
	if err := f.env.Admin.QueryRow(ctx, `SELECT count(*) FROM monitor_events WHERE monitor_id = $1 AND to_status = 'down'`, mid).Scan(&down); err != nil || down != 0 {
		t.Fatalf("a single cut-off region opened %d incident(s)", down)
	}
	var status string
	if err := f.env.Admin.QueryRow(ctx, `SELECT status FROM monitor_state WHERE monitor_id = $1`, mid).Scan(&status); err != nil || status != "up" {
		t.Fatalf("status = %q, want up", status)
	}
}
