package incidents_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/apitest"
)

type monitorFixture struct {
	h      *apitest.Harness
	owner  *apitest.Client
	tenant uuid.UUID
}

func newMonitorFixture(t *testing.T) *monitorFixture {
	h := apitest.New(t)
	owner := h.User("owner@example.test", "Acme")
	_, tenant := owner.IDs()
	return &monitorFixture{h: h, owner: owner, tenant: tenant}
}

func (f *monitorFixture) monitor(t *testing.T, name string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := f.h.Env.Admin.Exec(ctx, `INSERT INTO monitors (id, tenant_id, name, type, target, next_run_at) VALUES ($1, $2, $3, 'http', 'https://example.com/', $4)`,
		id, f.tenant, name, f.h.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	return id
}

// transition writes what the quorum evaluator would: a state change plus its outbox row.
func (f *monitorFixture) transition(t *testing.T, m uuid.UUID, from, to string, regions string) {
	t.Helper()
	now := f.h.Clock.Now()
	if _, err := f.h.Env.Admin.Exec(ctx, `INSERT INTO monitor_state (monitor_id, tenant_id, status, since) VALUES ($1, $2, $3, $4)
		ON CONFLICT (monitor_id) DO UPDATE SET status = $3, since = $4`, m, f.tenant, to, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.Env.Admin.Exec(ctx, `INSERT INTO monitor_events (tenant_id, monitor_id, from_status, to_status, at, region_results) VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		f.tenant, m, from, to, now, regions); err != nil {
		t.Fatal(err)
	}
}

const failing = `{"eu":{"ok":false,"class":"timeout"},"us":{"ok":false,"class":"status"},"in":{"ok":true}}`

func (f *monitorFixture) incidents(t *testing.T, m uuid.UUID) (n int, state string) {
	t.Helper()
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT count(*), coalesce(max(state), '') FROM incidents WHERE monitor_id = $1`, m).Scan(&n, &state); err != nil {
		t.Fatal(err)
	}
	return n, state
}

func (f *monitorFixture) pending(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM monitor_events WHERE processed_at IS NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOutageOpensOneIncidentAndRecoveryResolvesIt(t *testing.T) {
	f := newMonitorFixture(t)
	m := f.monitor(t, "API")

	f.transition(t, m, "unknown", "up", `{"eu":{"ok":true},"us":{"ok":true}}`)
	st, err := f.h.Processor.Run(ctx)
	if err != nil || st.Events != 1 || st.Opened != 0 {
		t.Fatalf("first up: %+v %v", st, err)
	}

	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "up", "down", failing)
	st, err = f.h.Processor.Run(ctx)
	if err != nil || st.Opened != 1 {
		t.Fatalf("down: %+v %v", st, err)
	}
	var title, sev, source, state, body string
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT i.title, i.severity, i.source, i.state, e.body FROM incidents i JOIN incident_events e ON e.incident_id = i.id AND e.kind = 'opened' WHERE i.monitor_id = $1`, m).
		Scan(&title, &sev, &source, &state, &body); err != nil {
		t.Fatal(err)
	}
	if title != "API is down" || sev != "major" || source != "monitor" || state != "open" {
		t.Fatalf("incident: %q %q %q %q", title, sev, source, state)
	}
	if body != "Confirmed down by quorum. Failing regions: eu (timeout), us (status)." {
		t.Fatalf("timeline body: %q", body)
	}
	if f.pending(t) != 0 {
		t.Fatal("processed events must be marked")
	}

	// Processing again, or a duplicate down event, does not create another incident.
	f.transition(t, m, "up", "down", failing)
	if st, _ := f.h.Processor.Run(ctx); st.Opened != 0 {
		t.Fatalf("duplicate down opened a second incident: %+v", st)
	}
	if n, _ := f.incidents(t, m); n != 1 {
		t.Fatalf("incidents: %d", n)
	}

	// Humans may acknowledge in between; recovery still resolves it.
	var id string
	_ = f.h.Env.Admin.QueryRow(ctx, `SELECT id FROM incidents WHERE monitor_id = $1`, m).Scan(&id)
	if r := f.owner.Do("POST", "/v1/incidents/"+id+"/acknowledge", nil); r.Code != 200 {
		t.Fatalf("ack: %d", r.Code)
	}
	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "down", "up", `{"eu":{"ok":true},"us":{"ok":true}}`)
	st, err = f.h.Processor.Run(ctx)
	if err != nil || st.Resolved != 1 {
		t.Fatalf("recovery: %+v %v", st, err)
	}
	if _, state := f.incidents(t, m); state != "resolved" {
		t.Fatalf("state after recovery: %s", state)
	}
	var last string
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT kind FROM incident_events WHERE incident_id = $1 ORDER BY at DESC, id DESC LIMIT 1`, id).Scan(&last); err != nil || last != "auto_resolved" {
		t.Fatalf("last timeline entry: %q %v", last, err)
	}
}

func TestManualIncidentIsNotAutoResolved(t *testing.T) {
	f := newMonitorFixture(t)
	m := f.monitor(t, "API")
	r := f.owner.Do("POST", "/v1/incidents", map[string]any{"title": "investigating", "monitor_id": m.String()})
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	f.transition(t, m, "unknown", "down", failing)
	if st, _ := f.h.Processor.Run(ctx); st.Opened != 0 {
		t.Fatalf("a monitor with an unresolved incident must not get another: %+v", st)
	}
	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "down", "up", `{}`)
	if st, _ := f.h.Processor.Run(ctx); st.Resolved != 0 {
		t.Fatalf("manual incidents need a human to resolve them: %+v", st)
	}
	if _, state := f.incidents(t, m); state != "open" {
		t.Fatalf("state: %s", state)
	}
}

func (f *monitorFixture) window(t *testing.T, body map[string]any) string {
	t.Helper()
	r := f.owner.Do("POST", "/v1/maintenance-windows", body)
	if r.Code != 201 {
		t.Fatalf("window: %d %s", r.Code, r.Body)
	}
	return r.Str("id")
}

func TestMaintenanceWindowSuppressesIncidentsAndSweepOpensOneAfterwards(t *testing.T) {
	f := newMonitorFixture(t)
	covered := f.monitor(t, "covered")
	elsewhere := f.monitor(t, "elsewhere")
	now := f.h.Clock.Now()
	f.window(t, map[string]any{"name": "db upgrade", "starts_at": now.Add(-time.Minute), "ends_at": now.Add(30 * time.Minute), "monitor_ids": []string{covered.String()}})

	f.transition(t, covered, "up", "down", failing)
	f.transition(t, elsewhere, "up", "down", failing)
	st, err := f.h.Processor.Run(ctx)
	if err != nil || st.Suppressed != 1 || st.Opened != 1 || st.Swept != 0 {
		t.Fatalf("during the window: %+v %v", st, err)
	}
	if n, _ := f.incidents(t, covered); n != 0 {
		t.Fatal("a covered monitor opened an incident during maintenance")
	}
	if n, _ := f.incidents(t, elsewhere); n != 1 {
		t.Fatal("a monitor outside the window must still alert")
	}
	// Still inside the window: the sweep leaves it alone.
	if st, _ := f.h.Processor.Run(ctx); st.Swept != 0 {
		t.Fatalf("sweep during the window: %+v", st)
	}

	// The window ends while the monitor is still down: exactly one incident appears.
	f.h.Clock.Advance(31 * time.Minute)
	st, err = f.h.Processor.Run(ctx)
	if err != nil || st.Swept != 1 {
		t.Fatalf("after the window: %+v %v", st, err)
	}
	if n, state := f.incidents(t, covered); n != 1 || state != "open" {
		t.Fatalf("incidents after the window: %d %s", n, state)
	}
	var body string
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT e.body FROM incidents i JOIN incident_events e ON e.incident_id = i.id AND e.kind = 'opened' WHERE i.monitor_id = $1`, covered).Scan(&body); err != nil || !strings.HasPrefix(body, "Still down after maintenance ended.") {
		t.Fatalf("timeline: %q %v", body, err)
	}
	if st, _ := f.h.Processor.Run(ctx); st.Swept != 0 {
		t.Fatalf("sweep must be idempotent: %+v", st)
	}
}

func TestRecoveryInsideMaintenanceNeverCreatesAnIncident(t *testing.T) {
	f := newMonitorFixture(t)
	m := f.monitor(t, "m")
	now := f.h.Clock.Now()
	f.window(t, map[string]any{"name": "all", "starts_at": now.Add(-time.Minute), "ends_at": now.Add(time.Hour)}) // no monitor list = every monitor
	f.transition(t, m, "up", "down", failing)
	f.h.Processor.Run(ctx) //nolint:errcheck
	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "down", "up", `{}`)
	f.h.Clock.Advance(2 * time.Hour) // window over; monitor is up
	st, _ := f.h.Processor.Run(ctx)
	if n, _ := f.incidents(t, m); n != 0 || st.Swept != 0 {
		t.Fatalf("an outage that ended inside the window must leave no incident: n=%d %+v", n, st)
	}
}

func TestManuallyResolvedEpisodeDoesNotReopenButANewOutageDoes(t *testing.T) {
	f := newMonitorFixture(t)
	m := f.monitor(t, "m")
	f.transition(t, m, "up", "down", failing)
	f.h.Processor.Run(ctx) //nolint:errcheck
	var id string
	_ = f.h.Env.Admin.QueryRow(ctx, `SELECT id FROM incidents WHERE monitor_id = $1`, m).Scan(&id)

	// A person resolves the incident while the monitor is still down.
	f.h.Clock.Advance(time.Minute)
	if r := f.owner.Do("POST", "/v1/incidents/"+id+"/resolve", nil); r.Code != 200 {
		t.Fatalf("resolve: %d", r.Code)
	}
	f.h.Clock.Advance(time.Minute)
	if st, _ := f.h.Processor.Run(ctx); st.Swept != 0 {
		t.Fatalf("the same outage episode must not reopen: %+v", st)
	}
	if n, _ := f.incidents(t, m); n != 1 {
		t.Fatalf("incidents: %d", n)
	}

	// It recovers and later fails again: that is a new episode with a new incident.
	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "down", "up", `{}`)
	f.h.Processor.Run(ctx) //nolint:errcheck
	f.h.Clock.Advance(time.Minute)
	f.transition(t, m, "up", "down", failing)
	if st, _ := f.h.Processor.Run(ctx); st.Opened != 1 {
		t.Fatalf("new outage: %+v", st)
	}
	if n, state := f.incidents(t, m); n != 2 || state == "" {
		t.Fatalf("incidents: %d %s", n, state)
	}
}

func TestPausedAndDeletedMonitorsAreIgnored(t *testing.T) {
	f := newMonitorFixture(t)
	paused := f.monitor(t, "paused")
	gone := f.monitor(t, "gone")
	f.transition(t, paused, "up", "down", failing)
	f.transition(t, gone, "up", "down", failing)
	if _, err := f.h.Env.Admin.Exec(ctx, `UPDATE monitors SET paused = true WHERE id = $1`, paused); err != nil {
		t.Fatal(err)
	}
	// Deleting a monitor cascades its events away, so nothing can be processed for it.
	if _, err := f.h.Env.Admin.Exec(ctx, `DELETE FROM monitors WHERE id = $1`, gone); err != nil {
		t.Fatal(err)
	}
	st, err := f.h.Processor.Run(ctx)
	if err != nil || st.Swept != 0 {
		t.Fatalf("sweep must skip paused monitors: %+v %v", st, err)
	}
	if n, _ := f.incidents(t, gone); n != 0 {
		t.Fatal("deleted monitor has incidents")
	}
}

func TestConcurrentProcessorsHandleEachEventOnce(t *testing.T) {
	f := newMonitorFixture(t)
	const monitors = 24
	for i := 0; i < monitors; i++ {
		f.transition(t, f.monitor(t, fmt.Sprintf("m%02d", i)), "up", "down", failing)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	opened := 0
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := f.h.Processor.Run(ctx)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			opened += st.Opened + st.Swept
			mu.Unlock()
		}()
	}
	wg.Wait()
	var n int
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM incidents`).Scan(&n); err != nil || n != monitors {
		t.Fatalf("incidents: %d %v", n, err)
	}
	if opened != monitors {
		t.Fatalf("processors reported %d opened, want %d (each event exactly once)", opened, monitors)
	}
	if f.pending(t) != 0 {
		t.Fatal("events left unprocessed")
	}
	var chain int
	if err := f.h.Env.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'incident.open'`).Scan(&chain); err != nil || chain != monitors {
		t.Fatalf("audit entries for opened incidents: %d %v", chain, err)
	}
}
