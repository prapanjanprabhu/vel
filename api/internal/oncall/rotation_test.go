package oncall_test

import (
	"math/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/api/internal/oncall"
)

func people(n int) []uuid.UUID {
	out := make([]uuid.UUID, n)
	for i := range out {
		out[i] = uuid.MustParse("00000000-0000-0000-0000-00000000000" + string(rune('a'+i)))
	}
	return out
}

func loc(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := oncall.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestHourBasedShiftsAndBoundaries(t *testing.T) {
	ppl := people(3)
	r := oncall.Rotation{
		StartAt: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC), ShiftHours: 12, Handoff: "09:00", Members: ppl, Location: time.UTC,
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	start := r.StartAt
	cases := []struct {
		at   time.Time
		want int
	}{
		{start, 0}, {start.Add(11*time.Hour + 59*time.Minute), 0}, {start.Add(12 * time.Hour), 1}, {start.Add(24 * time.Hour), 2},
		{start.Add(36 * time.Hour), 0}, {start.Add(36*time.Hour - time.Second), 2}, {start.Add(1000 * 12 * time.Hour), 1000 % 3},
	}
	for _, c := range cases {
		s, ok := r.OnCall(c.at)
		if !ok || s.User != ppl[c.want] || c.at.Before(s.Start) || !c.at.Before(s.End) || s.End.Sub(s.Start) != 12*time.Hour {
			t.Errorf("at %v: %+v ok=%v, want member %d", c.at, s, ok, c.want)
		}
	}
	if _, ok := r.OnCall(start.Add(-time.Second)); ok {
		t.Error("nobody is on call before the rotation starts")
	}
}

func TestStartIsSnappedToTheHandoffTime(t *testing.T) {
	ny := loc(t, "America/New_York")
	r := oncall.Rotation{
		StartAt:    time.Date(2026, 3, 2, 5, 0, 0, 0, time.UTC), // 00:00 EST on Mar 2
		ShiftHours: 24, Handoff: "09:00", Members: people(2), Location: ny,
	}
	first, ok := r.OnCall(time.Date(2026, 3, 2, 14, 0, 0, 0, time.UTC)) // 09:00 EST
	if !ok || first.Start.In(ny).Hour() != 9 || first.Start.In(ny).Day() != 2 {
		t.Fatalf("first shift: %+v", first)
	}
	if _, ok := r.OnCall(time.Date(2026, 3, 2, 13, 59, 0, 0, time.UTC)); ok {
		t.Fatal("08:59 local is before the first handoff")
	}
}

func TestWeeklyShiftsStayAtTheHandoffTimeAcrossDST(t *testing.T) {
	for _, tc := range []struct {
		zone      string
		start     time.Time
		springEnd time.Time // a DST change inside the window
	}{
		{"America/New_York", time.Date(2026, 2, 23, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{"Europe/London", time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{"Pacific/Auckland", time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{"Asia/Kolkata", time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	} {
		l := loc(t, tc.zone)
		r := oncall.Rotation{StartAt: tc.start, ShiftHours: 168, Handoff: "09:00", Members: people(4), Location: l}
		shifts := r.Upcoming(tc.start, tc.springEnd, 100)
		if len(shifts) < 30 {
			t.Fatalf("%s: %d shifts", tc.zone, len(shifts))
		}
		dstSeen := false
		for i, s := range shifts {
			ls := s.Start.In(l)
			if ls.Hour() != 9 || ls.Minute() != 0 {
				t.Fatalf("%s: shift %d starts at local %v, not 09:00", tc.zone, i, ls)
			}
			if ls.Weekday() != r.Upcoming(tc.start, tc.springEnd, 1)[0].Start.In(l).Weekday() {
				t.Fatalf("%s: shift %d drifted to %v", tc.zone, i, ls.Weekday())
			}
			if i > 0 {
				if !s.Start.Equal(shifts[i-1].End) {
					t.Fatalf("%s: gap or overlap between shifts %d and %d", tc.zone, i-1, i)
				}
				if h := s.End.Sub(s.Start).Hours(); h != 168 {
					dstSeen = true
					if h != 167 && h != 169 {
						t.Fatalf("%s: a week-long shift lasted %v hours", tc.zone, h)
					}
				}
			}
		}
		wantDST := tc.zone != "Asia/Kolkata"
		if dstSeen != wantDST {
			t.Errorf("%s: DST-affected shift lengths seen=%v, want %v", tc.zone, dstSeen, wantDST)
		}
		// The member rotation is unaffected by the DST change.
		for i, s := range shifts {
			if s.User != r.Members[i%4] {
				t.Fatalf("%s: shift %d belongs to the wrong member", tc.zone, i)
			}
		}
	}
}

func TestOnCallAgreesWithUpcomingEverywhere(t *testing.T) {
	ny := loc(t, "America/New_York")
	r := oncall.Rotation{StartAt: time.Date(2026, 1, 1, 14, 0, 0, 0, time.UTC), ShiftHours: 72, Handoff: "09:00", Members: people(5), Location: ny}
	rng := rand.New(rand.NewSource(3))
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 2000; i++ {
		at := from.Add(time.Duration(rng.Intn(400*24*60)) * time.Minute)
		s, ok := r.OnCall(at)
		if at.Before(r.Upcoming(from, from.AddDate(1, 6, 0), 1)[0].Start) {
			if ok {
				t.Fatalf("on call before the start at %v", at)
			}
			continue
		}
		if !ok || at.Before(s.Start) || !at.Before(s.End) {
			t.Fatalf("at %v: shift %+v does not contain the instant", at, s)
		}
		// The next instant after the shift belongs to the next member.
		next, ok2 := r.OnCall(s.End)
		if !ok2 || !next.Start.Equal(s.End) || next.User == s.User && len(r.Members) > 1 {
			t.Fatalf("handoff at %v: %+v -> %+v", s.End, s, next)
		}
		// One nanosecond earlier is still the old shift.
		if prev, _ := r.OnCall(s.End.Add(-time.Nanosecond)); prev.User != s.User {
			t.Fatalf("handoff boundary is not exclusive at %v", s.End)
		}
	}
}

func TestUpcomingWindowing(t *testing.T) {
	r := oncall.Rotation{StartAt: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC), ShiftHours: 24, Handoff: "09:00", Members: people(3), Location: time.UTC}
	from := time.Date(2026, 1, 7, 12, 0, 0, 0, time.UTC)
	got := r.Upcoming(from, from.Add(72*time.Hour), 10)
	if len(got) != 4 { // the shift in progress plus three more
		t.Fatalf("shifts: %d (%+v)", len(got), got)
	}
	if !got[0].Start.Before(from) || !got[0].End.After(from) {
		t.Fatalf("first shift must be the one in progress: %+v", got[0])
	}
	if n := len(r.Upcoming(from, from.Add(72*time.Hour), 2)); n != 2 {
		t.Fatalf("limit: %d", n)
	}
	if n := len(r.Upcoming(from, from, 5)); n != 0 {
		t.Fatalf("empty window: %d", n)
	}
	if n := len((oncall.Rotation{}).Upcoming(from, from.Add(time.Hour), 5)); n != 0 {
		t.Fatalf("empty rotation: %d", n)
	}
}

func TestResolveOverridesTakePrecedence(t *testing.T) {
	ppl := people(3)
	r := &oncall.Rotation{StartAt: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC), ShiftHours: 24, Handoff: "09:00", Members: ppl, Location: time.UTC}
	at := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if u, src, _, ok := oncall.Resolve(r, nil, at); !ok || u != ppl[0] || src != "rotation" {
		t.Fatalf("no overrides: %v %s %v", u, src, ok)
	}
	ov := []oncall.Override{
		{User: ppl[1], StartsAt: at.Add(-time.Hour), EndsAt: at.Add(time.Hour), CreatedAt: created},
		{User: ppl[2], StartsAt: at.Add(-time.Hour), EndsAt: at.Add(2 * time.Hour), CreatedAt: created.Add(time.Hour)}, // newer wins
	}
	u, src, until, ok := oncall.Resolve(r, ov, at)
	if !ok || u != ppl[2] || src != "override" || !until.Equal(at.Add(2*time.Hour)) {
		t.Fatalf("overlapping overrides: %v %s %v", u, src, until)
	}
	// Boundaries: start inclusive, end exclusive; outside the override the rotation applies again.
	if u, src, _, _ := oncall.Resolve(r, ov[:1], ov[0].EndsAt); src != "rotation" || u != ppl[0] {
		t.Fatalf("override end must be exclusive: %v %s", u, src)
	}
	if _, src, _, _ := oncall.Resolve(r, ov[:1], ov[0].StartsAt); src != "override" {
		t.Fatal("override start must be inclusive")
	}
	// An override works even when the rotation has not started or does not exist.
	early := at.AddDate(0, -1, 0)
	if _, _, _, ok := oncall.Resolve(r, nil, early); ok {
		t.Fatal("rotation not started yet")
	}
	if u, src, _, ok := oncall.Resolve(nil, []oncall.Override{{User: ppl[1], StartsAt: early.Add(-time.Hour), EndsAt: early.Add(time.Hour), CreatedAt: created}}, early); !ok || u != ppl[1] || src != "override" {
		t.Fatalf("override without a rotation: %v %s %v", u, src, ok)
	}
	if _, _, _, ok := oncall.Resolve(nil, nil, at); ok {
		t.Fatal("no rotation and no override means nobody")
	}
}

func TestValidation(t *testing.T) {
	ok := oncall.Rotation{StartAt: time.Now(), ShiftHours: 24, Handoff: "09:00", Members: people(2), Location: time.UTC}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(*oncall.Rotation)) oncall.Rotation { r := ok; f(&r); return r }
	bad := map[string]oncall.Rotation{
		"no zone":       mut(func(r *oncall.Rotation) { r.Location = nil }),
		"zero shift":    mut(func(r *oncall.Rotation) { r.ShiftHours = 0 }),
		"huge shift":    mut(func(r *oncall.Rotation) { r.ShiftHours = 745 }),
		"bad handoff":   mut(func(r *oncall.Rotation) { r.Handoff = "9am" }),
		"bad handoff 2": mut(func(r *oncall.Rotation) { r.Handoff = "25:00" }),
		"short handoff": mut(func(r *oncall.Rotation) { r.Handoff = "9:00" }),
		"no members":    mut(func(r *oncall.Rotation) { r.Members = nil }),
		"too many": mut(func(r *oncall.Rotation) {
			r.Members = people(2)
			r.Members = append(r.Members, make([]uuid.UUID, 50)...)
		}),
		"duplicate": mut(func(r *oncall.Rotation) { r.Members = []uuid.UUID{r.Members[0], r.Members[0]} }),
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, name := range []string{"", "Local", "Mars/Olympus", "../etc/passwd", "UTC+5", string(make([]byte, 80))} {
		if _, err := oncall.LoadLocation(name); err == nil {
			t.Errorf("zone %q accepted", name)
		}
	}
	for _, name := range []string{"UTC", "Asia/Kolkata", "America/Argentina/Buenos_Aires", "Europe/Berlin"} {
		if _, err := oncall.LoadLocation(name); err != nil {
			t.Errorf("zone %q rejected: %v", name, err)
		}
	}
}
