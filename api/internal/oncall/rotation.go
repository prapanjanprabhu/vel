// Package oncall implements on-call schedules: a rotation of people with a shift length and a daily handoff time
// in a named time zone, plus overrides that take precedence over the rotation.
//
// The rotation arithmetic is pure and DST-safe. Shifts that are a whole number of days long are measured in
// calendar days at the handoff wall-clock time in the schedule's zone, so "09:00 every 7 days" stays 09:00
// across daylight-saving changes (a 7-day shift is 167 or 169 real hours twice a year). Other shift lengths are
// absolute hours.
package oncall

import (
	"errors"
	"fmt"
	"time"
	_ "time/tzdata" // embedded zone database: distroless images ship none

	"github.com/google/uuid"
)

// Rotation describes who is on call and when handoffs happen.
type Rotation struct {
	StartAt    time.Time // the instant the rotation begins (snapped to HandoffTime in Location)
	ShiftHours int       // 1..744 (31 days)
	Handoff    string    // "HH:MM" wall-clock time of day in Location
	Members    []uuid.UUID
	Location   *time.Location
}

// Shift is one member's on-call window, [Start, End).
type Shift struct {
	User  uuid.UUID
	Start time.Time
	End   time.Time
}

// LoadLocation resolves an IANA zone name ("Asia/Kolkata"). "Local" is rejected: schedules must be portable.
func LoadLocation(name string) (*time.Location, error) {
	if name == "" || name == "Local" || len(name) > 64 {
		return nil, errors.New("oncall: a named IANA time zone is required")
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("oncall: unknown time zone %q", name)
	}
	return loc, nil
}

// ParseHandoff validates "HH:MM" and returns hour and minute.
func ParseHandoff(s string) (h, m int, err error) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, 0, errors.New("oncall: handoff_time must be HH:MM")
	}
	return t.Hour(), t.Minute(), nil
}

// Validate checks the rotation parameters.
func (r Rotation) Validate() error {
	if r.Location == nil {
		return errors.New("oncall: time zone is required")
	}
	if r.ShiftHours < 1 || r.ShiftHours > 744 {
		return errors.New("oncall: shift length must be between 1 and 744 hours")
	}
	if _, _, err := ParseHandoff(r.Handoff); err != nil {
		return err
	}
	if len(r.Members) == 0 || len(r.Members) > 50 {
		return errors.New("oncall: a rotation needs between 1 and 50 members")
	}
	seen := map[uuid.UUID]bool{}
	for _, m := range r.Members {
		if seen[m] {
			return errors.New("oncall: a person may appear only once in a rotation")
		}
		seen[m] = true
	}
	return nil
}

// firstStart snaps StartAt to the handoff time on its local date (never earlier than the local midnight of
// StartAt's date, so snapping can move it by less than a day).
func (r Rotation) firstStart() time.Time {
	h, m, _ := ParseHandoff(r.Handoff)
	s := r.StartAt.In(r.Location)
	return time.Date(s.Year(), s.Month(), s.Day(), h, m, 0, 0, r.Location)
}

func (r Rotation) dayBased() bool { return r.ShiftHours%24 == 0 }

// shiftBounds returns the start of shift k (k >= 0).
func (r Rotation) shiftStart(k int) time.Time {
	first := r.firstStart()
	if r.dayBased() {
		return first.AddDate(0, 0, k*r.ShiftHours/24)
	}
	return first.Add(time.Duration(k*r.ShiftHours) * time.Hour)
}

// index returns the shift number containing at, or -1 if at is before the first shift.
func (r Rotation) index(at time.Time) int {
	first := r.firstStart()
	if at.Before(first) {
		return -1
	}
	// Estimate with absolute hours, then correct for DST by checking the real boundaries.
	k := int(at.Sub(first) / (time.Duration(r.ShiftHours) * time.Hour))
	for r.shiftStart(k).After(at) {
		k--
	}
	for !r.shiftStart(k + 1).After(at) {
		k++
	}
	return k
}

// OnCall returns the shift that covers at. ok is false before the rotation starts or for an empty rotation.
func (r Rotation) OnCall(at time.Time) (s Shift, ok bool) {
	if len(r.Members) == 0 || r.Location == nil {
		return Shift{}, false
	}
	k := r.index(at)
	if k < 0 {
		return Shift{}, false
	}
	return Shift{User: r.Members[k%len(r.Members)], Start: r.shiftStart(k), End: r.shiftStart(k + 1)}, true
}

// Upcoming lists the shifts that overlap [from, to), at most limit of them (rotation only; overrides are
// applied by the caller).
func (r Rotation) Upcoming(from, to time.Time, limit int) []Shift {
	var out []Shift
	if len(r.Members) == 0 || r.Location == nil || !to.After(from) {
		return out
	}
	k := max(r.index(from), 0)
	for ; len(out) < limit; k++ {
		start := r.shiftStart(k)
		if !start.Before(to) {
			break
		}
		end := r.shiftStart(k + 1)
		if end.After(from) {
			out = append(out, Shift{User: r.Members[k%len(r.Members)], Start: start, End: end})
		}
	}
	return out
}

// Override replaces the rotation for a period. Later overrides win over earlier ones when they overlap.
type Override struct {
	User      uuid.UUID
	StartsAt  time.Time
	EndsAt    time.Time
	CreatedAt time.Time
}

// Resolve returns who is on call at the given instant and why. overrides may be in any order.
func Resolve(r *Rotation, overrides []Override, at time.Time) (user uuid.UUID, source string, until time.Time, ok bool) {
	var best *Override
	for i := range overrides {
		o := &overrides[i]
		if !at.Before(o.StartsAt) && at.Before(o.EndsAt) && (best == nil || o.CreatedAt.After(best.CreatedAt)) {
			best = o
		}
	}
	if best != nil {
		return best.User, "override", best.EndsAt, true
	}
	if r == nil {
		return uuid.Nil, "", time.Time{}, false
	}
	s, ok := r.OnCall(at)
	if !ok {
		return uuid.Nil, "", time.Time{}, false
	}
	return s.User, "rotation", s.End, true
}
