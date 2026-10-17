// Package quorum decides a monitor's confirmed status from per-region check results (ADR-0013).
//
// A monitor flips to DOWN only when at least two regions report failure, and back to UP only when at least two
// report success. A result older than twice the monitor interval is "unknown" and never counts as agreement,
// so a silent or partitioned region can neither open nor close an incident. With no agreement the previous
// status is kept. A monitor with fewer than two regions can never be confirmed.
package quorum

import (
	"slices"
	"time"
)

// Status is a confirmed monitor status.
type Status string

// Statuses.
const (
	Unknown Status = "unknown"
	Up      Status = "up"
	Down    Status = "down"
)

// MinAgree is the number of regions that must agree.
const MinAgree = 2

// Result is one region's latest check outcome.
type Result struct {
	Region string
	OK     bool
	At     time.Time
	Class  string
}

// Decision is the outcome of an evaluation.
type Decision struct {
	Status  Status
	Changed bool
	Up      int // fresh regions reporting success
	Down    int // fresh regions reporting failure
	Stale   int // configured regions without a fresh result
}

// FreshWindow is how long a result stays valid for quorum purposes.
func FreshWindow(interval time.Duration) time.Duration { return 2 * interval }

// Evaluate computes the new status. results may contain several entries per region (the newest wins) and
// regions outside the monitor's configured set (ignored).
func Evaluate(prev Status, regions []string, results []Result, now time.Time, interval time.Duration) Decision {
	if prev != Up && prev != Down {
		prev = Unknown
	}
	latest := map[string]Result{}
	for _, r := range results {
		if !slices.Contains(regions, r.Region) {
			continue
		}
		if cur, ok := latest[r.Region]; !ok || r.At.After(cur.At) {
			latest[r.Region] = r
		}
	}
	var d Decision
	for _, region := range regions {
		r, ok := latest[region]
		switch {
		case !ok || now.Sub(r.At) > FreshWindow(interval) || r.At.After(now.Add(time.Minute)):
			// missing, expired, or timestamped implausibly far in the future: not evidence
			d.Stale++
		case r.OK:
			d.Up++
		default:
			d.Down++
		}
	}
	d.Status = prev
	if len(regions) >= MinAgree {
		switch {
		case d.Down >= MinAgree && d.Down > d.Up:
			d.Status = Down
		case d.Up >= MinAgree && d.Up > d.Down:
			d.Status = Up
		}
	}
	d.Changed = d.Status != prev
	return d
}
