package site

import (
	"sort"
	"time"

	"github.com/google/uuid"
)

// MapStatus converts the internal monitor state into what visitors see. Unknown input is "unknown", never a
// guess in either direction.
func MapStatus(internal string) Status {
	switch internal {
	case "up":
		return StatusOperational
	case "down":
		return StatusOutage
	}
	return StatusUnknown
}

// Overall derives the page-level status: any outage wins, then an active incident, then unknown components
// (no data is not good news), then operational. A page with no components is operational unless an incident is
// active.
func Overall(components []Component, active []Incident) Status {
	unknown := false
	for _, c := range components {
		switch c.Status {
		case StatusOutage:
			return StatusOutage
		case StatusUnknown:
			unknown = true
		}
	}
	if len(active) > 0 {
		return StatusIncident
	}
	if unknown {
		return StatusUnknown
	}
	return StatusOperational
}

// Rollup is a daily sum for one monitor.
type Rollup struct {
	MonitorID uuid.UUID
	Day       time.Time // any instant inside the UTC day
	Up, Total int64
}

// BuildDays lays rollups out as HistoryDays bars ending on `now`'s UTC day, oldest first, and returns the
// window-wide uptime. Days without rollups are explicit "no data" bars.
func BuildDays(rollups []Rollup, now time.Time) (days []Day, uptime float64, hasData bool) {
	today := now.UTC().Truncate(24 * time.Hour)
	days = make([]Day, HistoryDays)
	index := map[time.Time]int{}
	for i := range days {
		d := today.AddDate(0, 0, i-(HistoryDays-1))
		days[i] = Day{Date: d}
		index[d] = i
	}
	var up, total int64
	for _, r := range rollups {
		i, ok := index[r.Day.UTC().Truncate(24*time.Hour)]
		if !ok || r.Total <= 0 {
			continue
		}
		days[i].Up += r.Up
		days[i].Total += r.Total
		up += r.Up
		total += r.Total
	}
	if total > 0 {
		uptime, hasData = float64(up)/float64(total)*100, true
	}
	return days, uptime, hasData
}

// RawUpdate is a database row of incident_public_updates.
type RawUpdate struct {
	ID          uuid.UUID
	IncidentID  uuid.UUID
	Status      string
	Headline    string
	Body        string
	PublishedAt time.Time
}

func validStatus(s string) (UpdateStatus, bool) {
	switch UpdateStatus(s) {
	case Investigating, Identified, Monitoring, Resolved:
		return UpdateStatus(s), true
	}
	return "", false
}

// GroupIncidents turns update rows into incidents. Rows with an unknown status are dropped rather than shown with
// invented wording. Within an incident updates are newest first; incidents are ordered by their latest update,
// newest first. Resolved incidents older than the window are omitted.
func GroupIncidents(rows []RawUpdate, now time.Time) (active, past []Incident) {
	byID := map[uuid.UUID]*Incident{}
	var order []uuid.UUID
	sorted := append([]RawUpdate(nil), rows...)
	sort.SliceStable(sorted, func(a, b int) bool { return sorted[a].PublishedAt.Before(sorted[b].PublishedAt) }) // oldest first
	for _, r := range sorted {
		st, ok := validStatus(r.Status)
		if !ok {
			continue
		}
		inc, seen := byID[r.IncidentID]
		if !seen {
			inc = &Incident{ID: r.IncidentID, StartedAt: r.PublishedAt}
			byID[r.IncidentID] = inc
			order = append(order, r.IncidentID)
		}
		inc.Headline, inc.Latest = r.Headline, st
		inc.Updates = append([]Update{{ID: r.ID, Status: st, Body: r.Body, PublishedAt: r.PublishedAt}}, inc.Updates...)
	}
	cutoff := now.AddDate(0, 0, -HistoryDays)
	for _, id := range order {
		inc := byID[id]
		switch {
		case inc.Active():
			active = append(active, *inc)
		case inc.Updates[0].PublishedAt.After(cutoff):
			past = append(past, *inc)
		}
	}
	newestFirst := func(l []Incident) {
		sort.SliceStable(l, func(a, b int) bool { return l[a].Updates[0].PublishedAt.After(l[b].Updates[0].PublishedAt) })
	}
	newestFirst(active)
	newestFirst(past)
	return active, past
}
