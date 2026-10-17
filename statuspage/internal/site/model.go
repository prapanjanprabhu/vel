// Package site renders public status pages. It is read-only by construction: it connects as the database role
// vel_statuspage, which has column-level SELECT on public data only and no write privilege anywhere (ADR-0010).
package site

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// ErrNotFound is returned for unknown, private and unverified pages alike: a visitor cannot tell them apart.
var ErrNotFound = errors.New("not found")

// Window is how much history a page shows.
const (
	HistoryDays = 90
	// MaxComponents and MaxUpdates bound what one page can make the service load and render.
	MaxComponents = 50
	MaxUpdates    = 1000
)

// PageRef identifies a public page.
type PageRef struct {
	ID    uuid.UUID
	Slug  string
	Title string
}

// Status of a component or of the page as a whole.
type Status string

// The statuses a visitor can see. They are derived (see Overall) and never contain internal detail.
const (
	StatusOperational Status = "operational"
	StatusOutage      Status = "outage"
	StatusIncident    Status = "incident" // page level only: no component is down but an incident is being worked
	StatusUnknown     Status = "unknown"
)

// Day is one bar of the uptime strip. Total == 0 means no data (the bar is grey, not green).
type Day struct {
	Date  time.Time // midnight UTC
	Up    int64
	Total int64
}

// Pct returns the uptime percentage and whether there is data.
func (d Day) Pct() (float64, bool) {
	if d.Total == 0 {
		return 0, false
	}
	return float64(d.Up) / float64(d.Total) * 100, true
}

// Component is one monitored thing on the page.
type Component struct {
	ID     uuid.UUID
	Name   string
	Status Status
	Since  *time.Time
	Days   []Day   // HistoryDays entries, oldest first, ending today (UTC)
	Uptime float64 // over the whole window, 0 when HasData is false
	// HasData is false when no checks fall inside the window.
	HasData bool
}

// UpdateStatus is the stage of a public incident update.
type UpdateStatus string

// Public update stages.
const (
	Investigating UpdateStatus = "investigating"
	Identified    UpdateStatus = "identified"
	Monitoring    UpdateStatus = "monitoring"
	Resolved      UpdateStatus = "resolved"
)

// Label is the text shown for a stage.
func (s UpdateStatus) Label() string {
	switch s {
	case Investigating:
		return "Investigating"
	case Identified:
		return "Identified"
	case Monitoring:
		return "Monitoring"
	case Resolved:
		return "Resolved"
	}
	return "Update"
}

// Update is one public statement about an incident.
type Update struct {
	ID          uuid.UUID
	Status      UpdateStatus
	Body        string
	PublishedAt time.Time
}

// Incident groups the public updates about one incident, newest first inside Updates.
type Incident struct {
	ID        uuid.UUID
	Headline  string // headline of the latest update
	StartedAt time.Time
	Latest    UpdateStatus
	Updates   []Update
}

// Active reports whether the incident is still being worked on.
func (i Incident) Active() bool { return i.Latest != Resolved }

// View is everything needed to render one page.
type View struct {
	Page        PageRef
	GeneratedAt time.Time
	Overall     Status
	Components  []Component
	Active      []Incident // being worked on, newest first
	Past        []Incident // resolved within the window, newest first
}

// FindIncident returns an incident of the view by id.
func (v *View) FindIncident(id uuid.UUID) (Incident, bool) {
	for _, list := range [][]Incident{v.Active, v.Past} {
		for _, i := range list {
			if i.ID == id {
				return i, true
			}
		}
	}
	return Incident{}, false
}
