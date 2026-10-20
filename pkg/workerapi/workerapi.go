// Package workerapi defines the wire protocol between regional workers and the API's worker gateway.
// Workers are stateless and have no database access: they pull jobs and push results over mTLS.
// The worker's region is taken from its client certificate, never from any field below.
package workerapi

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/vel-app/vel/pkg/checks"
)

// Paths served by the gateway.
const (
	PathClaim     = "/w1/claim"
	PathResult    = "/w1/result"
	PathHeartbeat = "/w1/heartbeat"

	// Browser-runner endpoints (same mTLS identity as workers; see ADR-0026).
	PathSyntheticClaim  = "/w1/synthetic/claim"
	PathSyntheticResult = "/w1/synthetic/result"
)

// MaxClaim bounds how many jobs one claim may return.
const MaxClaim = 50

// ClaimRequest asks for up to Max jobs.
type ClaimRequest struct {
	Max int `json:"max"`
}

// Job is one unit of work. It deliberately carries no tenant identifier.
type Job struct {
	LeaseID      uuid.UUID       `json:"lease_id"`
	Type         checks.Type     `json:"type"`
	Target       string          `json:"target"`
	TimeoutS     int             `json:"timeout_s"`
	Config       json.RawMessage `json:"config"`
	LeaseExpires time.Time       `json:"lease_expires_at"`
}

// ClaimResponse lists the leased jobs (possibly empty).
type ClaimResponse struct {
	Jobs []Job `json:"jobs"`
}

// ResultRequest reports the outcome of a leased job. A lease can be answered once.
type ResultRequest struct {
	LeaseID uuid.UUID     `json:"lease_id"`
	Result  checks.Result `json:"result"`
}

// HeartbeatRequest lets the gateway track worker health and version.
type HeartbeatRequest struct {
	Version string `json:"version"`
}
