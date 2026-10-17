// Package scheduler drives the job queue: it enqueues due checks, reaps expired leases and keeps partitions and
// old jobs tidy. Every operation is idempotent and safe to run on several API instances at once (the queue uses
// FOR UPDATE SKIP LOCKED and a unique index on pending jobs), so no leader election is needed.
package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/vel-app/vel/api/internal/jobs"
)

// Scheduler runs the periodic queue tasks.
type Scheduler struct {
	store *jobs.Store
	log   *slog.Logger

	EnqueueEvery  time.Duration
	ReapEvery     time.Duration
	MaintainEvery time.Duration
	BatchSize     int
}

// New returns a Scheduler with production intervals.
func New(store *jobs.Store, log *slog.Logger) *Scheduler {
	return &Scheduler{store: store, log: log, EnqueueEvery: time.Second, ReapEvery: 10 * time.Second, MaintainEvery: 5 * time.Minute, BatchSize: 500}
}

// Run blocks until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	enqueue := time.NewTicker(s.EnqueueEvery)
	reap := time.NewTicker(s.ReapEvery)
	maintain := time.NewTicker(s.MaintainEvery)
	defer enqueue.Stop()
	defer reap.Stop()
	defer maintain.Stop()

	s.maintain(ctx) // partitions must exist before the first result arrives
	for {
		select {
		case <-ctx.Done():
			return
		case <-enqueue.C:
			// Drain a backlog quickly: keep going while batches are full.
			for {
				n, err := s.store.Enqueue(ctx, s.BatchSize)
				if err != nil {
					if ctx.Err() == nil {
						s.log.Error("enqueue failed", "err", err)
					}
					break
				}
				if n < s.BatchSize*3 {
					break
				}
			}
		case <-reap.C:
			requeued, dead, err := s.store.Reap(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				s.log.Error("reap failed", "err", err)
			case requeued+dead > 0:
				s.log.Warn("expired job leases", "requeued", requeued, "dead", dead)
			}
		case <-maintain.C:
			s.maintain(ctx)
		}
	}
}

func (s *Scheduler) maintain(ctx context.Context) {
	if err := s.store.Maintain(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("partition maintenance failed", "err", err)
	}
	if _, err := s.store.Prune(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("job pruning failed", "err", err)
	}
}
