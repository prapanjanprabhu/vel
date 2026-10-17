// Package scheduler drives the periodic background work: it enqueues due checks, reaps expired job leases,
// keeps partitions tidy and runs any extra tasks (heartbeat sweep, incident processing). Every task is
// idempotent and safe to run on several API instances at once (the queue uses FOR UPDATE SKIP LOCKED and a
// unique index on pending jobs; the outbox consumers lock rows with SKIP LOCKED), so no leader election is needed.
package scheduler

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/vel-app/vel/api/internal/jobs"
)

// Task is one periodic job.
type Task struct {
	Name  string
	Every time.Duration
	Run   func(ctx context.Context) error
}

// Scheduler runs the queue tasks plus any extras.
type Scheduler struct {
	store *jobs.Store
	log   *slog.Logger
	extra []Task

	EnqueueEvery  time.Duration
	ReapEvery     time.Duration
	MaintainEvery time.Duration
	BatchSize     int
}

// New returns a Scheduler with production intervals. extra tasks run alongside the built-in ones.
func New(store *jobs.Store, log *slog.Logger, extra ...Task) *Scheduler {
	return &Scheduler{store: store, log: log, extra: extra, EnqueueEvery: time.Second, ReapEvery: 10 * time.Second, MaintainEvery: 5 * time.Minute, BatchSize: 500}
}

func (s *Scheduler) tasks() []Task {
	built := []Task{
		{Name: "enqueue", Every: s.EnqueueEvery, Run: s.enqueue},
		{Name: "reap", Every: s.ReapEvery, Run: s.reap},
		{Name: "maintain", Every: s.MaintainEvery, Run: s.maintain},
	}
	return append(built, s.extra...)
}

// Run blocks until ctx is cancelled. Each task has its own ticker and goroutine, so a slow task never delays
// the others, and a task never overlaps with itself.
func (s *Scheduler) Run(ctx context.Context) {
	_ = s.maintain(ctx) // partitions must exist before the first result arrives
	var wg sync.WaitGroup
	for _, t := range s.tasks() {
		wg.Add(1)
		go func(t Task) {
			defer wg.Done()
			tick := time.NewTicker(t.Every)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if err := t.Run(ctx); err != nil && ctx.Err() == nil {
						s.log.Error("scheduled task failed", "task", t.Name, "err", err)
					}
				}
			}
		}(t)
	}
	wg.Wait()
}

func (s *Scheduler) enqueue(ctx context.Context) error {
	// Drain a backlog quickly: keep going while batches are full.
	for {
		n, err := s.store.Enqueue(ctx, s.BatchSize)
		if err != nil || n < s.BatchSize*3 {
			return err
		}
	}
}

func (s *Scheduler) reap(ctx context.Context) error {
	requeued, dead, err := s.store.Reap(ctx)
	if err == nil && requeued+dead > 0 {
		s.log.Warn("expired job leases", "requeued", requeued, "dead", dead)
	}
	return err
}

func (s *Scheduler) maintain(ctx context.Context) error {
	if err := s.store.Maintain(ctx); err != nil {
		return err
	}
	_, err := s.store.Prune(ctx)
	return err
}
