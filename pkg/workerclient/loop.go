package workerclient

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"github.com/vel-app/vel/pkg/checks"
	"github.com/vel-app/vel/pkg/workerapi"
)

// Options tune the loop.
type Options struct {
	Concurrency  int           // simultaneous checks (default 20)
	PollInterval time.Duration // idle wait between claims (default 1s)
	Heartbeat    time.Duration // default 30s
	Version      string
	Drain        time.Duration // how long to wait for in-flight checks at shutdown (default 30s)
}

func (o *Options) defaults() {
	if o.Concurrency < 1 {
		o.Concurrency = 20
	}
	if o.PollInterval <= 0 {
		o.PollInterval = time.Second
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = 30 * time.Second
	}
	if o.Drain <= 0 {
		o.Drain = 30 * time.Second
	}
}

// jitter spreads d by ±20% so that many workers do not poll in lock-step.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d)/5*2+1))
	if err != nil {
		return d
	}
	return d - d/5 + time.Duration(n.Int64())
}

// Loop claims jobs, runs them with the SSRF-safe runner and reports results until ctx is cancelled. It returns
// after in-flight checks finish (or the drain window passes).
func Loop(ctx context.Context, c *Client, runner *checks.Runner, opts Options, log *slog.Logger) error {
	opts.defaults()
	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup

	go func() { // heartbeat
		t := time.NewTicker(opts.Heartbeat)
		defer t.Stop()
		for {
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := c.Heartbeat(hctx, opts.Version); err != nil && ctx.Err() == nil {
				log.Warn("heartbeat failed", "err", err)
			}
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	backoff := time.Duration(0)
	for ctx.Err() == nil {
		free := opts.Concurrency - len(sem)
		var jobs []workerapi.Job
		if free > 0 {
			var err error
			jobs, err = c.Claim(ctx, min(free, workerapi.MaxClaim))
			if err != nil {
				if ctx.Err() != nil {
					break
				}
				backoff = min(max(backoff*2, time.Second), 30*time.Second)
				log.Warn("claim failed", "err", err, "retry_in", backoff)
				sleep(ctx, jitter(backoff))
				continue
			}
			backoff = 0
		}
		for _, j := range jobs {
			sem <- struct{}{}
			wg.Add(1)
			go func(j workerapi.Job) {
				defer func() { <-sem; wg.Done() }()
				execute(ctx, c, runner, j, log)
			}(j)
		}
		if len(jobs) == 0 {
			sleep(ctx, jitter(opts.PollInterval))
		}
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(opts.Drain):
		log.Warn("drain window elapsed with checks still running")
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func execute(ctx context.Context, c *Client, runner *checks.Runner, j workerapi.Job, log *slog.Logger) {
	var cfg checks.Config
	var res checks.Result
	if err := json.Unmarshal(j.Config, &cfg); err != nil {
		res = checks.Result{ErrorClass: "invalid", Detail: "unreadable configuration"}
	} else {
		// Checks keep running through shutdown so their results are not wasted; the drain window bounds this.
		res = runner.Run(context.WithoutCancel(ctx), j.Type, j.Target, cfg, time.Duration(j.TimeoutS)*time.Second)
	}
	for attempt := 0; attempt < 4; attempt++ {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := c.Report(rctx, j.LeaseID, res)
		cancel()
		var se *StatusError
		switch {
		case err == nil:
			return
		case errors.As(err, &se) && se.Status >= 400 && se.Status < 500 && se.Status != 429:
			log.Warn("result rejected", "status", se.Status, "code", se.Code) // lease expired or malformed: do not retry
			return
		}
		time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
	}
	log.Error("could not report result; the lease will expire and the job will be retried")
}
