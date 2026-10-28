package identity

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// asyncQueue is a bounded worker pool for work the request must not wait for:
// at most workers jobs run at once, up to queue more wait for a slot, and a job
// that finds both full is dropped (tryEnqueue returns false) so saturation can
// never block or fail a request. Each job runs detached from the caller's
// cancellation (its values are kept), bounded by timeout, and a panic in it is
// contained and reported instead of crashing the process.
type asyncQueue struct {
	onError func(ctx context.Context, op string, err error)
	slots   chan struct{}
	pending chan struct{}
	wg      sync.WaitGroup
	timeout time.Duration
}

// newAsyncQueue builds a queue. workers, queue and timeout must be positive;
// onError may be nil, in which case errors and panics are dropped silently.
func newAsyncQueue(
	workers, queue int,
	timeout time.Duration,
	onError func(ctx context.Context, op string, err error),
) *asyncQueue {
	return &asyncQueue{
		slots:   make(chan struct{}, workers),
		pending: make(chan struct{}, workers+queue),
		timeout: timeout,
		onError: onError,
	}
}

// tryEnqueue starts fn in the background and reports whether it started. A nil
// queue drops the job and returns false.
func (q *asyncQueue) tryEnqueue(ctx context.Context, op string, fn func(context.Context) error) bool {
	if q == nil {
		return false
	}
	select {
	case q.pending <- struct{}{}:
	default:
		return false
	}
	q.wg.Add(1)
	go q.run(context.WithoutCancel(ctx), op, fn)

	return true
}

// run executes one job, releases its slots and contains its panics.
func (q *asyncQueue) run(ctx context.Context, op string, fn func(context.Context) error) {
	defer q.wg.Done()
	defer func() { <-q.pending }()
	q.slots <- struct{}{}
	defer func() { <-q.slots }()
	ctx, cancel := context.WithTimeout(ctx, q.timeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			q.report(ctx, op, fmt.Errorf("panic: %v", r))
		}
	}()
	if err := fn(ctx); err != nil {
		q.report(ctx, op, err)
	}
}

// report hands err to the error hook, containing a panic in the hook itself.
func (q *asyncQueue) report(ctx context.Context, op string, err error) {
	if q.onError == nil {
		return
	}
	defer func() { _ = recover() }()
	q.onError(ctx, op, err)
}

// wait blocks until every queued or running job has finished or ctx is done.
func (q *asyncQueue) wait(ctx context.Context) error {
	if q == nil {
		return nil
	}
	done := make(chan struct{})
	var once sync.Once
	go func() {
		q.wg.Wait()
		once.Do(func() { close(done) })
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // the caller's own cancellation
	}
}
