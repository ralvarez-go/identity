package identity

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// ErrMailQueueFull is reported to Config.MailErrorHook, never returned to the
// caller, when an asynchronous mail job is dropped because every worker is busy
// and the queue (Config.AsyncMailQueue) is full.
var ErrMailQueueFull = errors.New("app: async mail queue full")

// initMailQueue allocates the bounded worker pool and queue for async mail.
func (a *Service) initMailQueue() {
	a.mailSlots = make(chan struct{}, a.cfg.AsyncMailWorkers)
	a.mailPending = make(chan struct{}, a.cfg.AsyncMailWorkers+a.cfg.AsyncMailQueue)
}

// deliver runs fn — the token-issue-and-send half of a mail flow. Inline by
// default; with Config.AsyncMail it runs in a background goroutine detached
// from ctx's cancellation (values are kept), at most AsyncMailWorkers at a
// time with up to AsyncMailQueue more waiting, each bounded by
// AsyncMailTimeout, and its error goes to Config.MailErrorHook. Running it in
// the background keeps the caller's latency independent of whether the address
// has an account.
//
// The async path never blocks and always returns nil: when workers and queue
// are full the job is dropped and reported to MailErrorHook with
// ErrMailQueueFull, so saturation cannot be used to tell known addresses
// (which reach deliver) from unknown ones (which do not). The hook runs on the
// caller's goroutine in that case and should therefore be cheap (log, count).
func (a *Service) deliver(ctx context.Context, op string, fn func(ctx context.Context) error) error {
	if !a.cfg.AsyncMail {
		return fn(ctx)
	}
	if a.mailPending != nil {
		select {
		case a.mailPending <- struct{}{}:
		default:
			a.reportMailError(ctx, op, ErrMailQueueFull)
			return nil
		}
	}
	a.mailWG.Add(1)
	go a.runMailJob(context.WithoutCancel(ctx), op, fn)
	return nil
}

// runMailJob executes one asynchronous mail job and releases its slots. A panic
// in the composer, the mailer or the hook is contained and reported instead of
// crashing the process.
func (a *Service) runMailJob(ctx context.Context, op string, fn func(ctx context.Context) error) {
	defer a.mailWG.Done()
	if a.mailPending != nil {
		defer func() { <-a.mailPending }()
	}
	if a.mailSlots != nil {
		a.mailSlots <- struct{}{}
		defer func() { <-a.mailSlots }()
	}
	timeout := a.cfg.AsyncMailTimeout
	if timeout <= 0 {
		timeout = DefaultAsyncMailTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			a.reportMailError(ctx, op, fmt.Errorf("panic: %v", r))
		}
	}()
	if err := fn(ctx); err != nil {
		a.reportMailError(ctx, op, err)
	}
}

// reportMailError hands err to Config.MailErrorHook, containing a panic in the
// hook itself.
func (a *Service) reportMailError(ctx context.Context, op string, err error) {
	if a.cfg.MailErrorHook == nil {
		return
	}
	defer func() { _ = recover() }()
	a.cfg.MailErrorHook(ctx, op, err)
}

// WaitMail blocks until every in-flight asynchronous mail job has finished or
// ctx is done, whichever comes first. Call it during graceful shutdown when
// Config.AsyncMail is on; it returns nil immediately otherwise.
func (a *Service) WaitMail(ctx context.Context) error {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		a.mailWG.Wait()
		once.Do(func() { close(done) })
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // the caller's own cancellation
	}
}
