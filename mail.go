package identity

import (
	"context"
	"errors"
)

// ErrMailQueueFull is reported to Config.MailErrorHook, never returned to the
// caller, when an asynchronous mail job is dropped because every worker is busy
// and the queue (Config.AsyncMailQueue) is full.
var ErrMailQueueFull = errors.New("app: async mail queue full")

// initMailQueue allocates the bounded worker pool and queue for async mail.
func (a *Service) initMailQueue() {
	a.mail = newAsyncQueue(
		a.cfg.AsyncMailWorkers,
		a.cfg.AsyncMailQueue,
		a.cfg.AsyncMailTimeout,
		a.reportMailError,
	)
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
	if a.mail == nil {
		return fn(ctx)
	}
	if !a.mail.tryEnqueue(ctx, op, fn) {
		a.reportMailError(ctx, op, ErrMailQueueFull)
	}

	return nil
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
	return a.mail.wait(ctx)
}
