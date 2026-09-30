package app

import (
	"context"
	"sync"
)

// deliver runs fn — the token-issue-and-send half of a mail flow. Inline by
// default; with Config.AsyncMail it runs in a background goroutine detached
// from ctx's cancellation (values are kept), bounded by AsyncMailWorkers
// concurrent jobs and AsyncMailTimeout each, and its error goes to
// Config.MailErrorHook. Running it in the background keeps the caller's
// latency independent of whether the address has an account.
func (a *App) deliver(ctx context.Context, op string, fn func(ctx context.Context) error) error {
	if !a.cfg.AsyncMail {
		return fn(ctx)
	}
	if a.mailSlots != nil {
		select {
		case a.mailSlots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err() //nolint:wrapcheck // the caller's own cancellation
		}
	}
	a.mailWG.Add(1)
	go a.runMailJob(context.WithoutCancel(ctx), op, fn)
	return nil
}

// runMailJob executes one asynchronous mail job and releases its slot.
func (a *App) runMailJob(ctx context.Context, op string, fn func(ctx context.Context) error) {
	defer a.mailWG.Done()
	if a.mailSlots != nil {
		defer func() { <-a.mailSlots }()
	}
	timeout := a.cfg.AsyncMailTimeout
	if timeout <= 0 {
		timeout = DefaultAsyncMailTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := fn(ctx); err != nil && a.cfg.MailErrorHook != nil {
		a.cfg.MailErrorHook(ctx, op, err)
	}
}

// WaitMail blocks until every in-flight asynchronous mail job has finished or
// ctx is done, whichever comes first. Call it during graceful shutdown when
// Config.AsyncMail is on; it returns nil immediately otherwise.
func (a *App) WaitMail(ctx context.Context) error {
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
