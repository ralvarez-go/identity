package otel

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"go.ralva.dev/identity/v3"
)

const scope = "go.ralva.dev/identity/otel"

// Config configures an Observer. The zero value uses the global OpenTelemetry
// providers, which is what an application that configured one wants.
type Config struct {
	MeterProvider  metric.MeterProvider
	TracerProvider trace.TracerProvider
}

// Observer implements identity.Observer.
type Observer struct {
	tracer               trace.Tracer
	loginTotal           metric.Int64Counter
	loginDuration        metric.Float64Histogram
	refreshTotal         metric.Int64Counter
	impersonations       metric.Int64Counter
	passwordHashDuration metric.Float64Histogram
}

// New builds an Observer. It returns the instrument creation error, if any.
func New(cfg Config) (*Observer, error) {
	mp := cfg.MeterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	tp := cfg.TracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	meter := mp.Meter(scope)

	loginTotal, err := meter.Int64Counter(
		"identity.login.total",
		metric.WithDescription("Sign-in attempts by method and outcome."),
	)
	if err != nil {
		return nil, fmt.Errorf("identityotel: login counter: %w", err)
	}
	loginDuration, err := meter.Float64Histogram(
		"identity.login.duration",
		metric.WithDescription("Sign-in duration in seconds."),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("identityotel: login histogram: %w", err)
	}
	refreshTotal, err := meter.Int64Counter(
		"identity.refresh.total",
		metric.WithDescription("Refresh attempts by outcome."),
	)
	if err != nil {
		return nil, fmt.Errorf("identityotel: refresh counter: %w", err)
	}
	impersonations, err := meter.Int64Counter(
		"identity.impersonation.total",
		metric.WithDescription("Impersonation starts and ends by action."),
	)
	if err != nil {
		return nil, fmt.Errorf("identityotel: impersonation counter: %w", err)
	}
	passwordHashDuration, err := meter.Float64Histogram(
		"identity.password_hash.duration",
		metric.WithDescription("Password hash and verification duration in seconds."),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("identityotel: password hash histogram: %w", err)
	}

	return &Observer{
		tracer:               tp.Tracer(scope),
		loginTotal:           loginTotal,
		loginDuration:        loginDuration,
		refreshTotal:         refreshTotal,
		impersonations:       impersonations,
		passwordHashDuration: passwordHashDuration,
	}, nil
}

// Login implements identity.Observer.
func (o *Observer) Login(ctx context.Context, ev identity.LoginObservation) {
	attrs := []attribute.KeyValue{
		attribute.String("identity.method", string(ev.Method)),
		attribute.String("identity.outcome", string(ev.Outcome)),
		attribute.Bool("identity.two_fa", ev.TwoFA),
	}
	o.loginTotal.Add(ctx, 1, metric.WithAttributes(attrs...))
	o.loginDuration.Record(ctx, ev.Duration.Seconds(), metric.WithAttributes(attrs...))

	o.recordSpan(ctx, "identity.login", attrs, ev.Duration,
		ev.Outcome == identity.LoginFailed, "sign-in failed")
}

// Refresh implements identity.Observer.
func (o *Observer) Refresh(ctx context.Context, ev identity.RefreshObservation) {
	attrs := []attribute.KeyValue{
		attribute.String("identity.outcome", string(ev.Outcome)),
	}
	o.refreshTotal.Add(ctx, 1, metric.WithAttributes(attrs...))

	o.recordSpan(ctx, "identity.refresh", attrs, ev.Duration,
		ev.Outcome == identity.RefreshFailed, "refresh failed")
}

// recordSpan replays an observation as a span: it starts at now minus the
// observed duration, marks the status when the outcome is a failure, and ends
// now. A credential failure is an outcome, so only the failed_ outcomes speak.
func (o *Observer) recordSpan(
	ctx context.Context,
	name string,
	attrs []attribute.KeyValue,
	d time.Duration,
	failed bool,
	reason string,
) {
	start := time.Now().Add(-d)
	_, span := o.tracer.Start(ctx, name, trace.WithTimestamp(start), trace.WithAttributes(attrs...))
	if failed {
		span.SetStatus(codes.Error, reason)
	}
	span.End(trace.WithTimestamp(time.Now()))
}

// Impersonate implements identity.Observer.
func (o *Observer) Impersonate(ctx context.Context, ev identity.ImpersonationObservation) {
	o.impersonations.Add(ctx, 1, metric.WithAttributes(
		attribute.String("identity.action", string(ev.Action)),
	))
}

// PasswordHash implements identity.Observer. It records a metric but starts no
// span: the hasher port carries no request context, so the span would be a new
// trace root disconnected from the sign-in that caused it.
func (o *Observer) PasswordHash(ctx context.Context, ev identity.PasswordHashObservation) {
	o.passwordHashDuration.Record(ctx, ev.Duration.Seconds(), metric.WithAttributes(
		attribute.String("identity.algorithm", string(ev.Algorithm)),
		attribute.String("identity.operation", string(ev.Operation)),
		attribute.String("identity.outcome", string(ev.Outcome)),
	))
}
