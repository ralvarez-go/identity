package otel_test

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"go.ralva.dev/identity/v3"

	"go.ralva.dev/identity/otel"
)

func newTestObserver(t *testing.T) (*otel.Observer, *sdkmetric.ManualReader, *tracetest.SpanRecorder) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	obs, err := otel.New(otel.Config{MeterProvider: mp, TracerProvider: tp})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return obs, reader, recorder
}

func collect(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	out := map[string]metricdata.Metrics{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}

	return out
}

func TestObserver_Login(t *testing.T) {
	t.Parallel()
	obs, reader, recorder := newTestObserver(t)
	obs.Login(context.Background(), identity.LoginObservation{
		Method: identity.LoginMethodPassword, Outcome: identity.LoginInvalidCredentials,
		Duration: 150 * time.Millisecond,
	})

	metrics := collect(t, reader)
	total, ok := metrics["identity.login.total"]
	if !ok {
		t.Fatal("identity.login.total missing")
	}
	sum, ok := total.Data.(metricdata.Sum[int64])
	if !ok || len(sum.DataPoints) != 1 || sum.DataPoints[0].Value != 1 {
		t.Fatalf("counter = %+v", total.Data)
	}
	dur, ok := metrics["identity.login.duration"]
	if !ok {
		t.Fatal("identity.login.duration missing")
	}
	if hist, ok := dur.Data.(metricdata.Histogram[float64]); !ok || len(hist.DataPoints) != 1 ||
		hist.DataPoints[0].Count != 1 {
		t.Fatalf("histogram = %+v", dur.Data)
	}

	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Name() != "identity.login" {
		t.Fatalf("spans = %+v", spans)
	}
	if got := spans[0].EndTime().Sub(spans[0].StartTime()); got < 100*time.Millisecond {
		t.Errorf("span duration = %v, want about the observed duration", got)
	}
}

func TestObserver_RefreshAndImpersonation(t *testing.T) {
	t.Parallel()
	obs, reader, recorder := newTestObserver(t)
	obs.Refresh(context.Background(), identity.RefreshObservation{
		Outcome: identity.RefreshReuse, Duration: 10 * time.Millisecond,
	})
	obs.Impersonate(context.Background(), identity.ImpersonationObservation{
		Action: identity.ImpersonationStarted,
	})

	metrics := collect(t, reader)
	if _, ok := metrics["identity.refresh.total"]; !ok {
		t.Error("identity.refresh.total missing")
	}
	if _, ok := metrics["identity.impersonation.total"]; !ok {
		t.Error("identity.impersonation.total missing")
	}
	if spans := recorder.Ended(); len(spans) != 1 || spans[0].Name() != "identity.refresh" {
		t.Errorf("spans = %+v", spans)
	}
}

func TestObserver_PasswordHash(t *testing.T) {
	t.Parallel()
	obs, reader, recorder := newTestObserver(t)
	obs.PasswordHash(context.Background(), identity.PasswordHashObservation{
		Algorithm: identity.HashAlgorithmArgon2id,
		Operation: identity.HashOperationVerify,
		Outcome:   identity.PasswordHashFailed,
		Duration:  80 * time.Millisecond,
	})

	metrics := collect(t, reader)
	dur, ok := metrics["identity.password_hash.duration"]
	if !ok {
		t.Fatal("identity.password_hash.duration missing")
	}
	hist, ok := dur.Data.(metricdata.Histogram[float64])
	if !ok || len(hist.DataPoints) != 1 || hist.DataPoints[0].Count != 1 {
		t.Fatalf("histogram = %+v", dur.Data)
	}
	attrs := hist.DataPoints[0].Attributes.ToSlice()
	want := map[string]string{
		"identity.algorithm": "argon2id",
		"identity.operation": "verify",
		"identity.outcome":   "failed",
	}
	for k, v := range want {
		if got := attrValue(attrs, k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// The password port has no context, so this observation must not open a
	// trace root of its own.
	if spans := recorder.Ended(); len(spans) != 0 {
		t.Errorf("spans = %+v, want none", spans)
	}
}

// attrValue returns the string value of key in attrs.
func attrValue(attrs []attribute.KeyValue, key string) string {
	for _, kv := range attrs {
		if string(kv.Key) == key {
			return kv.Value.AsString()
		}
	}

	return ""
}
