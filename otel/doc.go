// Package otel adapts the identity Observer port to OpenTelemetry. It
// imports only the OpenTelemetry API: the application supplies the meter and
// tracer providers (and therefore the exporter, if any).
package otel
