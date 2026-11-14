# identityotel

[OpenTelemetry](https://opentelemetry.io) adapter for the `Observer` port of
[`identity`](https://github.com/ralvarezdev/identity). It imports only the OTel API (`metric` and
`trace`); the application supplies the meter and tracer providers, and with them the exporter.

**Note:** this module needs an `identity` release with `identity.Observer`. Until that release,
build it against the local module with a `go.work`; `go.mod` keeps the last published version.

## Usage

```go
obs, err := identityotel.New(identityotel.Config{}) // global OTel providers
if err != nil {
    return err
}
svc, err := identity.New(deps, identity.WithObserver(obs))
```

Pass `Config{MeterProvider, TracerProvider}` to use providers other than the globals (for example a
test's manual reader and span recorder).

## Signals

| Metric | Type | Attributes |
|---|---|---|
| `identity.login.total` | counter | `identity.method`, `identity.outcome`, `identity.two_fa` |
| `identity.login.duration` | histogram (s) | `identity.method`, `identity.outcome`, `identity.two_fa` |
| `identity.refresh.total` | counter | `identity.outcome` |
| `identity.impersonation.total` | counter | `identity.action` |

Spans `identity.login` and `identity.refresh` carry the same attributes and start at
`now - duration`, so their length is the operation's. A credential failure is an attribute, not a
span error; only an infrastructure failure (`failed`) sets the status.

No email, IP or user id is recorded: those labels are unbounded and personal.

## License

MIT.
