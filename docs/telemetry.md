# Telemetry (OpenTelemetry)

`kith hub serve --telemetry` exports all three signals over OTLP/HTTP to a collector
or backend of your choice: a trace per request, the hub's metrics, and its log lines
as OTel log records carrying the trace id. Off by default; without `--telemetry` (or
`KITH_TELEMETRY`) nothing is set up and the hub behaves and prints exactly as it did
before.

Nothing exported carries keys, signatures, tokens, codes or other secrets: server
spans record the matched route (`/v1/join/{id}`), never the path or the query string;
store spans record the operation's name, never its arguments; metric labels are fixed
sets.

## What gets traced

```text
GET /v1/kel/{did}        server span, one per request; continues the caller's traceparent
  ├─ hit / take_code / session …   a store span per SQLite access (db.system = sqlite,
  │                                db.operation = the store method)
  └─ HTTP client           outbound calls: upstream OIDC providers, back-channel logout,
                           beacons, domain probes; each sends its own traceparent
```

Server spans have `http.request.method`, `http.route` and `http.response.status_code`,
and are marked as errors on a 5xx. The heartbeat and the store sweep run outside any
request, so their store and beacon spans start traces of their own.

The command line joins in: with `KITH_TELEMETRY=1` in its environment, each `kith`
command is one trace (`kith device add`, by subcommand names only) and every call it
makes to a hub sends that trace's `traceparent`, so the hub's spans are its children.
The command exports traces only, prints nothing more, and gives up on an unreachable
collector after 3 seconds at exit. Service name: `kith-cli`, or `OTEL_SERVICE_NAME`.

## What gets measured

| Instrument | Type | Attributes |
|---|---|---|
| `http.server.request.duration` | histogram, seconds (5 ms – 10 s buckets) | `http.request.method`, `http.route`, `http.response.status_code` |
| `kith.hub.token.requests` | counter | `grant_type` (`token_exchange`, `authorization_code`, `refresh_token`, `challenge`, `other`), `outcome` (`issued`, `refused`) |
| `kith.hub.kel.appends` | counter | `outcome` (`accepted`, `rejected`) |

`challenge` is a sign-in through `POST /v1/auth/verify`; the others are
`POST /oauth/token` grants.

## What gets logged

Every line the hub prints to stderr (startup, a policy bundle that failed to reload,
heartbeat and beacon failures, store sweep errors, upstream and logout failures) is
also a log record, at `info`, `warn` or `error`. An internal error that becomes a 500
is logged at `error` with `exception.message` (the whole error chain) and
`exception.stacktrace` (the chain and, with `RUST_BACKTRACE=1`, the backtrace). Each
record carries the trace and span id of the request it happened in. `RUST_LOG`
chooses which events are exported (default `info`); the exporter's own transport
crates (`opentelemetry*`, `hyper`, `reqwest`, `h2`, `tonic`) are always left out, so
exporting cannot feed itself. stderr is unchanged.

## Config

Flags on `kith hub serve`, each with an environment variable (the flag wins).
[`examples/telemetry/kith-hub.env`](../examples/telemetry/kith-hub.env) has them all,
commented.

```bash
kith hub serve --telemetry --otlp-endpoint http://localhost:4318
```

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--telemetry` | `KITH_TELEMETRY` | off | Turn export on. `OTEL_SDK_DISABLED=true` keeps it off. |
| `--otlp-endpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` | OTLP/HTTP base endpoint; `/v1/traces`, `/v1/metrics` and `/v1/logs` are appended. |
| `--otel-service-name` | `OTEL_SERVICE_NAME` | `kith-hub` | `service.name` resource attribute. |
| `--trace-sample-ratio` | `KITH_TRACE_SAMPLE_RATIO` | `1.0` | Fraction of new traces sampled. A request with a `traceparent` follows the caller's decision. Metrics and logs are not sampled. |

A collector that wants auth gets it from the exporter's own variable:
`OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<token>` (values URL-encoded).

## Shutdown

With telemetry on, Ctrl-C or SIGTERM stops the hub, drops open connections (the
revocation feeds never end by themselves), flushes the batched spans, metrics and logs,
and exits 0. Without it the hub stops on a signal as it always has.

## Local verification

```bash
docker run -d --name jaeger -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one:latest
kith hub serve --telemetry &
KITH_TELEMETRY=1 kith finger ada@example.com --hub http://localhost:7777
```

Open `http://localhost:16686` and look for service `kith-cli`: its trace holds the hub's
`GET /.well-known/webfinger` span. Spans and logs are batched and metrics are sent every
60 seconds, so stop the hub with Ctrl-C to see everything at once.
