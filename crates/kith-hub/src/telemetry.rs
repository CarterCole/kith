//! OpenTelemetry export over OTLP/HTTP: traces, metrics and logs (see
//! `docs/telemetry.md`). Off unless `kith hub serve --telemetry` (or `KITH_TELEMETRY=1`);
//! while off, [`init`] installs nothing, the router gets no tracing layer, and the hub
//! behaves and prints exactly as it did without this module.
//!
//! What goes out never includes keys, signatures, tokens, codes or secrets: server
//! spans carry the matched route (`/v1/join/{id}`), never the path or query, and the
//! store's spans carry only the operation's name.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::metrics::{Counter, Histogram};
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_otlp::WithExportConfig;
use tracing::field::Empty;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

/// The instrumentation scope for the hub's own spans and instruments.
const SCOPE: &str = "kith-hub";

/// Crates that carry the exporter's own traffic. Their events must not reach the log
/// bridge or the trace layer, or exporting one record would log more records.
const TRANSPORT_TARGETS: &[&str] = &[
    "opentelemetry",
    "opentelemetry_sdk",
    "opentelemetry_otlp",
    "opentelemetry_http",
    "hyper",
    "hyper_util",
    "reqwest",
    "h2",
    "tonic",
];

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Whether [`init`] turned telemetry on in this process.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryConfig {
    pub enabled: bool,
    /// OTLP/HTTP base endpoint; `/v1/traces`, `/v1/metrics` and `/v1/logs` go under it.
    pub otlp_endpoint: String,
    /// The `service.name` resource attribute.
    pub service_name: String,
    /// Fraction of new traces sampled, 0.0 to 1.0. A trace continued from a caller's
    /// `traceparent` follows the caller's decision. Metrics and logs are not sampled.
    pub sample_ratio: f64,
}

pub const DEFAULT_ENDPOINT: &str = "http://localhost:4318";

impl TelemetryConfig {
    pub fn disabled(service_name: &str) -> Self {
        TelemetryConfig {
            enabled: false,
            otlp_endpoint: DEFAULT_ENDPOINT.into(),
            service_name: service_name.into(),
            sample_ratio: 1.0,
        }
    }

    /// From the environment: `KITH_TELEMETRY` (1, true, yes or on) turns it on,
    /// `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` and `KITH_TRACE_SAMPLE_RATIO`
    /// set the rest, and `OTEL_SDK_DISABLED=true` turns it off whatever else says.
    pub fn from_env(default_service: &str) -> Self {
        Self::from_vars(default_service, |k| std::env::var(k).ok())
    }

    pub fn from_vars(default_service: &str, var: impl Fn(&str) -> Option<String>) -> Self {
        let set = |k: &str| var(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        TelemetryConfig {
            enabled: set("KITH_TELEMETRY").is_some_and(|v| truthy(&v)),
            otlp_endpoint: set("OTEL_EXPORTER_OTLP_ENDPOINT").unwrap_or_else(|| DEFAULT_ENDPOINT.into()),
            service_name: set("OTEL_SERVICE_NAME").unwrap_or_else(|| default_service.into()),
            sample_ratio: set("KITH_TRACE_SAMPLE_RATIO").and_then(|v| v.parse().ok()).unwrap_or(1.0),
        }
        .honour_sdk_disabled(var)
    }

    /// `OTEL_SDK_DISABLED=true` wins over a flag that turned telemetry on.
    pub fn honour_sdk_disabled(mut self, var: impl Fn(&str) -> Option<String>) -> Self {
        if var("OTEL_SDK_DISABLED").is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
            self.enabled = false;
        }
        self
    }
}

fn truthy(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// The OTLP/HTTP URL for one signal (`traces`, `metrics` or `logs`) under the base
/// endpoint. opentelemetry-otlp uses an endpoint given to `with_endpoint` as it is
/// (it appends `/v1/<signal>` only to `OTEL_EXPORTER_OTLP_ENDPOINT` itself), so
/// without this every signal would be posted to the collector's root.
pub fn otlp_signal_url(base: &str, signal: &str) -> String {
    let base = base.trim_end_matches('/');
    let suffix = format!("/v1/{signal}");
    if base.ends_with(&suffix) {
        base.to_string()
    } else {
        format!("{base}{suffix}")
    }
}

/// What to export: the hub sends everything, a command-line run only its trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signals {
    All,
    TracesOnly,
}

/// The providers, kept so that [`Telemetry::shutdown`] can flush them.
pub struct Telemetry {
    tracer: opentelemetry_sdk::trace::SdkTracerProvider,
    meter: Option<opentelemetry_sdk::metrics::SdkMeterProvider>,
    logger: Option<opentelemetry_sdk::logs::SdkLoggerProvider>,
}

impl Telemetry {
    /// Flush and stop every provider. Call it outside the Tokio runtime, or from a
    /// blocking context: the exporter's HTTP client is a blocking one.
    pub fn shutdown(self) -> anyhow::Result<()> {
        self.tracer.shutdown().context("shutting down the OTel tracer provider")?;
        if let Some(m) = self.meter {
            m.shutdown().context("shutting down the OTel meter provider")?;
        }
        if let Some(l) = self.logger {
            l.shutdown().context("shutting down the OTel logger provider")?;
        }
        Ok(())
    }
}

/// Filters out the exporter's own transport crates, at `default` for everything else.
fn transport_filter(default: tracing_subscriber::EnvFilter) -> tracing_subscriber::EnvFilter {
    TRANSPORT_TARGETS
        .iter()
        .fold(default, |f, t| f.add_directive(format!("{t}=off").parse().expect("a valid directive")))
}

/// Turn telemetry on: set the W3C TraceContext propagator, build the OTLP exporters and
/// install a `tracing` subscriber that feeds them. With `cfg.enabled` false this does
/// nothing at all and returns `None`. Call it before starting a Tokio runtime.
pub fn init(cfg: &TelemetryConfig, signals: Signals) -> anyhow::Result<Option<Telemetry>> {
    if !cfg.enabled {
        return Ok(None);
    }
    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );
    let resource = opentelemetry_sdk::Resource::builder()
        .with_service_name(cfg.service_name.clone())
        .build();
    // A command-line run should not hang for long on exit when no collector listens.
    let timeout = match signals {
        Signals::All => Duration::from_secs(10),
        Signals::TracesOnly => Duration::from_secs(3),
    };

    let span_exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&cfg.otlp_endpoint, "traces"))
        .with_timeout(timeout)
        .build()
        .context("building the OTLP span exporter")?;
    let ratio = cfg.sample_ratio.clamp(0.0, 1.0);
    let tracer = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource.clone())
        .with_sampler(opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
            opentelemetry_sdk::trace::Sampler::TraceIdRatioBased(ratio),
        )))
        .build();
    let trace_layer = tracing_opentelemetry::layer()
        .with_tracer(tracer.tracer(SCOPE))
        .with_filter(transport_filter(tracing_subscriber::EnvFilter::new("info")));

    if signals == Signals::TracesOnly {
        tracing_subscriber::registry().with(trace_layer).try_init()?;
        ENABLED.store(true, Ordering::Relaxed);
        return Ok(Some(Telemetry { tracer, meter: None, logger: None }));
    }

    let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&cfg.otlp_endpoint, "metrics"))
        .with_timeout(timeout)
        .build()
        .context("building the OTLP metric exporter")?;
    let meter = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter)
        .with_resource(resource.clone())
        .build();
    opentelemetry::global::set_meter_provider(meter.clone());

    let log_exporter = opentelemetry_otlp::LogExporter::builder()
        .with_http()
        .with_endpoint(otlp_signal_url(&cfg.otlp_endpoint, "logs"))
        .with_timeout(timeout)
        .build()
        .context("building the OTLP log exporter")?;
    let logger = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_batch_exporter(log_exporter)
        .with_resource(resource)
        .build();
    // Each record carries the trace and span id of the span it was logged in:
    // tracing-opentelemetry makes a span's OTel context current while it is entered,
    // and the bridge reads it (0.32 has no `experimental_use_tracing_span_context`).
    let log_layer = opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&logger)
        .with_filter(transport_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        ));

    tracing_subscriber::registry().with(trace_layer).with(log_layer).try_init()?;
    ENABLED.store(true, Ordering::Relaxed);
    Ok(Some(Telemetry { tracer, meter: Some(meter), logger: Some(logger) }))
}

/// Resolves on Ctrl-C or SIGTERM, so the hub can flush telemetry before it exits.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

// ------------------------------------------------------------- propagation

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct HeaderInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(key.as_bytes()), HeaderValue::from_str(&value)) {
            self.0.insert(k, v);
        }
    }
}

fn inject(cx: &opentelemetry::Context, headers: &mut HeaderMap) {
    opentelemetry::global::get_text_map_propagator(|p| p.inject_context(cx, &mut HeaderInjector(headers)));
}

/// `traceparent` (and `tracestate`) for the current span, to send with a request so
/// the callee continues this trace. Empty while telemetry is off.
pub fn trace_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    if enabled() {
        inject(&tracing::Span::current().context(), &mut headers);
    }
    headers
}

/// `send()` that, with telemetry on, wraps the call in a client span and sends that
/// span's `traceparent`. With telemetry off it is exactly `send()`.
pub trait SendTraced {
    fn send_traced(self) -> impl Future<Output = reqwest::Result<reqwest::Response>> + Send;
}

impl SendTraced for reqwest::RequestBuilder {
    fn send_traced(self) -> impl Future<Output = reqwest::Result<reqwest::Response>> + Send {
        let (client, req) = self.build_split();
        async move {
            let mut req = req?;
            if !enabled() {
                return client.execute(req).await;
            }
            let method = req.method().as_str().to_owned();
            let span = tracing::info_span!(
                "HTTP client",
                otel.name = %method,
                otel.kind = "client",
                otel.status_code = Empty,
                http.request.method = %method,
                server.address = req.url().host_str().unwrap_or_default(),
                http.response.status_code = Empty,
            );
            inject(&span.context(), req.headers_mut());
            let resp = client.execute(req).instrument(span.clone()).await;
            match &resp {
                Ok(r) => {
                    span.record("http.response.status_code", r.status().as_u16() as i64);
                    if r.status().is_server_error() {
                        span.record("otel.status_code", "ERROR");
                    }
                }
                Err(_) => {
                    span.record("otel.status_code", "ERROR");
                }
            }
            resp
        }
    }
}

// ------------------------------------------------------------- metrics

struct Metrics {
    duration: Histogram<f64>,
    tokens: Counter<u64>,
    kel_appends: Counter<u64>,
}

fn metrics() -> &'static Metrics {
    // Built on first use, which is after `init` set the meter provider.
    static M: OnceLock<Metrics> = OnceLock::new();
    M.get_or_init(|| {
        let meter = opentelemetry::global::meter(SCOPE);
        Metrics {
            duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duration of HTTP server requests")
                .with_boundaries(vec![
                    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
                ])
                .build(),
            tokens: meter
                .u64_counter("kith.hub.token.requests")
                .with_description("Requests for tokens, by grant type and outcome (issued or refused)")
                .build(),
            kel_appends: meter
                .u64_counter("kith.hub.kel.appends")
                .with_description("Key event log submissions, by outcome (accepted or rejected)")
                .build(),
        }
    })
}

/// Count a token request. `grant` is one of a fixed set of names, never caller input.
pub(crate) fn count_token_request(grant: &'static str, issued: bool) {
    if enabled() {
        metrics().tokens.add(
            1,
            &[
                KeyValue::new("grant_type", grant),
                KeyValue::new("outcome", if issued { "issued" } else { "refused" }),
            ],
        );
    }
}

/// The grant-type label for a `/oauth/token` request: the known grants, or `other`.
pub(crate) fn grant_label(grant_type: &str) -> &'static str {
    match grant_type {
        "urn:ietf:params:oauth:grant-type:token-exchange" => "token_exchange",
        "authorization_code" => "authorization_code",
        "refresh_token" => "refresh_token",
        _ => "other",
    }
}

pub(crate) fn count_kel_append(accepted: bool) {
    if enabled() {
        metrics()
            .kel_appends
            .add(1, &[KeyValue::new("outcome", if accepted { "accepted" } else { "rejected" })]);
    }
}

// ------------------------------------------------------------- server spans

/// The method as a low-cardinality label: the standard ones, or `_OTHER`.
fn method_label(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::PATCH => "PATCH",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "_OTHER",
    }
}

/// Router middleware: one server span per request, continuing the caller's trace from
/// its `traceparent`, plus `http.server.request.duration`. Records the matched route,
/// never the path or the query (they can hold DIDs, codes and request ids).
pub async fn http_layer(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = method_label(req.method());
    let route = req.extensions().get::<MatchedPath>().map(|p| p.as_str().to_owned());
    let name = match &route {
        Some(r) => format!("{method} {r}"),
        None => method.to_string(),
    };
    let span = tracing::info_span!(
        "HTTP request",
        otel.name = %name,
        otel.kind = "server",
        otel.status_code = Empty,
        http.request.method = method,
        http.route = route.as_deref(),
        http.response.status_code = Empty,
    );
    let parent = opentelemetry::global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(req.headers())));
    let _ = span.set_parent(parent);

    let resp = next.run(req).instrument(span.clone()).await;

    let status = resp.status().as_u16();
    span.record("http.response.status_code", status as i64);
    if resp.status().is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    let mut attrs = vec![
        KeyValue::new("http.request.method", method),
        KeyValue::new("http.response.status_code", status as i64),
    ];
    if let Some(r) = route {
        attrs.push(KeyValue::new("http.route", r));
    }
    metrics().duration.record(start.elapsed().as_secs_f64(), &attrs);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::get;
    use opentelemetry::trace::{SpanId, TraceContextExt, TraceId};
    use opentelemetry_sdk::logs::{InMemoryLogExporter, SdkLoggerProvider};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tower::ServiceExt;

    #[test]
    fn signal_urls_go_under_the_base() {
        assert_eq!(otlp_signal_url("http://localhost:4318", "metrics"), "http://localhost:4318/v1/metrics");
        assert_eq!(otlp_signal_url("http://c:4318/", "traces"), "http://c:4318/v1/traces");
        assert_eq!(otlp_signal_url("http://c:4318/v1/logs", "logs"), "http://c:4318/v1/logs");
    }

    #[test]
    fn config_from_the_environment() {
        let none = TelemetryConfig::from_vars("kith-hub", |_| None);
        assert_eq!(none, TelemetryConfig::disabled("kith-hub"));

        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        let on = TelemetryConfig::from_vars(
            "kith-cli",
            vars(&[
                ("KITH_TELEMETRY", "true"),
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://gpu:4318"),
                ("OTEL_SERVICE_NAME", "kith-hub-2"),
                ("KITH_TRACE_SAMPLE_RATIO", "0.25"),
            ]),
        );
        assert!(on.enabled);
        assert_eq!(on.otlp_endpoint, "http://gpu:4318");
        assert_eq!(on.service_name, "kith-hub-2");
        assert_eq!(on.sample_ratio, 0.25);

        let off = TelemetryConfig::from_vars(
            "kith-cli",
            vars(&[("KITH_TELEMETRY", "1"), ("OTEL_SDK_DISABLED", "TRUE")]),
        );
        assert!(!off.enabled);
        assert!(!TelemetryConfig::from_vars("x", vars(&[("KITH_TELEMETRY", "0")])).enabled);
    }

    #[test]
    fn labels_stay_low_cardinality() {
        assert_eq!(grant_label("refresh_token"), "refresh_token");
        assert_eq!(grant_label("urn:ietf:params:oauth:grant-type:token-exchange"), "token_exchange");
        assert_eq!(grant_label("anything a caller sends"), "other");
        assert_eq!(method_label(&Method::from_bytes(b"BREW").unwrap()), "_OTHER");
    }

    /// A request with a `traceparent` continues the caller's trace: the server span is
    /// its child, names the route and not the path, the store's queries are its
    /// children, and logs inside carry the trace id.
    #[test]
    fn server_spans_continue_the_callers_trace() {
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let spans = InMemorySpanExporter::default();
        let tracer = SdkTracerProvider::builder().with_simple_exporter(spans.clone()).build();
        let logs = InMemoryLogExporter::default();
        let logger = SdkLoggerProvider::builder().with_simple_exporter(logs.clone()).build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(tracer.tracer("test")))
            .with(opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&logger));
        let _guard = tracing::subscriber::set_default(subscriber);

        let dir = std::env::temp_dir().join(format!("kith-telemetry-{}", kith_core::util::random_id()));
        let store = std::sync::Arc::new(crate::store::Store::open(&dir.join(crate::store::FILE)).unwrap());
        let app = axum::Router::new()
            .route(
                "/v1/kel/{did}",
                get(move || async move {
                    store.counts().unwrap();
                    tracing::info!("handled");
                    "ok"
                }),
            )
            .layer(axum::middleware::from_fn(http_layer));
        let req = axum::http::Request::get("/v1/kel/did:kith:secretish?code=abc")
            .header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .body(Body::empty())
            .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let resp = rt.block_on(app.oneshot(req)).unwrap();
        assert_eq!(resp.status(), 200);

        tracer.force_flush().unwrap();
        logger.force_flush().unwrap();
        let spans = spans.get_finished_spans().unwrap();
        let server = spans.iter().find(|s| s.name == "GET /v1/kel/{did}").expect("a server span");
        let trace_id = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        assert_eq!(server.span_context.trace_id(), trace_id);
        assert_eq!(server.parent_span_id, SpanId::from_hex("00f067aa0ba902b7").unwrap());
        assert_eq!(server.span_kind, opentelemetry::trace::SpanKind::Server);
        let attr = |k: &str| server.attributes.iter().find(|a| a.key.as_str() == k).map(|a| a.value.to_string());
        assert_eq!(attr("http.route").as_deref(), Some("/v1/kel/{did}"));
        assert_eq!(attr("http.request.method").as_deref(), Some("GET"));
        assert_eq!(attr("http.response.status_code").as_deref(), Some("200"));
        assert!(
            !server.attributes.iter().any(|a| a.value.to_string().contains("did:kith") || a.value.to_string().contains("code=")),
            "no path or query in {:?}",
            server.attributes
        );

        // The store's query is a child of the request's span.
        let db = spans.iter().find(|s| s.name == "counts").expect("a store span");
        assert_eq!(db.span_context.trace_id(), trace_id);
        assert_eq!(db.parent_span_id, server.span_context.span_id());
        assert!(db.attributes.iter().any(|a| a.key.as_str() == "db.system" && a.value.as_str() == "sqlite"));
        let _ = std::fs::remove_dir_all(&dir);

        let logs = logs.get_emitted_logs().unwrap();
        let handled = logs.iter().find(|l| {
            l.record.body().is_some_and(|b| format!("{b:?}").contains("handled"))
        });
        let cx = handled.expect("the handler's log record").record.trace_context().expect("a trace context");
        assert_eq!(cx.trace_id, trace_id);
        assert_eq!(cx.span_id, server.span_context.span_id());
    }

    /// Outgoing requests carry the current span's trace id in `traceparent`.
    #[test]
    fn requests_carry_traceparent() {
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let tracer = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(tracer.tracer("test")));
        let _guard = tracing::subscriber::set_default(subscriber);
        let span = tracing::info_span!("cli");
        let mut headers = HeaderMap::new();
        span.in_scope(|| inject(&tracing::Span::current().context(), &mut headers));
        let tp = headers.get("traceparent").expect("traceparent").to_str().unwrap();
        let trace_id = span.context().span().span_context().trace_id();
        assert!(tp.starts_with(&format!("00-{trace_id}-")), "{tp}");
        // While telemetry is off, nothing is sent.
        if !enabled() {
            assert!(trace_headers().is_empty());
        }
    }
}
