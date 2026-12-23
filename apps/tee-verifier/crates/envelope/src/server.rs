//! axum integration: every response leaves the service as a [`SignedEnvelope`].
//!
//! Enforcement does not depend on handlers behaving well. [`EnvelopeRouter::into_router`]
//! installs [`envelope_mw`] as the **outermost** layer, around every route and the
//! fallback. The middleware:
//!
//! 1. buffers the request body (size-limited) and computes `request_hash`;
//! 2. reads the client nonce (`?nonce=` or `x-cpv2-nonce`) and `?fresh_quote=`;
//! 3. runs the inner service;
//! 4. signs the payload that an [`Enveloped`] response carries in a private extension.
//!
//! A response without that extension, whatever produced it (a 404/405 from the router,
//! an extractor rejection, a handler returning a plain body), is replaced by a signed
//! [`ErrorPayload`]. A 2xx without it becomes a 500: an unenveloped success body is
//! never forwarded.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use alloy_primitives::{B256, Bytes};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use tee_attest::{AttestError, Attester, QuoteBundle, report_data};

use crate::payload::{AbiPayload, ErrorPayload, codes};
use crate::sign::{EnvelopeSigner, Unsigned};
use crate::{Attestation, request_hash};

pub const NONCE_HEADER: &str = "x-cpv2-nonce";

/// Request metadata, inserted into the request extensions for handlers that want it
/// (`Extension<RequestContext>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestContext {
    pub request_hash: B256,
    pub nonce: B256,
    pub fresh_quote: Option<B256>,
}

/// The only way for a handler to produce a successful response.
#[derive(Debug)]
pub struct Enveloped<P> {
    pub status: StatusCode,
    pub payload: P,
}

impl<P: AbiPayload> Enveloped<P> {
    pub fn ok(payload: P) -> Self {
        Self { status: StatusCode::OK, payload }
    }

    pub fn with_status(status: StatusCode, payload: P) -> Self {
        Self { status, payload }
    }
}

/// Convenience constructor for an enveloped error.
pub fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Enveloped<ErrorPayload> {
    Enveloped::with_status(status, error_payload(status, code, message))
}

fn error_payload(status: StatusCode, code: &str, message: impl Into<String>) -> ErrorPayload {
    ErrorPayload { status: status.as_u16(), code: code.into(), message: message.into() }
}

/// Private marker: only [`Enveloped`] can create it, so only `Enveloped` responses are
/// signed as-is.
#[derive(Clone)]
struct Pending {
    payload_type: B256,
    payload_abi: Bytes,
    payload_json: Arc<serde_json::Value>,
}

impl Pending {
    fn of<P: AbiPayload>(p: &P) -> Self {
        Self {
            payload_type: P::payload_type(),
            payload_abi: p.abi_encode().into(),
            payload_json: Arc::new(serde_json::to_value(p).unwrap_or(serde_json::Value::Null)),
        }
    }
}

impl<P: AbiPayload> IntoResponse for Enveloped<P> {
    fn into_response(self) -> Response {
        let mut r = self.status.into_response();
        r.extensions_mut().insert(Pending::of(&self.payload));
        r
    }
}

#[derive(Debug, Clone)]
pub struct EnvelopeConfig {
    pub max_body_bytes: usize,
    /// Token bucket for `?fresh_quote=` (each one is a guest-agent quote request).
    pub fresh_quote_burst: u32,
    pub fresh_quote_per_minute: u32,
}

impl Default for EnvelopeConfig {
    fn default() -> Self {
        Self { max_body_bytes: 256 * 1024, fresh_quote_burst: 4, fresh_quote_per_minute: 12 }
    }
}

struct TokenBucket {
    cap: f64,
    tokens: f64,
    per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: u32, per_minute: u32) -> Self {
        Self { cap: burst as f64, tokens: burst as f64, per_sec: per_minute as f64 / 60.0, last: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.per_sec).min(self.cap);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Finalized execution block number, sampled once per response.
pub type Anchor = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Shared state of the envelope middleware: signer, attester and the boot attestation.
pub struct EnvelopeState {
    signer: EnvelopeSigner,
    attester: Arc<dyn Attester>,
    boot_bundle: QuoteBundle,
    boot: Attestation,
    anchor: Anchor,
    bucket: Mutex<TokenBucket>,
    cfg: EnvelopeConfig,
}

impl EnvelopeState {
    /// Obtains the boot quote (blocking: call before serving, outside the async runtime
    /// or from `spawn_blocking`).
    pub fn new(
        signer: EnvelopeSigner,
        attester: Arc<dyn Attester>,
        anchor: Anchor,
        cfg: EnvelopeConfig,
    ) -> Result<Self, AttestError> {
        let boot_bundle = attester.quote(report_data::boot(signer.address(), signer.policy_hash()))?;
        let boot = Attestation::from_bundle(&boot_bundle, B256::ZERO)
            .map_err(|e| AttestError::EventLog(format!("not JSON: {e}")))?;
        let bucket = Mutex::new(TokenBucket::new(cfg.fresh_quote_burst, cfg.fresh_quote_per_minute));
        Ok(Self { signer, attester, boot_bundle, boot, anchor, bucket, cfg })
    }

    pub fn signer(&self) -> &EnvelopeSigner {
        &self.signer
    }

    /// The boot quote bundle (`report_data[32..64] == 0`), e.g. for the image self-check.
    pub fn boot_bundle(&self) -> &QuoteBundle {
        &self.boot_bundle
    }

    fn take_fresh_token(&self) -> bool {
        self.bucket.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    async fn respond(&self, status: StatusCode, p: Pending, ctx: RequestContext) -> Response {
        let u = Unsigned {
            payload_type: p.payload_type,
            payload_abi: p.payload_abi,
            payload_json: Arc::unwrap_or_clone(p.payload_json),
            request_hash: ctx.request_hash,
            nonce: ctx.nonce,
            anchor_block: (self.anchor)(),
        };
        let Some(fresh) = ctx.fresh_quote else {
            return json(status, &self.signer.sign(u, self.boot.clone()).0);
        };
        let digest = self.signer.envelope_struct(&u).digest();
        let rd = report_data::fresh(self.signer.address(), self.signer.policy_hash(), fresh, digest);
        let attester = self.attester.clone();
        let quoted = tokio::task::spawn_blocking(move || attester.quote(rd)).await;
        match quoted.ok().and_then(Result::ok).and_then(|b| Attestation::from_bundle(&b, fresh).ok()) {
            Some(att) => json(status, &self.signer.sign(u, att).0),
            None => {
                let e = Pending::of(&error_payload(
                    StatusCode::SERVICE_UNAVAILABLE,
                    codes::ATTESTATION_FAILED,
                    "fresh quote unavailable",
                ));
                let u = Unsigned { payload_type: e.payload_type, payload_abi: e.payload_abi, payload_json: (*e.payload_json).clone(), ..u };
                json(StatusCode::SERVICE_UNAVAILABLE, &self.signer.sign(u, self.boot.clone()).0)
            }
        }
    }
}

fn json<T: serde::Serialize>(status: StatusCode, v: &T) -> Response {
    let body = serde_json::to_vec(v).expect("envelope serializes");
    let mut r = (status, body).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn parse_b256(s: &str) -> Result<B256, String> {
    s.parse::<B256>().map_err(|_| format!("not a 32-byte hex value: {s:.80}"))
}

fn parse_params(parts: &Parts) -> Result<(B256, Option<B256>), String> {
    let mut nonce: Option<B256> = None;
    let mut fresh: Option<B256> = None;
    if let Some(q) = parts.uri.query() {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            let slot = match &*k {
                "nonce" => &mut nonce,
                "fresh_quote" => &mut fresh,
                _ => continue,
            };
            if slot.is_some() {
                return Err(format!("duplicate `{k}`"));
            }
            *slot = Some(parse_b256(&v)?);
        }
    }
    if let Some(h) = parts.headers.get(NONCE_HEADER) {
        let n = parse_b256(h.to_str().map_err(|_| "non-ASCII nonce header".to_string())?)?;
        if nonce.is_some_and(|q| q != n) {
            return Err("nonce query and header disagree".into());
        }
        nonce = Some(n);
    }
    if fresh == Some(B256::ZERO) {
        return Err("fresh_quote nonce must be non-zero".into());
    }
    Ok((nonce.unwrap_or_default(), fresh))
}

fn code_for(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND => codes::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED => codes::METHOD_NOT_ALLOWED,
        StatusCode::PAYLOAD_TOO_LARGE => codes::PAYLOAD_TOO_LARGE,
        StatusCode::TOO_MANY_REQUESTS => codes::RATE_LIMITED,
        s if s.is_client_error() => codes::BAD_REQUEST,
        _ => codes::INTERNAL,
    }
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut i = max;
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        s.truncate(i);
    }
    s
}

/// The outermost middleware. Public so it can be inspected; install it through
/// [`EnvelopeRouter::into_router`].
pub async fn envelope_mw(State(st): State<Arc<EnvelopeState>>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let err = |status: StatusCode, code: &str, msg: String| (status, Pending::of(&error_payload(status, code, msg)));

    let body = match to_bytes(body, st.cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => {
            let ctx = RequestContext { request_hash: B256::ZERO, nonce: B256::ZERO, fresh_quote: None };
            let (s, p) = err(StatusCode::PAYLOAD_TOO_LARGE, codes::PAYLOAD_TOO_LARGE, "request body rejected".into());
            return st.respond(s, p, ctx).await;
        }
    };
    let rh = request_hash(&body);
    let (nonce, fresh_quote) = match parse_params(&parts) {
        Ok(v) => v,
        Err(m) => {
            let ctx = RequestContext { request_hash: rh, nonce: B256::ZERO, fresh_quote: None };
            let (s, p) = err(StatusCode::BAD_REQUEST, codes::BAD_NONCE, m);
            return st.respond(s, p, ctx).await;
        }
    };
    let ctx = RequestContext { request_hash: rh, nonce, fresh_quote };
    if fresh_quote.is_some() && !st.take_fresh_token() {
        let (s, p) = err(StatusCode::TOO_MANY_REQUESTS, codes::RATE_LIMITED, "fresh_quote rate limit".into());
        return st.respond(s, p, RequestContext { fresh_quote: None, ..ctx }).await;
    }

    let mut req = Request::from_parts(parts, Body::from(body));
    req.extensions_mut().insert(ctx);
    let resp = next.run(req).await;
    let status = resp.status();

    if let Some(p) = resp.extensions().get::<Pending>().cloned() {
        return st.respond(status, p, ctx).await;
    }
    let (status, p) = if status.is_client_error() || status.is_server_error() {
        let text = to_bytes(resp.into_body(), 4096)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        err(status, code_for(status), truncate(text, 512))
    } else {
        err(StatusCode::INTERNAL_SERVER_ERROR, codes::UNENVELOPED, "handler returned an unenveloped response".into())
    };
    st.respond(status, p, ctx).await
}

async fn not_found() -> Enveloped<ErrorPayload> {
    error(StatusCode::NOT_FOUND, codes::NOT_FOUND, "no such route")
}

/// A router whose `into_router` always wraps everything in [`envelope_mw`].
pub struct EnvelopeRouter<S = ()> {
    inner: Router<S>,
}

impl<S: Clone + Send + Sync + 'static> Default for EnvelopeRouter<S> {
    fn default() -> Self {
        Self { inner: Router::new() }
    }
}

impl<S: Clone + Send + Sync + 'static> EnvelopeRouter<S> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route(self, path: &str, method_router: MethodRouter<S>) -> Self {
        Self { inner: self.inner.route(path, method_router) }
    }

    pub fn merge(self, other: EnvelopeRouter<S>) -> Self {
        Self { inner: self.inner.merge(other.inner) }
    }

    /// Adds inner layers (e.g. an availability gate). They run inside the envelope.
    pub fn map_inner(self, f: impl FnOnce(Router<S>) -> Router<S>) -> Self {
        Self { inner: f(self.inner) }
    }

    /// The finished router: enveloped fallback, then the envelope middleware outermost.
    pub fn into_router(self, state: Arc<EnvelopeState>) -> Router<S> {
        self.inner.fallback(not_found).layer(middleware::from_fn_with_state(state, envelope_mw))
    }
}
