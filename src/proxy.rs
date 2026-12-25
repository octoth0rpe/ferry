//! The reverse proxy core: forwarding requests to upstreams.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use bytes::Bytes;
use http::header::{
    ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue, LOCATION,
    PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, STRICT_TRANSPORT_SECURITY, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::format_duration;
use crate::log::{AccessLogger, Pending};
use crate::mapping::Upstream;
use crate::server::{Limit, Permit, Progress, now_ms};
use crate::upstream::{Body, BoxError, Client, base_uri};
use crate::{compress, host};

pub const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PORT: HeaderName = HeaderName::from_static("x-forwarded-port");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const FORWARDED: HeaderName = HeaderName::from_static("forwarded");

/// Headers that describe a single connection and must not be forwarded.
const HOP_BY_HOP: [HeaderName; 9] = [
    CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
];

/// Where one listener sends its requests, and how.
pub struct Route {
    pub upstream: Upstream,
    base_uri: String,
    client: Client,
    pub max_body: Option<u64>,
    pub listen_port: u16,
    connect_timeout: Duration,
    /// Encodings to compress responses with, most preferred first.
    compression: Vec<compress::Encoding>,
    /// `Strict-Transport-Security` for responses that don't set their own.
    hsts: Option<HeaderValue>,
}

impl Route {
    pub fn new(
        upstream: Upstream,
        listen_port: u16,
        max_body: Option<u64>,
        connect_timeout: Duration,
        idle_timeout: Duration,
        compression: Vec<compress::Encoding>,
        hsts: Option<HeaderValue>,
    ) -> Route {
        Route {
            base_uri: base_uri(&upstream),
            client: Client::new(&upstream, connect_timeout, idle_timeout),
            upstream,
            max_body,
            listen_port,
            connect_timeout,
            compression,
            hsts,
        }
    }

    /// The upstream as people think of it: `localhost:6006` or a socket path.
    fn target(&self) -> String {
        match &self.upstream {
            Upstream::Tcp { host, port } if host.contains(':') => format!("[{host}]:{port}"),
            Upstream::Tcp { host, port } => format!("{host}:{port}"),
            Upstream::Unix(path) => path.display().to_string(),
        }
    }
}

/// The routes of one HTTPS port: one for every host, or one per host name.
pub enum Routes {
    All(Arc<Route>),
    ByHost {
        /// Keyed by host name in [`host`]'s normal form.
        routes: HashMap<String, Arc<Route>>,
        /// What to do with the hosts that aren't in `routes`.
        unknown: Arc<UnknownHosts>,
    },
}

/// Where requests for hosts no route serves are redirected, from the
/// config's `unknown_hosts`.
pub struct UnknownHosts {
    /// Keyed by the domain a wildcard is for: `example.com` for
    /// `*.example.com`.
    urls: HashMap<String, HeaderValue>,
    /// The hosts of those URLs. One of them arriving here as an unknown host
    /// would be redirected to itself forever, so it isn't redirected.
    targets: HashSet<String>,
}

impl UnknownHosts {
    pub fn new(config: &BTreeMap<String, String>) -> UnknownHosts {
        let urls = config.iter().map(|(pattern, url)| {
            let parent = pattern.strip_prefix("*.").unwrap_or(pattern);
            let url = HeaderValue::from_str(url).expect("config loading checked the URL");
            (parent.to_string(), url)
        });
        let targets = config.values().filter_map(|url| {
            let uri: Uri = url.parse().ok()?;
            Some(host::from_request(uri.host()?))
        });
        UnknownHosts {
            urls: urls.collect(),
            targets: targets.collect(),
        }
    }

    /// The URL to redirect a request for `host` to, if any. A wildcard covers
    /// one label, as on a certificate.
    fn url(&self, host: &str) -> Option<&HeaderValue> {
        let host = host::from_request(host);
        let (label, parent) = host.split_once('.')?;
        if label.is_empty() || self.targets.contains(&host) {
            return None;
        }
        self.urls.get(parent)
    }
}

impl Routes {
    /// The route for a request, chosen by its `Host`, or by `:authority` in
    /// HTTP/2. Per request, not per connection: browsers send requests for
    /// every name a certificate covers down one HTTP/2 connection.
    fn select<B>(&self, req: &Request<B>) -> Option<&Arc<Route>> {
        match self {
            Routes::All(route) => Some(route),
            Routes::ByHost { routes, .. } => routes.get(&host::from_request(request_host(req)?)),
        }
    }

    /// The answer to a request for a host no route serves: a redirect if
    /// `unknown_hosts` has one for it, or 421.
    fn answer_unknown<B>(&self, req: &Request<B>, html: bool) -> Response<Body> {
        let host = request_host(req);
        let url = match self {
            Routes::All(_) => None,
            Routes::ByHost { unknown, .. } => host.and_then(|h| unknown.url(h)),
        };
        match url {
            Some(url) => redirect_unknown(url, html),
            None => misdirected(host, html),
        }
    }
}

/// The host a request is for: `Host`, or HTTP/2's `:authority`. This is what
/// the upstream is sent as `Host`.
fn request_host<B>(req: &Request<B>) -> Option<&str> {
    match req.headers().get(HOST) {
        Some(h) => h.to_str().ok(),
        None => req.uri().authority().map(|a| a.as_str()),
    }
}

/// The client connection a request arrived on.
pub struct Peer {
    pub peer: SocketAddr,
    /// How long a request, or an upgraded connection, may go with nothing
    /// moving.
    pub idle: Duration,
    pub shutdown: CancellationToken,
    /// Upgraded connections run here, so shutdown knows about them.
    pub tracker: TaskTracker,
    /// Each request takes room in this for its upstream connection.
    pub limit: Arc<Limit>,
    /// This connection's room in the limit. An upgraded connection outlives
    /// the HTTP connection, so it keeps this alive.
    pub _permit: Permit,
}

/// Forwards one request to its route's upstream and returns its response, or
/// an error page explaining what went wrong. `progress` is updated as the
/// request moves; one that waits `client.idle` for its upstream with nothing
/// moving is answered 504. A request for a host no route serves is redirected
/// if `unknown_hosts` covers it, and otherwise answered 421.
pub async fn handle(
    routes: &Routes,
    req: Request<Incoming>,
    client: &Arc<Peer>,
    logger: &Arc<AccessLogger>,
    progress: Arc<Progress>,
) -> Response<Body> {
    let pending = Pending::new(&req, client.peer);
    let html = wants_html(req.headers());
    let request_id = request_id(req.headers());
    let Some(route) = routes.select(&req) else {
        let mut resp = routes.answer_unknown(&req, html);
        resp.headers_mut().insert(X_REQUEST_ID, request_id.clone());
        return pending.finish(resp, logger.clone(), &request_id, "ferry".into());
    };
    let encoding = compress::negotiate(req.headers(), &route.compression);
    let method = req.method().clone();

    // Room for the upstream connection, held until the response is done.
    let mut permit = client.limit.try_acquire();
    let resp = match permit {
        None => busy(html),
        Some(_) => {
            crate::child::wait_for(&route.upstream).await;
            progress.touch();
            let resp = forward(
                route,
                req,
                client,
                &request_id,
                html,
                &progress,
                &mut permit,
            )
            .await;
            progress.touch();
            resp
        }
    };
    // With compression off, responses don't vary by Accept-Encoding either.
    let mut resp = if route.compression.is_empty() {
        resp
    } else {
        compress::response(&method, encoding, resp)
    };
    resp.headers_mut().insert(X_REQUEST_ID, request_id.clone());
    // Error pages get it too; an app's own HSTS is passed on untouched.
    if let Some(hsts) = &route.hsts {
        resp.headers_mut()
            .entry(STRICT_TRANSPORT_SECURITY)
            .or_insert_with(|| hsts.clone());
    }
    let resp = resp.map(|inner| {
        Progressed {
            inner,
            progress,
            _permit: permit,
        }
        .boxed()
    });
    pending.finish(
        resp,
        logger.clone(),
        &request_id,
        route.upstream.to_string(),
    )
}

async fn forward(
    route: &Route,
    mut req: Request<Incoming>,
    client: &Arc<Peer>,
    request_id: &HeaderValue,
    html: bool,
    progress: &Arc<Progress>,
    permit: &mut Option<Permit>,
) -> Response<Body> {
    let stall = client.idle;
    // ferry is a reverse proxy: a tunnel to anywhere isn't its to give.
    if req.method() == http::Method::CONNECT {
        return error_page(
            StatusCode::METHOD_NOT_ALLOWED,
            "ferry doesn't pass on CONNECT requests.",
            html,
        );
    }
    if let (Some(limit), Some(len)) = (route.max_body, content_length(req.headers()))
        && len > limit
    {
        return too_large(html);
    }

    let host = request_host(&req).and_then(|h| HeaderValue::from_str(h).ok());

    // Only HTTP/1.1 has Upgrade. WebSockets over HTTP/2 (RFC 8441) aren't
    // offered, so browsers open an HTTP/1.1 connection for them instead.
    let version = req.version();
    let upgrade = match version {
        Version::HTTP_11 => upgrade_protocol(req.headers()),
        _ => None,
    };
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));

    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri: Uri = match format!("{}{path}", route.base_uri).parse() {
        Ok(uri) => uri,
        Err(_) => return error_page(StatusCode::BAD_REQUEST, "invalid request path", html),
    };

    let (parts, body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    if let Some(proto) = &upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, proto.clone());
    }
    if let Some(host) = &host {
        headers.insert(HOST, host.clone());
        headers.insert(X_FORWARDED_HOST, host.clone());
    }
    append_forwarded_for(&mut headers, client.peer);
    // ferry is the only proxy in front of the app, so these come from the
    // client and can't be trusted; set the one ferry knows, drop the other.
    let ip = HeaderValue::from_str(&client.peer.ip().to_string())
        .expect("an IP is a valid header value");
    headers.insert(X_REAL_IP, ip);
    headers.remove(FORWARDED);
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    headers.insert(X_FORWARDED_PORT, HeaderValue::from(route.listen_port));
    headers.insert(X_REQUEST_ID, request_id.clone());

    let exceeded = Arc::new(AtomicBool::new(false));
    let body = Progressed {
        inner: body,
        progress: progress.clone(),
        _permit: None,
    };
    let body: Body = match route.max_body {
        Some(limit) => LimitedBody {
            inner: body,
            remaining: limit,
            exceeded: exceeded.clone(),
        }
        .boxed(),
        None => body.map_err(BoxError::from).boxed(),
    };

    let mut upstream_req = Request::new(body);
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    *upstream_req.headers_mut() = headers;

    let response = route.client.request(upstream_req);
    let Some(response) = until_stalled(response, progress, stall).await else {
        return stalled(route, stall, request_id, html, client.peer);
    };
    let mut resp = match response {
        Ok(resp) => resp,
        Err(_) if exceeded.load(Ordering::Relaxed) => return too_large(html),
        Err(e) => return upstream_error(route, &e, request_id, html, client.peer),
    };

    match (resp.status(), client_upgrade) {
        (StatusCode::SWITCHING_PROTOCOLS, Some(client_upgrade)) => {
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            // The tunnel holds both connections' room in the limit.
            let held = (client.clone(), permit.take());
            client
                .tracker
                .spawn(tunnel(client_upgrade, upstream_upgrade, held));
        }
        (StatusCode::SWITCHING_PROTOCOLS, None) => {
            let message = format!(
                "ferry: {} switched protocols on a request that didn't ask to.",
                route.target()
            );
            return gateway_error(
                StatusCode::BAD_GATEWAY,
                &message,
                request_id,
                html,
                client.peer,
            );
        }
        _ => strip_hop_by_hop(resp.headers_mut()),
    }
    // The client gets its own HTTP version back, whatever the upstream spoke.
    *resp.version_mut() = version;
    resp.map(|b| b.map_err(BoxError::from).boxed())
}

/// Waits for `fut`, or returns `None` once `progress` has stood still for
/// `stall`. A request body still uploading counts as progress.
async fn until_stalled<F: Future>(
    fut: F,
    progress: &Progress,
    stall: Duration,
) -> Option<F::Output> {
    tokio::pin!(fut);
    let stall = u64::try_from(stall.as_millis()).unwrap_or(u64::MAX);
    loop {
        let due = progress.last().saturating_add(stall);
        tokio::select! {
            out = &mut fut => return Some(out),
            _ = tokio::time::sleep(Duration::from_millis(due.saturating_sub(now_ms()))) => {
                if now_ms() >= progress.last().saturating_add(stall) {
                    return None;
                }
            }
        }
    }
}

/// Copies bytes both ways between an upgraded client and upstream
/// connection, until either side closes, nothing has moved for the idle
/// timeout, or ferry shuts down.
async fn tunnel(
    client: OnUpgrade,
    upstream: OnUpgrade,
    (peer, _permit): (Arc<Peer>, Option<Permit>),
) {
    let (idle, shutdown) = (peer.idle, &peer.shutdown);
    let (client, upstream) = match tokio::try_join!(client, upstream) {
        Ok(both) => both,
        Err(e) => {
            tracing::debug!("upgrade failed: {e}");
            return;
        }
    };
    let last = Arc::new(AtomicU64::new(now_ms()));
    let mut client = Touching {
        inner: TokioIo::new(client),
        last: last.clone(),
    };
    let mut upstream = Touching {
        inner: TokioIo::new(upstream),
        last: last.clone(),
    };
    let copy = tokio::io::copy_bidirectional(&mut client, &mut upstream);
    tokio::pin!(copy);
    let idle = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
    loop {
        let due = last.load(Ordering::Relaxed).saturating_add(idle);
        tokio::select! {
            _ = &mut copy => return,
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(due.saturating_sub(now_ms()))) => {
                if now_ms() >= last.load(Ordering::Relaxed).saturating_add(idle) {
                    tracing::debug!("closing an upgraded connection: idle");
                    return;
                }
            }
        }
    }
}

/// Records the time of the last read or write on a stream.
struct Touching<T> {
    inner: T,
    last: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Touching<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.last.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Touching<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.last.store(now_ms(), Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Uses the client's `X-Request-Id` if it sent a sensible one, otherwise
/// makes a new one.
fn request_id(headers: &HeaderMap) -> HeaderValue {
    headers
        .get(X_REQUEST_ID)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .cloned()
        .unwrap_or_else(|| {
            HeaderValue::from_str(&random_id(16)).expect("alphanumeric is a valid header value")
        })
}

/// `len` random letters and digits from the OS random source, so request IDs
/// can't be guessed.
pub fn random_id(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    // The largest multiple of 62 that fits in a byte. Bytes at or above it
    // are skipped, so every character is equally likely.
    const LIMIT: u8 = (256 / ALPHABET.len() * ALPHABET.len()) as u8;
    let rng = SystemRandom::new();
    let mut id = String::with_capacity(len);
    let mut buf = [0u8; 32];
    while id.len() < len {
        rng.fill(&mut buf).expect("the OS random source works");
        id.extend(
            buf.iter()
                .filter(|&&b| b < LIMIT)
                .map(|&b| char::from(ALPHABET[usize::from(b) % ALPHABET.len()]))
                .take(len - id.len()),
        );
    }
    id
}

/// Removes hop-by-hop headers, and any others `Connection` names, except
/// the end-to-end ones a request can't do without: naming `Host` or
/// `Content-Length` there mustn't change what the upstream sees.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .filter(|name| *name != HOST && *name != CONTENT_LENGTH)
        .collect();
    for name in named.iter().chain(HOP_BY_HOP.iter()) {
        headers.remove(name);
    }
}

/// The requested protocol if this is an HTTP/1.1 upgrade request.
fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let wants_upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    wants_upgrade
        .then(|| headers.get(UPGRADE).cloned())
        .flatten()
}

fn append_forwarded_for(headers: &mut HeaderMap, peer: SocketAddr) {
    let ip = peer.ip().to_string();
    let value = match headers.get(X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(prev) => format!("{prev}, {ip}"),
        None => ip,
    };
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(X_FORWARDED_FOR, value);
    }
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

fn too_large(html: bool) -> Response<Body> {
    error_page(
        StatusCode::PAYLOAD_TOO_LARGE,
        "The request body is larger than this server accepts.",
        html,
    )
}

fn upstream_error(
    route: &Route,
    err: &hyper_util::client::legacy::Error,
    request_id: &HeaderValue,
    html: bool,
    peer: SocketAddr,
) -> Response<Body> {
    let target = route.target();
    let io_kind = io_error_kind(err);
    let (status, message) = if err.is_connect() {
        match io_kind {
            Some(io::ErrorKind::TimedOut) => (
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "ferry: {target} didn't accept the connection within {}.",
                    format_duration(route.connect_timeout)
                ),
            ),
            Some(io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound) => (
                StatusCode::BAD_GATEWAY,
                format!("ferry: nothing is listening on {target} — is your app running?"),
            ),
            _ => (
                StatusCode::BAD_GATEWAY,
                format!("ferry: couldn't connect to {target}: {}", root_cause(err)),
            ),
        }
    } else {
        (
            StatusCode::BAD_GATEWAY,
            format!(
                "ferry: {target} closed the connection or sent an invalid response ({}).",
                root_cause(err)
            ),
        )
    };
    gateway_error(status, &message, request_id, html, peer)
}

/// Logs what went wrong with the upstream, and tells the client. Only
/// clients on this machine or a private network are told the details (the
/// upstream's address, socket path and error); the internet just gets the
/// request ID, which the error log line has too.
fn gateway_error(
    status: StatusCode,
    message: &str,
    request_id: &HeaderValue,
    html: bool,
    peer: SocketAddr,
) -> Response<Body> {
    let id = request_id.to_str().unwrap_or("-");
    tracing::warn!("{} (request {id})", message.trim_start_matches("ferry: "));
    if crate::net::is_private(peer.ip()) {
        return error_page(status, message, html);
    }
    let what = match status {
        StatusCode::GATEWAY_TIMEOUT => "didn't respond in time",
        _ => "isn't available right now",
    };
    error_page(
        status,
        &format!("ferry: the application {what}. (Request ID {id}.)"),
        html,
    )
}

/// For a request to a host this port doesn't serve. The page doesn't list
/// the hosts it does.
fn misdirected(host: Option<&str>, html: bool) -> Response<Body> {
    let message = match host {
        Some(host) => format!("This address doesn't serve {host}."),
        None => "This address needs a host name in the request's Host header.".into(),
    };
    error_page(StatusCode::MISDIRECTED_REQUEST, &message, html)
}

/// Sends a request for a host this port doesn't serve to `url`. Temporary
/// (302), because browsers remember a permanent redirect, and the name may
/// get a site of its own later.
fn redirect_unknown(url: &HeaderValue, html: bool) -> Response<Body> {
    let mut resp = error_page(StatusCode::FOUND, "There's no site at this address.", html);
    resp.headers_mut().insert(LOCATION, url.clone());
    resp
}

fn busy(html: bool) -> Response<Body> {
    error_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "ferry: too many connections are open right now. Try again shortly.",
        html,
    )
}

fn stalled(
    route: &Route,
    stall: Duration,
    request_id: &HeaderValue,
    html: bool,
    peer: SocketAddr,
) -> Response<Body> {
    let message = format!(
        "ferry: {} didn't respond within {}.",
        route.target(),
        format_duration(stall)
    );
    gateway_error(
        StatusCode::GATEWAY_TIMEOUT,
        &message,
        request_id,
        html,
        peer,
    )
}

fn io_error_kind(err: &(dyn std::error::Error + 'static)) -> Option<io::ErrorKind> {
    let mut source = Some(err);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<io::Error>() {
            return Some(io.kind());
        }
        source = e.source();
    }
    None
}

fn root_cause(err: &(dyn std::error::Error + 'static)) -> String {
    let mut e = err;
    while let Some(next) = e.source() {
        e = next;
    }
    e.to_string()
}

/// A small error page: HTML for browsers, plain text for everything else.
pub fn error_page(status: StatusCode, message: &str, html: bool) -> Response<Body> {
    let title = format!(
        "{} {}",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Error")
    );
    let (content_type, body) = if html {
        (
            "text/html; charset=utf-8",
            format!(
                "<!doctype html>\n<meta charset=utf-8>\n<title>{title}</title>\n\
                 <body style=\"font-family:system-ui,sans-serif;max-width:40em;margin:4em auto;padding:0 1em\">\n\
                 <h1>{title}</h1>\n<p>{}</p>\n",
                escape_html(message)
            ),
        )
    } else {
        ("text/plain; charset=utf-8", format!("{title}\n{message}\n"))
    };
    let mut resp = Response::new(
        Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A body that records progress each time a frame goes through it, and
/// holds the request's room in the connection limit until it's done.
struct Progressed<B> {
    inner: B,
    progress: Arc<Progress>,
    _permit: Option<Permit>,
}

impl<B> hyper::body::Body for Progressed<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let frame = ready!(Pin::new(&mut this.inner).poll_frame(cx));
        if frame.is_some() {
            this.progress.touch();
        }
        Poll::Ready(frame.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A request body that fails once more than `remaining` bytes have been read,
/// recording that it did so the proxy can answer 413.
struct LimitedBody {
    inner: Progressed<Incoming>,
    remaining: u64,
    exceeded: Arc<AtomicBool>,
}

impl hyper::body::Body for LimitedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let frame = match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
            Some(Ok(frame)) => frame,
            other => return Poll::Ready(other),
        };
        if let Some(data) = frame.data_ref() {
            let len = data.len() as u64;
            if len > this.remaining {
                this.exceeded.store(true, Ordering::Relaxed);
                return Poll::Ready(Some(Err("request body too large".into())));
            }
            this.remaining -= len;
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_and_connection_named_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, "keep-alive, x-secret".parse().unwrap());
        h.insert("keep-alive", "timeout=5".parse().unwrap());
        h.insert("x-secret", "1".parse().unwrap());
        h.insert(TE, "trailers".parse().unwrap());
        h.insert("x-kept", "1".parse().unwrap());
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("x-kept"));
    }

    #[test]
    fn connection_cant_strip_host_or_content_length() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, "host, content-length".parse().unwrap());
        h.insert(HOST, "example.com".parse().unwrap());
        h.insert(CONTENT_LENGTH, "5".parse().unwrap());
        strip_hop_by_hop(&mut h);
        assert_eq!(h[HOST], "example.com");
        assert_eq!(h[CONTENT_LENGTH], "5");
    }

    #[test]
    fn detects_upgrade() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, "keep-alive, Upgrade".parse().unwrap());
        h.insert(UPGRADE, "websocket".parse().unwrap());
        assert_eq!(upgrade_protocol(&h).unwrap(), "websocket");
        h.remove(UPGRADE);
        assert_eq!(upgrade_protocol(&h), None);
    }

    #[test]
    fn forwarded_for_appends() {
        let mut h = HeaderMap::new();
        append_forwarded_for(&mut h, "10.0.0.1:5".parse().unwrap());
        append_forwarded_for(&mut h, "[::1]:5".parse().unwrap());
        assert_eq!(h[X_FORWARDED_FOR], "10.0.0.1, ::1");
    }

    #[test]
    fn request_id_reused_or_generated() {
        let mut h = HeaderMap::new();
        assert_eq!(request_id(&h).len(), 16);
        h.insert(X_REQUEST_ID, "abc".parse().unwrap());
        assert_eq!(request_id(&h), "abc");
    }

    async fn text(resp: Response<Body>) -> String {
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn only_private_clients_see_upstream_details() {
        let id = HeaderValue::from_static("abc123");
        let message = "ferry: nothing is listening on /run/app.sock — is your app running?";
        let private = gateway_error(
            StatusCode::BAD_GATEWAY,
            message,
            &id,
            false,
            "192.168.1.5:5".parse().unwrap(),
        );
        assert!(text(private).await.contains("/run/app.sock"));

        let public = gateway_error(
            StatusCode::BAD_GATEWAY,
            message,
            &id,
            false,
            "203.0.113.7:5".parse().unwrap(),
        );
        assert_eq!(public.status(), 502);
        let body = text(public).await;
        assert!(!body.contains("app.sock"), "{body}");
        assert!(
            body.contains("the application isn't available right now. (Request ID abc123.)"),
            "{body}"
        );

        let timeout = gateway_error(
            StatusCode::GATEWAY_TIMEOUT,
            message,
            &id,
            false,
            "[2001:db8::1]:5".parse().unwrap(),
        );
        assert!(
            text(timeout)
                .await
                .contains("the application didn't respond in time")
        );
    }

    #[test]
    fn error_page_escapes() {
        let resp = error_page(StatusCode::BAD_GATEWAY, "<b>", true);
        assert_eq!(resp.status(), 502);
        assert_eq!(resp.headers()[CONTENT_TYPE], "text/html; charset=utf-8");
    }

    #[test]
    fn random_ids_are_alphanumeric_and_distinct() {
        let ids: std::collections::HashSet<String> = (0..1000).map(|_| random_id(16)).collect();
        assert_eq!(ids.len(), 1000);
        assert!(
            ids.iter()
                .all(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        );
        assert_eq!(random_id(100).len(), 100);
        assert_eq!(random_id(0), "");
    }
}
