//! Listeners and connections: accepting, TLS, and serving HTTP.
//!
//! Each listener's settings live behind a `RwLock<Arc<_>>` so a config reload
//! can replace them without dropping the socket. New connections pick up the new
//! settings; existing ones finish with the old.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use http::header::{HOST, LOCATION};
use http::{HeaderValue, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{AccessLog, Config};
use crate::log::{AccessLogger, Pending};
use crate::proxy::{self, Route, Routes, UnknownHosts, error_page};
use crate::upstream::Body;
use crate::{acme, ca, host, net, tls, trust};

/// Identifies a listening socket: bind address (`None` = all) and port.
pub type ListenKey = (Option<IpAddr>, u16);

/// How a listener behaves. Swapped atomically on reload.
pub struct ListenerState {
    /// `None` for the plain-HTTP listeners: the HTTP side of an `80/443`
    /// mapping, and the page for trusting the local CA.
    https: Option<Https>,
    log: Arc<AccessLogger>,
    redirect: bool,
    /// For the HTTP side of an `80/443` mapping: the HTTPS port to redirect
    /// to. `None` redirects to the same port.
    redirect_to: Option<u16>,
    /// Set on the listener that serves the page for trusting the local CA.
    trust_page: Option<Arc<trust::Page>>,
    /// For the HTTP side of an `80/443` mapping: where ACME challenges are
    /// answered from, unless `acme_webroot = false`.
    acme: Option<Arc<acme::Webroot>>,
    handshake_timeout: Duration,
    idle_timeout: Duration,
}

struct Https {
    tls: TlsAcceptor,
    routes: Arc<Routes>,
}

/// What a listener is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// HTTPS for a mapping.
    App,
    /// The plain HTTP side of an `80/443` mapping, redirecting to HTTPS.
    Redirect,
    /// The page for trusting the local CA, over plain HTTP on a port the OS
    /// picks (port 0 in the key), so ferry never serves anything of its own
    /// at an app's address.
    Trust,
}

/// A listener ready to start: its key, how it's described to people, and its
/// state.
pub struct ListenerSpec {
    pub key: ListenKey,
    pub listen: String,
    pub state: ListenerState,
    /// Only the trust page is optional; if it can't be bound, ferry warns
    /// and carries on without it.
    pub kind: Kind,
}

/// Everything [`build`] prepared, plus things worth telling the user.
pub struct Plan {
    pub listeners: Vec<ListenerSpec>,
    /// The access log all listeners write to.
    pub log: Arc<AccessLogger>,
    pub warnings: Vec<String>,
    /// Set when any listener uses ferry's local CA.
    pub local_ca: Option<ca::LocalCa>,
    /// The port the page for trusting the local CA ended up on, once bound.
    pub trust_port: Option<u16>,
    /// The most connections open at once, to clients and upstreams.
    pub max_connections: usize,
    /// The certificates configured (not the local CA's), and when each
    /// expires, for checking while ferry runs.
    pub expiries: Vec<(std::path::PathBuf, i64)>,
    /// Where ACME challenges are served from, if anywhere.
    pub acme_webroot: Option<std::path::PathBuf>,
}

/// Loads certificates and builds listener state for a config. Doesn't bind.
pub fn build(config: &Config) -> Result<Plan, Vec<String>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut loaded: HashMap<Option<crate::config::CertKey>, Arc<rustls::ServerConfig>> =
        HashMap::new();
    let mut local_ca = None;
    let mut trust_page = None;
    let mut listeners = Vec::new();
    let mut expiries = Vec::new();
    // The names on each certificate of your own, to warn about hosts they
    // don't cover.
    let mut cert_names: HashMap<crate::config::CertKey, Vec<String>> = HashMap::new();
    let log = match AccessLogger::from_config(config) {
        Ok(log) => Arc::new(log),
        Err(e) => {
            let AccessLog::File(path) = &config.access_log else {
                unreachable!("only files can fail to open")
            };
            errors.push(format!("can't open access log {}: {e}", path.display()));
            Arc::new(AccessLogger::off())
        }
    };

    // Listeners that share a port (each naming its hosts, which config
    // loading checked) become one socket with a route per host.
    let unknown = Arc::new(UnknownHosts::new(&config.unknown_hosts));
    let mut ports: Vec<(ListenKey, String, Arc<rustls::ServerConfig>, Routes)> = Vec::new();
    for l in &config.listeners {
        let ck = l.cert_key(config).cloned();
        let server_config = match loaded.get(&ck) {
            Some(sc) => Some(sc.clone()),
            None => {
                let cert = match &ck {
                    Some(ck) => tls::load(ck),
                    None => ca::load_or_create(config.advanced.ca_name_constraints).map(|ca| {
                        let cert = ca.cert.clone();
                        warnings.extend(ca.warnings.iter().cloned());
                        trust_page = Some(Arc::new(trust::Page::new(&ca)));
                        local_ca = Some(ca);
                        cert
                    }),
                };
                match cert {
                    Ok(cert) => {
                        if let Some(ck) = &ck {
                            cert_names.insert(ck.clone(), cert.names.clone());
                        }
                        warnings.extend(cert.warnings.iter().cloned());
                        if let Some(ck) = &ck {
                            warnings.extend(expiry_warning(&ck.cert, cert.not_after));
                            expiries.push((ck.cert.clone(), cert.not_after));
                        }
                        let sc = tls::server_config(&cert);
                        loaded.insert(ck.clone(), sc.clone());
                        Some(sc)
                    }
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                }
            }
        };
        let Some(server_config) = server_config else {
            continue;
        };
        if let Some(ck) = &ck
            && let Some(names) = cert_names.get(ck)
        {
            for host in l.hosts.iter().filter(|h| !host::is_covered(names, h)) {
                warnings.push(uncovered_warning(host, &ck.cert));
            }
        }

        let adv = &config.advanced;
        // HSTS sticks in browsers for every port on the host, so only on a
        // real site: your own certificate, with plain HTTP only redirecting.
        // Never for the local CA, where it would break other dev servers on
        // localhost and .local names.
        let real_site = l.cert_key(config).is_some() && l.mapping.redirect_from.is_some();
        let hsts = adv
            .hsts
            .as_deref()
            .filter(|_| real_site)
            .map(|v| HeaderValue::from_str(v).expect("config loading checked the HSTS value"));
        let route = Route::new(
            l.mapping.upstream.clone(),
            l.mapping.port,
            l.max_body(config),
            adv.connect_timeout,
            adv.idle_timeout,
            adv.compression.clone(),
            hsts,
        );
        let route = Arc::new(route);
        let key = (l.mapping.bind, l.mapping.port);
        match ports.iter_mut().find(|(k, ..)| *k == key) {
            Some((_, _, _, Routes::ByHost { routes, .. })) => {
                routes.extend(l.hosts.iter().map(|h| (h.clone(), route.clone())));
            }
            Some(_) => unreachable!("config loading lets only listeners with hosts share a port"),
            None => {
                let routes = match l.hosts.is_empty() {
                    true => Routes::All(route),
                    false => Routes::ByHost {
                        routes: l.hosts.iter().map(|h| (h.clone(), route.clone())).collect(),
                        unknown: unknown.clone(),
                    },
                };
                ports.push((key, l.mapping.listen_display(), server_config, routes));
            }
        }
    }
    for (key, listen, server_config, routes) in ports {
        listeners.push(ListenerSpec {
            key,
            listen,
            state: ListenerState {
                https: Some(Https {
                    tls: TlsAcceptor::from(server_config),
                    routes: Arc::new(routes),
                }),
                log: log.clone(),
                redirect: config.redirect,
                redirect_to: None,
                trust_page: None,
                acme: None,
                handshake_timeout: config.advanced.handshake_timeout,
                idle_timeout: config.advanced.idle_timeout,
            },
            kind: Kind::App,
        });
    }

    // `80/443` mappings: plain HTTP on the first port, redirecting to the
    // second, apart from ACME challenges.
    let acme_webroot = match acme::webroot(config) {
        Ok(Some(dir)) => {
            warnings.extend(acme::prepare(config, &dir));
            Some(dir)
        }
        Ok(None) => None,
        Err(e) => {
            warnings.push(e);
            None
        }
    };
    let acme = acme_webroot
        .clone()
        .map(|dir| Arc::new(acme::Webroot::new(dir)));
    for l in &config.listeners {
        let m = &l.mapping;
        let Some(from) = m.redirect_from else {
            continue;
        };
        if listeners.iter().any(|s| s.key == (m.bind, from)) {
            continue;
        }
        listeners.push(ListenerSpec {
            key: (m.bind, from),
            listen: crate::mapping::listen_display(m.bind, from),
            state: ListenerState {
                https: None,
                log: log.clone(),
                redirect: true,
                redirect_to: Some(m.port),
                trust_page: None,
                acme: acme.clone(),
                handshake_timeout: config.advanced.handshake_timeout,
                idle_timeout: config.advanced.idle_timeout,
            },
            kind: Kind::Redirect,
        });
    }

    // The trust page listens wherever phones can reach the apps: everywhere,
    // unless every app using the CA is on loopback only.
    if let Some(page) = trust_page {
        let local_only = config
            .listeners
            .iter()
            .filter(|l| l.cert_key(config).is_none())
            .all(|l| l.mapping.bind.is_some_and(|ip| ip.is_loopback()));
        let bind = local_only.then(|| IpAddr::from([127, 0, 0, 1]));
        listeners.push(ListenerSpec {
            key: (bind, 0),
            listen: "the page for trusting ferry's local CA".into(),
            state: ListenerState {
                https: None,
                log: log.clone(),
                redirect: false,
                redirect_to: None,
                trust_page: Some(page),
                acme: None,
                handshake_timeout: config.advanced.handshake_timeout,
                idle_timeout: config.advanced.idle_timeout,
            },
            kind: Kind::Trust,
        });
    }

    let upstreams = config.listeners.len() as u64;
    let max_connections = match config.advanced.max_connections {
        Some(n) => n,
        None => {
            let fds = net::fd_limit();
            let n = default_max_connections(fds, upstreams);
            if n < 1000 {
                warnings.push(format!(
                    "ferry can only open {fds} files (ulimit -n), so it allows {n} \
                     connections at once; raise the limit for a busy site \
                     (LimitNOFILE= under systemd)"
                ));
            }
            n
        }
    };

    if config.advanced.rotate_logs.is_some() && crate::rotate::files(config).is_empty() {
        warnings.push(
            "rotate_logs is set, but neither log goes to a file, so there's nothing to \
             rotate; set access_log or error_log to a file (or --access-log, --error-log)"
                .into(),
        );
    }

    if errors.is_empty() {
        Ok(Plan {
            listeners,
            log,
            warnings,
            local_ca,
            trust_port: None,
            max_connections,
            expiries,
            acme_webroot,
        })
    } else {
        errors.dedup();
        Err(errors)
    }
}

/// The warning for a listed host that the listener's certificate doesn't
/// have a name for.
pub fn uncovered_warning(host: &str, cert: &std::path::Path) -> String {
    format!(
        "{host} isn't one of the names on {}, so browsers will refuse to connect to it; \
         get a certificate that includes it",
        cert.display()
    )
}

/// A warning if the certificate at `path` has expired or soon will.
pub fn expiry_warning(path: &std::path::Path, not_after: i64) -> Option<String> {
    match tls::expiry(path, not_after, crate::date::now()) {
        Ok(soon) => soon,
        Err(expired) => Some(format!("{expired}; clients will refuse it")),
    }
}

/// Upstream connections kept open between requests, per upstream.
pub const POOL_SIZE: usize = 32;

/// Connections that fit in the open-file limit, leaving room for logs,
/// listening sockets and each upstream's pool of idle connections.
fn default_max_connections(fd_limit: u64, upstreams: u64) -> usize {
    let reserved = 64 + upstreams * POOL_SIZE as u64;
    usize::try_from(fd_limit.saturating_sub(reserved).max(16)).unwrap_or(usize::MAX)
}

pub type Sockets = HashMap<ListenKey, std::net::TcpListener>;

/// Binds sockets for every listener in `specs` whose key isn't in `skip`.
/// Fails if any required listener can't be bound; optional ones that can't
/// are returned as warnings.
pub fn bind<'a>(
    specs: impl IntoIterator<Item = &'a ListenerSpec>,
    skip: impl Fn(&ListenKey) -> bool,
) -> Result<(Sockets, Vec<String>), Vec<String>> {
    let mut sockets = HashMap::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for spec in specs {
        if skip(&spec.key) {
            continue;
        }
        match net::bind(spec.key.0, spec.key.1) {
            Ok(s) => {
                sockets.insert(spec.key, s);
            }
            Err(e) if spec.kind == Kind::Trust => warnings.push(format!(
                "can't serve the page for trusting ferry's local CA: {e}"
            )),
            Err(e) => errors.push(net::bind_error(&spec.listen, spec.key.1, &e)),
        }
    }
    if errors.is_empty() {
        Ok((sockets, warnings))
    } else {
        Err(errors)
    }
}

struct Running {
    state: Arc<RwLock<Arc<ListenerState>>>,
    stop: CancellationToken,
}

/// The set of running listeners.
pub struct Server {
    running: HashMap<ListenKey, Running>,
    shutdown: CancellationToken,
    tracker: TaskTracker,
    limit: Arc<Limit>,
}

impl Server {
    pub fn new() -> Server {
        Server {
            running: HashMap::new(),
            shutdown: CancellationToken::new(),
            tracker: TaskTracker::new(),
            limit: Limit::new(0),
        }
    }

    /// Makes the running listeners match `specs`: starts new ones (using
    /// `sockets` already bound for them), updates existing ones in place, and
    /// stops ones no longer wanted. Must be called within a tokio runtime.
    pub fn apply(
        &mut self,
        specs: Vec<ListenerSpec>,
        mut sockets: HashMap<ListenKey, std::net::TcpListener>,
        max_connections: usize,
    ) -> io::Result<()> {
        let wanted: Vec<ListenKey> = specs.iter().map(|s| s.key).collect();
        for (key, running) in self.running.extract_if(|key, _| !wanted.contains(key)) {
            tracing::debug!("stopped listening on port {}", key.1);
            running.stop.cancel();
        }

        for spec in specs {
            let state = Arc::new(spec.state);
            if let Some(running) = self.running.get(&spec.key) {
                *running.state.write().unwrap() = state;
                continue;
            }
            let Some(socket) = sockets.remove(&spec.key) else {
                assert!(
                    spec.kind == Kind::Trust,
                    "a socket is bound for every required listener"
                );
                continue;
            };
            let listener = TcpListener::from_std(socket)?;
            let running = Running {
                state: Arc::new(RwLock::new(state)),
                stop: CancellationToken::new(),
            };
            tokio::spawn(accept_loop(
                listener,
                running.state.clone(),
                running.stop.clone(),
                self.shutdown.clone(),
                self.tracker.clone(),
                self.limit.clone(),
            ));
            self.running.insert(spec.key, running);
        }
        self.limit.resize(max_connections);
        Ok(())
    }

    pub fn is_running(&self, key: &ListenKey) -> bool {
        self.running.contains_key(key)
    }

    /// Stops accepting connections and waits up to `grace` for in-flight
    /// requests to finish. Returns early if `force` resolves.
    pub async fn shutdown(self, grace: Duration, force: impl Future<Output = ()>) {
        self.shutdown.cancel();
        self.tracker.close();
        tokio::select! {
            _ = self.tracker.wait() => {}
            _ = tokio::time::sleep(grace) => {
                tracing::warn!("{} connection(s) still open after {grace:?}; closing them", self.tracker.len());
            }
            _ = force => {}
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<RwLock<Arc<ListenerState>>>,
    stop: CancellationToken,
    shutdown: CancellationToken,
    tracker: TaskTracker,
    limit: Arc<Limit>,
) {
    let mut failures = RateLimited::default();
    loop {
        let (stream, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            _ = shutdown.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(e) => {
                    // Usually running out of file descriptors, from
                    // something other than connections; back off.
                    if let Some(more) = failures.due() {
                        tracing::error!("accept failed: {e}{more}");
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        // Waiting for room before accepting the next one leaves the rest
        // queued in the kernel, rather than failing for lack of file
        // descriptors.
        let permit = tokio::select! {
            _ = stop.cancelled() => return,
            _ = shutdown.cancelled() => return,
            permit = limit.acquire() => permit,
        };
        let state = state.read().unwrap().clone();
        tracker.spawn(handle_connection(
            stream,
            net::canonical(peer),
            state,
            shutdown.clone(),
            tracker.clone(),
            (limit.clone(), permit),
        ));
    }
}

/// Lets a repeated message through once a minute, saying how many were held
/// back in between.
#[derive(Default)]
struct RateLimited {
    last: Option<Instant>,
    held: u64,
}

impl RateLimited {
    /// `Some` with a suffix for the message when it's due, else `None`.
    fn due(&mut self) -> Option<String> {
        if self
            .last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            self.held += 1;
            return None;
        }
        self.last = Some(Instant::now());
        let more = match std::mem::take(&mut self.held) {
            0 => String::new(),
            n => format!(" (and {n} more times in the last minute)"),
        };
        Some(more)
    }
}

/// Caps the connections open at once, to clients and upstreams together, so
/// ferry doesn't run out of file descriptors. Can be resized on reload.
pub struct Limit {
    sem: Arc<Semaphore>,
    state: Mutex<LimitState>,
}

struct LimitState {
    size: usize,
    /// Permits to drop as they come back, after shrinking below what's in
    /// use.
    debt: usize,
    full: RateLimited,
}

/// Room for one connection, given back when dropped.
pub struct Permit {
    permit: Option<OwnedSemaphorePermit>,
    limit: Arc<Limit>,
}

impl Limit {
    fn new(size: usize) -> Arc<Limit> {
        Arc::new(Limit {
            sem: Arc::new(Semaphore::new(size)),
            state: Mutex::new(LimitState {
                size,
                debt: 0,
                full: RateLimited::default(),
            }),
        })
    }

    fn resize(&self, size: usize) {
        let mut state = self.state.lock().unwrap();
        if size >= state.size {
            let grow = size - state.size;
            let repaid = grow.min(state.debt);
            state.debt -= repaid;
            self.sem.add_permits(grow - repaid);
        } else {
            let shrink = state.size - size;
            state.debt += shrink - self.sem.forget_permits(shrink);
        }
        state.size = size;
    }

    /// Waits for room for a connection.
    async fn acquire(self: &Arc<Self>) -> Permit {
        if let Some(permit) = self.try_acquire() {
            return permit;
        }
        let permit = self
            .sem
            .clone()
            .acquire_owned()
            .await
            .expect("never closed");
        self.permit(permit)
    }

    /// Room for a connection, if there is some now.
    pub fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
        match self.sem.clone().try_acquire_owned() {
            Ok(permit) => Some(self.permit(permit)),
            Err(_) => {
                let mut state = self.state.lock().unwrap();
                let size = state.size;
                if let Some(more) = state.full.due() {
                    tracing::warn!(
                        "{size} connections open, ferry's limit (max_connections): new \
                         clients wait, and requests that need an upstream connection \
                         get 503{more}"
                    );
                }
                None
            }
        }
    }

    fn permit(self: &Arc<Self>, permit: OwnedSemaphorePermit) -> Permit {
        Permit {
            permit: Some(permit),
            limit: self.clone(),
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.limit.state.lock().unwrap();
        if state.debt > 0
            && let Some(permit) = self.permit.take()
        {
            state.debt -= 1;
            permit.forget();
        }
    }
}

/// TLS records start with this byte (a handshake record); plain HTTP never
/// does, since requests start with a method name.
const TLS_HANDSHAKE: u8 = 0x16;

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<ListenerState>,
    shutdown: CancellationToken,
    tracker: TaskTracker,
    (limit, permit): (Arc<Limit>, Permit),
) {
    // The trust page is for devices on this machine's networks; nobody on
    // the internet has any business with it.
    if state.trust_page.is_some() && !net::is_private(peer.ip()) {
        return;
    }
    let _ = stream.set_nodelay(true);
    // So the kernel notices peers that vanished without closing, such as a
    // phone that left the network mid-WebSocket.
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    let mut first = [0u8; 1];
    match tokio::time::timeout(state.handshake_timeout, stream.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }

    let Some(https) = &state.https else {
        serve_plain(stream, peer, &state).await;
        return;
    };
    if first[0] != TLS_HANDSHAKE {
        serve_plain(stream, peer, &state).await;
        return;
    }

    let tls = match tokio::time::timeout(state.handshake_timeout, https.tls.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            tracing::debug!("TLS handshake with {peer} failed: {e}");
            return;
        }
        Err(_) => {
            tracing::debug!("TLS handshake with {peer} timed out");
            return;
        }
    };

    let activity = Arc::new(Activity::new());
    let io = TokioIo::new(tls);
    let routes = https.routes.clone();
    let log = state.log.clone();
    let requests = activity.clone();
    let idle = state.idle_timeout;
    let client = Arc::new(proxy::Peer {
        peer,
        idle,
        shutdown: shutdown.clone(),
        tracker,
        limit,
        _permit: permit,
    });
    let service = service_fn(move |req: Request<Incoming>| {
        let routes = routes.clone();
        let log = log.clone();
        let client = client.clone();
        let progress = requests.start();
        async move { Ok::<_, Infallible>(proxy::handle(&routes, req, &client, &log, progress).await) }
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    // hyper's header timer also runs while an HTTP/1.1 connection waits for
    // its next request, so it's the idle timeout there. The first request
    // gets `handshake_timeout`, below.
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(idle);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)));
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);

    // Close the connection if no request arrives in time, when it's been idle
    // too long, when a request stops making progress, or on shutdown. Idle
    // and shutdown closes are graceful: in-flight requests finish first.
    let mut closing = false;
    let mut hard_deadline: Option<Instant> = None;
    loop {
        let due = activity.due(state.handshake_timeout, idle);
        let wake = match due {
            Due::Idle(_) if closing => None,
            Due::FirstRequest(at) | Due::Idle(at) | Due::Stalled(at) => Some(at),
        };
        tokio::select! {
            result = conn.as_mut() => {
                if let Err(e) = result {
                    tracing::debug!("connection from {peer}: {e}");
                }
                return;
            }
            _ = shutdown.cancelled(), if !closing => {
                closing = true;
                conn.as_mut().graceful_shutdown();
            }
            _ = sleep_until_ms(wake) => {
                match activity.due(state.handshake_timeout, idle) {
                    Due::FirstRequest(at) if now_ms() >= at => {
                        tracing::debug!("connection from {peer}: no request within the handshake timeout");
                        return;
                    }
                    Due::Stalled(at) if now_ms() >= at => {
                        tracing::debug!("connection from {peer}: a request made no progress; closing");
                        return;
                    }
                    Due::Idle(at) if now_ms() >= at && !closing => {
                        closing = true;
                        // A client that stops reading could hold a graceful
                        // close open forever.
                        hard_deadline = Instant::now().checked_add(state.handshake_timeout);
                        conn.as_mut().graceful_shutdown();
                    }
                    _ => {}
                }
            }
            _ = activity.changed.notified() => {}
            _ = sleep_until(hard_deadline) => return,
        }
    }
}

/// Sleeps until `at` (milliseconds on the [`now_ms`] clock), or forever.
async fn sleep_until_ms(at: Option<u64>) {
    match at {
        Some(at) => tokio::time::sleep(Duration::from_millis(at.saturating_sub(now_ms()))).await,
        None => std::future::pending().await,
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

/// Answers plain HTTP: the page for trusting the local CA on its own port,
/// ACME challenges on the HTTP side of a pair, otherwise a redirect to
/// HTTPS or a short explanation.
async fn serve_plain(stream: TcpStream, peer: SocketAddr, state: &ListenerState) {
    let redirect = state.redirect;
    let redirect_to = state.redirect_to;
    let log = state.log.clone();
    let trust_page = state.trust_page.clone();
    let acme = state.acme.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let log = log.clone();
        let trust_page = trust_page.clone();
        let acme = acme.clone();
        async move {
            let pending = Pending::new(&req, peer);
            let challenge = match &acme {
                Some(webroot) => webroot.respond(&req).await,
                None => None,
            };
            let (resp, upstream) = match (trust_page, challenge) {
                (Some(page), _) => (page.respond(&req, peer.ip()), "ferry"),
                (None, Some(resp)) => (resp, "acme"),
                (None, None) => (redirect_response(&req, redirect, redirect_to), "redirect"),
            };
            let id = HeaderValue::from_static("-");
            Ok::<_, Infallible>(pending.finish(resp, log, &id, upstream.into()))
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(state.handshake_timeout)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// Redirects a plain HTTP request to the same URL over HTTPS: on the same
/// port, or with `to_port` on that one (`:80` → `:443`, which URLs leave out).
pub fn redirect_response<B>(
    req: &Request<B>,
    enabled: bool,
    to_port: Option<u16>,
) -> Response<Body> {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| match to_port {
            None => h.to_string(),
            Some(443) => strip_port(h).to_string(),
            Some(port) => format!("{}:{port}", strip_port(h)),
        });
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let html = req
        .headers()
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));

    match host {
        Some(host) if enabled => {
            let location = format!("https://{host}{path}");
            match HeaderValue::from_str(&location) {
                Ok(location) => {
                    let mut resp = error_page(
                        StatusCode::PERMANENT_REDIRECT,
                        "This site is served over HTTPS.",
                        html,
                    );
                    resp.headers_mut().insert(LOCATION, location);
                    resp
                }
                Err(_) => error_page(StatusCode::BAD_REQUEST, "invalid Host header", html),
            }
        }
        Some(host) => error_page(
            StatusCode::BAD_REQUEST,
            &format!("This port only speaks HTTPS. Try https://{host}{path}"),
            html,
        ),
        None => error_page(
            StatusCode::BAD_REQUEST,
            "This port only speaks HTTPS.",
            html,
        ),
    }
}

/// `example.com:80` → `example.com`; `[::1]:80` → `[::1]`.
fn strip_port(host: &str) -> &str {
    match host.rfind(':') {
        Some(i) if !host[i..].contains(']') => &host[..i],
        _ => host,
    }
}

/// Milliseconds since ferry started, for timeouts.
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// What's happening on one client connection, for its timeouts. Activity is
/// counted per request (requests arriving, response headers, body bytes in
/// either direction), not per socket read or write, so HTTP/2 keep-alive
/// pings don't keep an idle connection open.
pub struct Activity {
    opened: u64,
    state: Mutex<ActivityState>,
    /// Woken when a request starts or finishes, which can bring the next
    /// deadline forward.
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct ActivityState {
    /// Requests that may still be in flight.
    requests: Vec<Weak<Progress>>,
    /// When the last request finished; `None` before the first.
    last_done: Option<u64>,
}

/// What a connection is waiting for, and when it's due (on the [`now_ms`]
/// clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// No request has arrived yet.
    FirstRequest(u64),
    /// No requests are in flight.
    Idle(u64),
    /// The longest a request in flight can go without progress.
    Stalled(u64),
}

impl Activity {
    fn new() -> Activity {
        Activity {
            opened: now_ms(),
            state: Mutex::new(ActivityState::default()),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Records a request starting. It's in flight until the returned value
    /// and every clone of it are dropped.
    fn start(self: &Arc<Self>) -> Arc<Progress> {
        let progress = Arc::new(Progress {
            last: AtomicU64::new(now_ms()),
            conn: self.clone(),
        });
        let mut state = self.state.lock().unwrap();
        state.requests.retain(|r| r.strong_count() > 0);
        state.requests.push(Arc::downgrade(&progress));
        drop(state);
        self.changed.notify_one();
        progress
    }

    fn due(&self, handshake: Duration, idle: Duration) -> Due {
        let (handshake, idle) = (millis(handshake), millis(idle));
        let mut state = self.state.lock().unwrap();
        state.requests.retain(|r| r.strong_count() > 0);
        let oldest = state
            .requests
            .iter()
            .filter_map(Weak::upgrade)
            .map(|p| p.last.load(Ordering::Relaxed))
            .min();
        match (oldest, state.last_done) {
            // A request waiting on its upstream gets `idle` before it's
            // answered 504; this leaves time for that.
            (Some(last), _) => Due::Stalled(last.saturating_add(idle).saturating_add(handshake)),
            (None, Some(done)) => Due::Idle(done.saturating_add(idle)),
            (None, None) => Due::FirstRequest(self.opened.saturating_add(handshake)),
        }
    }
}

/// One request's progress. Body frames and the response's arrival update it.
pub struct Progress {
    last: AtomicU64,
    conn: Arc<Activity>,
}

impl Progress {
    pub fn touch(&self) {
        self.last.store(now_ms(), Ordering::Relaxed);
    }

    /// When the request last made progress, on the [`now_ms`] clock.
    pub fn last(&self) -> u64 {
        self.last.load(Ordering::Relaxed)
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.conn.state.lock().unwrap().last_done = Some(now_ms());
        self.conn.changed.notify_one();
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn config(args: &[&str]) -> (std::path::PathBuf, Config) {
        let dir = std::env::temp_dir().join(format!("ferry-srv-{}", crate::proxy::random_id(12)));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = crate::tls::tests::write_test_cert(&dir, "t");
        let mut argv = vec![
            "ferry".to_string(),
            ck.cert.display().to_string(),
            ck.key.display().to_string(),
        ];
        argv.extend(args.iter().map(|s| s.to_string()));
        let cli = crate::cli::Cli::try_parse_from(argv).unwrap();
        (dir, Config::load(&cli).unwrap())
    }

    fn keys(args: &[&str]) -> Vec<(ListenKey, bool)> {
        let (dir, config) = config(args);
        let plan = build(&config).unwrap();
        let _ = std::fs::remove_dir_all(dir);
        plan.listeners
            .iter()
            .map(|l| (l.key, l.kind != Kind::App))
            .collect()
    }

    #[test]
    fn only_the_ports_named_are_opened() {
        assert_eq!(keys(&["443:3000"]), vec![((None, 443), false)]);
        assert_eq!(
            keys(&["80/443:3000"]),
            vec![((None, 443), false), ((None, 80), true)]
        );
        let lo = Some("127.0.0.1".parse().unwrap());
        assert_eq!(
            keys(&["127.0.0.1:8080/8443:3000"]),
            vec![((lo, 8443), false), ((lo, 8080), true)]
        );
        // --no-redirect is about plain HTTP on HTTPS ports; a redirect port
        // asked for by name still redirects.
        assert_eq!(
            keys(&["--no-redirect", "80/443:3000"]),
            vec![((None, 443), false), ((None, 80), true)]
        );
    }

    fn redirect(host: &str, path: &str, to_port: Option<u16>) -> (u16, Option<String>) {
        let req = Request::builder()
            .uri(path)
            .header(HOST, host)
            .body(())
            .unwrap();
        let resp = redirect_response(&req, true, to_port);
        let location = resp
            .headers()
            .get(LOCATION)
            .map(|l| l.to_str().unwrap().to_string());
        (resp.status().as_u16(), location)
    }

    #[test]
    fn redirect_locations() {
        assert_eq!(
            redirect("localhost:6005", "/a?b", None),
            (308, Some("https://localhost:6005/a?b".into()))
        );
        assert_eq!(
            redirect("example.com", "/", Some(443)),
            (308, Some("https://example.com/".into()))
        );
        assert_eq!(
            redirect("example.com:80", "/x", Some(443)),
            (308, Some("https://example.com/x".into()))
        );
        assert_eq!(
            redirect("localhost:8080", "/x", Some(8443)),
            (308, Some("https://localhost:8443/x".into()))
        );
        assert_eq!(
            redirect("[::1]:8080", "/", Some(8443)),
            (308, Some("https://[::1]:8443/".into()))
        );
    }

    #[tokio::test]
    async fn the_connection_limit_resizes_while_in_use() {
        let limit = Limit::new(2);
        let a = limit.try_acquire().unwrap();
        let b = limit.try_acquire().unwrap();
        assert!(limit.try_acquire().is_none());

        // Shrinking below what's in use takes effect as places come back.
        limit.resize(1);
        drop(a);
        assert!(limit.try_acquire().is_none());
        drop(b);
        let c = limit.try_acquire().unwrap();
        assert!(limit.try_acquire().is_none());

        // Growing again repays that first.
        limit.resize(3);
        let d = limit.try_acquire().unwrap();
        let e = limit.try_acquire().unwrap();
        assert!(limit.try_acquire().is_none());
        drop((c, d, e));
        assert_eq!(limit.sem.available_permits(), 3);
    }

    #[test]
    fn default_connection_limit_fits_the_open_file_limit() {
        assert_eq!(default_max_connections(10240, 1), 10240 - 64 - 32);
        assert_eq!(default_max_connections(256, 2), 128);
        assert_eq!(default_max_connections(64, 1), 16);
    }

    #[test]
    fn strips_ports() {
        assert_eq!(strip_port("example.com:80"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
        assert_eq!(strip_port("[::1]:80"), "[::1]");
        assert_eq!(strip_port("[::1]"), "[::1]");
    }
}
