//! Test harness: a configurable upstream server, a running `ferry` process,
//! and an HTTPS client that accepts ferry's certificates.

#![allow(dead_code)]

use std::convert::Infallible;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

type Body = BoxBody<Bytes, hyper::Error>;

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ferry-it-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `Command` for the ferry binary, with no file descriptors but stdin,
/// stdout and stderr.
///
/// On macOS a socket is made close-on-exec only after it's created, so one
/// another test is creating at the moment of a spawn leaks into the child.
/// A leaked listener keeps its port open in the wrong process: connections
/// queue there unanswered, and are reset when that process exits.
pub fn ferry_command() -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ferry"));
    // SAFETY: close() is async-signal-safe. Tests never get near 4096 fds.
    unsafe {
        cmd.pre_exec(|| {
            for fd in 3..4096 {
                nix::libc::close(fd);
            }
            Ok(())
        });
    }
    cmd
}

/// Sends `sig` (such as `"HUP"`) to `pid`.
pub fn send_signal(pid: u32, sig: &str) {
    let sig: nix::sys::signal::Signal = format!("SIG{sig}").parse().unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), sig).unwrap();
}

/// Where test ports come from: below every system's ephemeral range (macOS
/// 49152 and up, Linux 32768 and up), so the OS never hands one of them to
/// another socket, such as a test upstream or a client's end of a
/// connection.
const TEST_PORTS: std::ops::Range<u16> = 20000..30000;

/// A port no other test is using, in this test binary or another one, and
/// that nothing on the machine listens on.
///
/// Asking the OS for port 0 and closing it isn't enough: the OS gives the
/// same numbers out again at once, to a test upstream or a client's end of a
/// connection, which then holds the port when ferry tries to bind it. So
/// ports come from [`TEST_PORTS`], and each is reserved by a lock on a file
/// named after it, which this process holds until it exits (the OS releases
/// it then, even after a crash). The lock also keeps two test runs at once,
/// such as a commit hook's and your own, apart.
pub fn free_port() -> u16 {
    use std::os::fd::AsRawFd;
    use std::sync::Mutex;
    static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let dir = std::env::temp_dir().join("ferry-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    let len = u64::from(TEST_PORTS.end - TEST_PORTS.start);
    // Each process starts at its own place, so they rarely meet.
    let start = u64::from(std::process::id()) * 97;
    for _ in 0..len {
        let n = (start + NEXT.fetch_add(1, Ordering::Relaxed)) % len;
        let port = TEST_PORTS.start + n as u16;
        let file = std::fs::File::create(dir.join(port.to_string())).unwrap();
        // SAFETY: flock on a file descriptor this function owns.
        let locked =
            unsafe { nix::libc::flock(file.as_raw_fd(), nix::libc::LOCK_EX | nix::libc::LOCK_NB) }
                == 0;
        if locked && is_unused(port) {
            HELD.lock().unwrap().push(file);
            return port;
        }
    }
    panic!("no free port in {TEST_PORTS:?}");
}

/// Whether nothing listens on `port`, on any address ferry would bind.
fn is_unused(port: u16) -> bool {
    let in_use = |addr: &str| {
        std::net::TcpListener::bind(addr).is_err_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
    };
    !in_use(&format!("0.0.0.0:{port}")) && !in_use(&format!("[::]:{port}"))
}

/// The test upstream's routes:
/// - `/headers`: the request headers, one `name: value` per line
/// - `/echo`: the request body, streamed back
/// - `/slow`: waits a second, then answers `slow`
/// - `/upgrade`: 101 Switching Protocols, then echoes raw bytes
/// - `/page?len=N&type=T&status=S&etag=E&cache-control=C&encoding=E&hsts=H`:
///   [`page_body`]`(N)`, with the given status and headers (the ETag quoted;
///   `hsts` as `Strict-Transport-Security`)
/// - anything else: `hello from upstream`
async fn upstream_service(mut req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let full = |s: String| Full::new(Bytes::from(s)).map_err(|n| match n {}).boxed();
    let resp = match req.uri().path() {
        "/headers" => {
            let mut lines = format!("method: {}\nuri: {}\n", req.method(), req.uri());
            for (k, v) in req.headers() {
                lines.push_str(&format!("{k}: {}\n", v.to_str().unwrap_or("?")));
            }
            Response::new(full(lines))
        }
        "/echo" => Response::new(req.into_body().boxed()),
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Response::new(full("slow".into()))
        }
        "/page" => {
            let mut resp = Response::builder();
            let mut len = 0;
            for (key, value) in req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .filter_map(|p| p.split_once('='))
            {
                match key {
                    "len" => len = value.parse().unwrap(),
                    "type" => resp = resp.header("content-type", value),
                    "status" => resp = resp.status(value.parse::<u16>().unwrap()),
                    "etag" => resp = resp.header("etag", format!("\"{value}\"")),
                    "cache-control" => resp = resp.header("cache-control", value),
                    "encoding" => resp = resp.header("content-encoding", value),
                    "hsts" => resp = resp.header("strict-transport-security", value),
                    _ => panic!("unknown /page parameter {key}"),
                }
            }
            resp.body(full(page_body(len))).unwrap()
        }
        "/upgrade" => {
            let on_upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let upgraded = on_upgrade.await.unwrap();
                let mut io = TokioIo::new(upgraded);
                let mut buf = [0u8; 1024];
                loop {
                    match io.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => io.write_all(&buf[..n]).await.unwrap(),
                    }
                }
            });
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "upgrade")
                .header("upgrade", "test-echo")
                .body(full(String::new()))
                .unwrap()
        }
        _ => Response::new(full("hello from upstream".into())),
    };
    Ok(resp)
}

/// `len` bytes of text.
pub fn page_body(len: usize) -> String {
    let mut body = "hello from upstream\n".repeat(len / 20 + 1);
    body.truncate(len);
    body
}

async fn serve<S>(stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service_fn(upstream_service))
        .with_upgrades()
        .await;
}

/// Starts the test upstream on a TCP address; returns its port.
pub async fn tcp_upstream(addr: &str) -> u16 {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            // A client that gives up before it's accepted fails accept()
            // (ECONNABORTED on macOS); ferry does that when it tries ::1 and
            // 127.0.0.1 for `localhost` and keeps the first to connect.
            if let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream));
            }
        }
    });
    port
}

/// Starts the test upstream on a Unix socket.
pub async fn unix_upstream(path: &Path) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream));
            }
        }
    });
}

/// A running ferry process, killed on drop.
pub struct Ferry {
    pub child: Child,
    pub home: TempDir,
    pub stderr_path: PathBuf,
    pub stdout_path: PathBuf,
}

impl Ferry {
    /// Starts ferry with `args` and waits until `wait_port` accepts
    /// connections.
    pub fn start(args: &[&str], wait_port: u16) -> Ferry {
        let ferry = Ferry::spawn(args);
        ferry.wait_for_port(wait_port);
        ferry
    }

    pub fn spawn(args: &[&str]) -> Ferry {
        Ferry::spawn_in(TempDir::new(), args)
    }

    /// Starts ferry with an existing home directory, such as one from
    /// [`Ferry::stop`].
    pub fn start_in(home: TempDir, args: &[&str], wait_port: u16) -> Ferry {
        let ferry = Ferry::spawn_in(home, args);
        ferry.wait_for_port(wait_port);
        ferry
    }

    pub fn spawn_in(home: TempDir, args: &[&str]) -> Ferry {
        let stderr_path = home.path("stderr.log");
        let stdout_path = home.path("stdout.log");
        let child = ferry_command()
            .args(args)
            .env("HOME", &home.0)
            .env("XDG_DATA_HOME", home.path("share"))
            .env("NO_COLOR", "1")
            // Log rotation reads the time from here once a test writes it
            // (`Ferry::set_clock`); until then, the system's.
            .env("FERRY_TEST_CLOCK", home.path("clock"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap();
        Ferry {
            child,
            home,
            stderr_path,
            stdout_path,
        }
    }

    pub fn wait_for_port(&self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("ferry didn't start listening on {port}:\n{}", self.stderr());
    }

    /// Kills ferry and hands back its home directory.
    pub fn stop(mut self) -> TempDir {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::mem::replace(&mut self.home, TempDir(PathBuf::new()))
    }

    /// ferry's data directory, where the local CA lives.
    pub fn data_dir(&self) -> PathBuf {
        data_dir(&self.home)
    }

    /// Waits until stderr contains `needle` (the banner is written after
    /// ferry starts listening), then returns all of it.
    pub fn wait_for_stderr(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let err = self.stderr();
            if err.contains(needle) || Instant::now() > deadline {
                return err;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    pub fn stdout(&self) -> String {
        std::fs::read_to_string(&self.stdout_path).unwrap_or_default()
    }

    /// Sets the time log rotation sees, in seconds since 1970.
    /// Sets the time ferry's log rotation reads. The file is replaced in one
    /// step, by a rename: written in place, it's empty for a moment, and
    /// ferry reading it then takes the system's time, a jump that puts its
    /// next rotation out of the test's reach.
    pub fn set_clock(&self, secs: i64) {
        let next = self.home.path("clock.next");
        std::fs::write(&next, secs.to_string()).unwrap();
        std::fs::rename(&next, self.home.path("clock")).unwrap();
    }

    pub fn signal(&self, sig: &str) {
        send_signal(self.child.id(), sig);
    }

    /// Waits for the process to exit; returns its exit code.
    pub fn wait(&mut self, timeout: Duration) -> Option<i32> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        None
    }
}

impl Drop for Ferry {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs ferry to completion (for `-t`, `--print-config`, errors).
pub fn run_ferry(args: &[&str]) -> (i32, String, String) {
    let home = TempDir::new();
    let out = ferry_command()
        .args(args)
        .env("HOME", &home.0)
        .env("XDG_DATA_HOME", home.path("share"))
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// ferry's data directory under a test home directory.
pub fn data_dir(home: &TempDir) -> PathBuf {
    match cfg!(target_os = "macos") {
        true => home.path("Library/Application Support/ferry"),
        false => home.path("share/ferry"),
    }
}

/// An HTTPS client that trusts only the CA certificate in `ca_pem`, and
/// verifies certificates the way browsers do.
pub fn ca_client(ca_pem: &Path) -> reqwest::Client {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_pem).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .no_proxy()
        .build()
        .unwrap()
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn tls_config(alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAny))
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

/// A client that offers only `groups`, in that order, and only `version`, to check what a
/// particular kind of client negotiates.
pub fn tls_config_offering(
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    version: &'static rustls::SupportedProtocolVersion,
) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups.to_vec();
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth()
}

pub fn client(http2: bool) -> reqwest::Client {
    let alpn: &[&[u8]] = if http2 { &[b"h2"] } else { &[b"http/1.1"] };
    let builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config(alpn))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    let builder = if http2 {
        builder.http2_prior_knowledge()
    } else {
        builder.http1_only()
    };
    builder.build().unwrap()
}

/// A client for plain HTTP requests.
pub fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config(&[]))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

/// Opens a raw TLS connection (HTTP/1.1 ALPN) to ferry.
pub async fn tls_connect(port: u16) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config(&[b"http/1.1"])));
    connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}
