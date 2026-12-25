//! Several sites on one port, chosen by the host name each request is for.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WWW: &str = "www.example.test";
const DOCS: &str = "docs.example.test";

/// A self-signed certificate for `names`; returns the cert and key paths.
fn cert_for(dir: &TempDir, names: &[&str]) -> (String, String) {
    let names = names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let (c, k) = (dir.path("c.pem"), dir.path("k.pem"));
    std::fs::write(&c, cert.cert.pem()).unwrap();
    std::fs::write(&k, cert.signing_key.serialize_pem()).unwrap();
    (c.display().to_string(), k.display().to_string())
}

/// Two sites on one `HTTP/HTTPS` pair: `www` (and the bare domain) to `www_up`,
/// `docs` to `docs_up`. `sites` limits which are configured.
struct Sites {
    http: u16,
    https: u16,
    www_up: u16,
    docs_up: u16,
    cert: (String, String),
    acme: String,
}

impl Sites {
    fn new(dir: &TempDir, www_up: u16, docs_up: u16) -> Sites {
        let acme = dir.path("acme");
        std::fs::create_dir_all(acme.join(".well-known/acme-challenge")).unwrap();
        Sites {
            http: free_port(),
            https: free_port(),
            www_up,
            docs_up,
            cert: cert_for(dir, &["example.test", WWW, DOCS]),
            acme: acme.display().to_string(),
        }
    }

    /// The config file text, with the docs site or without it.
    fn config(&self, with_docs: bool) -> String {
        let (cert, key) = &self.cert;
        let listen = format!("{}/{}", self.http, self.https);
        let mut toml = format!(
            "cert = {cert:?}\nkey = {key:?}\n\n[[proxy]]\nlisten = {listen:?}\n\
             hosts = [\"example.test\", \"{WWW}\"]\nupstream = {}\n",
            self.www_up
        );
        if with_docs {
            toml += &format!(
                "\n[[proxy]]\nlisten = {listen:?}\nhosts = [\"{DOCS}\"]\nupstream = {}\n",
                self.docs_up
            );
        }
        toml + &format!("\n[advanced]\nacme_webroot = {:?}\n", self.acme)
    }

    fn start(&self, dir: &TempDir, with_docs: bool) -> (Ferry, String) {
        let path = dir.path("ferry.toml");
        std::fs::write(&path, self.config(with_docs)).unwrap();
        let path = path.display().to_string();
        let ferry = Ferry::start(&["-c", &path], self.https);
        ferry.wait_for_port(self.http);
        (ferry, path)
    }
}

/// Starts ferry with both sites: `www` in front of a test upstream, `docs`
/// in front of a port nothing listens on, so its answer (a 502 naming that
/// port) shows which upstream a request went to.
async fn start_sites(dir: &TempDir) -> (Ferry, Sites) {
    let www_up = tcp_upstream("127.0.0.1:0").await;
    let sites = Sites::new(dir, www_up, free_port());
    let (ferry, _) = sites.start(dir, true);
    (ferry, sites)
}

/// Opens a TLS connection to ferry offering `alpn`.
async fn connect(port: u16, alpn: &[u8]) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config(&[alpn])));
    connector
        .connect(ServerName::try_from(WWW).unwrap(), tcp)
        .await
        .unwrap()
}

/// GETs `path` for `host` over a new HTTP/1.1 connection; the status and body.
async fn get_http1(port: u16, host: &str, path: &str) -> (u16, String) {
    let tls = connect(port, b"http/1.1").await;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = http::Request::get(path)
        .header("host", host)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// An HTTP/2 connection; requests name their host in `:authority`.
async fn http2(port: u16) -> hyper::client::conn::http2::SendRequest<Empty<bytes::Bytes>> {
    let tls = connect(port, b"h2").await;
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    send
}

async fn get_http2(
    send: &mut hyper::client::conn::http2::SendRequest<Empty<bytes::Bytes>>,
    url: &str,
) -> (u16, String) {
    let req = http::Request::get(url)
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// What a request routed to the docs site gets: a 502 naming its upstream.
fn reached_docs(sites: &Sites, (status, body): &(u16, String)) -> bool {
    *status == 502
        && body.contains(&format!(
            "nothing is listening on localhost:{}",
            sites.docs_up
        ))
}

#[tokio::test]
async fn each_request_goes_to_the_site_its_host_names() {
    let dir = TempDir::new();
    let (_ferry, sites) = start_sites(&dir).await;
    let port = sites.https;

    for host in [
        WWW.to_string(),
        "example.test".to_string(),
        format!("WWW.Example.test.:{port}"),
    ] {
        let got = get_http1(port, &host, "/").await;
        assert_eq!(got, (200, "hello from upstream".into()), "{host}");
    }
    let got = get_http1(port, DOCS, "/").await;
    assert!(reached_docs(&sites, &got), "{got:?}");

    // The upstream gets the Host the client sent.
    let (_, headers) = get_http1(port, &format!("{WWW}:{port}"), "/headers").await;
    assert!(
        headers.contains(&format!("\nhost: {WWW}:{port}\n")),
        "{headers}"
    );
}

#[tokio::test]
async fn one_http2_connection_reaches_every_site() {
    // Browsers send requests for every name on the certificate down one
    // HTTP/2 connection, so the site is chosen per request.
    let dir = TempDir::new();
    let (_ferry, sites) = start_sites(&dir).await;
    let port = sites.https;
    let mut send = http2(port).await;

    let got = get_http2(&mut send, &format!("https://{WWW}:{port}/")).await;
    assert_eq!(got, (200, "hello from upstream".into()));
    let got = get_http2(&mut send, &format!("https://{DOCS}:{port}/")).await;
    assert!(reached_docs(&sites, &got), "{got:?}");
    let got = get_http2(&mut send, &format!("https://{WWW}:{port}/")).await;
    assert_eq!(got, (200, "hello from upstream".into()));
}

#[tokio::test]
async fn a_host_no_site_names_gets_421() {
    let dir = TempDir::new();
    let (_ferry, sites) = start_sites(&dir).await;
    let port = sites.https;

    let (status, body) = get_http1(port, "other.test", "/").await;
    assert_eq!(status, 421);
    assert!(
        body.contains("This address doesn't serve other.test."),
        "{body}"
    );
    // It doesn't tell strangers which names it does serve.
    assert!(!body.contains("example.test"), "{body}");

    let mut send = http2(port).await;
    let (status, _) = get_http2(&mut send, &format!("https://other.test:{port}/")).await;
    assert_eq!(status, 421);
    // An IP address is a host like any other: not listed, so 421.
    let (status, _) = get_http2(&mut send, &format!("https://127.0.0.1:{port}/")).await;
    assert_eq!(status, 421);
}

#[tokio::test]
async fn an_unknown_host_is_redirected_where_the_config_says() {
    let dir = TempDir::new();
    let www_up = tcp_upstream("127.0.0.1:0").await;
    let sites = Sites::new(&dir, www_up, free_port());
    let port = sites.https;
    let home = format!("https://{WWW}/welcome");
    let path = dir.path("ferry.toml");
    let toml = sites.config(true)
        + &format!(
            "\n[unknown_hosts]\n\"*.example.test\" = {home:?}\n\
             \"*.other.test\" = \"https://gone.example.test/\"\n"
        );
    std::fs::write(&path, toml).unwrap();
    let _ferry = Ferry::start(&["-c", &path.display().to_string()], port);

    let mut send = http2(port).await;
    let mut ask = async |method: &str, host: &str| {
        let req = http::Request::builder()
            .method(method)
            .uri(format!("https://{host}:{port}/a?b=c"))
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = send.send_request(req).await.unwrap();
        let location = resp.headers().get("location");
        let location = location.map(|l| l.to_str().unwrap().to_string());
        (resp.status().as_u16(), location)
    };

    // To the URL as written: the path asked for isn't carried over.
    for host in ["wwwww.example.test", "WWWWW.Example.test."] {
        assert_eq!(ask("GET", host).await, (302, Some(home.clone())), "{host}");
    }
    assert_eq!(
        ask("POST", "wwwww.example.test").await,
        (302, Some(home.clone()))
    );
    // Each wildcard has its own URL.
    assert_eq!(
        ask("GET", "a.other.test").await,
        (302, Some("https://gone.example.test/".into()))
    );
    // The sites themselves are served as before, the bare domain too.
    assert_eq!(ask("GET", DOCS).await.0, 502);
    assert_ne!(ask("GET", WWW).await.0, 302);
    assert_ne!(ask("GET", "example.test").await.0, 302);
    // A wildcard is for one label, and other names still get 421. So does a
    // name that's redirected to but not served, which would loop.
    for host in [
        "a.b.example.test",
        "other.test",
        "wwwexample.test",
        "127.0.0.1",
        "gone.example.test",
    ] {
        assert_eq!(ask("GET", host).await, (421, None), "{host}");
    }

    // HTTP/1.1 names its host in `Host` instead.
    let (status, body) = get_http1(port, "wwwww.example.test", "/").await;
    assert_eq!(status, 302);
    assert!(body.contains("There's no site at this address."), "{body}");
}

#[tokio::test]
async fn a_request_without_a_host_gets_421() {
    let dir = TempDir::new();
    let (_ferry, sites) = start_sites(&dir).await;
    let mut tls = connect(sites.https, b"http/1.1").await;
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut resp = String::new();
    tokio::time::timeout(Duration::from_secs(5), tls.read_to_string(&mut resp))
        .await
        .unwrap()
        .ok();
    assert!(resp.starts_with("HTTP/1.0 421"), "{resp}");
    assert!(resp.contains("needs a host name"), "{resp}");
}

#[tokio::test]
async fn the_http_port_redirects_every_site_and_answers_acme_for_any_host() {
    let dir = TempDir::new();
    let (_ferry, sites) = start_sites(&dir).await;
    let token = "abcDEF-123_xyz";
    std::fs::write(
        format!("{}/.well-known/acme-challenge/{token}", sites.acme),
        "token-content",
    )
    .unwrap();

    for host in [WWW, DOCS, "other.test"] {
        let resp = plain_client()
            .get(format!("http://127.0.0.1:{}/a?b=c", sites.http))
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 308, "{host}");
        assert_eq!(
            resp.headers()["location"],
            format!("https://{host}:{}/a?b=c", sites.https).as_str()
        );

        let resp = plain_client()
            .get(format!(
                "http://127.0.0.1:{}/.well-known/acme-challenge/{token}",
                sites.http
            ))
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{host}");
        assert_eq!(resp.text().await.unwrap(), "token-content");
    }
}

#[tokio::test]
async fn a_reload_adds_a_site() {
    let dir = TempDir::new();
    let www_up = tcp_upstream("127.0.0.1:0").await;
    let sites = Sites::new(&dir, www_up, free_port());
    let (ferry, path) = sites.start(&dir, false);

    let (status, _) = get_http1(sites.https, DOCS, "/").await;
    assert_eq!(status, 421);

    std::fs::write(&path, sites.config(true)).unwrap();
    ferry.signal("HUP");
    let stderr = ferry.wait_for_stderr("reloaded configuration");
    assert!(stderr.contains("reloaded configuration"), "{stderr}");

    let got = get_http1(sites.https, DOCS, "/").await;
    assert!(reached_docs(&sites, &got), "{got:?}");
    let got = get_http1(sites.https, WWW, "/").await;
    assert_eq!(got, (200, "hello from upstream".into()));
}

#[tokio::test]
async fn the_banner_shows_each_site_by_name() {
    let dir = TempDir::new();
    let (ferry, sites) = start_sites(&dir).await;
    let banner = ferry.wait_for_stderr("redirects to https");
    let p = sites.https;
    assert!(
        banner.contains(&format!(
            "  https://example.test:{p}  →  http://localhost:{}\n  https://{WWW}:{p}\n",
            sites.www_up
        )),
        "{banner}"
    );
    assert!(
        banner.contains(&format!(
            "  https://{DOCS}:{p}  →  http://localhost:{}\n",
            sites.docs_up
        )),
        "{banner}"
    );
    // One line for the pair, not one per site.
    assert_eq!(banner.matches("redirects to https").count(), 1, "{banner}");
    // The certbot command asks for the names the sites serve.
    assert!(
        banner.contains(&format!(" -d example.test -d {WWW} -d {DOCS}\n")),
        "{banner}"
    );
}

#[tokio::test]
async fn a_host_missing_from_the_certificate_is_warned_about() {
    let dir = TempDir::new();
    let www_up = tcp_upstream("127.0.0.1:0").await;
    let mut sites = Sites::new(&dir, www_up, free_port());
    sites.cert = cert_for(&dir, &["example.test", WWW]);
    let warning = format!("{DOCS} isn't one of the names on {}", sites.cert.0);

    let (ferry, path) = sites.start(&dir, true);
    let stderr = ferry.wait_for_stderr(&warning);
    assert!(stderr.contains(&warning), "{stderr}");
    assert!(!stderr.contains(&format!("{WWW} isn't one")), "{stderr}");
    drop(ferry);

    let (_, stdout, stderr) = run_ferry(&["-t", "-c", &path]);
    assert!(
        stdout.contains(&warning) || stderr.contains(&warning),
        "{stdout}\n{stderr}"
    );
}
