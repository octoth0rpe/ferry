mod common;

use common::*;

/// A self-signed certificate for localhost, standing in for your own.
fn own_cert(dir: &TempDir) -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (c, k) = (dir.path("c.pem"), dir.path("k.pem"));
    std::fs::write(&c, cert.cert.pem()).unwrap();
    std::fs::write(&k, cert.signing_key.serialize_pem()).unwrap();
    (c.display().to_string(), k.display().to_string())
}

/// Starts ferry on an `HTTP/HTTPS` pair with your own certificate and
/// `advanced` as the config file's `[advanced]` table; returns the ports.
fn start_pair(dir: &TempDir, upstream: u16, advanced: &str) -> (Ferry, u16, u16) {
    let (cert, key) = own_cert(dir);
    let (http, https) = (free_port(), free_port());
    let config = dir.path("ferry.toml");
    std::fs::write(
        &config,
        format!(
            "cert = {cert:?}\nkey = {key:?}\n\n[[proxy]]\nlisten = \"{http}/{https}\"\n\
             upstream = {upstream}\n\n[advanced]\n{advanced}\n"
        ),
    )
    .unwrap();
    let ferry = Ferry::start(&["-c", config.to_str().unwrap()], https);
    ferry.wait_for_port(http);
    (ferry, http, https)
}

/// The `Strict-Transport-Security` values of a response to `url`.
async fn hsts(client: &reqwest::Client, url: &str) -> Vec<String> {
    let resp = client.get(url).send().await.unwrap();
    let values = resp.headers().get_all("strict-transport-security");
    values
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_real_site_sends_hsts_over_https_only() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let dir = TempDir::new();
    let (_ferry, http, https) = start_pair(&dir, up, "");

    for http2 in [false, true] {
        let got = hsts(&client(http2), &format!("https://localhost:{https}/")).await;
        assert_eq!(got, ["max-age=31536000"], "http2: {http2}");
    }
    // Browsers ignore HSTS over plain HTTP (RFC 6797), so the redirects
    // don't send it: neither the HTTP port's nor the HTTPS port's own.
    for port in [http, https] {
        let resp = plain_client()
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 308);
        assert!(
            !resp.headers().contains_key("strict-transport-security"),
            "{port}"
        );
    }
}

#[tokio::test]
async fn error_pages_send_hsts_too() {
    let dir = TempDir::new();
    let (_ferry, _, https) = start_pair(&dir, free_port(), "");
    let resp = client(false)
        .get(format!("https://localhost:{https}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.headers()["strict-transport-security"],
        "max-age=31536000"
    );
}

#[tokio::test]
async fn the_upstreams_own_hsts_is_passed_on() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let dir = TempDir::new();
    let (_ferry, _, https) = start_pair(&dir, up, "");
    let url = format!("https://localhost:{https}/page?len=10&hsts=max-age=60");
    assert_eq!(hsts(&client(false), &url).await, ["max-age=60"]);
}

#[tokio::test]
async fn no_hsts_with_the_local_ca() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let (http, https) = (free_port(), free_port());
    let ferry = Ferry::start(&[&format!("{http}/{https}:{up}")], https);
    ferry.wait_for_port(http);
    let url = format!("https://localhost:{https}/");
    let resp = client(false).get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(!resp.headers().contains_key("strict-transport-security"));
}

#[tokio::test]
async fn no_hsts_without_an_http_port() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let dir = TempDir::new();
    let (cert, key) = own_cert(&dir);
    let port = free_port();
    let _ferry = Ferry::start(&[&cert, &key, &format!("{port}:{up}")], port);
    let resp = client(false)
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(!resp.headers().contains_key("strict-transport-security"));
}

#[tokio::test]
async fn hsts_can_be_turned_off_or_changed() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let dir = TempDir::new();
    let (_ferry, _, https) = start_pair(&dir, up, "hsts = false");
    let url = format!("https://localhost:{https}/");
    assert!(hsts(&client(false), &url).await.is_empty());

    let dir = TempDir::new();
    let value = "max-age=63072000; includeSubDomains";
    let (_ferry, _, https) = start_pair(&dir, up, &format!("hsts = {value:?}"));
    let url = format!("https://localhost:{https}/");
    assert_eq!(hsts(&client(false), &url).await, [value]);
}

#[test]
fn an_invalid_hsts_value_is_refused() {
    let dir = TempDir::new();
    let config = dir.path("ferry.toml");
    std::fs::write(
        &config,
        "[[proxy]]\nlisten = 1\nupstream = 2\n\n[advanced]\nhsts = \"max-age=forever\"\n",
    )
    .unwrap();
    let (code, _, err) = run_ferry(&["-c", config.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    let expected = format!(
        "{}:6: hsts: max-age must be a whole number of seconds, not \"forever\"; \
         use e.g. \"max-age=31536000; includeSubDomains\"",
        config.display()
    );
    assert!(err.contains(&expected), "{err}");
}
