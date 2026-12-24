mod common;

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

fn url(port: u16, path: &str) -> String {
    format!("https://localhost:{port}{path}")
}

fn unbrotli(bytes: &[u8]) -> String {
    let mut out = String::new();
    brotli::Decompressor::new(bytes, 4096)
        .read_to_string(&mut out)
        .unwrap();
    out
}

fn gunzip(bytes: &[u8]) -> String {
    let mut out = String::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_string(&mut out)
        .unwrap();
    out
}

async fn get(port: u16, path: &str, accept: Option<&str>, http2: bool) -> reqwest::Response {
    let mut req = client(http2).get(url(port, path));
    if let Some(accept) = accept {
        req = req.header("accept-encoding", accept);
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn gzips_text_for_clients_that_accept_it() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);
    let path = "/page?len=5000&type=text/html;charset=utf-8&etag=v1";

    for http2 in [false, true] {
        let resp = get(port, path, Some("gzip, deflate"), http2).await;
        assert_eq!(resp.status(), 200);
        let h = resp.headers().clone();
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(h["vary"], "Accept-Encoding");
        assert_eq!(h["etag"], "W/\"v1\"");
        assert!(!h.contains_key("content-length"), "{h:?}");
        let body = resp.bytes().await.unwrap();
        assert!(body.len() < 1000, "{}", body.len());
        assert_eq!(gunzip(&body), page_body(5000));

        // The same page for a client that doesn't accept gzip.
        let resp = get(port, path, None, http2).await;
        let h = resp.headers().clone();
        assert!(!h.contains_key("content-encoding"), "{h:?}");
        assert_eq!(h["vary"], "Accept-Encoding");
        assert_eq!(h["etag"], "\"v1\"");
        assert_eq!(resp.text().await.unwrap(), page_body(5000));
    }
}

#[tokio::test]
async fn prefers_brotli_when_offered() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);
    let path = "/page?len=5000&type=application/json";

    for http2 in [false, true] {
        let resp = get(port, path, Some("gzip, deflate, br, zstd"), http2).await;
        assert_eq!(resp.headers()["content-encoding"], "br");
        assert_eq!(unbrotli(&resp.bytes().await.unwrap()), page_body(5000));

        let resp = get(port, path, Some("br;q=0, gzip"), http2).await;
        assert_eq!(resp.headers()["content-encoding"], "gzip");
        assert_eq!(gunzip(&resp.bytes().await.unwrap()), page_body(5000));
    }
}

#[tokio::test]
async fn leaves_alone_what_shouldnt_be_compressed() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);

    for (path, len) in [
        ("/page?len=5000&type=image/png", 5000),
        ("/page?len=5000", 5000),
        ("/page?len=500&type=text/plain", 500),
        ("/page?len=5000&type=text/plain&status=206", 5000),
        (
            "/page?len=5000&type=text/plain&cache-control=public,no-transform",
            5000,
        ),
        ("/page?len=5000&type=text/event-stream", 5000),
    ] {
        let resp = get(port, path, Some("gzip"), false).await;
        assert!(!resp.headers().contains_key("content-encoding"), "{path}");
        assert_eq!(resp.text().await.unwrap(), page_body(len), "{path}");
    }

    let resp = client(false)
        .head(url(port, "/page?len=5000&type=text/plain"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert!(!resp.headers().contains_key("content-encoding"));
    assert_eq!(resp.headers()["content-length"], "5000");
}

#[tokio::test]
async fn passes_already_encoded_responses_through() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);
    let resp = get(
        port,
        "/page?len=5000&type=text/plain&encoding=br",
        Some("gzip, br"),
        false,
    )
    .await;
    assert_eq!(resp.headers()["content-encoding"], "br");
    assert_eq!(resp.headers()["content-length"], "5000");
    assert_eq!(resp.text().await.unwrap(), page_body(5000));
}

#[tokio::test]
async fn compressed_requests_reach_the_upstream_as_sent() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(page_body(5000).as_bytes()).unwrap();
    let sent = gz.finish().unwrap();
    let resp = client(false)
        .post(url(port, "/echo"))
        .header("content-encoding", "gzip")
        .body(sent.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), sent);
}

/// An upstream that sends a chunked `content_type` response in two parts,
/// the second only once `go` is notified.
async fn streaming_upstream(content_type: &'static str) -> (u16, Arc<Notify>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let go = Arc::new(Notify::new());
    let notified = go.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let go = notified.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\n\
                     transfer-encoding: chunked\r\n\r\n6\r\nfirst\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                go.notified().await;
                let _ = stream.write_all(b"7\r\nsecond\n\r\n0\r\n\r\n").await;
            });
        }
    });
    (port, go)
}

#[tokio::test]
async fn compressed_streams_arrive_as_they_go() {
    for (content_type, encoding) in [
        ("text/plain", Some("gzip")),
        ("text/plain", Some("br")),
        ("text/event-stream", None),
    ] {
        let (up, go) = streaming_upstream(content_type).await;
        let port = free_port();
        let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);

        let accept = encoding.unwrap_or("gzip, br");
        let mut resp = get(port, "/", Some(accept), false).await;
        assert_eq!(
            resp.headers()
                .get("content-encoding")
                .map(|v| v.to_str().unwrap()),
            encoding,
            "{content_type}"
        );
        // The upstream holds the second part back until the first has
        // arrived, so a ferry that waited for more before sending never
        // gets it, however slow or fast the machine.
        let first = tokio::time::timeout(Duration::from_secs(10), resp.chunk())
            .await
            .unwrap_or_else(|_| {
                panic!("{content_type} {encoding:?}: the first part didn't arrive on its own")
            })
            .unwrap()
            .unwrap();
        go.notify_one();
        let mut body = first.to_vec();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            body.extend_from_slice(&chunk);
        }
        // What arrived first decodes on its own.
        assert_eq!(decode_partial(encoding, &first), b"first\n");
        assert_eq!(decode(encoding, &body), "first\nsecond\n");
    }
}

fn decode(encoding: Option<&str>, bytes: &[u8]) -> String {
    match encoding {
        Some("gzip") => gunzip(bytes),
        Some("br") => unbrotli(bytes),
        _ => String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// Decodes the start of a compressed stream.
fn decode_partial(encoding: Option<&str>, bytes: &[u8]) -> Vec<u8> {
    match encoding {
        Some("gzip") => {
            let mut decoder = flate2::write::GzDecoder::new(Vec::new());
            decoder.write_all(bytes).unwrap();
            decoder.flush().unwrap();
            decoder.get_ref().clone()
        }
        Some("br") => {
            let mut decoder = brotli::DecompressorWriter::new(Vec::new(), 4096);
            decoder.write_all(bytes).unwrap();
            decoder.flush().unwrap();
            decoder.get_ref().clone()
        }
        _ => bytes.to_vec(),
    }
}

#[tokio::test]
async fn the_config_file_chooses_encodings_and_reloads_apply() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let dir = TempDir::new();
    let path = dir.path("ferry.toml");
    let config = |compression: &str| {
        format!(
            "[[proxy]]\nlisten = {port}\nupstream = {up}\n[advanced]\ncompression = {compression}\n"
        )
    };
    std::fs::write(&path, config("[]")).unwrap();
    let ferry = Ferry::start(&["-c", path.to_str().unwrap()], port);
    let page = "/page?len=5000&type=text/plain";

    let resp = get(port, page, Some("br, gzip"), false).await;
    assert!(!resp.headers().contains_key("content-encoding"));
    assert!(!resp.headers().contains_key("vary"));
    assert_eq!(resp.text().await.unwrap(), page_body(5000));

    // Saved the way editors do: written elsewhere, renamed over.
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, config(r#"["gzip"]"#)).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    let mut encoding = None;
    for _ in 0..100 {
        let resp = get(port, page, Some("br, gzip"), false).await;
        encoding = resp.headers().get("content-encoding").cloned();
        if encoding.is_some() {
            assert_eq!(gunzip(&resp.bytes().await.unwrap()), page_body(5000));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(encoding.unwrap(), "gzip", "{}", ferry.stderr());
}
