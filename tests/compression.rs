mod common;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn url(port: u16, path: &str) -> String {
    format!("https://localhost:{port}{path}")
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
/// half a second apart.
async fn streaming_upstream(content_type: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\n\
                     transfer-encoding: chunked\r\n\r\n6\r\nfirst\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(500)).await;
                let _ = stream.write_all(b"7\r\nsecond\n\r\n0\r\n\r\n").await;
            });
        }
    });
    port
}

#[tokio::test]
async fn compressed_streams_arrive_as_they_go() {
    for (content_type, compressed) in [("text/plain", true), ("text/event-stream", false)] {
        let up = streaming_upstream(content_type).await;
        let port = free_port();
        let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);

        let start = Instant::now();
        let mut resp = get(port, "/", Some("gzip"), false).await;
        assert_eq!(
            resp.headers().contains_key("content-encoding"),
            compressed,
            "{content_type}"
        );
        let first = resp.chunk().await.unwrap().unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "{content_type}: the first part took {:?}",
            start.elapsed()
        );
        let mut body = first.to_vec();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            body.extend_from_slice(&chunk);
        }
        if compressed {
            // What arrived first decodes on its own.
            let mut decoder = flate2::write::GzDecoder::new(Vec::new());
            decoder.write_all(&first).unwrap();
            decoder.flush().unwrap();
            assert_eq!(decoder.get_ref(), b"first\n");
            assert_eq!(gunzip(&body), "first\nsecond\n");
        } else {
            assert_eq!(body, b"first\nsecond\n");
        }
    }
}
