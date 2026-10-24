//! Response compression, brotli or gzip, for clients that accept it.
//!
//! ferry only ever compresses. It never decodes a request or response body,
//! so there's nothing for a zip bomb to aim at: a compressed request goes to
//! the upstream as it came, and an upstream's compressed response goes to
//! the client as it came.

use std::io::{self, Write};
use std::pin::Pin;
use std::task::{Context, Poll};

use brotli::CompressorWriter;
use bytes::Bytes;
use flate2::write::GzEncoder;
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
    ETAG, HeaderValue, VARY,
};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame};

use crate::upstream::{Body, BoxError};

/// Bodies known to be smaller than this aren't worth compressing.
const MIN_SIZE: u64 = 1024;
/// Fast, and most of the gain. Brotli at quality 4 costs about what gzip
/// does at 6, and its output is smaller; a 512 KiB window (2^19) keeps the
/// memory each response needs modest, on both ends.
const GZIP_LEVEL: u32 = 6;
const BROTLI_QUALITY: u32 = 4;
const BROTLI_WINDOW_BITS: u32 = 19;
/// Compressed output is sent once there's this much of it, or once this much
/// input has gone in since the last flush, even if more is ready.
const OUTPUT_CHUNK: usize = 16 * 1024;
const INPUT_CHUNK: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
}

/// The encodings ferry offers, most preferred first.
pub const ENCODINGS: &[Encoding] = &[Encoding::Brotli, Encoding::Gzip];

impl Encoding {
    /// The encoding with this `Content-Encoding` name, as the config file
    /// spells it.
    pub fn from_token(name: &str) -> Option<Encoding> {
        ENCODINGS.iter().copied().find(|e| e.token() == name)
    }

    pub fn token(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
        }
    }

    /// Whether `name` in an `Accept-Encoding` means this encoding.
    fn is_named(self, name: &str) -> bool {
        match self {
            Encoding::Brotli => name.eq_ignore_ascii_case("br"),
            Encoding::Gzip => {
                name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip")
            }
        }
    }
}

/// The encoding to use for a client that sent `headers`: the one of
/// `offered` it rates highest, earlier ones winning ties, or `None` if it
/// accepts none of them.
pub fn negotiate(headers: &HeaderMap, offered: &[Encoding]) -> Option<Encoding> {
    // (name, q in thousandths)
    let accepted: Vec<(&str, u16)> = headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|item| {
            let mut parts = item.split(';');
            let name = parts.next()?.trim();
            let q = parts
                .filter_map(|p| p.trim().split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
                .map_or(Some(1000), |(_, v)| parse_q(v))?;
            (!name.is_empty()).then_some((name, q))
        })
        .collect();
    let q_of = |enc: Encoding| {
        accepted
            .iter()
            .find(|(name, _)| enc.is_named(name))
            .or_else(|| accepted.iter().find(|(name, _)| *name == "*"))
            .map_or(0, |&(_, q)| q)
    };
    let mut best: Option<(Encoding, u16)> = None;
    for &enc in offered {
        let q = q_of(enc);
        if q > 0 && best.is_none_or(|(_, b)| q > b) {
            best = Some((enc, q));
        }
    }
    best.map(|(enc, _)| enc)
}

/// A q-value (`0`, `0.5`, `1.000`) in thousandths; `None` if it's invalid.
fn parse_q(v: &str) -> Option<u16> {
    let q: f32 = v.trim().parse().ok()?;
    (0.0..=1.0)
        .contains(&q)
        .then(|| (q * 1000.0).round() as u16)
}

/// Compresses `resp` with `encoding` if it's worth it and nothing forbids
/// it. A response that would be compressed for some clients gets
/// `Vary: Accept-Encoding` either way, so caches keep the versions apart.
pub fn response(
    method: &Method,
    encoding: Option<Encoding>,
    resp: Response<Body>,
) -> Response<Body> {
    if !compressible(method, &resp) {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    add_vary(&mut parts.headers);
    let Some(encoding) = encoding else {
        return Response::from_parts(parts, body);
    };
    let headers = &mut parts.headers;
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static(encoding.token()));
    headers.remove(CONTENT_LENGTH);
    // Byte ranges of the compressed body aren't something ferry can serve.
    headers.remove(ACCEPT_RANGES);
    weaken_etag(headers);
    let body = Compressed {
        inner: body,
        encoder: Some(Encoder::new(encoding)),
        unflushed: 0,
        trailers: None,
    };
    Response::from_parts(parts, body.boxed())
}

fn compressible(method: &Method, resp: &Response<Body>) -> bool {
    let status = resp.status();
    let headers = resp.headers();
    let small = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .or_else(|| resp.body().size_hint().exact())
        .is_some_and(|len: u64| len < MIN_SIZE);
    *method != Method::HEAD
        && !status.is_informational()
        && !matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        )
        && !headers.contains_key(CONTENT_ENCODING)
        && !has_token(headers.get_all(CACHE_CONTROL), "no-transform")
        && compressible_type(headers)
        && !small
}

/// Text and the structured formats sent as text. Server-sent events are
/// left alone: each event has to reach the browser the moment it's sent.
fn compressible_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    match kind {
        "text" => subtype != "event-stream",
        _ => {
            subtype.ends_with("+json")
                || subtype.ends_with("+xml")
                || matches!(
                    essence.as_str(),
                    "application/json"
                        | "application/javascript"
                        | "application/x-javascript"
                        | "application/ecmascript"
                        | "application/xml"
                        | "application/wasm"
                )
        }
    }
}

fn has_token(values: http::header::GetAll<'_, HeaderValue>, token: &str) -> bool {
    values
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

fn add_vary(headers: &mut HeaderMap) {
    if !has_token(headers.get_all(VARY), "accept-encoding")
        && !has_token(headers.get_all(VARY), "*")
    {
        headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

/// The compressed body isn't byte-for-byte the upstream's, so a strong
/// validator becomes a weak one.
fn weaken_etag(headers: &mut HeaderMap) {
    let Some(etag) = headers.get(ETAG) else {
        return;
    };
    if etag.as_bytes().starts_with(b"\"")
        && let Ok(weak) = HeaderValue::from_bytes(&[b"W/", etag.as_bytes()].concat())
    {
        headers.insert(ETAG, weak);
    }
}

enum Encoder {
    Brotli(Box<CompressorWriter<Vec<u8>>>),
    Gzip(GzEncoder<Vec<u8>>),
}

impl Encoder {
    fn new(encoding: Encoding) -> Encoder {
        match encoding {
            Encoding::Brotli => Encoder::Brotli(Box::new(CompressorWriter::new(
                Vec::new(),
                4096,
                BROTLI_QUALITY,
                BROTLI_WINDOW_BITS,
            ))),
            Encoding::Gzip => Encoder::Gzip(GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(GZIP_LEVEL),
            )),
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Encoder::Brotli(e) => e.write_all(data),
            Encoder::Gzip(e) => e.write_all(data),
        }
    }

    /// Makes everything written so far decodable from the output.
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Encoder::Brotli(e) => e.flush(),
            Encoder::Gzip(e) => e.flush(),
        }
    }

    fn output_len(&self) -> usize {
        match self {
            Encoder::Brotli(e) => e.get_ref().len(),
            Encoder::Gzip(e) => e.get_ref().len(),
        }
    }

    fn take_output(&mut self) -> Bytes {
        match self {
            Encoder::Brotli(e) => Bytes::from(std::mem::take(e.get_mut())),
            Encoder::Gzip(e) => Bytes::from(std::mem::take(e.get_mut())),
        }
    }

    fn finish(self) -> io::Result<Bytes> {
        match self {
            // Finishing into memory can't fail.
            Encoder::Brotli(e) => Ok(Bytes::from(e.into_inner())),
            Encoder::Gzip(e) => e.finish().map(Bytes::from),
        }
    }
}

/// A response body, compressed as it streams. Output is flushed whenever
/// the upstream pauses, so a slow stream reaches the client as it goes,
/// not when a buffer fills.
struct Compressed {
    inner: Body,
    /// `None` once the output is finished.
    encoder: Option<Encoder>,
    /// Bytes written since the last flush.
    unflushed: usize,
    trailers: Option<HeaderMap>,
}

impl Compressed {
    fn step(&mut self, cx: &mut Context<'_>) -> Result<Poll<Option<Frame<Bytes>>>, BoxError> {
        loop {
            let Some(encoder) = self.encoder.as_mut() else {
                return Ok(Poll::Ready(self.trailers.take().map(Frame::trailers)));
            };
            let data = match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending if self.unflushed == 0 => return Ok(Poll::Pending),
                Poll::Pending => {
                    encoder.flush()?;
                    self.unflushed = 0;
                    return Ok(Poll::Ready(Some(Frame::data(encoder.take_output()))));
                }
                Poll::Ready(Some(frame)) => match frame?.into_data() {
                    Ok(data) => data,
                    // Trailers come last: they go after the finished output.
                    Err(frame) => {
                        self.trailers = frame.into_trailers().ok();
                        return self.finish();
                    }
                },
                Poll::Ready(None) => return self.finish(),
            };
            encoder.write(&data)?;
            self.unflushed += data.len();
            if self.unflushed >= INPUT_CHUNK {
                encoder.flush()?;
                self.unflushed = 0;
                return Ok(Poll::Ready(Some(Frame::data(encoder.take_output()))));
            }
            if encoder.output_len() >= OUTPUT_CHUNK {
                return Ok(Poll::Ready(Some(Frame::data(encoder.take_output()))));
            }
        }
    }

    fn finish(&mut self) -> Result<Poll<Option<Frame<Bytes>>>, BoxError> {
        let encoder = self.encoder.take().expect("only called before the end");
        Ok(Poll::Ready(Some(Frame::data(encoder.finish()?))))
    }
}

impl hyper::body::Body for Compressed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.get_mut().step(cx) {
            Ok(Poll::Ready(frame)) => Poll::Ready(frame.map(Ok)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(e) => Poll::Ready(Some(Err(e))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.encoder.is_none() && self.trailers.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use std::io::Read;

    fn accept(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, value.parse().unwrap());
        h
    }

    #[test]
    fn negotiates_from_accept_encoding() {
        let gzip = Some(Encoding::Gzip);
        let br = Some(Encoding::Brotli);
        assert_eq!(negotiate(&accept("gzip, deflate, br, zstd"), ENCODINGS), br);
        assert_eq!(negotiate(&accept("BR"), ENCODINGS), br);
        assert_eq!(negotiate(&accept("br;q=0.5, gzip"), ENCODINGS), gzip);
        assert_eq!(negotiate(&accept("br;q=0, *"), ENCODINGS), gzip);
        assert_eq!(negotiate(&accept("gzip;q=0, *"), ENCODINGS), br);
        assert_eq!(negotiate(&accept("gzip, deflate"), ENCODINGS), gzip);
        assert_eq!(negotiate(&accept("br"), &[Encoding::Gzip]), None);
        assert_eq!(negotiate(&accept("GZIP;q=0.5"), ENCODINGS), gzip);
        assert_eq!(negotiate(&accept("x-gzip"), ENCODINGS), gzip);
        assert_eq!(negotiate(&accept("*"), ENCODINGS), br);
        assert_eq!(negotiate(&accept("gzip;q=0"), ENCODINGS), None);
        assert_eq!(negotiate(&accept("gzip;q=0, br;q=0, *"), ENCODINGS), None);
        assert_eq!(negotiate(&accept("*;q=0"), ENCODINGS), None);
        assert_eq!(negotiate(&accept("identity"), ENCODINGS), None);
        assert_eq!(negotiate(&accept("gzip;q=2"), ENCODINGS), None);
        assert_eq!(negotiate(&accept(""), ENCODINGS), None);
        assert_eq!(negotiate(&HeaderMap::new(), ENCODINGS), None);
        assert_eq!(negotiate(&accept("gzip"), &[]), None);
    }

    #[test]
    fn compresses_text_and_structured_types() {
        let is = |ct: &str| {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, ct.parse().unwrap());
            compressible_type(&h)
        };
        for yes in [
            "text/html; charset=utf-8",
            "Text/CSS",
            "application/json",
            "application/problem+json",
            "application/javascript",
            "image/svg+xml",
            "application/wasm",
        ] {
            assert!(is(yes), "{yes}");
        }
        for no in [
            "text/event-stream",
            "image/png",
            "font/woff2",
            "application/octet-stream",
            "application/zip",
            "nonsense",
        ] {
            assert!(!is(no), "{no}");
        }
        assert!(!compressible_type(&HeaderMap::new()));
    }

    #[test]
    fn vary_is_added_once() {
        let mut h = HeaderMap::new();
        add_vary(&mut h);
        add_vary(&mut h);
        assert_eq!(h.get_all(VARY).iter().count(), 1);
        let mut h = HeaderMap::new();
        h.insert(VARY, "Origin".parse().unwrap());
        add_vary(&mut h);
        let vary: Vec<_> = h.get_all(VARY).iter().collect();
        assert_eq!(vary, ["Origin", "Accept-Encoding"]);
        let mut h = HeaderMap::new();
        h.insert(VARY, "*".parse().unwrap());
        add_vary(&mut h);
        assert_eq!(h[VARY], "*");
    }

    #[test]
    fn strong_etags_become_weak() {
        let mut h = HeaderMap::new();
        h.insert(ETAG, "\"abc\"".parse().unwrap());
        weaken_etag(&mut h);
        assert_eq!(h[ETAG], "W/\"abc\"");
        weaken_etag(&mut h);
        assert_eq!(h[ETAG], "W/\"abc\"");
    }

    fn page(len: usize) -> Response<Body> {
        let body = "x".repeat(len);
        let mut resp = Response::new(Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed());
        resp.headers_mut()
            .insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        resp
    }

    #[tokio::test]
    async fn compressed_body_decodes() {
        let resp = response(&Method::GET, Some(Encoding::Gzip), page(100_000));
        assert_eq!(resp.headers()[CONTENT_ENCODING], "gzip");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.len() < 1000, "{}", bytes.len());
        let mut out = String::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "x".repeat(100_000));

        let resp = response(&Method::GET, Some(Encoding::Brotli), page(100_000));
        assert_eq!(resp.headers()[CONTENT_ENCODING], "br");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.len() < 1000, "{}", bytes.len());
        let mut out = String::new();
        brotli::Decompressor::new(&bytes[..], 4096)
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "x".repeat(100_000));
    }

    #[test]
    fn leaves_small_head_and_encoded_responses_alone() {
        let gzip = Some(Encoding::Gzip);
        let small = response(&Method::GET, gzip, page(100));
        assert!(!small.headers().contains_key(CONTENT_ENCODING));
        assert!(!small.headers().contains_key(VARY));
        let head = response(&Method::HEAD, gzip, page(5000));
        assert!(!head.headers().contains_key(CONTENT_ENCODING));
        let mut encoded = page(5000);
        encoded
            .headers_mut()
            .insert(CONTENT_ENCODING, "br".parse().unwrap());
        let encoded = response(&Method::GET, gzip, encoded);
        assert_eq!(encoded.headers()[CONTENT_ENCODING], "br");
        let mut no_transform = page(5000);
        no_transform
            .headers_mut()
            .insert(CACHE_CONTROL, "public, No-Transform".parse().unwrap());
        let no_transform = response(&Method::GET, gzip, no_transform);
        assert!(!no_transform.headers().contains_key(CONTENT_ENCODING));
        for status in [204, 206, 304] {
            let mut resp = page(5000);
            *resp.status_mut() = StatusCode::from_u16(status).unwrap();
            let resp = response(&Method::GET, gzip, resp);
            assert!(!resp.headers().contains_key(CONTENT_ENCODING), "{status}");
        }
    }

    #[test]
    fn vary_without_accepting_client() {
        let resp = response(&Method::GET, None, page(5000));
        assert!(!resp.headers().contains_key(CONTENT_ENCODING));
        assert_eq!(resp.headers()[VARY], "Accept-Encoding");
    }
}
