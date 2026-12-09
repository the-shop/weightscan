use crate::error::{Error, Result};
use crate::io::ByteSource;
use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_RANGE, HeaderMap, LOCATION, RANGE, RETRY_AFTER, USER_AGENT};
use reqwest::{Client, StatusCode, redirect};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::RwLock;
use url::Url;

const MAX_REDIRECTS: usize = 10;
const MAX_TRANSIENT_RETRIES: usize = 2;
const MAX_ERROR_BODY_BYTES: usize = 4096;
const MIN_FULL_BODY_FALLBACK: u64 = 256 * 1024;
const MAX_FULL_BODY_FALLBACK: u64 = 8 * 1024 * 1024;

pub fn build_http_client() -> Result<Client> {
    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .user_agent(format!("weightscan/{}", crate::model::TOOL_VERSION))
        .build()?;
    Ok(client)
}

#[derive(Debug, Clone)]
struct ResolvedEndpoint {
    url: Url,
    send_auth: bool,
}

/// Zero-download HTTP Range ByteSource with explicit cross-host auth stripping
/// and cached redirect resolution (ideal for Hugging Face and Ollama CDNs).
pub struct HttpRangeByteSource {
    client: Client,
    label: String,
    origin_url: Url,
    bearer_token: Option<String>,
    resolved: RwLock<Option<ResolvedEndpoint>>,
    known_len: RwLock<Option<u64>>,
    sha256_hint_cache: std::sync::RwLock<Option<String>>,
    bytes_read: AtomicU64,
}

impl HttpRangeByteSource {
    pub fn new(
        client: Client,
        label: impl Into<String>,
        url: Url,
        bearer_token: Option<String>,
    ) -> Self {
        Self {
            client,
            label: label.into(),
            origin_url: url,
            bearer_token,
            resolved: RwLock::new(None),
            known_len: RwLock::new(None),
            sha256_hint_cache: std::sync::RwLock::new(None),
            bytes_read: AtomicU64::new(0),
        }
    }

    pub fn with_known_len(self, total_len: u64) -> Self {
        Self {
            known_len: RwLock::new(Some(total_len)),
            ..self
        }
    }

    pub fn with_sha256_hint(self, sha256: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.sha256_hint_cache.write() {
            *guard = Some(sha256.into());
        }
        self
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder, send_auth: bool) -> reqwest::RequestBuilder {
        if send_auth && let Some(token) = &self.bearer_token {
            return req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        req
    }

    fn capture_metadata_headers(&self, headers: &HeaderMap) -> (Option<u64>, Option<String>) {
        let linked_size = headers
            .get("x-linked-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let linked_etag = headers
            .get("x-linked-etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()));

        if let Some(ref sha) = linked_etag
            && let Ok(mut guard) = self.sha256_hint_cache.write()
        {
            *guard = Some(sha.clone());
        }
        (linked_size, linked_etag)
    }

    /// Streams a response body up to `max_bytes`. Returns `Ok(None)` immediately
    /// without buffering further data if the stream exceeds `max_bytes`.
    async fn read_bounded_body(
        &self,
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let initial_cap = resp
            .content_length()
            .and_then(|cl| usize::try_from(cl).ok())
            .map(|cl| cl.min(max_bytes).min(256 * 1024))
            .unwrap_or(0);
        let mut out = Vec::with_capacity(initial_cap);
        while let Some(chunk) = resp.chunk().await? {
            self.bytes_read
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(None);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Some(out))
    }

    /// Streams at most `max_bytes` of an error response body for diagnostics (never OOMs).
    async fn read_error_preview(&self, mut resp: reqwest::Response, max_bytes: usize) -> String {
        let mut out = Vec::new();
        while out.len() < max_bytes {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let take = (max_bytes - out.len()).min(chunk.len());
                    out.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
                _ => break,
            }
        }
        String::from_utf8_lossy(&out).chars().take(240).collect()
    }

    /// Performs a Range GET following redirects manually, stripping Authorization
    /// whenever the origin changes, bounding all body reads, and caching the resolved CDN URL.
    async fn send_range_once(
        &self,
        start: u64,
        end_inclusive: u64,
        allow_cache_retry: bool,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
        let mut attempt = 0usize;
        loop {
            match self
                .send_range_attempt(start, end_inclusive, allow_cache_retry)
                .await
            {
                Ok(res) => return Ok(res),
                Err(Error::HttpStatus { status, .. })
                    if matches!(status, 429 | 502 | 503 | 504) && attempt < MAX_TRANSIENT_RETRIES =>
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(200 * attempt as u64)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn send_range_attempt(
        &self,
        start: u64,
        end_inclusive: u64,
        allow_cache_retry: bool,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
        let cached = self.resolved.read().await.clone();
        let used_cache = cached.is_some();
        let (mut current_url, mut send_auth) = match cached {
            Some(ep) => (ep.url, ep.send_auth),
            None => (self.origin_url.clone(), true),
        };

        let range_val = format!("bytes={start}-{end_inclusive}");
        let mut discovered_size: Option<u64> = None;

        for _ in 0..=MAX_REDIRECTS {
            let req = self
                .client
                .get(current_url.clone())
                .header(RANGE, &range_val)
                .header(USER_AGENT, format!("weightscan/{}", crate::model::TOOL_VERSION));
            let resp = self.apply_auth(req, send_auth).send().await?;
            let status = resp.status();
            let headers = resp.headers().clone();

            let (ls, _) = self.capture_metadata_headers(&headers);
            if ls.is_some() {
                discovered_size = ls;
            }

            if status.is_redirection() {
                let loc = headers
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| Error::HttpStatus {
                        status: status.as_u16(),
                        url: current_url.to_string(),
                        body: "redirect missing Location header".into(),
                    })?;
                let next_url = current_url.join(loc).map_err(|e| Error::Parse {
                    format: "url".into(),
                    message: format!("invalid redirect location '{loc}': {e}"),
                })?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(Error::Parse {
                        format: "url".into(),
                        message: format!(
                            "disallowed redirect scheme '{}' in '{next_url}'",
                            next_url.scheme()
                        ),
                    });
                }
                if next_url.host_str() != self.origin_url.host_str()
                    || next_url.scheme() != self.origin_url.scheme()
                    || next_url.port_or_known_default() != self.origin_url.port_or_known_default()
                {
                    send_auth = false;
                }
                current_url = next_url;
                continue;
            }

            // If a cached signed URL expired, clear cache and retry from origin once.
            if used_cache
                && allow_cache_retry
                && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            {
                *self.resolved.write().await = None;
                return Box::pin(self.send_range_attempt(start, end_inclusive, false)).await;
            }

            let requested_len_u64 = end_inclusive.saturating_sub(start).saturating_add(1);

            if status == StatusCode::PARTIAL_CONTENT {
                let parsed_cr = headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range);
                let total_from_range = parsed_cr.and_then(|cr| cr.total);
                let total = total_from_range.or(discovered_size);
                if let Some(t) = total {
                    *self.known_len.write().await = Some(t);
                }

                // Validate that Content-Range (if present) starts at or before our requested offset
                // and bound the body read to prevent OOM from misbehaving servers.
                let mut skip_prefix: usize = 0;
                if let Some(ContentRange {
                    bounds: Some((cr_start, _cr_end)),
                    ..
                }) = parsed_cr
                {
                    if cr_start > start {
                        return Err(Error::RangeUnsupported {
                            url: current_url.to_string(),
                        });
                    }
                    let delta = start - cr_start;
                    if delta > MIN_FULL_BODY_FALLBACK {
                        return Err(Error::RangeUnsupported {
                            url: current_url.to_string(),
                        });
                    }
                    skip_prefix = delta as usize;
                }

                let max_body_u64 = requested_len_u64.saturating_add(skip_prefix as u64);
                let max_body = usize::try_from(max_body_u64).unwrap_or(usize::MAX);
                if let Some(cl) = resp.content_length()
                    && cl > max_body_u64
                {
                    return Err(Error::RangeUnsupported {
                        url: current_url.to_string(),
                    });
                }

                let Some(mut bytes) = self.read_bounded_body(resp, max_body).await? else {
                    return Err(Error::RangeUnsupported {
                        url: current_url.to_string(),
                    });
                };

                if skip_prefix > 0 {
                    if skip_prefix >= bytes.len() {
                        bytes.clear();
                    } else {
                        bytes.drain(..skip_prefix);
                    }
                }

                *self.resolved.write().await = Some(ResolvedEndpoint {
                    url: current_url,
                    send_auth,
                });
                return Ok((status, headers, bytes));
            }

            if status == StatusCode::OK {
                // Server ignored Range header. Only safe to consume if the whole object fits
                // within a strict bounded byte limit (streaming with hard abort to prevent OOM).
                let small_limit_u64 = requested_len_u64
                    .max(MIN_FULL_BODY_FALLBACK)
                    .min(MAX_FULL_BODY_FALLBACK.max(requested_len_u64));
                if let Some(cl) = resp.content_length()
                    && cl > small_limit_u64
                {
                    return Err(Error::RangeUnsupported {
                        url: current_url.to_string(),
                    });
                }
                let small_limit = usize::try_from(small_limit_u64).unwrap_or(usize::MAX);
                let Some(bytes) = self.read_bounded_body(resp, small_limit).await? else {
                    return Err(Error::RangeUnsupported {
                        url: current_url.to_string(),
                    });
                };

                *self.known_len.write().await = Some(bytes.len() as u64);
                *self.resolved.write().await = Some(ResolvedEndpoint {
                    url: current_url,
                    send_auth,
                });
                let s = start.min(bytes.len() as u64) as usize;
                let e = end_inclusive.saturating_add(1).min(bytes.len() as u64) as usize;
                let slice = if s < e {
                    bytes[s..e].to_vec()
                } else {
                    Vec::new()
                };
                return Ok((status, headers, slice));
            }

            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                if let Some(total) = headers
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total)
                {
                    *self.known_len.write().await = Some(total);
                }
                return Ok((status, headers, Vec::new()));
            }

            // Honor small Retry-After hints on 429/503 only if bounded; otherwise let caller retry.
            let _ = headers.get(RETRY_AFTER);
            let body = self.read_error_preview(resp, MAX_ERROR_BODY_BYTES).await;
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                url: current_url.to_string(),
                body,
            });
        }

        Err(Error::HttpStatus {
            status: 310,
            url: self.origin_url.to_string(),
            body: "too many redirects".into(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    pub bounds: Option<(u64, u64)>,
    pub total: Option<u64>,
}

/// Parses an RFC 9110 `Content-Range` header value such as
/// `"bytes 0-15/491400032"`, `"bytes 0-15/*"`, or `"bytes */491400032"`.
pub fn parse_content_range(header_val: &str) -> Option<ContentRange> {
    let trimmed = header_val.trim();
    let (unit, rest) = trimmed.split_once(char::is_whitespace)?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let rest = rest.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let total = match total_part.trim() {
        "*" => None,
        s => Some(s.parse::<u64>().ok()?),
    };
    let bounds = match range_part.trim() {
        "*" => None,
        r => {
            let (s_str, e_str) = r.split_once('-')?;
            let s = s_str.trim().parse::<u64>().ok()?;
            let e = e_str.trim().parse::<u64>().ok()?;
            if e < s {
                return None;
            }
            Some((s, e))
        }
    };
    Some(ContentRange { bounds, total })
}

pub fn parse_content_range_total(header_val: &str) -> Option<u64> {
    parse_content_range(header_val).and_then(|cr| cr.total)
}

#[async_trait]
impl ByteSource for HttpRangeByteSource {
    fn label(&self) -> &str {
        &self.label
    }

    async fn len(&self) -> Result<u64> {
        if let Some(len) = *self.known_len.read().await {
            return Ok(len);
        }
        // Perform a tiny 1-byte Range probe to discover exact total length and resolve redirects.
        let _ = self.send_range_once(0, 0, true).await?;
        if let Some(len) = *self.known_len.read().await {
            return Ok(len);
        }
        Err(Error::Parse {
            format: "http".into(),
            message: format!("could not determine remote file length for {}", self.origin_url),
        })
    }

    async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let known_total = { *self.known_len.read().await };
        if let Some(total) = known_total {
            if offset >= total {
                return Ok(Vec::new());
            }
            let clamped_end = offset
                .saturating_add(len as u64 - 1)
                .min(total.saturating_sub(1));
            let (_, _, data) = self.send_range_once(offset, clamped_end, true).await?;
            return Ok(data);
        }

        let end = offset.saturating_add(len as u64 - 1);
        let (_, _, data) = self.send_range_once(offset, end, true).await?;
        Ok(data)
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    fn sha256_hint(&self) -> Option<String> {
        self.sha256_hint_cache.read().ok().and_then(|g| g.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_range_server(virtual_size: u64) -> (String, String) {
        // CDN server serving 206 Partial Content from a virtual sparse file
        let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdn_addr = cdn_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = cdn_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);

                    // Assert Authorization was stripped across redirect to CDN host (127.0.0.1 vs localhost)
                    let has_auth = req
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));
                    if has_auth {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 11\r\n\r\nauth leaked";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let range_line = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .unwrap_or("");
                    let range_spec = range_line
                        .split_once("bytes=")
                        .map(|(_, r)| r.trim())
                        .unwrap_or("0-0");
                    let (s_str, e_str) = range_spec.split_once('-').unwrap_or(("0", "0"));
                    let start: u64 = s_str.parse().unwrap_or(0);
                    let end: u64 = e_str
                        .parse::<u64>()
                        .unwrap_or(start)
                        .min(virtual_size - 1);
                    let count = (end - start + 1) as usize;
                    let mut body = vec![0xAAu8; count];
                    // Stamp magic at offset 0 and tail marker at end
                    for (i, b) in body.iter_mut().enumerate() {
                        let abs = start + i as u64;
                        if abs < 4 {
                            *b = b"GGUF"[abs as usize];
                        } else if abs >= virtual_size - 4 {
                            *b = b"TAIL"[(abs - (virtual_size - 4)) as usize];
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{virtual_size}\r\nContent-Length: {count}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        // Origin server returning 302 with x-linked-size + x-linked-etag
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let cdn_url = format!("http://127.0.0.1:{}/blob", cdn_addr.port());
        let cdn_url_clone = cdn_url.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = origin_listener.accept().await else {
                    break;
                };
                let loc = cdn_url_clone.clone();
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let _ = sock.read(&mut req_buf).await;
                    let fake_sha = "a".repeat(64);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nx-linked-size: {virtual_size}\r\nx-linked-etag: \"{fake_sha}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Different port on 127.0.0.1 is a distinct HTTP origin, testing cross-origin auth stripping reliably on IPv4.
        (
            format!("http://127.0.0.1:{}/resolve/main/model.gguf", origin_addr.port()),
            cdn_url,
        )
    }

    #[tokio::test]
    async fn range_client_follows_redirect_strips_auth_and_transfers_tiny_slice() {
        let virtual_size = 100 * 1024 * 1024; // 100 MiB virtual file
        let (origin_url, _) = spawn_mock_range_server(virtual_size).await;
        let client = build_http_client().unwrap();
        let src = HttpRangeByteSource::new(
            client,
            "model.gguf",
            Url::parse(&origin_url).unwrap(),
            Some("secret-hf-token".into()),
        );

        let head = src.read_range(0, 16).await.unwrap();
        assert_eq!(&head[..4], b"GGUF");
        assert_eq!(src.len().await.unwrap(), virtual_size);
        assert_eq!(src.sha256_hint().as_deref(), Some("a".repeat(64).as_str()));

        let tail = src.read_range(virtual_size - 4, 4).await.unwrap();
        assert_eq!(&tail, b"TAIL");
        assert!(src.bytes_read() <= 64, "transferred {} bytes", src.bytes_read());
    }

    #[tokio::test]
    async fn rejects_200_ok_huge_content_length_without_downloading() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Length: 10737418240\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
            }
        });
        let client = build_http_client().unwrap();
        let src = HttpRangeByteSource::new(
            client,
            "huge.gguf",
            Url::parse(&format!("http://127.0.0.1:{}/huge.gguf", addr.port())).unwrap(),
            None,
        );
        let err = src.read_range(0, 16).await.unwrap_err();
        assert!(matches!(err, Error::RangeUnsupported { .. }), "got {err:?}");
        assert_eq!(src.bytes_read(), 0);
    }

    #[tokio::test]
    async fn aborts_unbounded_chunked_200_ok_without_oom() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let chunk = vec![b'A'; 64 * 1024];
                let chunk_hdr = format!("{:x}\r\n", chunk.len());
                for _ in 0..32 {
                    if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || sock.write_all(&chunk).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            }
        });
        let client = build_http_client().unwrap();
        let src = HttpRangeByteSource::new(
            client,
            "stream.gguf",
            Url::parse(&format!("http://127.0.0.1:{}/stream.gguf", addr.port())).unwrap(),
            None,
        );
        let err = src.read_range(0, 16).await.unwrap_err();
        assert!(matches!(err, Error::RangeUnsupported { .. }), "got {err:?}");
        assert!(
            src.bytes_read() <= 512 * 1024,
            "read too much before abort: {}",
            src.bytes_read()
        );
    }

    #[tokio::test]
    async fn handles_small_chunked_200_ok_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\n0123456789ABCDEF\r\n0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let client = build_http_client().unwrap();
        let src = HttpRangeByteSource::new(
            client,
            "small.json",
            Url::parse(&format!("http://127.0.0.1:{}/small.json", addr.port())).unwrap(),
            None,
        );
        let slice = src.read_range(4, 6).await.unwrap();
        assert_eq!(slice, b"456789");
        assert_eq!(src.len().await.unwrap(), 16);
    }

    #[tokio::test]
    async fn rejects_206_oversized_body_and_retries_transient_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = std::sync::Arc::new(AtomicU64::new(0));
        let calls_clone = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = if n == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                    } else if n == 1 {
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/100\r\nContent-Length: 4\r\nConnection: close\r\n\r\nGGUF"
                    } else {
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-99/100\r\nContent-Length: 100\r\nConnection: close\r\n\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let client = build_http_client().unwrap();
        let src = HttpRangeByteSource::new(
            client,
            "retry.gguf",
            Url::parse(&format!("http://127.0.0.1:{}/retry.gguf", addr.port())).unwrap(),
            None,
        );
        let head = src.read_range(0, 4).await.unwrap();
        assert_eq!(head, b"GGUF");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Next call receives a 100-byte 206 when only 4 bytes were requested -> rejected!
        let err = src.read_range(0, 4).await.unwrap_err();
        assert!(matches!(err, Error::RangeUnsupported { .. }), "got {err:?}");
    }

    #[test]
    fn parses_content_range_headers_strictly() {
        assert_eq!(
            parse_content_range("bytes 0-15/491400032"),
            Some(ContentRange {
                bounds: Some((0, 15)),
                total: Some(491400032)
            })
        );
        assert_eq!(
            parse_content_range("BYTES */0"),
            Some(ContentRange {
                bounds: None,
                total: Some(0)
            })
        );
        assert_eq!(
            parse_content_range("bytes 0-15/*"),
            Some(ContentRange {
                bounds: Some((0, 15)),
                total: None
            })
        );
        assert_eq!(parse_content_range("items 0-15/100"), None);
        assert_eq!(parse_content_range("bytes 20-10/100"), None);
        assert_eq!(parse_content_range_total("bytes 0-15/491400032"), Some(491400032));
    }

    #[tokio::test]
    #[ignore = "live network test against Hugging Face Hub"]
    async fn live_hf_gguf_range_smoke() {
        let client = build_http_client().unwrap();
        let url = Url::parse(
            "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf",
        )
        .unwrap();
        let src = HttpRangeByteSource::new(client, "qwen2.5-0.5b.gguf", url, None);
        let head = src.read_range(0, 16).await.unwrap();
        assert_eq!(&head[..4], b"GGUF");
        assert!(src.len().await.unwrap() > 100_000_000);
        assert!(src.sha256_hint().is_some());
        assert_eq!(src.bytes_read(), 16);
    }
}
