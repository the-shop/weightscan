pub mod http_range;
pub mod local;

use crate::error::{Error, Result};
use async_trait::async_trait;
use std::sync::atomic::{AtomicU64, Ordering};

pub use http_range::{HttpRangeByteSource, build_http_client};
pub use local::FileByteSource;

#[async_trait]
pub trait ByteSource: Send + Sync {
    fn label(&self) -> &str;
    async fn len(&self) -> Result<u64>;
    async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>>;
    fn bytes_read(&self) -> u64;

    fn sha256_hint(&self) -> Option<String> {
        None
    }

    async fn is_empty(&self) -> Result<bool> {
        Ok(self.len().await? == 0)
    }
}

/// In-memory ByteSource useful for synthetic fixtures and unit tests.
pub struct MemoryByteSource {
    label: String,
    data: Vec<u8>,
    bytes_read: AtomicU64,
    sha256: Option<String>,
}

impl MemoryByteSource {
    pub fn new(label: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            label: label.into(),
            data,
            bytes_read: AtomicU64::new(0),
            sha256: None,
        }
    }

    pub fn with_sha256(mut self, sha: impl Into<String>) -> Self {
        self.sha256 = Some(sha.into());
        self
    }
}

#[async_trait]
impl ByteSource for MemoryByteSource {
    fn label(&self) -> &str {
        &self.label
    }

    async fn len(&self) -> Result<u64> {
        Ok(self.data.len() as u64)
    }

    async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 || offset >= self.data.len() as u64 {
            return Ok(Vec::new());
        }
        let start = offset as usize;
        let end = start.saturating_add(len).min(self.data.len());
        let slice = &self.data[start..end];
        self.bytes_read
            .fetch_add(slice.len() as u64, Ordering::Relaxed);
        Ok(slice.to_vec())
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    fn sha256_hint(&self) -> Option<String> {
        self.sha256.clone()
    }
}

/// Adaptive sequential buffered reader over any ByteSource.
/// Starts with 256 KiB reads and doubles up to 4 MiB while respecting `max_bytes`.
pub struct BufferedReader<'a> {
    source: &'a dyn ByteSource,
    total_len: u64,
    max_bytes: u64,
    pos: u64,
    buf_start: u64,
    buf: Vec<u8>,
    chunk_size: usize,
}

impl<'a> BufferedReader<'a> {
    pub async fn new(source: &'a dyn ByteSource, max_bytes: u64) -> Result<Self> {
        let total_len = source.len().await?;
        Ok(Self {
            source,
            total_len,
            max_bytes,
            pos: 0,
            buf_start: 0,
            buf: Vec::new(),
            chunk_size: 256 * 1024,
        })
    }

    pub fn pos(&self) -> u64 {
        self.pos
    }

    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    pub fn skip(&mut self, n: u64) -> Result<()> {
        let new_pos = self.pos.checked_add(n).ok_or_else(|| Error::Parse {
            format: "stream".into(),
            message: "offset overflow while skipping".into(),
        })?;
        if new_pos > self.total_len {
            return Err(Error::Parse {
                format: "stream".into(),
                message: format!(
                    "unexpected EOF skipping {n} bytes at offset {} (len={})",
                    self.pos, self.total_len
                ),
            });
        }
        if new_pos > self.max_bytes {
            return Err(Error::HeaderTooLarge {
                actual: new_pos,
                limit: self.max_bytes,
            });
        }
        self.pos = new_pos;
        Ok(())
    }

    async fn ensure_available(&mut self, needed: usize) -> Result<()> {
        let end_needed = self
            .pos
            .checked_add(needed as u64)
            .ok_or_else(|| Error::Parse {
                format: "stream".into(),
                message: "integer overflow computing read end".into(),
            })?;
        if end_needed > self.total_len {
            return Err(Error::Parse {
                format: "stream".into(),
                message: format!(
                    "unexpected EOF reading {needed} bytes at offset {} (len={})",
                    self.pos, self.total_len
                ),
            });
        }
        if end_needed > self.max_bytes {
            return Err(Error::HeaderTooLarge {
                actual: end_needed,
                limit: self.max_bytes,
            });
        }

        let buf_end = self.buf_start.checked_add(self.buf.len() as u64).ok_or_else(|| {
            Error::Parse {
                format: "stream".into(),
                message: "buffer end offset overflow".into(),
            }
        })?;
        if self.pos >= self.buf_start && end_needed <= buf_end {
            return Ok(());
        }

        // Preserve any unread tail if our read overlaps the existing buffer.
        let mut retained = Vec::new();
        let mut fetch_from = if self.pos >= self.buf_start && self.pos < buf_end {
            let local_off = (self.pos - self.buf_start) as usize;
            retained.extend_from_slice(&self.buf[local_off..]);
            buf_end
        } else {
            self.pos
        };

        let cap_end = self.max_bytes.min(self.total_len);
        while retained.len() < needed {
            let missing = needed - retained.len();
            let max_fetchable = usize::try_from(cap_end.saturating_sub(fetch_from))
                .unwrap_or(usize::MAX);
            let want = missing.max(self.chunk_size).min(max_fetchable);
            if want == 0 {
                return Err(Error::Parse {
                    format: "stream".into(),
                    message: format!(
                        "short read from '{}': needed {missing} bytes at {fetch_from}, got 0",
                        self.source.label()
                    ),
                });
            }

            let fetched = self.source.read_range(fetch_from, want).await?;
            if fetched.is_empty() {
                return Err(Error::Parse {
                    format: "stream".into(),
                    message: format!(
                        "short read from '{}': needed {missing} bytes at {fetch_from}, got 0",
                        self.source.label()
                    ),
                });
            }

            fetch_from = fetch_from.checked_add(fetched.len() as u64).ok_or_else(|| {
                Error::Parse {
                    format: "stream".into(),
                    message: "offset overflow during buffered fetch".into(),
                }
            })?;
            retained.extend_from_slice(&fetched);

            // Grow adaptive chunk size up to 4 MiB for large vocab headers.
            if self.chunk_size < 4 * 1024 * 1024 {
                self.chunk_size = (self.chunk_size * 2).min(4 * 1024 * 1024);
            }
        }

        self.buf_start = self.pos;
        self.buf = retained;
        Ok(())
    }

    pub async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        self.ensure_available(n).await?;
        let local_off = (self.pos - self.buf_start) as usize;
        let out = self.buf[local_off..local_off + n].to_vec();
        self.pos += n as u64;
        Ok(out)
    }

    pub async fn read_u8(&mut self) -> Result<u8> {
        let b = self.read_exact(1).await?;
        Ok(b[0])
    }

    pub async fn read_u16_le(&mut self) -> Result<u16> {
        let b = self.read_exact(2).await?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub async fn read_u32_le(&mut self) -> Result<u32> {
        let b = self.read_exact(4).await?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub async fn read_u64_le(&mut self) -> Result<u64> {
        let b = self.read_exact(8).await?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn buffered_reader_reads_and_skips_across_chunks() {
        let mut data = vec![0u8; 600 * 1024];
        data[0..4].copy_from_slice(&42u32.to_le_bytes());
        data[500_000..500_008].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
        let src = MemoryByteSource::new("mem", data);
        let mut reader = BufferedReader::new(&src, 1024 * 1024).await.unwrap();
        assert_eq!(reader.read_u32_le().await.unwrap(), 42);
        reader.skip(500_000 - 4).unwrap();
        assert_eq!(reader.read_u64_le().await.unwrap(), 0xDEAD_BEEF_CAFE_BABE);
    }

    struct ChunkedByteSource {
        data: Vec<u8>,
        max_per_read: usize,
        bytes_read: AtomicU64,
    }

    #[async_trait]
    impl ByteSource for ChunkedByteSource {
        fn label(&self) -> &str {
            "chunked"
        }

        async fn len(&self) -> Result<u64> {
            Ok(self.data.len() as u64)
        }

        async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
            if len == 0 || offset >= self.data.len() as u64 {
                return Ok(Vec::new());
            }
            let start = offset as usize;
            let capped = len.min(self.max_per_read);
            let end = start.saturating_add(capped).min(self.data.len());
            let out = self.data[start..end].to_vec();
            self.bytes_read
                .fetch_add(out.len() as u64, Ordering::Relaxed);
            Ok(out)
        }

        fn bytes_read(&self) -> u64 {
            self.bytes_read.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn buffered_reader_handles_valid_short_reads_in_loop() {
        let data: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let src = ChunkedByteSource {
            data: data.clone(),
            max_per_read: 7,
            bytes_read: AtomicU64::new(0),
        };
        let mut reader = BufferedReader::new(&src, 4096).await.unwrap();
        let out = reader.read_exact(200).await.unwrap();
        assert_eq!(out, &data[..200]);
        let rest = reader.read_exact(100).await.unwrap();
        assert_eq!(rest, &data[200..300]);
    }
}
