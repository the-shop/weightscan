use crate::error::Result;
use crate::io::ByteSource;
use async_trait::async_trait;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct FileByteSource {
    label: String,
    path: PathBuf,
    file: Mutex<File>,
    file_len: u64,
    bytes_read: AtomicU64,
}

impl FileByteSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = File::open(&path_buf)?;
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("expected a file, got directory '{}'", path_buf.display()),
            )
            .into());
        }
        let file_len = meta.len();
        let label = path_buf
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_buf.display().to_string());
        Ok(Self {
            label,
            path: path_buf,
            file: Mutex::new(file),
            file_len,
            bytes_read: AtomicU64::new(0),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[async_trait]
impl ByteSource for FileByteSource {
    fn label(&self) -> &str {
        &self.label
    }

    async fn len(&self) -> Result<u64> {
        Ok(self.file_len)
    }

    async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 || offset >= self.file_len {
            return Ok(Vec::new());
        }
        let to_read = (len as u64).min(self.file_len - offset) as usize;
        let mut buf = vec![0u8; to_read];
        {
            let mut f = self
                .file
                .lock()
                .map_err(|_| std::io::Error::other("file mutex poisoned"))?;
            f.seek(SeekFrom::Start(offset))?;
            let mut read_total = 0usize;
            while read_total < to_read {
                match f.read(&mut buf[read_total..]) {
                    Ok(0) => break,
                    Ok(n) => read_total += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            buf.truncate(read_total);
        }
        self.bytes_read
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(buf)
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn reads_arbitrary_ranges_and_tracks_bytes() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"0123456789ABCDEF").unwrap();
        let src = FileByteSource::open(tmp.path()).unwrap();
        assert_eq!(src.len().await.unwrap(), 16);
        assert_eq!(src.read_range(4, 6).await.unwrap(), b"456789");
        assert_eq!(src.read_range(14, 10).await.unwrap(), b"EF");
        assert_eq!(src.read_range(16, 10).await.unwrap(), b"");
        assert_eq!(src.bytes_read(), 8);
    }

    #[test]
    fn rejects_directory_path() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(FileByteSource::open(dir.path()).is_err());
    }
}
