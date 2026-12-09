pub mod reset_template;
pub mod sanitize;

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tempfile::{Builder, NamedTempFile};

pub use reset_template::reset_template_file;
pub use sanitize::sanitize_file;

const COPY_BUF_SIZE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationReport {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub format: String,
    pub bytes_removed: u64,
    pub template_replaced: bool,
    pub template_family: Option<String>,
    pub tensor_sha256: Option<String>,
    pub output_sha256: String,
}

pub fn resolve_output_path(
    input: &Path,
    output: Option<&Path>,
    in_place: bool,
) -> Result<(PathBuf, bool)> {
    match (output, in_place) {
        (Some(o), false) => {
            let same_file = o == input
                || (o.exists()
                    && matches!(
                        (fs::canonicalize(input), fs::canonicalize(o)),
                        (Ok(ci), Ok(co)) if ci == co
                    ));
            if same_file {
                return Err(Error::Remediation(
                    "output path resolves to the input file; pass --in-place to overwrite safely with backup"
                        .into(),
                ));
            }
            Ok((o.to_path_buf(), false))
        }
        (None, true) => Ok((input.to_path_buf(), true)),
        (Some(_), true) => Err(Error::Remediation(
            "specify either --output or --in-place, not both".into(),
        )),
        (None, false) => Err(Error::Remediation(
            "refusing to overwrite input file by default; pass --output <path> or explicit --in-place"
                .into(),
        )),
    }
}

/// Copies exactly `len` bytes from `src` starting at `src_offset` into `dst`,
/// returning the SHA-256 hex digest of the copied slice.
pub(crate) fn stream_copy_slice_hashed(
    src: &mut File,
    src_offset: u64,
    len: u64,
    dst: &mut File,
    whole_file_hasher: &mut Sha256,
) -> Result<String> {
    src.seek(SeekFrom::Start(src_offset))?;
    let mut slice_hasher = Sha256::new();
    let buf_cap = COPY_BUF_SIZE.min((len.min(COPY_BUF_SIZE as u64) as usize).max(4096));
    let mut buf = vec![0u8; buf_cap];
    let mut remaining = len;

    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = loop {
            match src.read(&mut buf[..to_read]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if n == 0 {
            return Err(Error::Remediation(format!(
                "unexpected EOF while streaming {len} bytes from offset {src_offset}"
            )));
        }
        dst.write_all(&buf[..n])?;
        slice_hasher.update(&buf[..n]);
        whole_file_hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    Ok(hex::encode(slice_hasher.finalize()))
}

/// Computes SHA-256 of a slice inside a file without loading it into memory.
pub fn sha256_file_slice(path: &Path, offset: u64, len: u64) -> Result<String> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut hasher = Sha256::new();
    let buf_cap = COPY_BUF_SIZE.min((len.min(COPY_BUF_SIZE as u64) as usize).max(4096));
    let mut buf = vec![0u8; buf_cap];
    let mut remaining = len;
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = loop {
            match f.read(&mut buf[..to_read]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let meta = fs::metadata(path)?;
    sha256_file_slice(path, 0, meta.len())
}

fn backup_path_for(final_path: &Path) -> PathBuf {
    let mut backup_os = OsString::from(final_path.as_os_str());
    backup_os.push(".bak");
    PathBuf::from(backup_os)
}

pub(crate) fn commit_named_temp_file(
    mut temp: NamedTempFile,
    final_path: &Path,
    in_place: bool,
) -> Result<()> {
    temp.as_file_mut().flush()?;
    temp.as_file().sync_all()?;

    if in_place {
        let backup = backup_path_for(final_path);
        if !backup.exists() {
            fs::copy(final_path, &backup)?;
        }
    }
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    temp.persist(final_path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

/// Creates a unique `O_EXCL` temporary file in the target's parent directory (same filesystem
/// for atomic rename) that is automatically cleaned up if remediation fails before commit.
pub(crate) fn make_sibling_named_temp(final_path: &Path) -> Result<NamedTempFile> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "weightscan_out".into());
    let temp = Builder::new()
        .prefix(&format!(".{file_name}.weightscan."))
        .suffix(".tmp")
        .tempfile_in(parent)?;
    Ok(temp)
}

/// Backward-compatible wrapper returning `(PathBuf, File)` with a unique `O_EXCL` temp file.
pub(crate) fn make_sibling_temp(final_path: &Path) -> Result<(PathBuf, File)> {
    let named = make_sibling_named_temp(final_path)?;
    let (file, path) = named.keep().map_err(|e| Error::Io(e.error))?;
    Ok((path, file))
}
