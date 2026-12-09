pub mod reset_template;
pub mod sanitize;

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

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
        (Some(o), false) => Ok((o.to_path_buf(), false)),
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
    let mut buf = vec![0u8; COPY_BUF_SIZE.min((len as usize).max(4096))];
    let mut remaining = len;

    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = src.read(&mut buf[..to_read])?;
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
    let mut buf = vec![0u8; COPY_BUF_SIZE.min((len as usize).max(4096))];
    let mut remaining = len;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..to_read])?;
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

pub(crate) fn commit_temp_file(
    temp_path: &Path,
    final_path: &Path,
    in_place: bool,
) -> Result<()> {
    if in_place {
        let backup = PathBuf::from(format!("{}.bak", final_path.display()));
        if !backup.exists() {
            fs::copy(final_path, &backup)?;
        }
    }
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::rename(temp_path, final_path)?;
    Ok(())
}

pub(crate) fn make_sibling_temp(final_path: &Path) -> Result<(PathBuf, File)> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "weightscan_out".into());
    let temp_path = parent.join(format!(".{file_name}.weightscan.tmp"));
    let file = File::create(&temp_path)?;
    Ok((temp_path, file))
}
