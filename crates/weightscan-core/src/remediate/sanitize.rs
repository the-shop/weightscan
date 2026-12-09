use crate::error::{Error, Result};
use crate::formats::{gguf, safetensors};
use crate::io::FileByteSource;
use crate::remediate::reset_template::rewrite_gguf_streaming;
use crate::remediate::{
    RemediationReport, commit_temp_file, make_sibling_temp, resolve_output_path,
    stream_copy_slice_hashed,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::Path;

/// Safely truncates trailing EOF bytes from a local GGUF or SafeTensors file,
/// and optionally resets the GGUF chat template to a canonical upstream version in the same pass.
pub async fn sanitize_file(
    input: &Path,
    output: Option<&Path>,
    in_place: bool,
    reset_template: bool,
    family: Option<&str>,
    max_header_bytes: u64,
) -> Result<RemediationReport> {
    let (out_path, is_in_place) = resolve_output_path(input, output, in_place)?;
    let lower = input
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let src = FileByteSource::open(input)?;
    let magic = crate::io::ByteSource::read_range(&src, 0, 4).await?;

    if lower.ends_with(".gguf") || magic.as_slice() == gguf::GGUF_MAGIC {
        if reset_template {
            return rewrite_gguf_streaming(
                input,
                &out_path,
                is_in_place,
                family,
                true,
                max_header_bytes,
            )
            .await;
        }
        let info = gguf::inspect_gguf(&src, max_header_bytes).await?;
        let exp_eof = info.expected_eof.ok_or_else(|| {
            Error::Remediation(
                "cannot sanitize GGUF because unknown GGML quant types prevented exact EOF calculation"
                    .into(),
            )
        })?;
        if info.file_size < exp_eof {
            return Err(Error::Remediation(format!(
                "GGUF is truncated (file_size={} < expected_eof={})",
                info.file_size, exp_eof
            )));
        }

        let (temp_path, mut dst) = make_sibling_temp(&out_path)?;
        let mut src_file = File::open(input)?;
        let mut whole_hasher = Sha256::new();

        // Copy header + padding up to tensor_data_start
        let _ = stream_copy_slice_hashed(
            &mut src_file,
            0,
            info.tensor_data_start,
            &mut dst,
            &mut whole_hasher,
        )?;
        // Copy tensor bytes up to expected_eof and capture exact tensor SHA-256
        let tensor_len = exp_eof.saturating_sub(info.tensor_data_start);
        let tensor_sha = stream_copy_slice_hashed(
            &mut src_file,
            info.tensor_data_start,
            tensor_len,
            &mut dst,
            &mut whole_hasher,
        )?;
        dst.flush()?;
        drop(dst);

        commit_temp_file(&temp_path, &out_path, is_in_place)?;

        return Ok(RemediationReport {
            input_path: input.to_path_buf(),
            output_path: out_path,
            format: "gguf".into(),
            bytes_removed: info.file_size.saturating_sub(exp_eof),
            template_replaced: false,
            template_family: None,
            tensor_sha256: Some(tensor_sha),
            output_sha256: hex::encode(whole_hasher.finalize()),
        });
    }

    if lower.ends_with(".safetensors") {
        if reset_template {
            return Err(Error::Remediation(
                "--reset-template is not applicable to SafeTensors files (use tokenizer_config.json or a GGUF file)"
                    .into(),
            ));
        }
        let info = safetensors::inspect_safetensors(&src, max_header_bytes).await?;
        if info.file_size < info.expected_eof {
            return Err(Error::Remediation(format!(
                "SafeTensors is truncated (file_size={} < expected_eof={})",
                info.file_size, info.expected_eof
            )));
        }

        let (temp_path, mut dst) = make_sibling_temp(&out_path)?;
        let mut src_file = File::open(input)?;
        let mut whole_hasher = Sha256::new();

        let _ = stream_copy_slice_hashed(
            &mut src_file,
            0,
            info.data_start,
            &mut dst,
            &mut whole_hasher,
        )?;
        let tensor_len = info.expected_eof.saturating_sub(info.data_start);
        let tensor_sha = stream_copy_slice_hashed(
            &mut src_file,
            info.data_start,
            tensor_len,
            &mut dst,
            &mut whole_hasher,
        )?;
        dst.flush()?;
        drop(dst);

        commit_temp_file(&temp_path, &out_path, is_in_place)?;

        return Ok(RemediationReport {
            input_path: input.to_path_buf(),
            output_path: out_path,
            format: "safetensors".into(),
            bytes_removed: info.file_size.saturating_sub(info.expected_eof),
            template_replaced: false,
            template_family: None,
            tensor_sha256: Some(tensor_sha),
            output_sha256: hex::encode(whole_hasher.finalize()),
        });
    }

    Err(Error::Remediation(format!(
        "unsupported format for sanitize: {}",
        input.display()
    )))
}
