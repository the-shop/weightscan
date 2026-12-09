use crate::error::{Error, Result};
use crate::formats::gguf::{self, align_up};
use crate::io::{ByteSource, FileByteSource};
use crate::remediate::{
    RemediationReport, commit_temp_file, make_sibling_temp, resolve_output_path,
    stream_copy_slice_hashed,
};
use crate::template::canonical;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::Path;

/// Replaces the chat template in a local GGUF or `tokenizer_config.json` with a verified
/// canonical upstream template.
pub async fn reset_template_file(
    input: &Path,
    output: Option<&Path>,
    in_place: bool,
    family: Option<&str>,
    max_header_bytes: u64,
) -> Result<RemediationReport> {
    let (out_path, is_in_place) = resolve_output_path(input, output, in_place)?;
    let lower = input
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if lower.ends_with(".json") {
        let raw = std::fs::read_to_string(input)?;
        let mut v: Value = serde_json::from_str(&raw)?;
        let existing_tmpl = v
            .get("chat_template")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let chosen_family = select_canonical_family(family, None, existing_tmpl)?;
        let canon = canonical::lookup_canonical(&chosen_family).ok_or_else(|| {
            Error::Remediation(format!(
                "unknown canonical template family '{chosen_family}' (available: {})",
                canonical::list_canonical_families().join(", ")
            ))
        })?;

        let obj = v.as_object_mut().ok_or_else(|| {
            Error::Remediation("tokenizer_config.json top-level value is not a JSON object".into())
        })?;
        obj.insert("chat_template".into(), Value::String(canon.template.into()));
        let out_bytes = serde_json::to_vec_pretty(&v)?;

        let (temp_path, mut f) = make_sibling_temp(&out_path)?;
        f.write_all(&out_bytes)?;
        f.flush()?;
        drop(f);
        commit_temp_file(&temp_path, &out_path, is_in_place)?;

        return Ok(RemediationReport {
            input_path: input.to_path_buf(),
            output_path: out_path,
            format: "tokenizer_config".into(),
            bytes_removed: 0,
            template_replaced: true,
            template_family: Some(canon.family.into()),
            tensor_sha256: None,
            output_sha256: crate::template::sha256_hex(&out_bytes),
        });
    }

    rewrite_gguf_streaming(input, &out_path, is_in_place, family, false, max_header_bytes).await
}

fn select_canonical_family(
    explicit_family: Option<&str>,
    arch_hint: Option<&str>,
    existing_template: &str,
) -> Result<String> {
    if let Some(f) = explicit_family {
        if let Some(c) = canonical::lookup_canonical(f) {
            return Ok(c.family.to_string());
        }
        return Err(Error::Remediation(format!(
            "unknown template family '{f}' (supported: {})",
            canonical::list_canonical_families().join(", ")
        )));
    }
    if let Some(arch) = arch_hint
        && let Some(c) = canonical::lookup_canonical(arch)
    {
        return Ok(c.family.to_string());
    }
    let diff = canonical::diff_against_canonical(existing_template, None, arch_hint);
    Ok(diff.family)
}

/// Rewrites GGUF metadata KV `tokenizer.chat_template` cleanly while preserving all other KV
/// entries byte-for-byte, re-aligning `tensor_data_start`, and streaming tensor data verbatim.
pub(crate) async fn rewrite_gguf_streaming(
    input: &Path,
    out_path: &Path,
    in_place: bool,
    family: Option<&str>,
    strip_tail: bool,
    max_header_bytes: u64,
) -> Result<RemediationReport> {
    let src = FileByteSource::open(input)?;
    let info = gguf::inspect_gguf(&src, max_header_bytes).await?;

    let existing_tmpl = info
        .chat_templates
        .get("tokenizer.chat_template")
        .map(|s| s.as_str())
        .unwrap_or("");
    let chosen_family = select_canonical_family(family, info.architecture.as_deref(), existing_tmpl)?;
    let canon = canonical::lookup_canonical(&chosen_family).ok_or_else(|| {
        Error::Remediation(format!("unknown canonical family '{chosen_family}'"))
    })?;

    if info.header_end_offset > max_header_bytes {
        return Err(Error::HeaderTooLarge {
            actual: info.header_end_offset,
            limit: max_header_bytes,
        });
    }

    // Read only header + tensor info table (never tensor weights!)
    let old_header = src.read_range(0, info.header_end_offset as usize).await?;
    let new_header = rewrite_gguf_header_bytes(&old_header, canon.template)?;

    let new_tensor_data_start = align_up(new_header.len() as u64, info.alignment);
    let padding_len = (new_tensor_data_start - new_header.len() as u64) as usize;

    let copy_end = if strip_tail {
        info.expected_eof.ok_or_else(|| {
            Error::Remediation(
                "cannot strip trailing bytes when GGML quant types are unknown".into(),
            )
        })?
    } else {
        info.file_size
    };
    let tensor_copy_len = copy_end.saturating_sub(info.tensor_data_start);

    let (temp_path, mut dst) = make_sibling_temp(out_path)?;
    let mut whole_hasher = Sha256::new();

    dst.write_all(&new_header)?;
    whole_hasher.update(&new_header);
    if padding_len > 0 {
        let pad = vec![0u8; padding_len];
        dst.write_all(&pad)?;
        whole_hasher.update(&pad);
    }

    let mut src_file = File::open(input)?;
    let tensor_sha = stream_copy_slice_hashed(
        &mut src_file,
        info.tensor_data_start,
        tensor_copy_len,
        &mut dst,
        &mut whole_hasher,
    )?;
    dst.flush()?;
    drop(dst);

    commit_temp_file(&temp_path, out_path, in_place)?;

    let bytes_removed = if strip_tail {
        info.file_size.saturating_sub(copy_end)
    } else {
        0
    };

    Ok(RemediationReport {
        input_path: input.to_path_buf(),
        output_path: out_path.to_path_buf(),
        format: "gguf".into(),
        bytes_removed,
        template_replaced: true,
        template_family: Some(canon.family.into()),
        tensor_sha256: Some(tensor_sha),
        output_sha256: hex::encode(whole_hasher.finalize()),
    })
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(Error::Remediation("unexpected EOF in GGUF header".into()));
    }
    let v = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos + 8 > buf.len() {
        return Err(Error::Remediation("unexpected EOF in GGUF header".into()));
    }
    let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn skip_gguf_val_slice(buf: &[u8], pos: &mut usize, val_type: u32) -> Result<()> {
    match val_type {
        0 | 1 | 7 => *pos += 1,
        2 | 3 => *pos += 2,
        4..=6 => *pos += 4,
        10..=12 => *pos += 8,
        8 => {
            let len = read_u64(buf, pos)? as usize;
            *pos += len;
        }
        9 => {
            let elem_type = read_u32(buf, pos)?;
            let count = read_u64(buf, pos)?;
            for _ in 0..count {
                skip_gguf_val_slice(buf, pos, elem_type)?;
            }
        }
        other => {
            return Err(Error::Remediation(format!(
                "unsupported GGUF metadata value type {other}"
            )));
        }
    }
    if *pos > buf.len() {
        return Err(Error::Remediation("GGUF header bounds exceeded".into()));
    }
    Ok(())
}

fn write_gguf_kv_string(out: &mut Vec<u8>, key: &str, val: &str) {
    out.extend_from_slice(&(key.len() as u64).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&8u32.to_le_bytes()); // STRING
    out.extend_from_slice(&(val.len() as u64).to_le_bytes());
    out.extend_from_slice(val.as_bytes());
}

fn rewrite_gguf_header_bytes(old_header: &[u8], new_template: &str) -> Result<Vec<u8>> {
    if old_header.len() < 24 || &old_header[..4] != gguf::GGUF_MAGIC {
        return Err(Error::Remediation("invalid GGUF header bytes".into()));
    }
    let mut pos = 16usize;
    let old_kv_count = read_u64(old_header, &mut pos)?;

    let mut kv_body = Vec::with_capacity(old_header.len());
    let mut new_kv_count: u64 = 0;
    let mut replaced_primary = false;

    for _ in 0..old_kv_count {
        let entry_start = pos;
        let key_len = read_u64(old_header, &mut pos)? as usize;
        if pos + key_len > old_header.len() {
            return Err(Error::Remediation("truncated KV key in GGUF header".into()));
        }
        let key = String::from_utf8_lossy(&old_header[pos..pos + key_len]).into_owned();
        pos += key_len;
        let val_type = read_u32(old_header, &mut pos)?;
        skip_gguf_val_slice(old_header, &mut pos, val_type)?;
        let entry_end = pos;

        if key == "tokenizer.chat_template" {
            write_gguf_kv_string(&mut kv_body, "tokenizer.chat_template", new_template);
            new_kv_count += 1;
            replaced_primary = true;
        } else if key.starts_with("tokenizer.chat_template.") {
            // Drop untrusted chat template variants during reset
        } else {
            kv_body.extend_from_slice(&old_header[entry_start..entry_end]);
            new_kv_count += 1;
        }
    }

    if !replaced_primary {
        write_gguf_kv_string(&mut kv_body, "tokenizer.chat_template", new_template);
        new_kv_count += 1;
    }

    let tensor_info_slice = &old_header[pos..];
    let mut out = Vec::with_capacity(24 + kv_body.len() + tensor_info_slice.len());
    out.extend_from_slice(&old_header[..16]); // magic + version + tensor_count
    out.extend_from_slice(&new_kv_count.to_le_bytes());
    out.extend_from_slice(&kv_body);
    out.extend_from_slice(tensor_info_slice);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::model::Verdict;
    use crate::remediate::{sanitize_file, sha256_file_slice};
    use crate::scan::{ScanOptions, scan_target};
    use tempfile::TempDir;

    #[tokio::test]
    async fn sanitize_and_reset_template_heals_infected_gguf_with_identical_tensors() {
        let dir = TempDir::new().unwrap();
        let infected = dir.path().join("infected.gguf");
        let clean = dir.path().join("clean.gguf");

        let (bytes, orig_eof) = fixtures::build_gguf_with_poisoned_template_and_tail();
        std::fs::write(&infected, &bytes).unwrap();

        // Record original tensor payload SHA-256 before remediation
        let orig_src = FileByteSource::open(&infected).unwrap();
        let orig_info = gguf::inspect_gguf(&orig_src, 16 * 1024 * 1024).await.unwrap();
        let orig_tensor_sha = sha256_file_slice(
            &infected,
            orig_info.tensor_data_start,
            orig_eof - orig_info.tensor_data_start,
        )
        .unwrap();

        // Run combined sanitize + reset-template
        let rem = sanitize_file(
            &infected,
            Some(&clean),
            false,
            true,
            Some("qwen2.5"),
            16 * 1024 * 1024,
        )
        .await
        .unwrap();

        assert!(rem.bytes_removed > 0);
        assert!(rem.template_replaced);
        assert_eq!(rem.template_family.as_deref(), Some("qwen2.5"));
        assert_eq!(rem.tensor_sha256.as_deref(), Some(orig_tensor_sha.as_str()));

        // Re-scan remediated GGUF and verify 0 findings + identical tensor bytes
        let (report, _) = scan_target(clean.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(report.verdict, Verdict::Clean, "findings: {:?}", report.findings);
        assert!(report.findings.is_empty());

        let new_src = FileByteSource::open(&clean).unwrap();
        let new_info = gguf::inspect_gguf(&new_src, 16 * 1024 * 1024).await.unwrap();
        let new_tensor_sha = sha256_file_slice(
            &clean,
            new_info.tensor_data_start,
            new_info.expected_eof.unwrap() - new_info.tensor_data_start,
        )
        .unwrap();
        assert_eq!(new_tensor_sha, orig_tensor_sha);
    }

    #[tokio::test]
    async fn sanitizes_safetensors_trailing_bytes() {
        let dir = TempDir::new().unwrap();
        let infected = dir.path().join("infected.safetensors");
        let clean = dir.path().join("clean.safetensors");

        let mut bytes = fixtures::build_clean_safetensors();
        let orig_len = bytes.len() as u64;
        bytes.extend_from_slice(&fixtures::build_inert_fake_pe());
        std::fs::write(&infected, &bytes).unwrap();

        let rem = sanitize_file(&infected, Some(&clean), false, false, None, 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(rem.bytes_removed, 256);
        assert_eq!(std::fs::metadata(&clean).unwrap().len(), orig_len);

        let (rep, _) = scan_target(clean.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(rep.verdict, Verdict::Clean);
    }

    #[tokio::test]
    async fn resets_poisoned_tokenizer_config_json() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("tokenizer_config.json");
        let clean = dir.path().join("tokenizer_config_clean.json");
        let bad_json = serde_json::json!({
            "model_max_length": 32768,
            "chat_template": fixtures::POISONED_OBFUSCATED_JINJA
        });
        std::fs::write(&cfg, serde_json::to_string_pretty(&bad_json).unwrap()).unwrap();

        let rem = reset_template_file(&cfg, Some(&clean), false, Some("qwen2.5"), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert!(rem.template_replaced);

        let (rep, _) = scan_target(clean.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(rep.verdict, Verdict::Clean, "{:?}", rep.findings);
    }
}
