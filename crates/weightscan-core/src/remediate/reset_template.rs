use crate::error::{Error, Result};
use crate::formats::gguf::{self, align_up};
use crate::io::{ByteSource, FileByteSource};
use crate::remediate::{
    RemediationReport, commit_named_temp_file, make_sibling_named_temp, resolve_output_path,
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
            .and_then(|x| {
                x.as_str().or_else(|| {
                    x.as_array().and_then(|arr| {
                        arr.iter()
                            .find_map(|item| item.get("template").and_then(|t| t.as_str()))
                    })
                })
            })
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

        let mut temp = make_sibling_named_temp(&out_path)?;
        temp.as_file_mut().write_all(&out_bytes)?;
        commit_named_temp_file(temp, &out_path, is_in_place)?;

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
        .or_else(|| info.chat_templates.values().next())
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

    let copy_end = if strip_tail {
        info.expected_eof.ok_or_else(|| {
            Error::Remediation(
                "cannot strip trailing bytes when GGML quant types are unknown".into(),
            )
        })?
    } else {
        info.file_size
    };
    if copy_end > info.file_size || info.tensor_data_start > info.file_size {
        return Err(Error::Remediation(format!(
            "GGUF is truncated (file_size={}, tensor_data_start={}, required_end={})",
            info.file_size, info.tensor_data_start, copy_end
        )));
    }

    // Read only header + tensor info table (never tensor weights!)
    let old_header_len = usize::try_from(info.header_end_offset).map_err(|_| {
        Error::HeaderTooLarge {
            actual: info.header_end_offset,
            limit: max_header_bytes,
        }
    })?;
    let old_header = src.read_range(0, old_header_len).await?;
    if old_header.len() < old_header_len {
        return Err(Error::Remediation("short read of GGUF header".into()));
    }
    let new_header = rewrite_gguf_header_bytes(&old_header, canon.template)?;

    // Preserve 0-tensor metadata-only layout without inserting bogus alignment padding
    let new_tensor_data_start = if info.tensor_count == 0 {
        new_header.len() as u64
    } else {
        align_up(new_header.len() as u64, info.alignment)
    };
    let padding_len = new_tensor_data_start.saturating_sub(new_header.len() as u64);
    let tensor_copy_len = copy_end.saturating_sub(info.tensor_data_start);

    let mut temp = make_sibling_named_temp(out_path)?;
    let mut whole_hasher = Sha256::new();

    temp.as_file_mut().write_all(&new_header)?;
    whole_hasher.update(&new_header);

    if padding_len > 0 {
        let zero_chunk = [0u8; 4096];
        let mut pad_rem = padding_len;
        while pad_rem > 0 {
            let chunk = pad_rem.min(zero_chunk.len() as u64) as usize;
            temp.as_file_mut().write_all(&zero_chunk[..chunk])?;
            whole_hasher.update(&zero_chunk[..chunk]);
            pad_rem -= chunk as u64;
        }
    }

    let mut src_file = File::open(input)?;
    let tensor_sha = stream_copy_slice_hashed(
        &mut src_file,
        info.tensor_data_start,
        tensor_copy_len,
        temp.as_file_mut(),
        &mut whole_hasher,
    )?;

    commit_named_temp_file(temp, out_path, in_place)?;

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
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| Error::Remediation("unexpected EOF in GGUF header".into()))?;
    let v = u32::from_le_bytes(buf[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let end = pos
        .checked_add(8)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| Error::Remediation("unexpected EOF in GGUF header".into()))?;
    let v = u64::from_le_bytes(buf[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn scalar_val_size(val_type: u32) -> Option<u64> {
    match val_type {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn advance_checked(buf_len: usize, pos: &mut usize, delta: u64) -> Result<()> {
    let d = usize::try_from(delta)
        .map_err(|_| Error::Remediation("GGUF header offset overflow".into()))?;
    let next = pos
        .checked_add(d)
        .filter(|&n| n <= buf_len)
        .ok_or_else(|| Error::Remediation("GGUF header bounds exceeded".into()))?;
    *pos = next;
    Ok(())
}

fn skip_gguf_val_slice(buf: &[u8], pos: &mut usize, val_type: u32, depth: usize) -> Result<()> {
    if depth > 8 {
        return Err(Error::Remediation(
            "GGUF metadata array nesting exceeded depth limit".into(),
        ));
    }
    if let Some(sz) = scalar_val_size(val_type) {
        return advance_checked(buf.len(), pos, sz);
    }
    match val_type {
        8 => {
            let len = read_u64(buf, pos)?;
            advance_checked(buf.len(), pos, len)?;
        }
        9 => {
            let elem_type = read_u32(buf, pos)?;
            let count = read_u64(buf, pos)?;
            if let Some(elem_sz) = scalar_val_size(elem_type) {
                let total = count
                    .checked_mul(elem_sz)
                    .ok_or_else(|| Error::Remediation("GGUF metadata array size overflow".into()))?;
                return advance_checked(buf.len(), pos, total);
            }
            let min_elem_bytes: u64 = match elem_type {
                8 => 8,
                9 => 12,
                other => {
                    return Err(Error::Remediation(format!(
                        "unsupported GGUF metadata array element type {other}"
                    )));
                }
            };
            let min_total = count
                .checked_mul(min_elem_bytes)
                .ok_or_else(|| Error::Remediation("GGUF metadata array count overflow".into()))?;
            if min_total > (buf.len() - *pos) as u64 {
                return Err(Error::Remediation("GGUF header array exceeds buffer bounds".into()));
            }
            for _ in 0..count {
                skip_gguf_val_slice(buf, pos, elem_type, depth + 1)?;
            }
        }
        other => {
            return Err(Error::Remediation(format!(
                "unsupported GGUF metadata value type {other}"
            )));
        }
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
    let version = u32::from_le_bytes(old_header[4..8].try_into().unwrap());
    if version != 2 && version != 3 {
        return Err(Error::Remediation(format!(
            "unsupported GGUF version {version} (expected 2 or 3)"
        )));
    }
    let mut pos = 16usize;
    let old_kv_count = read_u64(old_header, &mut pos)?;

    let mut kv_body = Vec::with_capacity(old_header.len());
    let mut new_kv_count: u64 = 0;
    let mut replaced_primary = false;

    for _ in 0..old_kv_count {
        let entry_start = pos;
        let key_len_u64 = read_u64(old_header, &mut pos)?;
        let key_len = usize::try_from(key_len_u64)
            .map_err(|_| Error::Remediation("KV key length overflow in GGUF header".into()))?;
        let key_end = pos
            .checked_add(key_len)
            .filter(|&e| e <= old_header.len())
            .ok_or_else(|| Error::Remediation("truncated KV key in GGUF header".into()))?;
        let key = String::from_utf8_lossy(&old_header[pos..key_end]).into_owned();
        pos = key_end;
        let val_type = read_u32(old_header, &mut pos)?;
        skip_gguf_val_slice(old_header, &mut pos, val_type, 0)?;
        let entry_end = pos;

        if key == "tokenizer.chat_template" {
            // Deduplicate if malicious header declared multiple tokenizer.chat_template entries
            if !replaced_primary {
                write_gguf_kv_string(&mut kv_body, "tokenizer.chat_template", new_template);
                new_kv_count += 1;
                replaced_primary = true;
            }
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

    #[tokio::test]
    async fn deduplicates_multi_key_gguf_v2_templates_and_handles_zero_tensor_and_inplace() {
        // 1. GGUF v2 with duplicate tokenizer.chat_template AND tokenizer.chat_template.tool_use
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"GGUF");
        v2.extend_from_slice(&2u32.to_le_bytes()); // v2
        v2.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
        v2.extend_from_slice(&4u64.to_le_bytes()); // 4 KVs
        write_gguf_kv_string(&mut v2, "general.architecture", "qwen2");
        write_gguf_kv_string(&mut v2, "tokenizer.chat_template", fixtures::POISONED_OBFUSCATED_JINJA);
        write_gguf_kv_string(&mut v2, "tokenizer.chat_template", "{{ 'duplicate' }}");
        write_gguf_kv_string(&mut v2, "tokenizer.chat_template.tool_use", fixtures::POISONED_SSTI_JINJA);
        // 1 tensor: F32 [8] = 32 bytes at offset 0
        let tname = "blk.0.w";
        v2.extend_from_slice(&(tname.len() as u64).to_le_bytes());
        v2.extend_from_slice(tname.as_bytes());
        v2.extend_from_slice(&1u32.to_le_bytes());
        v2.extend_from_slice(&8u64.to_le_bytes());
        v2.extend_from_slice(&0u32.to_le_bytes());
        v2.extend_from_slice(&0u64.to_le_bytes());
        let data_start = align_up(v2.len() as u64, 32) as usize;
        v2.resize(data_start, 0);
        let tensor_bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7)).collect();
        v2.extend_from_slice(&tensor_bytes);

        let dir = TempDir::new().unwrap();
        let src_path = dir.path().join("v2_dup.gguf");
        let out_path = dir.path().join("v2_clean.gguf");
        std::fs::write(&src_path, &v2).unwrap();

        // Refusing --output == input without --in-place
        assert!(
            reset_template_file(&src_path, Some(&src_path), false, Some("qwen2.5"), 16 * 1024 * 1024)
                .await
                .is_err()
        );

        let rem = reset_template_file(&src_path, Some(&out_path), false, Some("qwen2.5"), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert!(rem.template_replaced);
        let new_src = FileByteSource::open(&out_path).unwrap();
        let new_info = gguf::inspect_gguf(&new_src, 16 * 1024 * 1024).await.unwrap();
        assert_eq!(new_info.version, 2);
        assert_eq!(new_info.chat_templates.len(), 1);
        assert!(new_info.chat_templates.contains_key("tokenizer.chat_template"));
        assert!(new_info.findings.is_empty(), "{:?}", new_info.findings);
        let raw_after = std::fs::read(&out_path).unwrap();
        assert_eq!(
            &raw_after[new_info.tensor_data_start as usize..],
            tensor_bytes.as_slice()
        );

        // 2. 0-tensor metadata-only GGUF with trailing PE + poisoned template -> sanitize + in-place backup
        let mut z = Vec::new();
        z.extend_from_slice(b"GGUF");
        z.extend_from_slice(&3u32.to_le_bytes());
        z.extend_from_slice(&0u64.to_le_bytes()); // 0 tensors
        z.extend_from_slice(&2u64.to_le_bytes());
        write_gguf_kv_string(&mut z, "general.architecture", "qwen2");
        write_gguf_kv_string(&mut z, "tokenizer.chat_template", fixtures::POISONED_OBFUSCATED_JINJA);
        z.extend_from_slice(&fixtures::build_inert_fake_pe());
        let z_path = dir.path().join("shard0.gguf");
        std::fs::write(&z_path, &z).unwrap();

        let z_rem = sanitize_file(&z_path, None, true, true, Some("qwen2.5"), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(z_rem.bytes_removed, 256);
        assert!(dir.path().join("shard0.gguf.bak").exists());
        let (z_rep, _) = scan_target(z_path.to_str().unwrap(), &ScanOptions::default())
            .await
            .unwrap();
        assert_eq!(z_rep.verdict, Verdict::Clean, "{:?}", z_rep.findings);

        // 3. Extensionless SafeTensors blob sanitize + array chat_template in tokenizer_config.json
        let blob_path = dir.path().join("sha256-stblob");
        let blob_out = dir.path().join("sha256-stblob-clean");
        let mut st = fixtures::build_clean_safetensors();
        st.extend_from_slice(&fixtures::build_inert_fake_pe());
        std::fs::write(&blob_path, &st).unwrap();
        let st_rem = sanitize_file(&blob_path, Some(&blob_out), false, false, None, 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(st_rem.format, "safetensors");
        assert_eq!(st_rem.bytes_removed, 256);

        let arr_cfg = dir.path().join("arr_tokenizer_config.json");
        let arr_clean = dir.path().join("arr_tokenizer_config_clean.json");
        let arr_json = serde_json::json!({
            "chat_template": [
                { "name": "default", "template": fixtures::CANONICAL_QWEN_SAMPLE },
                { "name": "evil", "template": fixtures::POISONED_SSTI_JINJA }
            ]
        });
        std::fs::write(&arr_cfg, serde_json::to_string_pretty(&arr_json).unwrap()).unwrap();
        let arr_rem = reset_template_file(&arr_cfg, Some(&arr_clean), false, None, 16 * 1024 * 1024)
            .await
            .unwrap();
        assert!(arr_rem.template_replaced);
    }

    #[test]
    fn skip_gguf_val_slice_rejects_overflow_and_deep_nesting() {
        // Forged u64::MAX string length must fail without panic or wrap-around
        let buf = u64::MAX.to_le_bytes();
        let mut pos = 0;
        assert!(skip_gguf_val_slice(&buf, &mut pos, 8, 0).is_err());

        // Deeply nested arrays (> depth 8) must fail cleanly
        let mut nested = Vec::new();
        for _ in 0..12 {
            nested.extend_from_slice(&9u32.to_le_bytes()); // elem_type = ARRAY
            nested.extend_from_slice(&1u64.to_le_bytes()); // count = 1
        }
        nested.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        nested.extend_from_slice(&0u64.to_le_bytes());
        let mut p = 0;
        assert!(skip_gguf_val_slice(&nested, &mut p, 9, 0).is_err());
    }
}
