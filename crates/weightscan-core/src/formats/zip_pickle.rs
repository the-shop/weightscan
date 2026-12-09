use crate::carving;
use crate::error::{Error, Result};
use crate::io::ByteSource;
use crate::model::{Category, Confidence, Finding, Location, Severity};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;

const ZIP_LOCAL_HEADER_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CD_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_LOCATOR_SIG: &[u8; 4] = b"PK\x06\x07";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const SEVENZ_MAGIC: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";

const MAX_PICKLE_FETCH_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PICKLE_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_TAIL_INSPECT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipEntryInfo {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipPickleInspection {
    pub file_size: u64,
    pub is_zip: bool,
    pub is_7z: bool,
    pub is_raw_pickle: bool,
    pub entries: Vec<ZipEntryInfo>,
    pub pickle_imports: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Inspects a PyTorch `.pt`/`.pth`/`.bin`, raw `.pkl`, ZIP, or 7z polyglot container over any ByteSource.
pub async fn inspect_zip_or_pickle(
    source: &dyn ByteSource,
    max_header_bytes: u64,
) -> Result<ZipPickleInspection> {
    let artifact = source.label().to_string();
    let file_size = source.len().await?;
    let mut findings = Vec::new();
    let mut pickle_imports = Vec::new();

    if file_size < 4 {
        return Err(Error::Parse {
            format: "zip_pickle".into(),
            message: format!("file too small ({file_size} bytes)"),
        });
    }

    let head = source.read_range(0, file_size.min(4096) as usize).await?;

    // 1. NullifAI-style 7-Zip wrapper disguised as PyTorch/pickle archive
    if head.len() >= 6 && &head[..6] == SEVENZ_MAGIC {
        findings.push(Finding {
            id: "WS-ZIP-004".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::ContainerPolyglot,
            title: "7-Zip container disguised as model checkpoint (NullifAI evasion vector)".into(),
            description: "File begins with a 7-Zip signature. Attackers wrap malicious PyTorch checkpoints in 7z archives to evade ZIP-only pickle scanners (ReversingLabs NullifAI technique).".into(),
            location: Location {
                artifact: Some(artifact),
                byte_range: Some((0, file_size)),
                ..Default::default()
            },
            evidence: vec!["magic=7z\\xBC\\xAF\\x27\\x1C".into()],
            remediation: Some("Reject 7z-wrapped model weights; require SafeTensors checkpoints.".into()),
        });
        return Ok(ZipPickleInspection {
            file_size,
            is_zip: false,
            is_7z: true,
            is_raw_pickle: false,
            entries: Vec::new(),
            pickle_imports,
            findings,
        });
    }

    // 2. Check for ZIP EOCD in last 65,557 bytes (works over HTTP Range without downloading tensor blobs)
    let tail_window = file_size.min(65_557) as usize;
    let tail_start = file_size - tail_window as u64;
    let tail_buf = source.read_range(tail_start, tail_window).await?;

    if let Some(eocd_rel) = find_eocd(&tail_buf) {
        let eocd_abs = tail_start + eocd_rel as u64;
        let eocd = &tail_buf[eocd_rel..];
        let eocd_entries = u16::from_le_bytes([eocd[10], eocd[11]]);
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;
        let eocd_end = eocd_abs
            .checked_add(22)
            .and_then(|v| v.checked_add(comment_len))
            .unwrap_or(file_size);

        // Appended trailing payload past ZIP EOCD
        if file_size > eocd_end {
            let trailing = file_size - eocd_end;
            let sample = source
                .read_range(eocd_end, trailing.min(MAX_TAIL_INSPECT_BYTES as u64) as usize)
                .await?;
            let carved = carving::analyze_payload(&sample);
            if !carved.is_all_zero {
                let sev = if carved.has_executable_magic
                    || carved.has_archive_magic
                    || carved.has_script_or_ioc
                {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let mut evidence = vec![
                    format!("eocd_end={eocd_end}, file_size={file_size}, trailing={trailing}"),
                    format!("entropy={:.2} bits/byte", carved.entropy),
                ];
                for s in &carved.signatures {
                    evidence.push(format!("carved: {} @ tail+{} ({})", s.kind, s.offset, s.snippet));
                }
                findings.push(Finding {
                    id: "WS-ZIP-001".into(),
                    severity: sev,
                    confidence: Confidence::High,
                    category: Category::TrailingPayload,
                    title: format!("Appended trailing payload past ZIP EOCD ({trailing} bytes)"),
                    description: "Non-zero bytes appended after the ZIP End of Central Directory record can smuggle executables or secondary archives.".into(),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        byte_range: Some((eocd_end, file_size)),
                        ..Default::default()
                    },
                    evidence,
                    remediation: Some("Reject or re-export this checkpoint to SafeTensors.".into()),
                });
            }
        }

        // Resolve Central Directory offset & size (supporting ZIP64 for >4 GB or >65535-entry checkpoints)
        let mut cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
        let mut cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

        if (cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF || eocd_entries == 0xFFFF)
            && eocd_rel >= 20
            && &tail_buf[eocd_rel - 20..eocd_rel - 16] == ZIP64_LOCATOR_SIG
        {
            let zip64_eocd_off = u64::from_le_bytes(
                tail_buf[eocd_rel - 12..eocd_rel - 4].try_into().unwrap(),
            );
            if zip64_eocd_off
                .checked_add(56)
                .is_some_and(|end| end <= file_size)
            {
                let z64 = source.read_range(zip64_eocd_off, 56).await?;
                if z64.len() >= 56 && &z64[..4] == ZIP64_EOCD_SIG {
                    cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
                    cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
                }
            }
        }

        if cd_size > max_header_bytes {
            return Err(Error::HeaderTooLarge {
                actual: cd_size,
                limit: max_header_bytes,
            });
        }

        let cd_bytes = if cd_offset
            .checked_add(cd_size)
            .is_some_and(|end| end <= file_size)
        {
            let cd_len = usize::try_from(cd_size).map_err(|_| Error::HeaderTooLarge {
                actual: cd_size,
                limit: max_header_bytes,
            })?;
            source.read_range(cd_offset, cd_len).await?
        } else {
            findings.push(Finding {
                id: "WS-ZIP-005".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: Category::IntegrityMismatch,
                title: "ZIP Central Directory out of bounds or overflowed".into(),
                description: format!(
                    "Central Directory range ({cd_offset}..+{cd_size}) exceeds archive size {file_size}."
                ),
                location: Location {
                    artifact: Some(artifact.clone()),
                    ..Default::default()
                },
                evidence: vec![format!("cd_offset={cd_offset}, cd_size={cd_size}, file_size={file_size}")],
                remediation: Some("Reject malformed ZIP archive.".into()),
            });
            Vec::new()
        };

        let entries = parse_central_directory(&cd_bytes);

        // Prepended polyglot check (data before first ZIP local file header).
        // Valid empty ZIPs begin directly at EOCD (eocd_abs == 0) with 0 entries.
        let min_local_off = entries
            .iter()
            .map(|e| e.local_header_offset)
            .min()
            .unwrap_or(eocd_abs);
        let has_non_zip_head = if entries.is_empty() && eocd_abs == 0 {
            false
        } else {
            min_local_off > 0 || (head.len() >= 4 && &head[..4] != ZIP_LOCAL_HEADER_SIG)
        };
        if has_non_zip_head {
            let prefix_len = min_local_off.max(head.len().min(4096) as u64);
            let sample = if prefix_len <= head.len() as u64 {
                head[..prefix_len as usize].to_vec()
            } else {
                source
                    .read_range(0, prefix_len.min(MAX_TAIL_INSPECT_BYTES as u64) as usize)
                    .await?
            };
            let carved = carving::analyze_payload(&sample);
            if !carved.is_all_zero {
                let sev = if carved.has_executable_magic || carved.has_script_or_ioc {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let mut evidence = vec![format!("first_zip_entry_offset={min_local_off}")];
                for s in &carved.signatures {
                    evidence.push(format!("carved: {} @ {} ({})", s.kind, s.offset, s.snippet));
                }
                findings.push(Finding {
                    id: "WS-ZIP-002".into(),
                    severity: sev,
                    confidence: Confidence::High,
                    category: Category::ContainerPolyglot,
                    title: format!("ZIP polyglot with prepended prefix ({min_local_off} bytes before first entry)"),
                    description: "Non-ZIP data is prepended before the first local file header (classic self-extracting or polyglot archive technique).".into(),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        byte_range: Some((0, min_local_off)),
                        ..Default::default()
                    },
                    evidence,
                    remediation: Some("Reject polyglot archive; convert weights to SafeTensors.".into()),
                });
            }
        }

        // Duplicate / shadowed ZIP entry check (exact & path-normalized parser-discrepancy bypass)
        let mut name_counts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for e in &entries {
            let norm = normalize_zip_path(&e.name);
            name_counts.entry(norm).or_default().push(e.name.clone());
        }
        for (norm_name, raw_names) in name_counts {
            if raw_names.len() > 1 {
                let count = raw_names.len();
                findings.push(Finding {
                    id: "WS-ZIP-003".into(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    category: Category::ContainerPolyglot,
                    title: format!("Duplicate/shadowed ZIP entry '{norm_name}' ({count} occurrences)"),
                    description: "Multiple Central Directory entries resolve to the same archive path, a known parser-discrepancy technique where scanners inspect one copy while PyTorch loads another.".into(),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        key: Some(norm_name),
                        ..Default::default()
                    },
                    evidence: vec![format!("occurrences={count}, names={:?}", raw_names)],
                    remediation: Some("Do not load this archive; convert cleanly to SafeTensors.".into()),
                });
            }
        }

        // Selective remote extraction & opcode scan of every *.pkl / *.pickle entry
        for entry in &entries {
            let lower = entry.name.to_ascii_lowercase();
            let is_pickle_entry = lower.ends_with(".pkl")
                || lower.ends_with(".pickle")
                || lower.ends_with("/data.pkl")
                || lower == "data.pkl";
            if !is_pickle_entry {
                continue;
            }
            if entry.compressed_size > MAX_PICKLE_FETCH_BYTES {
                findings.push(Finding {
                    id: "WS-ZIP-005".into(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    category: Category::ContainerPolyglot,
                    title: format!(
                        "Oversized pickle entry '{}' ({} bytes) exceeds inspection cap",
                        entry.name, entry.compressed_size
                    ),
                    description: format!(
                        "ZIP entry '{}' compressed size ({} bytes) exceeds the {MAX_PICKLE_FETCH_BYTES}-byte pickle inspection cap and could hide malicious opcodes beyond scan limits.",
                        entry.name, entry.compressed_size
                    ),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        key: Some(entry.name.clone()),
                        ..Default::default()
                    },
                    evidence: vec![format!(
                        "compressed_size={}, uncompressed_size={}, limit={MAX_PICKLE_FETCH_BYTES}",
                        entry.compressed_size, entry.uncompressed_size
                    )],
                    remediation: Some("Inspect locally or reject oversized pickle checkpoint; prefer SafeTensors.".into()),
                });
                continue;
            }
            match read_zip_entry_payload(source, entry).await {
                Ok(extracted) => {
                    if !extracted.lfh_mismatches.is_empty() {
                        findings.push(Finding {
                            id: "WS-ZIP-003".into(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            category: Category::ContainerPolyglot,
                            title: format!(
                                "ZIP Local File Header / Central Directory mismatch for '{}'",
                                entry.name
                            ),
                            description: "Local File Header fields disagree with the Central Directory entry, a classic parser-differential evasion technique.".into(),
                            location: Location {
                                artifact: Some(artifact.clone()),
                                key: Some(entry.name.clone()),
                                ..Default::default()
                            },
                            evidence: extracted.lfh_mismatches,
                            remediation: Some("Do not load this archive; convert cleanly to SafeTensors.".into()),
                        });
                    }
                    if extracted.truncated_zip_bomb {
                        findings.push(Finding {
                            id: "WS-ZIP-005".into(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            category: Category::ContainerPolyglot,
                            title: format!(
                                "Decompressed pickle '{}' exceeded {MAX_PICKLE_DECOMPRESSED_BYTES} bytes (possible ZIP bomb)",
                                entry.name
                            ),
                            description: "Decompressed pickle entry exceeded the safe inspection cap; scanned prefix only and flagged to prevent evasion via padding/decompression bombs.".into(),
                            location: Location {
                                artifact: Some(artifact.clone()),
                                key: Some(entry.name.clone()),
                                ..Default::default()
                            },
                            evidence: vec![format!(
                                "compressed_size={}, declared_uncompressed_size={}",
                                entry.compressed_size, entry.uncompressed_size
                            )],
                            remediation: Some("Reject suspiciously large or bomb-compressed pickle checkpoint.".into()),
                        });
                    }
                    let mut entry_imports = scan_pickle_bytes(
                        &extracted.bytes,
                        &artifact,
                        Some(&entry.name),
                        &mut findings,
                    );
                    pickle_imports.append(&mut entry_imports);
                }
                // Preserve auth/network/IO errors so callers (e.g. HF gated 401/403) handle them accurately!
                Err(
                    e @ (Error::HttpStatus { .. }
                    | Error::Http(_)
                    | Error::Io(_)
                    | Error::RangeUnsupported { .. }),
                ) => return Err(e),
                Err(e) => {
                    findings.push(Finding {
                        id: "WS-ZIP-005".into(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        category: Category::ContainerPolyglot,
                        title: format!("Unreadable/evasive pickle entry '{}'", entry.name),
                        description: format!(
                            "Could not decode pickle ZIP entry '{}' (e.g. unsupported compression method or corrupt local header): {e}",
                            entry.name
                        ),
                        location: Location {
                            artifact: Some(artifact.clone()),
                            key: Some(entry.name.clone()),
                            ..Default::default()
                        },
                        evidence: vec![format!(
                            "method={}, compressed_size={}, error={e}",
                            entry.compression_method, entry.compressed_size
                        )],
                        remediation: Some("Do not trust unreadable pickle archives; require SafeTensors.".into()),
                    });
                }
            }
        }

        return Ok(ZipPickleInspection {
            file_size,
            is_zip: true,
            is_7z: false,
            is_raw_pickle: false,
            entries,
            pickle_imports,
            findings,
        });
    }

    // 3. Raw pickle stream check (protocols 0-5, including legacy pre-PyTorch-1.6 multi-stream `.bin`
    // checkpoints where pickle metadata lives in the prefix before large binary tensor storage)
    let looks_like_pickle = (head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]))
        || looks_like_proto0_pickle(&head);
    if looks_like_pickle {
        let initial_len = file_size.min(512 * 1024) as usize;
        let mut prefix = source.read_range(0, initial_len).await?;
        // If stream did not terminate within 512 KiB and more bytes exist, fetch up to MAX_PICKLE_FETCH_BYTES.
        let mut temp_findings = Vec::new();
        let (mut imp, consumed, hit_stop) =
            scan_pickle_streams_detailed(&prefix, &artifact, None, &mut temp_findings);
        if !hit_stop && file_size > prefix.len() as u64 {
            let extended_len = file_size.min(MAX_PICKLE_FETCH_BYTES) as usize;
            if extended_len > prefix.len() {
                prefix = source.read_range(0, extended_len).await?;
                temp_findings.clear();
                let (ext_imp, _, _) =
                    scan_pickle_streams_detailed(&prefix, &artifact, None, &mut temp_findings);
                imp = ext_imp;
            }
        }
        let _ = consumed;
        findings.extend(temp_findings);
        pickle_imports.append(&mut imp);
        return Ok(ZipPickleInspection {
            file_size,
            is_zip: false,
            is_7z: false,
            is_raw_pickle: true,
            entries: Vec::new(),
            pickle_imports,
            findings,
        });
    }

    Err(Error::Parse {
        format: "zip_pickle".into(),
        message: "file is neither a valid ZIP, 7z, nor recognizable raw pickle stream".into(),
    })
}

fn normalize_zip_path(name: &str) -> String {
    let replaced = name.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        name.to_string()
    } else {
        parts.join("/")
    }
}

fn looks_like_proto0_pickle(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let first_nl = head.iter().take(256).position(|&b| b == b'\n');
    let Some(nl) = first_nl else {
        return false;
    };
    let line = &head[..nl];
    let is_ascii_text = line
        .iter()
        .all(|&b| b == b'\r' || (0x20..=0x7E).contains(&b));
    if !is_ascii_text {
        return false;
    }
    if head.starts_with(b"c") || head.starts_with(b"i") {
        // GLOBAL / INST: `c<module>\n<name>\n` — must have second newline or identifier chars
        return nl >= 2 && line[1..].iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'\r');
    }
    if head.starts_with(b"(c") || head.starts_with(b"(i") {
        return nl >= 3 && line[2..].iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'\r');
    }
    if head.starts_with(b"S'")
        || head.starts_with(b"S\"")
        || head.starts_with(b"(S'")
        || head.starts_with(b"(S\"")
        || head.starts_with(b"(dp")
        || head.starts_with(b"(lp")
        || head.starts_with(b"V")
        || head.starts_with(b"(V")
    {
        return head.contains(&b'.') || head.contains(&0x93) || head.contains(&b'R') || head.contains(&b'i') || head.contains(&b'p');
    }
    false
}

fn find_eocd(buf: &[u8]) -> Option<usize> {
    if buf.len() < 22 {
        return None;
    }
    for i in (0..=buf.len() - 22).rev() {
        if &buf[i..i + 4] == ZIP_EOCD_SIG {
            let comment_len = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as usize;
            if i + 22 + comment_len <= buf.len() {
                return Some(i);
            }
        }
    }
    None
}

fn parse_central_directory(cd: &[u8]) -> Vec<ZipEntryInfo> {
    let mut entries = Vec::new();
    let mut i = 0usize;
    while i + 46 <= cd.len() {
        if &cd[i..i + 4] != ZIP_CD_SIG {
            break;
        }
        let compression_method = u16::from_le_bytes([cd[i + 10], cd[i + 11]]);
        let mut compressed_size = u32::from_le_bytes([cd[i + 20], cd[i + 21], cd[i + 22], cd[i + 23]]) as u64;
        let mut uncompressed_size = u32::from_le_bytes([cd[i + 24], cd[i + 25], cd[i + 26], cd[i + 27]]) as u64;
        let name_len = u16::from_le_bytes([cd[i + 28], cd[i + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[i + 30], cd[i + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[i + 32], cd[i + 33]]) as usize;
        let mut local_header_offset = u32::from_le_bytes([cd[i + 42], cd[i + 43], cd[i + 44], cd[i + 45]]) as u64;

        let Some(name_start) = i.checked_add(46) else {
            break;
        };
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        let Some(extra_end) = name_end.checked_add(extra_len) else {
            break;
        };
        let Some(next_i) = extra_end.checked_add(comment_len) else {
            break;
        };
        if next_i > cd.len() {
            break;
        }

        let name = String::from_utf8_lossy(&cd[name_start..name_end]).into_owned();

        // Parse ZIP64 extra field (tag 0x0001) if any 32-bit field is saturated
        if compressed_size == 0xFFFF_FFFF
            || uncompressed_size == 0xFFFF_FFFF
            || local_header_offset == 0xFFFF_FFFF
        {
            parse_zip64_extra(
                &cd[name_end..extra_end],
                &mut uncompressed_size,
                &mut compressed_size,
                &mut local_header_offset,
            );
        }

        entries.push(ZipEntryInfo {
            name,
            compression_method,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        i = next_i;
    }
    entries
}

fn parse_zip64_extra(
    extra: &[u8],
    uncompressed_size: &mut u64,
    compressed_size: &mut u64,
    local_header_offset: &mut u64,
) {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let sz = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        let Some(field_end) = pos.checked_add(sz) else {
            break;
        };
        if field_end > extra.len() {
            break;
        }
        if tag == 0x0001 {
            let mut p = pos;
            if *uncompressed_size == 0xFFFF_FFFF && p + 8 <= field_end {
                *uncompressed_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if *compressed_size == 0xFFFF_FFFF && p + 8 <= field_end {
                *compressed_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if *local_header_offset == 0xFFFF_FFFF && p + 8 <= field_end {
                *local_header_offset = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
            }
            break;
        }
        pos = field_end;
    }
}

struct ExtractedZipEntry {
    bytes: Vec<u8>,
    lfh_mismatches: Vec<String>,
    truncated_zip_bomb: bool,
}

async fn read_zip_entry_payload(
    source: &dyn ByteSource,
    entry: &ZipEntryInfo,
) -> Result<ExtractedZipEntry> {
    let lh = source.read_range(entry.local_header_offset, 30).await?;
    if lh.len() < 30 || &lh[..4] != ZIP_LOCAL_HEADER_SIG {
        return Err(Error::Parse {
            format: "zip".into(),
            message: format!("invalid local header for '{}'", entry.name),
        });
    }
    let lfh_flags = u16::from_le_bytes([lh[6], lh[7]]);
    let lfh_method = u16::from_le_bytes([lh[8], lh[9]]);
    let lfh_comp_size = u32::from_le_bytes([lh[18], lh[19], lh[20], lh[21]]) as u64;
    let lfh_uncomp_size = u32::from_le_bytes([lh[22], lh[23], lh[24], lh[25]]) as u64;
    let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;

    let mut lfh_mismatches = Vec::new();
    if lfh_method != entry.compression_method {
        lfh_mismatches.push(format!(
            "compression_method mismatch: LFH={lfh_method} vs CD={}",
            entry.compression_method
        ));
    }
    let has_data_descriptor = (lfh_flags & 0x0008) != 0;
    if !has_data_descriptor {
        if lfh_comp_size != 0xFFFF_FFFF && lfh_comp_size != entry.compressed_size {
            lfh_mismatches.push(format!(
                "compressed_size mismatch: LFH={lfh_comp_size} vs CD={}",
                entry.compressed_size
            ));
        }
        if lfh_uncomp_size != 0xFFFF_FFFF && lfh_uncomp_size != entry.uncompressed_size {
            lfh_mismatches.push(format!(
                "uncompressed_size mismatch: LFH={lfh_uncomp_size} vs CD={}",
                entry.uncompressed_size
            ));
        }
    }

    let name_off = entry
        .local_header_offset
        .checked_add(30)
        .ok_or_else(|| Error::Parse {
            format: "zip".into(),
            message: format!("local header offset overflow for '{}'", entry.name),
        })?;
    if name_len <= 4096 {
        let lfh_name_bytes = source.read_range(name_off, name_len as usize).await?;
        let lfh_name = String::from_utf8_lossy(&lfh_name_bytes);
        if lfh_name.as_ref() != entry.name.as_str() {
            lfh_mismatches.push(format!(
                "filename mismatch: LFH='{lfh_name}' vs CD='{}'",
                entry.name
            ));
        }
    }

    let data_offset = name_off
        .checked_add(name_len)
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| Error::Parse {
            format: "zip".into(),
            message: format!("data offset overflow for '{}'", entry.name),
        })?;

    let comp_len = usize::try_from(entry.compressed_size).map_err(|_| Error::Parse {
        format: "zip".into(),
        message: format!("compressed_size overflow for '{}'", entry.name),
    })?;
    let raw = source.read_range(data_offset, comp_len).await?;
    if raw.len() < comp_len {
        return Err(Error::Parse {
            format: "zip".into(),
            message: format!(
                "truncated ZIP entry '{}': expected {comp_len} bytes, got {}",
                entry.name,
                raw.len()
            ),
        });
    }

    match entry.compression_method {
        0 => Ok(ExtractedZipEntry {
            bytes: raw,
            lfh_mismatches,
            truncated_zip_bomb: false,
        }),
        8 => {
            let mut dec = DeflateDecoder::new(raw.as_slice());
            let initial_cap = entry
                .compressed_size
                .saturating_mul(4)
                .min(1024 * 1024) as usize;
            let mut out = Vec::with_capacity(initial_cap);
            let mut limited = dec
                .by_ref()
                .take((MAX_PICKLE_DECOMPRESSED_BYTES + 1) as u64);
            limited.read_to_end(&mut out).map_err(|e| Error::Parse {
                format: "zip".into(),
                message: format!("DEFLATE decompression failed for '{}': {e}", entry.name),
            })?;
            let truncated_zip_bomb = out.len() > MAX_PICKLE_DECOMPRESSED_BYTES;
            if truncated_zip_bomb {
                out.truncate(MAX_PICKLE_DECOMPRESSED_BYTES);
            }
            Ok(ExtractedZipEntry {
                bytes: out,
                lfh_mismatches,
                truncated_zip_bomb,
            })
        }
        other => Err(Error::Parse {
            format: "zip".into(),
            message: format!("unsupported ZIP compression method {other} for '{}'", entry.name),
        }),
    }
}

const DANGEROUS_GLOBALS: &[(&str, &str)] = &[
    ("os", "system"),
    ("os", "popen"),
    ("os", "execl"),
    ("os", "execle"),
    ("os", "execlp"),
    ("os", "execlpe"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execvp"),
    ("os", "execvpe"),
    ("os", "spawn"),
    ("os", "spawnl"),
    ("os", "spawnle"),
    ("os", "spawnlp"),
    ("os", "spawnlpe"),
    ("os", "spawnv"),
    ("os", "spawnve"),
    ("os", "spawnvp"),
    ("os", "spawnvpe"),
    ("os", "fork"),
    ("posix", "system"),
    ("posix", "popen"),
    ("posix", "execl"),
    ("posix", "execv"),
    ("posix", "execve"),
    ("posix", "spawn"),
    ("posix", "fork"),
    ("nt", "system"),
    ("nt", "popen"),
    ("nt", "execl"),
    ("nt", "execv"),
    ("nt", "execve"),
    ("nt", "spawn"),
    ("subprocess", "*"),
    ("asyncio", "create_subprocess_exec"),
    ("asyncio", "create_subprocess_shell"),
    ("asyncio.subprocess", "*"),
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "__import__"),
    ("builtins", "compile"),
    ("builtins", "getattr"),
    ("builtins", "setattr"),
    ("builtins", "open"),
    ("builtins", "breakpoint"),
    ("__builtin__", "eval"),
    ("__builtin__", "exec"),
    ("__builtin__", "__import__"),
    ("__builtin__", "compile"),
    ("__builtin__", "getattr"),
    ("__builtin__", "setattr"),
    ("__builtin__", "open"),
    ("__builtin__", "breakpoint"),
    ("importlib", "*"),
    ("runpy", "*"),
    ("code", "InteractiveInterpreter"),
    ("code", "InteractiveConsole"),
    ("code", "compile_command"),
    ("pdb", "*"),
    ("bdb", "*"),
    ("timeit", "*"),
    ("pydoc", "locate"),
    ("pickle", "loads"),
    ("pickle", "load"),
    ("_pickle", "loads"),
    ("_pickle", "load"),
    ("marshal", "loads"),
    ("marshal", "load"),
    ("dill", "loads"),
    ("cloudpickle", "loads"),
    ("webbrowser", "*"),
    ("socket", "*"),
    ("urllib", "*"),
    ("http", "*"),
    ("requests", "*"),
    ("ctypes", "*"),
    ("pty", "*"),
    ("shutil", "*"),
    ("commands", "*"),
    ("pip", "*"),
    ("operator", "attrgetter"),
    ("operator", "methodcaller"),
    ("codecs", "decode"),
    ("torch.hub", "load"),
];

const SHADOW_MODULES: &[(&str, &str)] = &[
    ("sys", "modules"),
    ("types", "ModuleType"),
    ("types", "FunctionType"),
    ("types", "CodeType"),
];

fn is_getattr_global(module: &str, name: &str) -> bool {
    (module == "__builtin__" || module == "builtins") && name == "getattr"
}

fn is_benign_ultralytics_getattr_args(args: &StackVal) -> bool {
    matches!(
        args,
        StackVal::Tuple(items)
            if items.len() == 2
                && matches!(
                    &items[0],
                    StackVal::Global { module, name }
                        if module == "ultralytics.nn.modules.head" && name == "Detect"
                )
                && matches!(&items[1], StackVal::Str(attr) if attr == "forward")
    )
}

fn is_dangerous_global(module: &str, name: &str) -> bool {
    DANGEROUS_GLOBALS.iter().any(|(m, n)| {
        let mod_match = module == *m || module.starts_with(&format!("{m}."));
        let name_match = *n == "*" || name == *n;
        mod_match && name_match
    })
}

fn is_shadow_global(module: &str, name: &str) -> bool {
    SHADOW_MODULES
        .iter()
        .any(|(m, n)| module == *m && name == *n)
}

#[derive(Debug, Clone)]
enum StackVal {
    Str(String),
    Global { module: String, name: String },
    Tuple(Vec<StackVal>),
    Mark,
    Other,
}

fn pop_to_mark(stack: &mut Vec<StackVal>) -> Vec<StackVal> {
    if let Some(pos) = stack.iter().rposition(|v| matches!(v, StackVal::Mark)) {
        let items = stack.split_off(pos + 1);
        let _ = stack.pop(); // pop the Mark itself
        items
    } else {
        std::mem::take(stack)
    }
}

/// Walks consecutive pickle streams in a prefix buffer (e.g., legacy PyTorch `.bin` files
/// containing magic + protocol_version + sys_info + state_dict pickle streams back-to-back).
pub fn scan_pickle_streams(
    data: &[u8],
    artifact: &str,
    entry_name: Option<&str>,
    findings: &mut Vec<Finding>,
) -> Vec<String> {
    scan_pickle_streams_detailed(data, artifact, entry_name, findings).0
}

fn scan_pickle_streams_detailed(
    data: &[u8],
    artifact: &str,
    entry_name: Option<&str>,
    findings: &mut Vec<Finding>,
) -> (Vec<String>, usize, bool) {
    let mut all_imports = Vec::new();
    let mut offset = 0usize;
    let mut streams = 0usize;
    let mut last_hit_stop = false;

    while offset < data.len() && streams < 8 {
        let slice = &data[offset..];
        let starts_pickle = (slice.len() >= 2 && slice[0] == 0x80 && (2..=5).contains(&slice[1]))
            || (streams == 0 && looks_like_proto0_pickle(slice));
        if !starts_pickle {
            break;
        }
        let (mut imp, consumed, hit_stop) =
            scan_pickle_bytes_with_len(slice, artifact, entry_name, findings);
        all_imports.append(&mut imp);
        last_hit_stop = hit_stop;
        if consumed == 0 {
            break;
        }
        offset += consumed;
        streams += 1;
        if !hit_stop {
            break;
        }
    }

    all_imports.sort();
    all_imports.dedup();
    (all_imports, offset, last_hit_stop)
}

/// Lightweight, defensive Python pickle opcode walker (protocols 0-5).
pub fn scan_pickle_bytes(
    data: &[u8],
    artifact: &str,
    entry_name: Option<&str>,
    findings: &mut Vec<Finding>,
) -> Vec<String> {
    scan_pickle_bytes_with_len(data, artifact, entry_name, findings).0
}

fn scan_pickle_bytes_with_len(
    data: &[u8],
    artifact: &str,
    entry_name: Option<&str>,
    findings: &mut Vec<Finding>,
) -> (Vec<String>, usize, bool) {
    let mut stack: Vec<StackVal> = Vec::new();
    let mut memo: HashMap<String, StackVal> = HashMap::new();
    let mut imports: Vec<String> = Vec::new();
    let mut dangerous_hits: Vec<String> = Vec::new();
    let mut shadow_hits: Vec<String> = Vec::new();
    let mut dynamic_stack_globals: usize = 0;
    let mut has_reduce_or_build = false;
    let mut hit_stop = false;

    // Default-deny accounting for `getattr`: every stack push of `(__builtin__|builtins).getattr`
    // (via GLOBAL, STACK_GLOBAL, BINGET/LONG_BINGET/GET, or DUP) MUST be directly consumed by
    // REDUCE with the exact allowlisted `(ultralytics.nn.modules.head.Detect, "forward")` 2-tuple.
    // Any mismatch, extra push, memo abuse, or unconsumed reference triggers Critical WS-PKL-001.
    let mut getattr_pushes: usize = 0;
    let mut getattr_benign_consumed: usize = 0;
    let mut getattr_unsafe = false;
    let mut getattr_labels: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < data.len() {
        let op = data[i];
        i += 1;
        match op {
            // PROTO (1B)
            0x80 => {
                if i < data.len() {
                    i += 1;
                } else {
                    break;
                }
            }
            // FRAME (8B)
            0x95 => {
                if i + 8 <= data.len() {
                    i += 8;
                } else {
                    break;
                }
            }
            // GLOBAL: module\nname\n
            b'c' => {
                let Some((m, n1)) = read_line(data, i) else {
                    break;
                };
                i = n1;
                let Some((name, n2)) = read_line(data, i) else {
                    break;
                };
                i = n2;
                record_global_with_getattr(
                    &m,
                    &name,
                    &mut imports,
                    &mut dangerous_hits,
                    &mut shadow_hits,
                    &mut getattr_pushes,
                    &mut getattr_labels,
                );
                stack.push(StackVal::Global { module: m, name });
            }
            // INST: module\nname\n (pops args back to MARK and invokes immediately)
            b'i' => {
                has_reduce_or_build = true;
                let Some((m, n1)) = read_line(data, i) else {
                    break;
                };
                i = n1;
                let Some((name, n2)) = read_line(data, i) else {
                    break;
                };
                i = n2;
                let _ = pop_to_mark(&mut stack);
                if is_getattr_global(&m, &name) {
                    getattr_pushes += 1;
                    getattr_unsafe = true;
                    getattr_labels.push(format!("{m}.{name}"));
                    dangerous_hits.push(format!("{m}.{name}"));
                }
                record_global(
                    &m,
                    &name,
                    &mut imports,
                    &mut dangerous_hits,
                    &mut shadow_hits,
                );
                stack.push(StackVal::Other);
            }
            // STACK_GLOBAL: pops name, then module
            0x93 => {
                let name = stack.pop();
                let module = stack.pop();
                match (module, name) {
                    (Some(StackVal::Str(m)), Some(StackVal::Str(n))) => {
                        record_global_with_getattr(
                            &m,
                            &n,
                            &mut imports,
                            &mut dangerous_hits,
                            &mut shadow_hits,
                            &mut getattr_pushes,
                            &mut getattr_labels,
                        );
                        stack.push(StackVal::Global { module: m, name: n });
                    }
                    _ => {
                        dynamic_stack_globals += 1;
                        stack.push(StackVal::Other);
                    }
                }
            }
            // EXT1 (1B) / EXT2 (2B) / EXT4 (4B): copyreg extension registry lookup
            0x82 => {
                if i < data.len() {
                    let code = data[i];
                    i += 1;
                    shadow_hits.push(format!("ext_registry:EXT1({code})"));
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            0x83 => {
                if i + 2 <= data.len() {
                    let code = i16::from_le_bytes(data[i..i + 2].try_into().unwrap());
                    i += 2;
                    shadow_hits.push(format!("ext_registry:EXT2({code})"));
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            0x84 => {
                if i + 4 <= data.len() {
                    let code = i32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                    i += 4;
                    shadow_hits.push(format!("ext_registry:EXT4({code})"));
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            // SHORT_BINUNICODE (1B len) / SHORT_BINSTRING (1B len)
            0x8c | b'U' => {
                if i < data.len() {
                    let len = data[i] as usize;
                    i += 1;
                    if len <= data.len() - i {
                        let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                        check_shadow_attr(&s, &mut shadow_hits);
                        stack.push(StackVal::Str(s));
                        i += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            // BINUNICODE (4B len) / BINSTRING (4B len)
            0x58 | b'T' => {
                if i + 4 <= data.len() {
                    let len = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
                    i += 4;
                    if len <= data.len() - i {
                        if len <= 1024 * 1024 {
                            let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                            check_shadow_attr(&s, &mut shadow_hits);
                            stack.push(StackVal::Str(s));
                        } else {
                            stack.push(StackVal::Other);
                        }
                        i += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            // BINUNICODE8 (8B len): skip oversized strings instead of breaking early!
            0x8d => {
                if i + 8 <= data.len() {
                    let len_u64 = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
                    i += 8;
                    let Ok(len) = usize::try_from(len_u64) else {
                        break;
                    };
                    if len <= data.len() - i {
                        if len <= 1024 * 1024 {
                            let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                            check_shadow_attr(&s, &mut shadow_hits);
                            stack.push(StackVal::Str(s));
                        } else {
                            stack.push(StackVal::Other);
                        }
                        i += len;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            // SHORT_BINBYTES (1B len)
            b'C' => {
                if i < data.len() {
                    let len = data[i] as usize;
                    i = i.saturating_add(1).saturating_add(len).min(data.len());
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            // BINBYTES (4B len)
            b'B' => {
                if i + 4 <= data.len() {
                    let len = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
                    i = i.saturating_add(4).saturating_add(len).min(data.len());
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            // BINBYTES8 (8B len) / BYTEARRAY8 (8B len)
            0x8e | 0x96 => {
                if i + 8 <= data.len() {
                    let len = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
                    let step = usize::try_from(len).unwrap_or(usize::MAX);
                    i = i.saturating_add(8).saturating_add(step).min(data.len());
                    stack.push(StackVal::Other);
                } else {
                    break;
                }
            }
            // STRING (protocol 0 Python string literal with escapes)
            b'S' => {
                let Some((line, next)) = read_line(data, i) else {
                    break;
                };
                let decoded = unescape_pickle_string(&line);
                check_shadow_attr(&decoded, &mut shadow_hits);
                stack.push(StackVal::Str(decoded));
                i = next;
            }
            // UNICODE (protocol 0 raw-unicode-escape, no outer quotes)
            b'V' => {
                let Some((line, next)) = read_line(data, i) else {
                    break;
                };
                let decoded = unescape_pickle_unicode(&line);
                check_shadow_attr(&decoded, &mut shadow_hits);
                stack.push(StackVal::Str(decoded));
                i = next;
            }
            // PERSID (newline-terminated)
            b'P' => {
                let Some((_, next)) = read_line(data, i) else {
                    break;
                };
                i = next;
                stack.push(StackVal::Other);
            }
            // BINPERSID (pops persistent id, pushes object)
            b'Q' => {
                let _ = stack.pop();
                stack.push(StackVal::Other);
            }
            // NEXT_BUFFER / READONLY_BUFFER (protocol 5)
            0x97 => {
                stack.push(StackVal::Other);
            }
            0x98 => {}
            // REDUCE: pops args, pops callable, pushes result
            b'R' => {
                has_reduce_or_build = true;
                let args = stack.pop();
                let callable = stack.pop();
                if let Some(StackVal::Global { ref module, ref name }) = callable
                    && is_getattr_global(module, name)
                {
                    if let Some(ref a) = args
                        && is_benign_ultralytics_getattr_args(a)
                    {
                        getattr_benign_consumed += 1;
                    } else {
                        getattr_unsafe = true;
                        dangerous_hits.push(format!("{module}.{name}"));
                    }
                }
                stack.push(StackVal::Other);
            }
            // BUILD: pops state, updates object on top of stack
            b'b' => {
                has_reduce_or_build = true;
                let _ = stack.pop();
            }
            // NEWOBJ: pops args, pops cls, pushes instance
            0x81 => {
                has_reduce_or_build = true;
                let _args = stack.pop();
                let _cls = stack.pop();
                stack.push(StackVal::Other);
            }
            // NEWOBJ_EX: pops kwargs, pops args, pops cls, pushes instance
            0x92 => {
                has_reduce_or_build = true;
                let _kwargs = stack.pop();
                let _args = stack.pop();
                let _cls = stack.pop();
                stack.push(StackVal::Other);
            }
            // OBJ: pops cls + args back to MARK, pushes instance
            b'o' => {
                has_reduce_or_build = true;
                let _ = pop_to_mark(&mut stack);
                stack.push(StackVal::Other);
            }
            // MEMOIZE
            0x94 => {
                if let Some(top) = stack.last().cloned() {
                    let idx = memo.len().to_string();
                    memo.insert(idx, top);
                }
            }
            // BINPUT (1B)
            b'q' => {
                if i < data.len() {
                    let idx = data[i].to_string();
                    i += 1;
                    if let Some(top) = stack.last().cloned() {
                        memo.insert(idx, top);
                    }
                } else {
                    break;
                }
            }
            // LONG_BINPUT (4B)
            b'r' => {
                if i + 4 <= data.len() {
                    let idx = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()).to_string();
                    i += 4;
                    if let Some(top) = stack.last().cloned() {
                        memo.insert(idx, top);
                    }
                } else {
                    break;
                }
            }
            // PUT (protocol 0 newline-terminated key — peeks top of stack, does NOT push!)
            b'p' => {
                let Some((key, next)) = read_line(data, i) else {
                    break;
                };
                i = next;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(key, top);
                }
            }
            // BINGET (1B)
            b'h' => {
                if i < data.len() {
                    let idx = data[i].to_string();
                    i += 1;
                    let val = memo.get(&idx).cloned().unwrap_or(StackVal::Other);
                    if let StackVal::Global { ref module, ref name } = val
                        && is_getattr_global(module, name)
                    {
                        getattr_pushes += 1;
                    }
                    stack.push(val);
                } else {
                    break;
                }
            }
            // LONG_BINGET (4B)
            b'j' => {
                if i + 4 <= data.len() {
                    let idx = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()).to_string();
                    i += 4;
                    let val = memo.get(&idx).cloned().unwrap_or(StackVal::Other);
                    if let StackVal::Global { ref module, ref name } = val
                        && is_getattr_global(module, name)
                    {
                        getattr_pushes += 1;
                    }
                    stack.push(val);
                } else {
                    break;
                }
            }
            // GET (protocol 0 newline-terminated key)
            b'g' => {
                let Some((key, next)) = read_line(data, i) else {
                    break;
                };
                i = next;
                let val = memo.get(&key).cloned().unwrap_or(StackVal::Other);
                if let StackVal::Global { ref module, ref name } = val
                    && is_getattr_global(module, name)
                {
                    getattr_pushes += 1;
                }
                stack.push(val);
            }
            // Tuple constructors
            b')' => {
                stack.push(StackVal::Tuple(Vec::new()));
            }
            0x85 => {
                let a = stack.pop().unwrap_or(StackVal::Other);
                stack.push(StackVal::Tuple(vec![a]));
            }
            0x86 => {
                let b = stack.pop().unwrap_or(StackVal::Other);
                let a = stack.pop().unwrap_or(StackVal::Other);
                stack.push(StackVal::Tuple(vec![a, b]));
            }
            0x87 => {
                let c = stack.pop().unwrap_or(StackVal::Other);
                let b = stack.pop().unwrap_or(StackVal::Other);
                let a = stack.pop().unwrap_or(StackVal::Other);
                stack.push(StackVal::Tuple(vec![a, b, c]));
            }
            b't' => {
                let items = pop_to_mark(&mut stack);
                stack.push(StackVal::Tuple(items));
            }
            // MARK
            b'(' => {
                stack.push(StackVal::Mark);
            }
            // LIST / DICT / FROZENSET
            b'l' | b'd' | 0x91 => {
                let _ = pop_to_mark(&mut stack);
                stack.push(StackVal::Other);
            }
            // APPENDS / SETITEMS / ADDITEMS
            b'e' | b'u' | 0x90 => {
                let _ = pop_to_mark(&mut stack);
            }
            // APPEND
            b'a' => {
                let _ = stack.pop();
            }
            // SETITEM
            b's' => {
                let _ = stack.pop();
                let _ = stack.pop();
            }
            // POP / POP_MARK / DUP
            b'0' => {
                let _ = stack.pop();
            }
            b'1' => {
                let _ = pop_to_mark(&mut stack);
            }
            b'2' => {
                if let Some(top) = stack.last().cloned() {
                    if let StackVal::Global { ref module, ref name } = top
                        && is_getattr_global(module, name)
                    {
                        getattr_pushes += 1;
                    }
                    stack.push(top);
                }
            }
            // Fixed-size numeric / bool / none / empty container ops
            b'K' => {
                i = i.saturating_add(1).min(data.len());
                stack.push(StackVal::Other);
            }
            b'M' => {
                i = i.saturating_add(2).min(data.len());
                stack.push(StackVal::Other);
            }
            b'J' => {
                i = i.saturating_add(4).min(data.len());
                stack.push(StackVal::Other);
            }
            b'G' => {
                i = i.saturating_add(8).min(data.len());
                stack.push(StackVal::Other);
            }
            b'N' | 0x88 | 0x89 | b']' | b'}' | 0x8f => {
                stack.push(StackVal::Other);
            }
            b'I' | b'F' | b'L' => {
                let Some((_, next)) = read_line(data, i) else {
                    break;
                };
                i = next;
                stack.push(StackVal::Other);
            }
            0x8a => {
                // LONG1
                if i < data.len() {
                    let n = data[i] as usize;
                    i = i.saturating_add(1).saturating_add(n).min(data.len());
                } else {
                    break;
                }
                stack.push(StackVal::Other);
            }
            0x8b => {
                // LONG4
                if i + 4 <= data.len() {
                    let n = i32::from_le_bytes(data[i..i + 4].try_into().unwrap()).max(0) as usize;
                    i = i.saturating_add(4).saturating_add(n).min(data.len());
                } else {
                    break;
                }
                stack.push(StackVal::Other);
            }
            // STOP
            b'.' => {
                hit_stop = true;
                break;
            }
            // Unknown/reserved single-byte opcode
            _ => {}
        }
    }

    // Resolve default-deny `getattr` accounting
    let mut benign_ultralytics_getattr_count = 0usize;
    if getattr_pushes > 0 {
        if getattr_unsafe || getattr_benign_consumed != getattr_pushes {
            for label in &getattr_labels {
                dangerous_hits.push(label.clone());
            }
        } else {
            benign_ultralytics_getattr_count = getattr_benign_consumed;
        }
    }

    dangerous_hits.sort();
    dangerous_hits.dedup();
    shadow_hits.sort();
    shadow_hits.dedup();
    imports.sort();
    imports.dedup();

    if !dangerous_hits.is_empty() {
        findings.push(Finding {
            id: "WS-PKL-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::PickleRce,
            title: format!(
                "Dangerous code-execution callable(s) in pickle payload ({})",
                dangerous_hits.join(", ")
            ),
            description: "Pickle stream references unsafe Python globals capable of arbitrary code execution during model loading (`torch.load` / `pickle.loads`).".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: entry_name.map(|s| s.to_string()),
                ..Default::default()
            },
            evidence: dangerous_hits
                .iter()
                .map(|h| format!("dangerous_global={h} (reduce_or_build={has_reduce_or_build})"))
                .collect(),
            remediation: Some("Do NOT load this pickle file; obtain SafeTensors weights instead.".into()),
        });
    }

    if benign_ultralytics_getattr_count > 0 {
        findings.push(Finding {
            id: "WS-PKL-003".into(),
            severity: Severity::Low,
            confidence: Confidence::High,
            category: Category::PickleRce,
            title: "Benign Ultralytics YOLO getattr binding in legacy pickle checkpoint".into(),
            description: "Pickle stream invokes `getattr(ultralytics.nn.modules.head.Detect, 'forward')`, a known benign Ultralytics YOLOv8 segmentation export artifact with no other unsafe `getattr` usage. File still uses legacy pickle serialization rather than SafeTensors.".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: entry_name.map(|s| s.to_string()),
                ..Default::default()
            },
            evidence: vec![format!(
                "benign_getattr=getattr(ultralytics.nn.modules.head.Detect, 'forward') (invocations={benign_ultralytics_getattr_count})"
            )],
            remediation: Some("No malicious opcode detected, but prefer SafeTensors over legacy .pt pickle checkpoints where available.".into()),
        });
    }

    if !shadow_hits.is_empty() || dynamic_stack_globals > 0 {
        let mut evidence = shadow_hits
            .iter()
            .map(|s| format!("shadow_indicator={s}"))
            .collect::<Vec<_>>();
        if dynamic_stack_globals > 0 {
            evidence.push(format!("non_literal_stack_globals={dynamic_stack_globals}"));
        }
        findings.push(Finding {
            id: "WS-PKL-002".into(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: Category::PickleRce,
            title: "Obfuscated or ShadowPickle-style module manipulation detected".into(),
            description: "Pickle stream uses dynamic STACK_GLOBAL resolution, copyreg extension codes, or references module/attribute overwrite targets associated with scanner-evasion techniques (e.g. ShadowPickle).".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: entry_name.map(|s| s.to_string()),
                ..Default::default()
            },
            evidence,
            remediation: Some("Reject untrusted pickle checkpoint and prefer SafeTensors.".into()),
        });
    }

    (imports, i, hit_stop)
}

fn record_global_with_getattr(
    module: &str,
    name: &str,
    imports: &mut Vec<String>,
    dangerous_hits: &mut Vec<String>,
    shadow_hits: &mut Vec<String>,
    getattr_pushes: &mut usize,
    getattr_labels: &mut Vec<String>,
) {
    let full = format!("{module}.{name}");
    imports.push(full.clone());
    if is_getattr_global(module, name) {
        *getattr_pushes += 1;
        getattr_labels.push(full);
        return;
    }
    if is_dangerous_global(module, name) {
        dangerous_hits.push(full.clone());
    }
    if is_shadow_global(module, name) {
        shadow_hits.push(full);
    }
}

fn record_global(
    module: &str,
    name: &str,
    imports: &mut Vec<String>,
    dangerous_hits: &mut Vec<String>,
    shadow_hits: &mut Vec<String>,
) {
    let full = format!("{module}.{name}");
    imports.push(full.clone());
    if is_dangerous_global(module, name) {
        dangerous_hits.push(full.clone());
    }
    if is_shadow_global(module, name) {
        shadow_hits.push(full);
    }
}

/// Decodes a Python protocol-0 `STRING` literal (`'...'` or `"..."`) including
/// `\xHH`, `\ooo` octal, `\uHHHH`, `\UHHHHHHHH`, and standard backslash escapes.
fn unescape_pickle_string(raw: &str) -> String {
    let inner = if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'\'' => {
                    out.push('\'');
                    i += 1;
                }
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'a' => {
                    out.push('\x07');
                    i += 1;
                }
                b'b' => {
                    out.push('\x08');
                    i += 1;
                }
                b'f' => {
                    out.push('\x0C');
                    i += 1;
                }
                b'v' => {
                    out.push('\x0B');
                    i += 1;
                }
                b'x' if i + 3 <= bytes.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                        && let Ok(val) = u8::from_str_radix(hex_str, 16)
                    {
                        out.push(val as char);
                        i += 3;
                        continue;
                    }
                    out.push('\\');
                    out.push('x');
                    i += 1;
                }
                b'u' if i + 5 <= bytes.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 5])
                        && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        out.push(ch);
                        i += 5;
                        continue;
                    }
                    out.push('\\');
                    out.push('u');
                    i += 1;
                }
                b'U' if i + 9 <= bytes.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 9])
                        && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        out.push(ch);
                        i += 9;
                        continue;
                    }
                    out.push('\\');
                    out.push('U');
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut val: u32 = 0;
                    let mut digits = 0usize;
                    while digits < 3 && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                        val = (val << 3) | (bytes[i] - b'0') as u32;
                        i += 1;
                        digits += 1;
                    }
                    out.push((val & 0xFF) as u8 as char);
                }
                other => {
                    out.push('\\');
                    out.push(other as char);
                    i += 1;
                }
            }
        } else {
            let ch = inner[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Decodes a Python protocol-0 `UNICODE` (`V`) line using `raw-unicode-escape` semantics
/// (`\uHHHH` and `\UHHHHHHHH` preceded by an odd number of backslashes).
fn unescape_pickle_unicode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let mut bs = 0usize;
            while i + bs < bytes.len() && bytes[i + bs] == b'\\' {
                bs += 1;
            }
            if bs % 2 == 1 && i + bs < bytes.len() {
                let next_pos = i + bs;
                if bytes[next_pos] == b'u'
                    && next_pos + 5 <= bytes.len()
                    && let Ok(hex_str) = std::str::from_utf8(&bytes[next_pos + 1..next_pos + 5])
                    && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                    && let Some(ch) = char::from_u32(cp)
                {
                    for _ in 0..bs - 1 {
                        out.push('\\');
                    }
                    out.push(ch);
                    i = next_pos + 5;
                    continue;
                }
                if bytes[next_pos] == b'U'
                    && next_pos + 9 <= bytes.len()
                    && let Ok(hex_str) = std::str::from_utf8(&bytes[next_pos + 1..next_pos + 9])
                    && let Ok(cp) = u32::from_str_radix(hex_str, 16)
                    && let Some(ch) = char::from_u32(cp)
                {
                    for _ in 0..bs - 1 {
                        out.push('\\');
                    }
                    out.push(ch);
                    i = next_pos + 9;
                    continue;
                }
            }
            for _ in 0..bs {
                out.push('\\');
            }
            i += bs;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn check_shadow_attr(s: &str, shadow_hits: &mut Vec<String>) {
    if matches!(s, "__builtins__" | "__subclasses__" | "__globals__" | "__reduce_ex__") {
        shadow_hits.push(format!("attr:{s}"));
    }
}

fn read_line(data: &[u8], start: usize) -> Option<(String, usize)> {
    let rest = data.get(start..)?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    let line = String::from_utf8_lossy(&rest[..nl])
        .trim_end_matches('\r')
        .to_string();
    Some((line, start + nl + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::io::MemoryByteSource;

    #[tokio::test]
    async fn clean_pytorch_zip_passes() {
        let bytes = fixtures::build_clean_pytorch_zip();
        let src = MemoryByteSource::new("clean.pt", bytes);
        let res = inspect_zip_or_pickle(&src, 16 * 1024 * 1024).await.unwrap();
        assert!(res.is_zip);
        assert!(res.pickle_imports.iter().any(|i| i.contains("torch._utils")));
        assert!(res.findings.is_empty(), "{:?}", res.findings);
    }

    #[tokio::test]
    async fn detects_rce_pickle_duplicate_entry_and_tail_in_pytorch_zip() {
        let bytes = fixtures::build_poisoned_pytorch_zip();
        let src = MemoryByteSource::new("infected.pt", bytes);
        let res = inspect_zip_or_pickle(&src, 16 * 1024 * 1024).await.unwrap();
        assert!(res.findings.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));
        assert!(res.findings.iter().any(|f| f.id == "WS-ZIP-001" && f.severity == Severity::Critical));
        assert!(res.findings.iter().any(|f| f.id == "WS-ZIP-003" && f.severity == Severity::High));
    }

    #[tokio::test]
    async fn detects_nullifai_7z_disguised_checkpoint() {
        let mut fake_7z = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
        fake_7z.extend_from_slice(&[0u8; 64]);
        let src = MemoryByteSource::new("model.bin", fake_7z);
        let res = inspect_zip_or_pickle(&src, 16 * 1024 * 1024).await.unwrap();
        assert!(res.is_7z);
        assert!(res.findings.iter().any(|f| f.id == "WS-ZIP-004" && f.severity == Severity::Critical));
    }

    fn build_ultralytics_benign_getattr_pkl() -> Vec<u8> {
        // Exact opcode sequence observed in Bingsu/adetailer deepfashion2_yolov8s-seg.pt:
        // GLOBAL '__builtin__ getattr', LONG_BINPUT 9004,
        // GLOBAL 'ultralytics.nn.modules.head Detect', LONG_BINPUT 9005,
        // BINUNICODE 'forward', LONG_BINPUT 9006,
        // TUPLE2, LONG_BINPUT 9007, REDUCE, LONG_BINPUT 9008, STOP
        let mut p = Vec::new();
        p.extend_from_slice(&[0x80, 0x02]); // PROTO 2
        p.extend_from_slice(b"c__builtin__\ngetattr\n");
        p.push(b'r');
        p.extend_from_slice(&9004u32.to_le_bytes());
        p.extend_from_slice(b"cultralytics.nn.modules.head\nDetect\n");
        p.push(b'r');
        p.extend_from_slice(&9005u32.to_le_bytes());
        p.push(0x58); // BINUNICODE
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(b"forward");
        p.push(b'r');
        p.extend_from_slice(&9006u32.to_le_bytes());
        p.push(0x86); // TUPLE2
        p.push(b'r');
        p.extend_from_slice(&9007u32.to_le_bytes());
        p.push(b'R'); // REDUCE
        p.push(b'r');
        p.extend_from_slice(&9008u32.to_le_bytes());
        p.push(b'.'); // STOP
        p
    }

    #[test]
    fn downgrades_exact_benign_ultralytics_getattr_to_low_advisory() {
        let pkl = build_ultralytics_benign_getattr_pkl();
        let mut findings = Vec::new();
        let imports = scan_pickle_bytes(&pkl, "yolov8s-seg.pt", Some("data.pkl"), &mut findings);
        assert!(imports.contains(&"__builtin__.getattr".to_string()));
        assert!(
            !findings.iter().any(|f| f.id == "WS-PKL-001"),
            "benign YOLO getattr must not trigger Critical WS-PKL-001: {:?}",
            findings
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == "WS-PKL-003" && f.severity == Severity::Low),
            "expected Low WS-PKL-003 advisory: {:?}",
            findings
        );
    }

    #[test]
    fn malicious_getattr_variants_always_remain_critical_ws_pkl_001() {
        // 1. getattr(os, 'system')
        let mut p1 = b"\x80\x02c__builtin__\ngetattr\ncos\nsystem\n".to_vec();
        p1.extend_from_slice(b"\x8c\x06system\x86R.");
        let mut f1 = Vec::new();
        scan_pickle_bytes(&p1, "m1.pkl", None, &mut f1);
        assert!(f1.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // 2. getattr(__builtins__, 'eval')
        let mut p2 = b"\x80\x04\x8c\x08builtins\x8c\x07getattr\x93".to_vec();
        p2.extend_from_slice(b"cbuiltins\n__builtins__\n\x8c\x04eval\x86R.");
        let mut f2 = Vec::new();
        scan_pickle_bytes(&p2, "m2.pkl", None, &mut f2);
        assert!(f2.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // 3. getattr(Detect, '__globals__') — right class, wrong attribute!
        let p3 = b"\x80\x02c__builtin__\ngetattr\ncultralytics.nn.modules.head\nDetect\n\x8c\x0b__globals__\x86R.";
        let mut f3 = Vec::new();
        scan_pickle_bytes(p3, "m3.pkl", None, &mut f3);
        assert!(f3.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // 4. getattr(Detect, 'forward', default) — wrong arity (3 args via TUPLE3)!
        let p4 = b"\x80\x02c__builtin__\ngetattr\ncultralytics.nn.modules.head\nDetect\n\x8c\x07forward\nN\x87R.";
        let mut f4 = Vec::new();
        scan_pickle_bytes(p4, "m4.pkl", None, &mut f4);
        assert!(f4.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // 5. Trojanized YOLO memo-reuse: benign getattr(Detect, 'forward') FIRST,
        // then LONG_BINGET 9004 reused to invoke getattr(os, 'system')!
        let mut p5 = build_ultralytics_benign_getattr_pkl();
        p5.pop(); // remove STOP
        p5.push(b'0'); // POP benign result
        p5.push(b'j'); // LONG_BINGET 9004 -> pushes __builtin__.getattr again!
        p5.extend_from_slice(&9004u32.to_le_bytes());
        p5.extend_from_slice(b"cos\npath\n\x8c\x06system\x86R.");
        let mut f5 = Vec::new();
        scan_pickle_bytes(&p5, "trojan-yolo.pt", None, &mut f5);
        assert!(
            f5.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical),
            "trojanized memo-reused getattr MUST stay Critical: {:?}",
            f5
        );

        // 6. Dynamic / unknown arg to getattr
        let p6 = b"\x80\x02c__builtin__\ngetattr\nNN\x86R.";
        let mut f6 = Vec::new();
        scan_pickle_bytes(p6, "m6.pkl", None, &mut f6);
        assert!(f6.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // 7. Unconsumed getattr (never reduced safely, e.g. via INST or left on stack)
        let p7 = b"\x80\x02c__builtin__\ngetattr\n.";
        let mut f7 = Vec::new();
        scan_pickle_bytes(p7, "m7.pkl", None, &mut f7);
        assert!(f7.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));
    }

    #[test]
    fn catches_pickle_memo_escape_ext_and_oversized_binunicode8_evasions() {
        // 1. Protocol 0 PUT/GET + STRING hex/octal escapes feeding STACK_GLOBAL
        let p_esc = b"S'\\x6f\\x73'\np0\nS'\\163\\171\\163\\164\\145\\155'\np1\n00g0\ng1\n\x93.";
        let mut f_esc = Vec::new();
        scan_pickle_bytes(p_esc, "esc.pkl", None, &mut f_esc);
        assert!(
            f_esc.iter().any(|f| f.id == "WS-PKL-001" && f.title.contains("os.system")),
            "failed to catch escaped PUT/GET STACK_GLOBAL: {:?}",
            f_esc
        );

        // 2. UNICODE (V) raw-unicode-escape feeding STACK_GLOBAL
        let p_uni = b"V\\u006f\\u0073\nV\\u0073ystem\n\x93.";
        let mut f_uni = Vec::new();
        scan_pickle_bytes(p_uni, "uni.pkl", None, &mut f_uni);
        assert!(
            f_uni.iter().any(|f| f.id == "WS-PKL-001" && f.title.contains("os.system")),
            "failed to catch raw-unicode-escape STACK_GLOBAL: {:?}",
            f_uni
        );

        // 3. MEMOIZE + BINGET feeding STACK_GLOBAL
        let p_mem = b"\x80\x04\x8c\x02os\x94\x8c\x06system\x9400h\x00h\x01\x93.";
        let mut f_mem = Vec::new();
        scan_pickle_bytes(p_mem, "mem.pkl", None, &mut f_mem);
        assert!(
            f_mem.iter().any(|f| f.id == "WS-PKL-001" && f.title.contains("os.system")),
            "failed to catch MEMOIZE+BINGET STACK_GLOBAL: {:?}",
            f_mem
        );

        // 4. EXT1 / EXT2 / EXT4 followed by os.system (must not desync stream!)
        let mut p_ext = vec![0x80, 0x04, 0x82, 0x2E, 0x83, 0x2E, 0x00, 0x84, 0x2E, 0x00, 0x00, 0x00];
        // Note: 0x2E is '.' (STOP) inside EXT args — if EXT fails to consume args, scanner stops early!
        p_ext.extend_from_slice(b"cos\nsystem\n.");
        let mut f_ext = Vec::new();
        scan_pickle_bytes(&p_ext, "ext.pkl", None, &mut f_ext);
        assert!(f_ext.iter().any(|f| f.id == "WS-PKL-002"));
        assert!(
            f_ext.iter().any(|f| f.id == "WS-PKL-001" && f.title.contains("os.system")),
            "EXT arg 0x2E desynced scanner: {:?}",
            f_ext
        );

        // 5. BINUNICODE8 > 1 MiB followed by os.system must NOT break early!
        let mut p_big = vec![0x80, 0x04, 0x8d];
        let big_len = (1024 * 1024 + 64) as u64;
        p_big.extend_from_slice(&big_len.to_le_bytes());
        p_big.extend(std::iter::repeat_n(b'A', big_len as usize));
        p_big.extend_from_slice(b"0cos\nsystem\n.");
        let mut f_big = Vec::new();
        scan_pickle_bytes(&p_big, "big.pkl", None, &mut f_big);
        assert!(
            f_big.iter().any(|f| f.id == "WS-PKL-001" && f.title.contains("os.system")),
            "oversized BINUNICODE8 bypassed scanner: {:?}",
            f_big
        );
    }

    #[tokio::test]
    async fn detects_proto0_raw_inst_pickle_and_propagates_http_401_auth_error() {
        // Protocol 0 raw INST payload starting with "(S"
        let raw_inst = b"(S'id'\nios\nsystem\n.".to_vec();
        let res = inspect_zip_or_pickle(&MemoryByteSource::new("evil.pkl", raw_inst), 1024 * 1024)
            .await
            .unwrap();
        assert!(res.is_raw_pickle);
        assert!(res.findings.iter().any(|f| f.id == "WS-PKL-001" && f.severity == Severity::Critical));

        // Mock ByteSource that returns HTTP 401 on entry payload read (e.g. gated repo)
        struct AuthFailEntrySource {
            zip: Vec<u8>,
            fail_after_offset: u64,
        }
        #[async_trait::async_trait]
        impl ByteSource for AuthFailEntrySource {
            fn label(&self) -> &str {
                "gated.pt"
            }
            async fn len(&self) -> Result<u64> {
                Ok(self.zip.len() as u64)
            }
            async fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                if offset == self.fail_after_offset && len == 30 {
                    return Err(Error::HttpStatus {
                        status: 401,
                        url: "https://huggingface.co/gated/model.pt".into(),
                        body: "Access restricted".into(),
                    });
                }
                let s = offset as usize;
                let e = s.saturating_add(len).min(self.zip.len());
                Ok(self.zip[s..e].to_vec())
            }
            fn bytes_read(&self) -> u64 {
                0
            }
        }
        let zip = fixtures::build_clean_pytorch_zip();
        let src = AuthFailEntrySource {
            zip,
            fail_after_offset: 0,
        };
        let err = inspect_zip_or_pickle(&src, 1024 * 1024).await.unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 401, .. }),
            "expected preserved HttpStatus(401), got {err:?}"
        );
    }

    #[tokio::test]
    async fn flags_unsupported_compression_lfh_differential_and_empty_zip_cleanly() {
        // 1. Valid empty ZIP (22-byte EOCD only) must NOT trigger WS-ZIP-002 polyglot!
        let mut empty_zip = Vec::new();
        empty_zip.extend_from_slice(b"PK\x05\x06");
        empty_zip.extend_from_slice(&[0u8; 18]);
        let r_empty = inspect_zip_or_pickle(&MemoryByteSource::new("empty.zip", empty_zip), 1024 * 1024)
            .await
            .unwrap();
        assert!(r_empty.is_zip);
        assert!(r_empty.findings.is_empty(), "empty zip FP: {:?}", r_empty.findings);

        // 2. ZIP with unsupported compression method 12 (BZIP2) on data.pkl MUST emit WS-ZIP-005!
        let mut zip_bzip = fixtures::build_clean_pytorch_zip();
        // Patch method=12 in both LFH (offset 8..10) and CD entry for archive/data.pkl
        zip_bzip[8..10].copy_from_slice(&12u16.to_le_bytes());
        let cd_pos = zip_bzip
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .unwrap();
        zip_bzip[cd_pos + 10..cd_pos + 12].copy_from_slice(&12u16.to_le_bytes());
        let r_bz = inspect_zip_or_pickle(&MemoryByteSource::new("bzip.pt", zip_bzip), 1024 * 1024)
            .await
            .unwrap();
        assert!(
            r_bz.findings.iter().any(|f| f.id == "WS-ZIP-005" && f.severity == Severity::High),
            "expected WS-ZIP-005 for unsupported compression: {:?}",
            r_bz.findings
        );

        // 3. LFH vs CD differential: patch LFH method only -> WS-ZIP-003!
        let mut zip_diff = fixtures::build_clean_pytorch_zip();
        zip_diff[8..10].copy_from_slice(&8u16.to_le_bytes());
        let r_diff = inspect_zip_or_pickle(&MemoryByteSource::new("diff.pt", zip_diff), 1024 * 1024)
            .await
            .unwrap();
        assert!(
            r_diff.findings.iter().any(|f| f.id == "WS-ZIP-003" && f.severity == Severity::High),
            "expected WS-ZIP-003 for LFH/CD mismatch: {:?}",
            r_diff.findings
        );
    }

    #[tokio::test]
    async fn catches_normalized_duplicate_entry_and_deflate_zip_bomb() {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        fn build_zip_custom(entries: &[(&str, u16, &[u8], u32)]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut cd = Vec::new();
            for (name, method, comp_data, uncomp_len) in entries {
                let local_off = out.len() as u32;
                let nb = name.as_bytes();
                let clen = comp_data.len() as u32;
                out.extend_from_slice(b"PK\x03\x04");
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&method.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&clen.to_le_bytes());
                out.extend_from_slice(&uncomp_len.to_le_bytes());
                out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(nb);
                out.extend_from_slice(comp_data);

                cd.extend_from_slice(b"PK\x01\x02");
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&method.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&clen.to_le_bytes());
                cd.extend_from_slice(&uncomp_len.to_le_bytes());
                cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&local_off.to_le_bytes());
                cd.extend_from_slice(nb);
            }
            let cd_off = out.len() as u32;
            let cd_sz = cd.len() as u32;
            out.extend_from_slice(&cd);
            let cnt = entries.len() as u16;
            out.extend_from_slice(b"PK\x05\x06");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&cnt.to_le_bytes());
            out.extend_from_slice(&cnt.to_le_bytes());
            out.extend_from_slice(&cd_sz.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        // 1. Path-variant shadowed entries ("archive/data.pkl" vs "./archive\\data.pkl")
        let dup_zip = build_zip_custom(&[
            ("archive/data.pkl", 0, b"\x80\x04N.", 4),
            ("./archive\\data.pkl", 0, b"\x80\x04N.", 4),
        ]);
        let r_dup = inspect_zip_or_pickle(&MemoryByteSource::new("dup.pt", dup_zip), 1024 * 1024)
            .await
            .unwrap();
        assert!(r_dup.findings.iter().any(|f| f.id == "WS-ZIP-003" && f.severity == Severity::High));

        // 2. DEFLATE bomb: ~20 KB compressed expanding to >16 MiB
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        let chunk = vec![b'N'; 1024 * 1024]; // 1 MiB of NONE opcodes
        for _ in 0..17 {
            enc.write_all(&chunk).unwrap();
        }
        let bomb_deflated = enc.finish().unwrap();
        assert!(bomb_deflated.len() < 128 * 1024);
        let bomb_zip = build_zip_custom(&[(
            "archive/data.pkl",
            8,
            &bomb_deflated,
            (17 * 1024 * 1024) as u32,
        )]);
        let r_bomb = inspect_zip_or_pickle(&MemoryByteSource::new("bomb.pt", bomb_zip), 1024 * 1024)
            .await
            .unwrap();
        assert!(
            r_bomb.findings.iter().any(|f| f.id == "WS-ZIP-005" && f.severity == Severity::High),
            "expected WS-ZIP-005 for DEFLATE zip bomb: {:?}",
            r_bomb.findings
        );
    }
}
