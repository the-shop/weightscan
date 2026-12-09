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

    let head = source.read_range(0, (file_size as usize).min(4096)).await?;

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
    let tail_window = (file_size as usize).min(65_557);
    let tail_start = file_size - tail_window as u64;
    let tail_buf = source.read_range(tail_start, tail_window).await?;

    if let Some(eocd_rel) = find_eocd(&tail_buf) {
        let eocd_abs = tail_start + eocd_rel as u64;
        let eocd = &tail_buf[eocd_rel..];
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;
        let eocd_end = eocd_abs + 22 + comment_len;

        // Appended trailing payload past ZIP EOCD
        if file_size > eocd_end {
            let trailing = file_size - eocd_end;
            let sample = source
                .read_range(eocd_end, (trailing as usize).min(MAX_TAIL_INSPECT_BYTES))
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

        // Resolve Central Directory offset & size (supporting ZIP64 for >4 GB checkpoints)
        let mut cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
        let mut cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

        if (cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
            && eocd_rel >= 20
            && &tail_buf[eocd_rel - 20..eocd_rel - 16] == ZIP64_LOCATOR_SIG
        {
            let zip64_eocd_off = u64::from_le_bytes(
                tail_buf[eocd_rel - 12..eocd_rel - 4].try_into().unwrap(),
            );
            if zip64_eocd_off + 56 <= file_size {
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

        let cd_bytes = if cd_offset + cd_size <= file_size {
            source.read_range(cd_offset, cd_size as usize).await?
        } else {
            Vec::new()
        };

        let entries = parse_central_directory(&cd_bytes);

        // Prepended polyglot check (data before first ZIP local file header)
        let min_local_off = entries
            .iter()
            .map(|e| e.local_header_offset)
            .min()
            .unwrap_or(0);
        if min_local_off > 0 || (head.len() >= 4 && &head[..4] != ZIP_LOCAL_HEADER_SIG) {
            let prefix_len = min_local_off.max(head.len().min(4096) as u64);
            let sample = if prefix_len <= head.len() as u64 {
                head[..prefix_len as usize].to_vec()
            } else {
                source
                    .read_range(0, (prefix_len as usize).min(MAX_TAIL_INSPECT_BYTES))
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

        // Duplicate / shadowed ZIP entry check (parser-discrepancy bypass)
        let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in &entries {
            *name_counts.entry(e.name.clone()).or_insert(0) += 1;
        }
        for (name, count) in name_counts {
            if count > 1 {
                findings.push(Finding {
                    id: "WS-ZIP-003".into(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    category: Category::ContainerPolyglot,
                    title: format!("Duplicate/shadowed ZIP entry '{name}' ({count} occurrences)"),
                    description: "Multiple Central Directory entries share the exact same path, a known parser-discrepancy technique where scanners inspect one copy while PyTorch loads another.".into(),
                    location: Location {
                        artifact: Some(artifact.clone()),
                        key: Some(name),
                        ..Default::default()
                    },
                    evidence: vec![format!("occurrences={count}")],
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
            if !is_pickle_entry || entry.compressed_size > MAX_PICKLE_FETCH_BYTES {
                continue;
            }
            if let Ok(pkl_bytes) = read_zip_entry_payload(source, entry).await {
                let mut entry_imports = scan_pickle_bytes(
                    &pkl_bytes,
                    &artifact,
                    Some(&entry.name),
                    &mut findings,
                );
                pickle_imports.append(&mut entry_imports);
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

    // 3. Raw pickle stream check (including legacy pre-PyTorch-1.6 multi-stream `.bin` checkpoints
    // where pickle metadata lives in the prefix before large binary tensor storage)
    let looks_like_pickle = (head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]))
        || head.starts_with(b"c")
        || head.starts_with(b"(c");
    if looks_like_pickle {
        let read_len = file_size.min(512 * 1024) as usize;
        let prefix = source.read_range(0, read_len).await?;
        let mut imp = scan_pickle_streams(&prefix, &artifact, None, &mut findings);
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

        let name_start = i + 46;
        let name_end = name_start + name_len;
        let extra_end = name_end + extra_len;
        let next_i = extra_end + comment_len;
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
        if pos + sz > extra.len() {
            break;
        }
        if tag == 0x0001 {
            let mut p = pos;
            if *uncompressed_size == 0xFFFF_FFFF && p + 8 <= pos + sz {
                *uncompressed_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if *compressed_size == 0xFFFF_FFFF && p + 8 <= pos + sz {
                *compressed_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if *local_header_offset == 0xFFFF_FFFF && p + 8 <= pos + sz {
                *local_header_offset = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
            }
            break;
        }
        pos += sz;
    }
}

async fn read_zip_entry_payload(source: &dyn ByteSource, entry: &ZipEntryInfo) -> Result<Vec<u8>> {
    let lh = source.read_range(entry.local_header_offset, 30).await?;
    if lh.len() < 30 || &lh[..4] != ZIP_LOCAL_HEADER_SIG {
        return Err(Error::Parse {
            format: "zip".into(),
            message: format!("invalid local header for '{}'", entry.name),
        });
    }
    let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
    let data_offset = entry.local_header_offset + 30 + name_len + extra_len;
    let raw = source
        .read_range(data_offset, entry.compressed_size as usize)
        .await?;

    match entry.compression_method {
        0 => Ok(raw),
        8 => {
            let mut dec = DeflateDecoder::new(raw.as_slice());
            let mut out = Vec::with_capacity((entry.uncompressed_size as usize).min(16 * 1024 * 1024));
            let mut limited = dec.by_ref().take(16 * 1024 * 1024);
            limited.read_to_end(&mut out)?;
            Ok(out)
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
    ("os", "execv"),
    ("os", "execve"),
    ("os", "spawn"),
    ("posix", "system"),
    ("posix", "popen"),
    ("nt", "system"),
    ("nt", "popen"),
    ("subprocess", "*"),
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "__import__"),
    ("builtins", "compile"),
    ("builtins", "getattr"),
    ("builtins", "setattr"),
    ("builtins", "open"),
    ("__builtin__", "eval"),
    ("__builtin__", "exec"),
    ("__builtin__", "__import__"),
    ("__builtin__", "getattr"),
    ("importlib", "*"),
    ("runpy", "*"),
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
    Global,
    Other,
}

/// Walks consecutive pickle streams in a prefix buffer (e.g., legacy PyTorch `.bin` files
/// containing magic + protocol_version + sys_info + state_dict pickle streams back-to-back).
pub fn scan_pickle_streams(
    data: &[u8],
    artifact: &str,
    entry_name: Option<&str>,
    findings: &mut Vec<Finding>,
) -> Vec<String> {
    let mut all_imports = Vec::new();
    let mut offset = 0usize;
    let mut streams = 0usize;

    while offset < data.len() && streams < 8 {
        let slice = &data[offset..];
        let starts_pickle = (slice.len() >= 2 && slice[0] == 0x80 && (2..=5).contains(&slice[1]))
            || (streams == 0 && (slice.starts_with(b"c") || slice.starts_with(b"(c")));
        if !starts_pickle {
            break;
        }
        let (mut imp, consumed) =
            scan_pickle_bytes_with_len(slice, artifact, entry_name, findings);
        all_imports.append(&mut imp);
        if consumed == 0 {
            break;
        }
        offset += consumed;
        streams += 1;
    }

    all_imports.sort();
    all_imports.dedup();
    all_imports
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
) -> (Vec<String>, usize) {
    let mut stack: Vec<StackVal> = Vec::new();
    let mut memo: HashMap<u32, StackVal> = HashMap::new();
    let mut next_memo: u32 = 0;
    let mut imports: Vec<String> = Vec::new();
    let mut dangerous_hits: Vec<String> = Vec::new();
    let mut shadow_hits: Vec<String> = Vec::new();
    let mut dynamic_stack_globals: usize = 0;
    let mut has_reduce_or_build = false;

    let mut i = 0usize;
    while i < data.len() {
        let op = data[i];
        i += 1;
        match op {
            // PROTO (1B)
            0x80 => {
                if i < data.len() {
                    i += 1;
                }
            }
            // FRAME (8B)
            0x95 => {
                i = (i + 8).min(data.len());
            }
            // GLOBAL: module\nname\n
            b'c' => {
                if let Some((m, n1)) = read_line(data, i) {
                    i = n1;
                    if let Some((name, n2)) = read_line(data, i) {
                        i = n2;
                        record_global(
                            &m,
                            &name,
                            &mut imports,
                            &mut dangerous_hits,
                            &mut shadow_hits,
                        );
                        stack.push(StackVal::Global);
                    }
                }
            }
            // INST: module\nname\n
            b'i' => {
                has_reduce_or_build = true;
                if let Some((m, n1)) = read_line(data, i) {
                    i = n1;
                    if let Some((name, n2)) = read_line(data, i) {
                        i = n2;
                        record_global(
                            &m,
                            &name,
                            &mut imports,
                            &mut dangerous_hits,
                            &mut shadow_hits,
                        );
                        stack.push(StackVal::Global);
                    }
                }
            }
            // STACK_GLOBAL: pops name, then module
            0x93 => {
                let name = stack.pop();
                let module = stack.pop();
                match (module, name) {
                    (Some(StackVal::Str(m)), Some(StackVal::Str(n))) => {
                        record_global(
                            &m,
                            &n,
                            &mut imports,
                            &mut dangerous_hits,
                            &mut shadow_hits,
                        );
                        stack.push(StackVal::Global);
                    }
                    _ => {
                        dynamic_stack_globals += 1;
                        stack.push(StackVal::Other);
                    }
                }
            }
            // SHORT_BINUNICODE (1B len) / SHORT_BINSTRING (1B len)
            0x8c | b'U' => {
                if i < data.len() {
                    let len = data[i] as usize;
                    i += 1;
                    if i + len <= data.len() {
                        let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                        check_shadow_attr(&s, &mut shadow_hits);
                        stack.push(StackVal::Str(s));
                        i += len;
                    } else {
                        break;
                    }
                }
            }
            // BINUNICODE (4B len) / BINSTRING (4B len)
            0x58 | b'T' => {
                if i + 4 <= data.len() {
                    let len = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
                    i += 4;
                    if i + len <= data.len() {
                        let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                        check_shadow_attr(&s, &mut shadow_hits);
                        stack.push(StackVal::Str(s));
                        i += len;
                    } else {
                        break;
                    }
                }
            }
            // BINUNICODE8 (8B len)
            0x8d => {
                if i + 8 <= data.len() {
                    let len = u64::from_le_bytes(data[i..i + 8].try_into().unwrap()) as usize;
                    i += 8;
                    if len <= 1024 * 1024 && i + len <= data.len() {
                        let s = String::from_utf8_lossy(&data[i..i + len]).into_owned();
                        check_shadow_attr(&s, &mut shadow_hits);
                        stack.push(StackVal::Str(s));
                        i += len;
                    } else {
                        break;
                    }
                }
            }
            // SHORT_BINBYTES (1B len)
            b'C' => {
                if i < data.len() {
                    let len = data[i] as usize;
                    i = (i + 1 + len).min(data.len());
                    stack.push(StackVal::Other);
                }
            }
            // BINBYTES (4B len)
            b'B' => {
                if i + 4 <= data.len() {
                    let len = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
                    i = (i + 4 + len).min(data.len());
                    stack.push(StackVal::Other);
                }
            }
            // BINBYTES8 (8B len)
            0x8e => {
                if i + 8 <= data.len() {
                    let len = u64::from_le_bytes(data[i..i + 8].try_into().unwrap()) as usize;
                    i = i.saturating_add(8).saturating_add(len).min(data.len());
                    stack.push(StackVal::Other);
                }
            }
            // STRING / UNICODE (newline terminated)
            b'S' | b'V' => {
                if let Some((line, next)) = read_line(data, i) {
                    let trimmed = line.trim_matches(|c| c == '\'' || c == '"').to_string();
                    check_shadow_attr(&trimmed, &mut shadow_hits);
                    stack.push(StackVal::Str(trimmed));
                    i = next;
                }
            }
            // REDUCE / BUILD / NEWOBJ / NEWOBJ_EX / OBJ
            b'R' | b'b' | 0x81 | 0x92 | b'o' => {
                has_reduce_or_build = true;
                let _ = stack.pop();
            }
            // MEMOIZE
            0x94 => {
                if let Some(top) = stack.last().cloned() {
                    memo.insert(next_memo, top);
                    next_memo += 1;
                }
            }
            // BINPUT (1B)
            b'q' => {
                if i < data.len() {
                    let idx = data[i] as u32;
                    i += 1;
                    if let Some(top) = stack.last().cloned() {
                        memo.insert(idx, top);
                    }
                }
            }
            // LONG_BINPUT (4B)
            b'r' => {
                if i + 4 <= data.len() {
                    let idx = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                    i += 4;
                    if let Some(top) = stack.last().cloned() {
                        memo.insert(idx, top);
                    }
                }
            }
            // BINGET (1B)
            b'h' => {
                if i < data.len() {
                    let idx = data[i] as u32;
                    i += 1;
                    stack.push(memo.get(&idx).cloned().unwrap_or(StackVal::Other));
                }
            }
            // LONG_BINGET (4B)
            b'j' => {
                if i + 4 <= data.len() {
                    let idx = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                    i += 4;
                    stack.push(memo.get(&idx).cloned().unwrap_or(StackVal::Other));
                }
            }
            // Fixed-size numeric / bool / none / empty container ops
            b'K' => {
                i = (i + 1).min(data.len());
                stack.push(StackVal::Other);
            }
            b'M' => {
                i = (i + 2).min(data.len());
                stack.push(StackVal::Other);
            }
            b'J' => {
                i = (i + 4).min(data.len());
                stack.push(StackVal::Other);
            }
            b'G' => {
                i = (i + 8).min(data.len());
                stack.push(StackVal::Other);
            }
            b'N' | 0x88 | 0x89 | b')' | b']' | b'}' | 0x8f => {
                stack.push(StackVal::Other);
            }
            b'(' => {
                stack.push(StackVal::Other);
            }
            b'0' => {
                let _ = stack.pop();
            }
            b'I' | b'F' | b'L' | b'p' | b'g' => {
                if let Some((_, next)) = read_line(data, i) {
                    i = next;
                }
                stack.push(StackVal::Other);
            }
            0x8a => {
                // LONG1
                if i < data.len() {
                    let n = data[i] as usize;
                    i = (i + 1 + n).min(data.len());
                }
                stack.push(StackVal::Other);
            }
            0x8b => {
                // LONG4
                if i + 4 <= data.len() {
                    let n = i32::from_le_bytes(data[i..i + 4].try_into().unwrap()).max(0) as usize;
                    i = (i + 4 + n).min(data.len());
                }
                stack.push(StackVal::Other);
            }
            // STOP
            b'.' => break,
            // Tuple / dict / list mutators & misc single-byte opcodes
            _ => {}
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
            description: "Pickle stream uses dynamic STACK_GLOBAL resolution or references module/attribute overwrite targets associated with scanner-evasion techniques (e.g. ShadowPickle).".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: entry_name.map(|s| s.to_string()),
                ..Default::default()
            },
            evidence,
            remediation: Some("Reject untrusted pickle checkpoint and prefer SafeTensors.".into()),
        });
    }

    (imports, i)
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
}
