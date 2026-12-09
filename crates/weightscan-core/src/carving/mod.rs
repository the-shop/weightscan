use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarvedSignature {
    pub kind: String,
    pub offset: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvingSummary {
    pub byte_len: usize,
    pub entropy: f64,
    pub is_all_zero: bool,
    pub has_executable_magic: bool,
    pub has_archive_magic: bool,
    pub has_script_or_ioc: bool,
    pub signatures: Vec<CarvedSignature>,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn analyze_payload(data: &[u8]) -> CarvingSummary {
    let is_all_zero = data.iter().all(|&b| b == 0);
    let entropy = shannon_entropy(data);
    let mut signatures = Vec::new();
    let mut has_executable_magic = false;
    let mut has_archive_magic = false;
    let mut has_script_or_ioc = false;

    if is_all_zero || data.is_empty() {
        return CarvingSummary {
            byte_len: data.len(),
            entropy,
            is_all_zero,
            has_executable_magic,
            has_archive_magic,
            has_script_or_ioc,
            signatures,
        };
    }

    // 1. PE / Windows executable: MZ header with valid e_lfanew -> "PE\0\0" OR MZ + DOS stub message.
    if let Some(off) = find_pe_header(data) {
        has_executable_magic = true;
        signatures.push(CarvedSignature {
            kind: "Windows PE Executable (MZ/PE)".into(),
            offset: off,
            snippet: preview_hex(&data[off..data.len().min(off + 16)]),
        });
    }

    // 2. ELF binary: \x7fELF with valid EI_CLASS (1 or 2) and EI_DATA (1 or 2).
    if let Some(off) = find_elf_header(data) {
        has_executable_magic = true;
        signatures.push(CarvedSignature {
            kind: "ELF Executable".into(),
            offset: off,
            snippet: preview_hex(&data[off..data.len().min(off + 16)]),
        });
    }

    // 3. Mach-O binary (thin 32/64-bit or Universal/Fat) at first non-zero offset
    // (avoids random 4-byte false positives mid-blob while catching zero-padded payloads).
    let first_nz = data.iter().position(|&b| b != 0).unwrap_or(data.len());
    if let Some(macho_tail) = data.get(first_nz..)
        && macho_tail.len() >= 16
    {
        let m = &macho_tail[..4];
        let is_thin_macho = m == [0xCF, 0xFA, 0xED, 0xFE]
            || m == [0xCE, 0xFA, 0xED, 0xFE]
            || m == [0xFE, 0xED, 0xFA, 0xCF]
            || m == [0xFE, 0xED, 0xFA, 0xCE];
        let is_fat_macho = m == [0xCA, 0xFE, 0xBA, 0xBE]
            && (1..=16).contains(&u32::from_be_bytes([
                macho_tail[4],
                macho_tail[5],
                macho_tail[6],
                macho_tail[7],
            ]));
        if is_thin_macho || is_fat_macho {
            has_executable_magic = true;
            signatures.push(CarvedSignature {
                kind: if is_fat_macho {
                    "Mach-O Universal/Fat Executable".into()
                } else {
                    "Mach-O Executable".into()
                },
                offset: first_nz,
                snippet: preview_hex(&macho_tail[..16]),
            });
        }
    }

    // 4. Embedded archives: ZIP, 7z, Gzip, RAR.
    let archive_magics: &[(&str, &[u8])] = &[
        ("ZIP Archive (PK\\x03\\x04)", b"PK\x03\x04"),
        ("7-Zip Archive", b"7z\xBC\xAF\x27\x1C"),
        ("RAR Archive", b"Rar!\x1A\x07"),
    ];
    for (kind, magic) in archive_magics {
        if let Some(off) = find_subslice(data, magic) {
            has_archive_magic = true;
            signatures.push(CarvedSignature {
                kind: (*kind).into(),
                offset: off,
                snippet: preview_hex(&data[off..data.len().min(off + 16)]),
            });
        }
    }
    if let Some(gz_tail) = data.get(first_nz..)
        && gz_tail.len() >= 10
        && gz_tail[0] == 0x1F
        && gz_tail[1] == 0x8B
        && gz_tail[2] == 0x08
        && (gz_tail[3] & 0xE0) == 0
    {
        has_archive_magic = true;
        signatures.push(CarvedSignature {
            kind: "Gzip Stream".into(),
            offset: first_nz,
            snippet: preview_hex(&gz_tail[..10]),
        });
    }

    // 5. Script & malware IOC string carving directly on raw bytes (ASCII case-insensitive).
    // Searching raw bytes avoids UTF-8 char-boundary slicing panics and preserves exact byte offsets.
    let ioc_patterns: &[(&str, &[u8])] = &[
        ("Shell Script Shebang", b"#!/bin/"),
        ("Env Script Shebang", b"#!/usr/bin/env"),
        ("PowerShell Execution", b"powershell"),
        ("PowerShell IEX", b"invoke-expression"),
        ("PowerShell Encoded", b"-encodedcommand"),
        ("Windows Shell Execution", b"cmd.exe"),
        ("Base64 Decode Call", b"frombase64string"),
        ("Curl Pipe/Download", b"curl "),
        ("Wget Download", b"wget "),
        ("Crypto Miner Indicator", b"xmrig"),
        ("Stratum Mining Pool", b"stratum+tcp://"),
        ("Tor Hidden Service (.onion)", b".onion"),
        ("Reverse Shell Indicator", b"/dev/tcp/"),
    ];
    for (kind, needle) in ioc_patterns {
        if let Some(off) = find_subslice_ascii_nocase(data, needle) {
            has_script_or_ioc = true;
            let start = off.saturating_sub(12);
            let end = off.saturating_add(needle.len()).saturating_add(24).min(data.len());
            let snippet: String = data[start..end]
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        (b as char).to_ascii_lowercase()
                    } else {
                        '.'
                    }
                })
                .collect();
            signatures.push(CarvedSignature {
                kind: (*kind).into(),
                offset: off,
                snippet,
            });
        }
    }

    CarvingSummary {
        byte_len: data.len(),
        entropy,
        is_all_zero,
        has_executable_magic,
        has_archive_magic,
        has_script_or_ioc,
        signatures,
    }
}

fn find_pe_header(data: &[u8]) -> Option<usize> {
    if data.len() < 68 {
        return None;
    }
    for i in 0..=data.len() - 68 {
        if data[i] == b'M' && data[i + 1] == b'Z' {
            let e_lfanew = u32::from_le_bytes([
                data[i + 60],
                data[i + 61],
                data[i + 62],
                data[i + 63],
            ]) as usize;
            if (64..=65536).contains(&e_lfanew)
                && let Some(pe_off) = i.checked_add(e_lfanew)
                && let Some(pe_end) = pe_off.checked_add(4)
                && pe_end <= data.len()
                && &data[pe_off..pe_end] == b"PE\0\0"
            {
                return Some(i);
            }
        }
    }
    None
}

fn find_elf_header(data: &[u8]) -> Option<usize> {
    if data.len() < 16 {
        return None;
    }
    for i in 0..=data.len() - 16 {
        if &data[i..i + 4] == b"\x7fELF"
            && (data[i + 4] == 1 || data[i + 4] == 2)
            && (data[i + 5] == 1 || data[i + 5] == 2)
            && data[i + 6] == 1
        {
            return Some(i);
        }
    }
    None
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_subslice_ascii_nocase(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let max_i = haystack.len() - needle_lower.len();
    for i in 0..=max_i {
        let b = haystack[i];
        if (b == first || b == first_upper)
            && haystack[i..i + needle_lower.len()]
                .iter()
                .zip(needle_lower.iter())
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
        {
            return Some(i);
        }
    }
    None
}

fn preview_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_synthetic_pe_header_and_ignores_zeros() {
        let zeros = vec![0u8; 256];
        let z = analyze_payload(&zeros);
        assert!(z.is_all_zero);
        assert!(!z.has_executable_magic);

        let mut pe = vec![0u8; 128];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        let r = analyze_payload(&pe);
        assert!(r.has_executable_magic);
        assert_eq!(r.signatures[0].offset, 0);
    }

    #[test]
    fn computes_high_entropy_on_pseudorandom_bytes() {
        let mut x: u64 = 0x1234_5678_9ABC_DEF0;
        let data: Vec<u8> = (0..4096)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                (x >> 56) as u8
            })
            .collect();
        let e = shannon_entropy(&data);
        assert!(e > 7.5, "entropy={e}");
    }

    #[test]
    fn binary_and_multibyte_utf8_around_ioc_does_not_panic_and_reports_exact_offset() {
        // Previously panicked due to slicing String::from_utf8_lossy on non-char boundaries
        // when invalid UTF-8 bytes (0xFF -> 3-byte U+FFFD) preceded or followed an IOC needle.
        let mut blob = vec![0xFFu8; 17];
        blob.extend_from_slice(b"PoWeRsHeLl -c whoami");
        blob.extend_from_slice(&[0xFE, 0xFF, 0x80, 0xC3, 0xA9, 0xF0, 0x9F, 0x92, 0xA9]);
        let r = analyze_payload(&blob);
        assert!(r.has_script_or_ioc);
        let sig = r
            .signatures
            .iter()
            .find(|s| s.kind == "PowerShell Execution")
            .expect("expected PowerShell IOC");
        assert_eq!(sig.offset, 17);
        assert!(sig.snippet.contains("powershell"));
    }

    #[test]
    fn detects_zero_padded_fat_macho_and_rejects_java_class_false_positive() {
        let mut fat = vec![0u8; 8];
        fat.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02]);
        fat.extend_from_slice(&[0u8; 16]);
        let r = analyze_payload(&fat);
        assert!(r.has_executable_magic);
        assert_eq!(r.signatures[0].offset, 8);

        // Java class file: CAFEBABE + minor 0 + major 52 (0x0034) -> nfat_arch = 52 > 16 -> not Mach-O
        let mut java = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34];
        java.extend_from_slice(&[0u8; 16]);
        let rj = analyze_payload(&java);
        assert!(!rj.has_executable_magic);
    }
}
