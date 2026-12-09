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

    // 3. Mach-O binary at slice start (avoids random 4-byte false positives mid-blob).
    if data.len() >= 16 {
        let m = &data[..4];
        if m == [0xCF, 0xFA, 0xED, 0xFE]
            || m == [0xCE, 0xFA, 0xED, 0xFE]
            || m == [0xFE, 0xED, 0xFA, 0xCF]
            || m == [0xFE, 0xED, 0xFA, 0xCE]
        {
            has_executable_magic = true;
            signatures.push(CarvedSignature {
                kind: "Mach-O Executable".into(),
                offset: 0,
                snippet: preview_hex(&data[..16]),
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
    if data.len() >= 10 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08 {
        has_archive_magic = true;
        signatures.push(CarvedSignature {
            kind: "Gzip Stream".into(),
            offset: 0,
            snippet: preview_hex(&data[..10]),
        });
    }

    // 5. Script & malware IOC string carving (case-insensitive on lossy UTF-8).
    let text_lower = String::from_utf8_lossy(data).to_ascii_lowercase();
    let ioc_patterns: &[(&str, &str)] = &[
        ("Shell Script Shebang", "#!/bin/"),
        ("Env Script Shebang", "#!/usr/bin/env"),
        ("PowerShell Execution", "powershell"),
        ("PowerShell IEX", "invoke-expression"),
        ("PowerShell Encoded", "-encodedcommand"),
        ("Windows Shell Execution", "cmd.exe"),
        ("Base64 Decode Call", "frombase64string"),
        ("Curl Pipe/Download", "curl "),
        ("Wget Download", "wget "),
        ("Crypto Miner Indicator", "xmrig"),
        ("Stratum Mining Pool", "stratum+tcp://"),
        ("Tor Hidden Service (.onion)", ".onion"),
        ("Reverse Shell Indicator", "/dev/tcp/"),
    ];
    for (kind, needle) in ioc_patterns {
        if let Some(off) = text_lower.find(needle) {
            has_script_or_ioc = true;
            let start = off.saturating_sub(12);
            let end = (off + needle.len() + 24).min(text_lower.len());
            let snippet: String = text_lower[start..end]
                .chars()
                .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' })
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
            if (64..=4096).contains(&e_lfanew) {
                let pe_off = i.saturating_add(e_lfanew);
                if pe_off + 4 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
                    return Some(i);
                }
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
}
