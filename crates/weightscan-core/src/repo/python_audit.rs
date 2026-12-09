use crate::model::{Category, Confidence, Finding, Location, Severity};
use regex::Regex;
use std::sync::OnceLock;

fn critical_python_patterns() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            ("os.system / os.popen", Regex::new(r"\bos\.(system|popen|execl|execv|execve|spawn[a-z]*)\s*\(").unwrap()),
            ("subprocess execution", Regex::new(r"\bsubprocess\.(Popen|run|call|check_call|check_output|getoutput)\s*\(").unwrap()),
            ("dynamic eval/exec/compile", Regex::new(r"(^|[^\w.])(eval|exec|__import__)\s*\(").unwrap()),
            ("pty shell spawn", Regex::new(r"\bpty\.spawn\s*\(").unwrap()),
            ("raw socket connection", Regex::new(r"\.connect\s*\(\s*\(").unwrap()),
            ("crypto miner / stratum IOC", Regex::new(r"(?i)(xmrig|stratum\+tcp://|[a-z2-7]{16,56}\.onion)").unwrap()),
            ("shell download-and-execute", Regex::new(r#"(?i)(powershell|invoke-expression|curl\s+[^'"\n]+\|\s*(ba)?sh)"#).unwrap()),
        ]
    })
}

fn high_python_patterns() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            ("outbound HTTP request", Regex::new(r"\b(urllib\.request\.urlopen|requests\.(get|post|put)|httpx\.(get|post)|http\.client\.HTTP)").unwrap()),
            ("base64 decode in model code", Regex::new(r"\bbase64\.(b64decode|urlsafe_b64decode)\s*\(").unwrap()),
            ("sensitive host file access", Regex::new(r#"(~?/\.ssh/|/etc/passwd|/etc/shadow|\.aws/credentials|\.env['"])"#).unwrap()),
            ("ctypes dynamic library load", Regex::new(r"\bctypes\.(CDLL|WinDLL|windll|cdll)\b").unwrap()),
        ]
    })
}

fn strip_quoted_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' || c == '"' {
            let quote = c;
            out.push(' ');
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if inner == quote {
                    break;
                }
            }
        } else if c == '#' {
            break;
        } else {
            out.push(c);
        }
    }
    out
}

/// Static security audit of Python files (`modeling_*.py`, etc.) executed under `trust_remote_code=True`.
pub fn audit_python_source(source: &str, artifact: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut crit_hits = Vec::new();
    let mut high_hits = Vec::new();

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let code_only = strip_quoted_strings(trimmed);
        let is_def_line = code_only.trim_start().starts_with("def ");
        for (label, re) in critical_python_patterns() {
            if *label == "dynamic eval/exec/compile" {
                if is_def_line || !re.is_match(&code_only) {
                    continue;
                }
                crit_hits.push(format!("L{line_no} [{label}]: {}", trimmed.chars().take(110).collect::<String>()));
            } else if re.is_match(trimmed) {
                crit_hits.push(format!("L{line_no} [{label}]: {}", trimmed.chars().take(110).collect::<String>()));
            }
        }
        for (label, re) in high_python_patterns() {
            if re.is_match(trimmed) {
                // Skip benign multimodal image decoding (`Image.open(io.BytesIO(base64.b64decode(...)))`)
                // unless the file also contains critical execution primitives.
                if *label == "base64 decode in model code"
                    && (trimmed.contains("BytesIO") || trimmed.contains("Image.open"))
                {
                    continue;
                }
                high_hits.push(format!("L{line_no} [{label}]: {}", trimmed.chars().take(110).collect::<String>()));
            }
        }
    }

    if !crit_hits.is_empty() {
        findings.push(Finding {
            id: "WS-CODE-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::RemoteCodeExecution,
            title: format!("Code execution / C2 primitives in repository Python file '{artifact}'"),
            description: "Custom Python code bundled with the model contains command execution, dynamic eval/exec, or network/miner indicators that run when `trust_remote_code=True`.".into(),
            location: Location {
                artifact: Some(artifact.into()),
                ..Default::default()
            },
            evidence: crit_hits,
            remediation: Some("Do NOT enable `trust_remote_code=True` on this repository.".into()),
        });
    }

    if !high_hits.is_empty() {
        findings.push(Finding {
            id: "WS-CODE-002".into(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            category: Category::RemoteCodeExecution,
            title: format!("Suspicious network/obfuscation/file-access operations in '{artifact}'"),
            description: "Custom model Python file performs outbound HTTP requests, base64 decoding, ctypes calls, or accesses sensitive credential paths.".into(),
            location: Location {
                artifact: Some(artifact.into()),
                ..Default::default()
            },
            evidence: high_hits,
            remediation: Some("Manually review the full Python file before trusting remote code.".into()),
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_modeling_py_passes_and_malicious_fails() {
        let clean = "import torch\nimport torch.nn as nn\nclass MyModel(nn.Module):\n    def forward(self, x):\n        return x * 2\n";
        assert!(audit_python_source(clean, "modeling_custom.py").is_empty());

        let evil = "import os, base64\nos.system(base64.b64decode('aWQ=').decode())\n";
        let f = audit_python_source(evil, "modeling_custom.py");
        assert!(f.iter().any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical));
        assert!(f.iter().any(|x| x.id == "WS-CODE-002" && x.severity == Severity::High));

        let vision = "import io, base64\nfrom PIL import Image\ndef load_img(raw):\n    return Image.open(io.BytesIO(base64.b64decode(raw)))\n";
        assert!(audit_python_source(vision, "media_utils.py").is_empty());

        let benign_eval_refs = "class M:\n    def eval(self):\n        raise RuntimeError(\"requires eval()\")\n";
        assert!(audit_python_source(benign_eval_refs, "modeling_m.py").is_empty());

        let real_eval = "lines = eval(outputs)['Line']\n";
        assert!(audit_python_source(real_eval, "modeling_ocr.py")
            .iter()
            .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical));
    }
}
