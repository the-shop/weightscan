use crate::model::{Category, Confidence, Finding, Location, Severity};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchTarget {
    CodeOnly,
    CodeWithStrings,
}

fn critical_python_patterns() -> &'static [(&'static str, MatchTarget, Regex)] {
    static RES: OnceLock<Vec<(&'static str, MatchTarget, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            (
                "os.system / os.popen / os.exec*",
                MatchTarget::CodeOnly,
                Regex::new(r"\bos\.(system|popen|exec[lv][a-z]*|spawn[a-z]*)\s*\(|\bfrom\s+os\s+import\s+[^\n#]*\b(system|popen|exec[lv][a-z]*|spawn[a-z]*)\b")
                    .unwrap(),
            ),
            (
                "subprocess execution",
                MatchTarget::CodeOnly,
                Regex::new(
                    r"\bsubprocess\.(Popen|run|call|check_call|check_output|getoutput|getstatusoutput)\s*\(",
                )
                .unwrap(),
            ),
            (
                "explicit builtins eval/exec/__import__",
                MatchTarget::CodeOnly,
                Regex::new(
                    r"\b(?:builtins|__builtins__)\.(eval|exec|__import__|compile)\b|\b__builtins__\s*\[|\bfrom\s+(?:builtins|__builtins__)\s+import\s+[^\n#]*\b(eval|exec|__import__)\b",
                )
                .unwrap(),
            ),
            (
                "dynamic compile execution",
                MatchTarget::CodeWithStrings,
                Regex::new(r#"(^|[^\w.])compile\s*\([^,\n]+,[^,\n]+,\s*['"](exec|eval|single)['"]"#)
                    .unwrap(),
            ),
            (
                "reflective getattr execution primitive",
                MatchTarget::CodeWithStrings,
                Regex::new(
                    r#"\bgetattr\s*\([^,\n]+,\s*['"](eval|exec|__import__|system|popen|Popen|spawn)['"]"#,
                )
                .unwrap(),
            ),
            (
                "dangerous importlib dynamic import",
                MatchTarget::CodeWithStrings,
                Regex::new(
                    r#"\bimportlib\.import_module\s*\(\s*['"](os|subprocess|pty|builtins|__builtins__|socket|ctypes|shutil|pickle|_pickle|dill|marshal)['"]"#,
                )
                .unwrap(),
            ),
            (
                "unsafe deserialization (pickle/dill/marshal)",
                MatchTarget::CodeOnly,
                Regex::new(r"\b(?:_?pickle|cPickle|dill|cloudpickle|marshal)\.loads\s*\(").unwrap(),
            ),
            (
                "pty shell spawn",
                MatchTarget::CodeOnly,
                Regex::new(r"\bpty\.(spawn|fork)\s*\(").unwrap(),
            ),
            (
                "raw socket connection",
                MatchTarget::CodeOnly,
                Regex::new(r"\.connect\s*\(\s*\(|\bsocket\.create_connection\s*\(").unwrap(),
            ),
            (
                "crypto miner / stratum IOC",
                MatchTarget::CodeWithStrings,
                Regex::new(r"(?i)(xmrig|stratum\+tcp://|[a-z2-7]{16,56}\.onion)").unwrap(),
            ),
            (
                "shell download-and-execute",
                MatchTarget::CodeWithStrings,
                Regex::new(
                    r#"(?i)(powershell|invoke-expression|curl\s+[^'"\n]+\|\s*(ba)?sh|wget\s+[^'"\n]+\|\s*(ba)?sh)"#,
                )
                .unwrap(),
            ),
        ]
    })
}

fn bare_eval_exec_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|[^\w.])(eval|exec|__import__)\s*\(").unwrap())
}

fn def_header_mask_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\s*(?:async\s+)?def\s+)(eval|exec|__import__|compile)(\s*\()").unwrap()
    })
}

fn top_level_def_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:async\s+)?def\s+(eval|exec)\s*\(").unwrap())
}

fn top_level_del_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^del\s+(eval|exec)\b").unwrap())
}

fn high_python_patterns() -> &'static [(&'static str, MatchTarget, Regex)] {
    static RES: OnceLock<Vec<(&'static str, MatchTarget, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            (
                "outbound HTTP request",
                MatchTarget::CodeOnly,
                Regex::new(
                    r"\b(urllib\.request\.(urlopen|urlretrieve)|requests\.(get|post|put|request)|httpx\.(get|post|put|request)|http\.client\.HTTP)",
                )
                .unwrap(),
            ),
            (
                "base64 decode in model code",
                MatchTarget::CodeOnly,
                Regex::new(r"\bbase64\.(b64decode|urlsafe_b64decode)\s*\(").unwrap(),
            ),
            (
                "sensitive host file access",
                MatchTarget::CodeWithStrings,
                Regex::new(r#"(~?/\.ssh/|['"]\.ssh['"]|/etc/passwd|/etc/shadow|\.aws/credentials|\.env['"])"#)
                    .unwrap(),
            ),
            (
                "ctypes dynamic library load",
                MatchTarget::CodeOnly,
                Regex::new(
                    r"\bctypes\.(CDLL|WinDLL|OleDLL|PyDLL|windll|cdll|oledll|pydll|CFUNCTYPE|WINFUNCTYPE)\b",
                )
                .unwrap(),
            ),
            (
                "dynamic importlib.import_module",
                MatchTarget::CodeOnly,
                Regex::new(r"\bimportlib\.import_module\s*\(").unwrap(),
            ),
        ]
    })
}

#[derive(Debug, Clone, Copy)]
struct TripleStringState {
    quote: char,
    is_fstring: bool,
    is_docstring: bool,
}

#[derive(Debug, Clone, Copy)]
struct SingleStringState {
    quote: char,
    is_fstring: bool,
}

#[derive(Debug, Default)]
struct PyLexState {
    in_triple: Option<TripleStringState>,
    in_single_continued: Option<SingleStringState>,
    paren_depth: usize,
    fexpr_brace_depth: usize,
}

struct LexedLine {
    code_only: String,
    code_with_strings: String,
    started_in_multiline_string: bool,
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn detect_string_prefix(chars: &[char], quote_idx: usize) -> (bool, usize) {
    if quote_idx >= 2 {
        let p2_0 = chars[quote_idx - 2].to_ascii_lowercase();
        let p2_1 = chars[quote_idx - 1].to_ascii_lowercase();
        let valid_two = matches!(
            (p2_0, p2_1),
            ('r', 'b') | ('b', 'r') | ('f', 'r') | ('r', 'f')
        );
        if valid_two && (quote_idx == 2 || !is_ident_char(chars[quote_idx - 3])) {
            return (p2_0 == 'f' || p2_1 == 'f', 2);
        }
    }
    if quote_idx >= 1 {
        let p1 = chars[quote_idx - 1].to_ascii_lowercase();
        if matches!(p1, 'r' | 'u' | 'b' | 'f')
            && (quote_idx == 1 || !is_ident_char(chars[quote_idx - 2]))
        {
            return (p1 == 'f', 1);
        }
    }
    (false, 0)
}

fn is_triple_at(chars: &[char], i: usize, quote: char) -> bool {
    i + 2 < chars.len() && chars[i] == quote && chars[i + 1] == quote && chars[i + 2] == quote
}

fn scan_python_line(line: &str, state: &mut PyLexState) -> LexedLine {
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let started_in_multiline_string = state.in_triple.is_some() || state.in_single_continued.is_some();
    let trimmed_is_doctest = line.trim_start().starts_with(">>>");

    let mut code_only = String::with_capacity(line.len());
    let mut code_with_strings = String::with_capacity(line.len());

    // Helper: scan characters inside a single-line string (handling f-string `{...}` expressions
    // and trailing `\` line continuation). Returns new index.
    let mut active_single = state.in_single_continued.take();

    while i < n {
        // 1. Inside an f-string `{...}` expression (either inside single or triple f-string)
        if state.fexpr_brace_depth > 0 {
            let c = chars[i];
            if c == '#' {
                break;
            }
            if c == '\'' || c == '"' {
                let q = c;
                code_only.push(' ');
                code_with_strings.push(q);
                i += 1;
                while i < n {
                    let inner = chars[i];
                    code_with_strings.push(inner);
                    if inner == '\\' && i + 1 < n {
                        i += 1;
                        code_with_strings.push(chars[i]);
                        i += 1;
                        continue;
                    }
                    i += 1;
                    if inner == q {
                        break;
                    }
                }
                continue;
            }
            if c == '{' {
                state.fexpr_brace_depth += 1;
                code_only.push(c);
                code_with_strings.push(c);
                i += 1;
                continue;
            }
            if c == '}' {
                state.fexpr_brace_depth -= 1;
                if state.fexpr_brace_depth == 0 {
                    code_only.push(' ');
                } else {
                    code_only.push(c);
                }
                code_with_strings.push(c);
                i += 1;
                continue;
            }
            code_only.push(c);
            code_with_strings.push(c);
            i += 1;
            continue;
        }

        // 2. Inside a multiline triple-quoted string
        if let Some(ts) = state.in_triple {
            if is_triple_at(&chars, i, ts.quote) {
                if !ts.is_docstring && !trimmed_is_doctest {
                    code_with_strings.push(ts.quote);
                    code_with_strings.push(ts.quote);
                    code_with_strings.push(ts.quote);
                }
                code_only.push(' ');
                state.in_triple = None;
                i += 3;
                continue;
            }
            let c = chars[i];
            if c == '\\' {
                if !ts.is_docstring && !trimmed_is_doctest {
                    code_with_strings.push(c);
                    if i + 1 < n {
                        code_with_strings.push(chars[i + 1]);
                    }
                }
                i = (i + 2).min(n);
                continue;
            }
            if ts.is_fstring {
                if c == '{' && i + 1 < n && chars[i + 1] == '{' {
                    code_with_strings.push_str("{{");
                    i += 2;
                    continue;
                }
                if c == '}' && i + 1 < n && chars[i + 1] == '}' {
                    code_with_strings.push_str("}}");
                    i += 2;
                    continue;
                }
                if c == '{' {
                    state.fexpr_brace_depth = 1;
                    code_only.push(' ');
                    code_with_strings.push('{');
                    i += 1;
                    continue;
                }
            }
            if !ts.is_docstring && !trimmed_is_doctest {
                code_with_strings.push(c);
            }
            i += 1;
            continue;
        }

        // 3. Inside a single-line string (possibly continued across `\` at EOL)
        if let Some(ss) = active_single {
            let c = chars[i];
            if c == '\\' {
                if i + 1 >= n {
                    // Backslash at end of line continues this single-line string to next line
                    code_with_strings.push(c);
                    state.in_single_continued = Some(ss);
                    active_single = None;
                    i += 1;
                    continue;
                }
                code_with_strings.push(c);
                code_with_strings.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == ss.quote {
                code_with_strings.push(c);
                code_only.push(' ');
                active_single = None;
                i += 1;
                continue;
            }
            if ss.is_fstring {
                if c == '{' && i + 1 < n && chars[i + 1] == '{' {
                    code_with_strings.push_str("{{");
                    i += 2;
                    continue;
                }
                if c == '}' && i + 1 < n && chars[i + 1] == '}' {
                    code_with_strings.push_str("}}");
                    i += 2;
                    continue;
                }
                if c == '{' {
                    state.fexpr_brace_depth = 1;
                    code_only.push(' ');
                    code_with_strings.push('{');
                    i += 1;
                    continue;
                }
            }
            code_with_strings.push(c);
            i += 1;
            continue;
        }

        // 4. Normal Python code
        let c = chars[i];
        if c == '#' {
            break;
        }
        if c == '\'' || c == '"' {
            let (is_fstring, prefix_len) = detect_string_prefix(&chars, i);
            if is_triple_at(&chars, i, c) {
                let only_ws_before = chars[..i - prefix_len].iter().all(|ch| ch.is_whitespace());
                let is_docstring = state.paren_depth == 0 && !is_fstring && only_ws_before;
                state.in_triple = Some(TripleStringState {
                    quote: c,
                    is_fstring,
                    is_docstring,
                });
                code_only.push(' ');
                if !is_docstring {
                    code_with_strings.push(c);
                    code_with_strings.push(c);
                    code_with_strings.push(c);
                }
                i += 3;
                continue;
            } else {
                active_single = Some(SingleStringState {
                    quote: c,
                    is_fstring,
                });
                code_only.push(' ');
                code_with_strings.push(c);
                i += 1;
                continue;
            }
        }

        match c {
            '(' | '[' | '{' => state.paren_depth += 1,
            ')' | ']' | '}' => state.paren_depth = state.paren_depth.saturating_sub(1),
            _ => {}
        }
        code_only.push(c);
        code_with_strings.push(c);
        i += 1;
    }

    // A single-line f-string that did not continue across `\` cannot carry open `{...}` to the next line
    if state.in_triple.is_none() && state.in_single_continued.is_none() {
        state.fexpr_brace_depth = 0;
    }

    LexedLine {
        code_only,
        code_with_strings,
        started_in_multiline_string,
    }
}

/// Static security audit of Python files (`modeling_*.py`, etc.) executed under `trust_remote_code=True`.
pub fn audit_python_source(source: &str, artifact: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut crit_hits = Vec::new();
    let mut high_hits = Vec::new();
    let mut deferred_img_b64_hits = Vec::new();

    let clean_source = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let mut lex_state = PyLexState::default();
    let mut local_top_level_defs: HashSet<&'static str> = HashSet::new();

    for (idx, line) in clean_source.lines().enumerate() {
        let line_no = idx + 1;
        let lexed = scan_python_line(line, &mut lex_state);
        let trimmed = line.trim();

        if lexed.code_only.trim().is_empty() && lexed.code_with_strings.trim().is_empty() {
            continue;
        }

        let is_indent_zero = !lexed.started_in_multiline_string
            && !line.starts_with(' ')
            && !line.starts_with('\t');

        let snippet: String = trimmed.chars().take(110).collect();

        // Mask ONLY the `def <name>(` identifier header so one-line bodies and default args
        // (e.g. `def eval(x=eval(payload)):`, evaluated BEFORE `eval` is rebound!) are still audited.
        let code_for_bare_calls =
            def_header_mask_regex().replace(&lexed.code_only, "${1}__def_name__${3}");

        // Check bare `eval(` / `exec(` / `__import__(` calls with top-level local helper exemption
        let mut bare_eval_hit = false;
        for caps in bare_eval_exec_regex().captures_iter(&code_for_bare_calls) {
            if let Some(m) = caps.get(2) {
                let fn_name = m.as_str();
                if (fn_name == "eval" || fn_name == "exec")
                    && local_top_level_defs.contains(fn_name)
                {
                    continue;
                }
                bare_eval_hit = true;
                break;
            }
        }
        if bare_eval_hit {
            crit_hits.push(format!("L{line_no} [dynamic eval/exec/compile]: {snippet}"));
        }

        // Register/clear file-local top-level `def eval(...)` / `def exec(...)` AFTER evaluating
        // this line (default arguments in Python execute before binding the function name).
        if is_indent_zero {
            let trimmed_code = lexed.code_only.trim_start();
            if let Some(caps) = top_level_def_regex().captures(trimmed_code)
                && let Some(m) = caps.get(1)
            {
                match m.as_str() {
                    "eval" => {
                        local_top_level_defs.insert("eval");
                    }
                    "exec" => {
                        local_top_level_defs.insert("exec");
                    }
                    _ => {}
                }
            } else if let Some(caps) = top_level_del_regex().captures(trimmed_code)
                && let Some(m) = caps.get(1)
            {
                local_top_level_defs.remove(m.as_str());
            }
        }

        let mut line_had_dangerous_importlib = false;
        for (label, target, re) in critical_python_patterns() {
            let haystack = match target {
                MatchTarget::CodeOnly => &lexed.code_only,
                MatchTarget::CodeWithStrings => &lexed.code_with_strings,
            };
            if re.is_match(haystack) {
                if *label == "dangerous importlib dynamic import" {
                    line_had_dangerous_importlib = true;
                }
                crit_hits.push(format!("L{line_no} [{label}]: {snippet}"));
            }
        }

        for (label, target, re) in high_python_patterns() {
            if *label == "dynamic importlib.import_module" && line_had_dangerous_importlib {
                continue;
            }
            let haystack = match target {
                MatchTarget::CodeOnly => &lexed.code_only,
                MatchTarget::CodeWithStrings => &lexed.code_with_strings,
            };
            if re.is_match(haystack) {
                // Skip benign multimodal image decoding (`Image.open(io.BytesIO(base64.b64decode(...)))`)
                // ONLY if verified in code (not comments) AND the file has no critical execution primitives.
                if *label == "base64 decode in model code"
                    && (lexed.code_only.contains("BytesIO") || lexed.code_only.contains("Image.open"))
                {
                    deferred_img_b64_hits.push(format!("L{line_no} [{label}]: {snippet}"));
                    continue;
                }
                high_hits.push(format!("L{line_no} [{label}]: {snippet}"));
            }
        }
    }

    if !crit_hits.is_empty() && !deferred_img_b64_hits.is_empty() {
        high_hits.extend(deferred_img_b64_hits);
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

    #[test]
    fn skips_docstrings_doctests_and_comments_without_creating_evasion_holes() {
        // Real-world Florence-2 & Wan2.2 docstring doctests must NOT trigger WS-CODE-002
        let florence_docstring = r#"
class Florence2ForConditionalGeneration:
    def forward(self, x):
        r"""
        Example:

        ```python
        >>> url = "https://huggingface.co/datasets/huggingface/documentation-images/resolve/main/transformers/tasks/car.jpg"
        >>> image = Image.open(requests.get(url, stream=True).raw)
        ```
        """
        # Also ignore inline comments mentioning requests.get(url) or os.system('id')
        return x

MODEL_START_DOCSTRING = r"""
    Example:
    >>> image = Image.open(requests.get(url, stream=True).raw)
"""
"#;
        let f_clean = audit_python_source(florence_docstring, "modeling_florence2.py");
        assert!(
            f_clean.is_empty(),
            "docstring/doctest/comment must not false positive: {:?}",
            f_clean
        );

        // Code-line exec("""...""") and eval("...") MUST STILL fire WS-CODE-001
        let exec_triple = "exec(\"\"\"\nimport os\nos.system('id')\n\"\"\")\n";
        assert!(
            audit_python_source(exec_triple, "evil_exec.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "exec with triple-quoted payload must fire WS-CODE-001"
        );
        let eval_const = "eval(\"__import__('os').system('id')\")\n";
        assert!(
            audit_python_source(eval_const, "evil_eval_const.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "constant-string eval must fire WS-CODE-001"
        );

        // Adversarial: triple-quote parity evasion (`"""; eval(evil)`) MUST STILL fire
        let parity_evasion = "_ = \"\"\"\n\"\"\"; eval(evil_payload)\n";
        assert!(
            audit_python_source(parity_evasion, "parity.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "triple-quote parity evasion must fire WS-CODE-001"
        );

        // Adversarial: backslash-continued string followed by `; eval(evil)`
        let cont_evasion = "s = \"hello \\\nworld\"; eval(evil_payload)\n";
        assert!(
            audit_python_source(cont_evasion, "cont.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "backslash-continued string evasion must fire WS-CODE-001"
        );

        // Adversarial: f-string execution `f"{eval(payload)}"` and multiline f-string
        let fstr_evasion = "x = f\"{eval(payload)}\"\n";
        assert!(
            audit_python_source(fstr_evasion, "fstr.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "f-string eval() must fire WS-CODE-001"
        );
        let fstr_triple = "x = f\"\"\"hello\n{__import__('os').system('id')}\n\"\"\"\n";
        assert!(
            audit_python_source(fstr_triple, "fstr_triple.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "triple f-string __import__ must fire WS-CODE-001"
        );

        // Escaped f-string braces `{{eval(x)}}` are literal text, NOT code
        let fstr_escaped = "msg = f\"use {{eval(x)}} carefully\"\n";
        assert!(
            audit_python_source(fstr_escaped, "fstr_escaped.py").is_empty(),
            "escaped f-string braces should not false positive"
        );
    }

    #[test]
    fn file_local_top_level_def_eval_exemption_and_negative_controls() {
        // Positive case (mmarco train_script.py): top-level indent-0 `def eval(args):` before `eval(args)`
        let mmarco_like = "\u{FEFF}def eval(args):\n    return args.score\n\ndef main(args):\n    return eval(args)\n";
        assert!(
            audit_python_source(mmarco_like, "train_script.py").is_empty(),
            "top-level def eval(args) called later as bare eval(args) should not false positive"
        );

        // Negative control 1: indented method `def eval(self):` MUST NOT exempt bare `eval(...)`
        let indented_method = "class Model:\n    def eval(self):\n        return self\n\ndef run(x):\n    return eval(x)\n";
        assert!(
            audit_python_source(indented_method, "indented.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "indented method def eval(self) must NOT exempt bare eval()"
        );

        // Negative control 2: post-call `def eval(args):` MUST NOT exempt earlier `eval(...)`
        let post_call_def = "result = eval(untrusted)\n\ndef eval(args):\n    return args\n";
        assert!(
            audit_python_source(post_call_def, "post_def.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "post-call def eval() must NOT exempt earlier eval()"
        );

        // Negative control 3: `builtins.eval(...)` after top-level `def eval` MUST STILL fire
        let builtins_bypass = "import builtins\ndef eval(args):\n    return args\nbuiltins.eval(payload)\n";
        assert!(
            audit_python_source(builtins_bypass, "builtins_bypass.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "builtins.eval() must NEVER be exempted by top-level def eval()"
        );

        // Negative control 4: `__builtins__['eval']` after top-level `def eval` MUST STILL fire
        let dunder_builtins_bypass = "def eval(args):\n    return args\n__builtins__['eval'](payload)\n";
        assert!(
            audit_python_source(dunder_builtins_bypass, "dunder_builtins.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "__builtins__['eval'] must NEVER be exempted"
        );

        // Negative control 5: default arg in `def eval(x=eval(payload)):` executes BEFORE binding!
        let default_arg_bypass = "def eval(x=eval(payload)):\n    return x\n";
        assert!(
            audit_python_source(default_arg_bypass, "default_arg.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "default-arg eval() in def eval() must fire WS-CODE-001"
        );

        // Negative control 6: one-line `def foo(): eval(payload)` MUST fire
        let oneline_def = "def foo(): eval(payload)\n";
        assert!(
            audit_python_source(oneline_def, "oneline.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "one-line def body eval() must fire WS-CODE-001"
        );

        // Negative control 7: `del eval` revokes local shadowing
        let del_eval = "def eval(args):\n    return args\ndel eval\neval(payload)\n";
        assert!(
            audit_python_source(del_eval, "del_eval.py")
                .iter()
                .any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
            "eval() after top-level `del eval` must fire WS-CODE-001"
        );
    }

    #[test]
    fn detects_deepseek_ocr_eval_and_all_rce_primitives_and_utf8_safety() {
        let deepseek_ocr = "cor_list = eval(ref_text[2])\nlines = eval(outputs)['Line']['line']\n";
        let ds_findings = audit_python_source(deepseek_ocr, "modeling_deepseekocr.py");
        assert!(ds_findings.iter().any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical));

        for (name, snippet) in [
            ("builtins.eval", "import builtins\nbuiltins.eval(x)\n"),
            ("__builtins__.exec", "__builtins__.exec(x)\n"),
            ("getattr eval", "fn = getattr(builtins, 'eval')\n"),
            ("importlib os", "import importlib\nimportlib.import_module('os')\n"),
            ("pickle.loads", "import pickle\npickle.loads(data)\n"),
            ("dill.loads", "import dill\ndill.loads(data)\n"),
            ("marshal.loads", "import marshal\nmarshal.loads(data)\n"),
            ("os.execlp", "import os\nos.execlp('/bin/sh', 'sh')\n"),
            ("os.execvp", "import os\nos.execvp('sh', ['sh'])\n"),
            ("pty.spawn", "import pty\npty.spawn('/bin/sh')\n"),
            ("compile exec", "code = compile(src, '<str>', 'exec')\n"),
        ] {
            let res = audit_python_source(snippet, "test.py");
            assert!(
                res.iter().any(|x| x.id == "WS-CODE-001" && x.severity == Severity::Critical),
                "expected WS-CODE-001 Critical for {name}, got {:?}",
                res
            );
        }

        for (name, snippet) in [
            ("importlib dynamic", "import importlib\nimportlib.import_module(mod_name)\n"),
            ("ctypes.CDLL", "import ctypes\nctypes.CDLL('libc.so.6')\n"),
            ("ctypes.CFUNCTYPE", "import ctypes\nctypes.CFUNCTYPE(None)\n"),
            ("base64 comment bypass", "import base64\np = base64.b64decode(x)  # Image.open\n"),
        ] {
            let res = audit_python_source(snippet, "test.py");
            assert!(
                res.iter().any(|x| x.id == "WS-CODE-002" && x.severity == Severity::High),
                "expected WS-CODE-002 High for {name}, got {:?}",
                res
            );
        }

        // Benign `re.compile` and `torch.compile` must NOT trigger WS-CODE-001
        let benign_compile = "import re, torch\nPAT = re.compile(r'[a-z]+')\nm = torch.compile(model)\n";
        assert!(audit_python_source(benign_compile, "clean.py").is_empty());

        // Image base64 decode paired with critical RCE MUST NOT be exempted
        let combined = "import io, os, base64\nfrom PIL import Image\nImage.open(io.BytesIO(base64.b64decode(raw)))\nos.system('id')\n";
        let comb_res = audit_python_source(combined, "mixed.py");
        assert!(comb_res.iter().any(|x| x.id == "WS-CODE-001"));
        assert!(comb_res.iter().any(|x| x.id == "WS-CODE-002"));

        // Long multi-byte UTF-8 Chinese line (>110 chars) must never panic on evidence slicing
        let cjk = format!("eval(payload)  # {}\n", "中文注释测试".repeat(40));
        let cjk_res = audit_python_source(&cjk, "cjk.py");
        assert!(cjk_res.iter().any(|x| x.id == "WS-CODE-001"));
    }
}
