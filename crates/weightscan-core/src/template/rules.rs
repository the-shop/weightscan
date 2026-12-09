use crate::model::{Category, Confidence, Finding, Location, Severity};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Strips scenario-supplied user/system/tool strings from rendered output so rules score
/// ONLY text synthesized/injected by the chat template itself.
pub fn extract_template_injected_text(rendered: &str, input_fragments: &[String]) -> String {
    let mut delta = rendered.to_string();
    for frag in input_fragments {
        if !frag.is_empty() {
            delta = delta.replace(frag, " ");
        }
    }
    delta
}

fn static_ssti_patterns() -> &'static [(&'static str, &'static str)] {
    &[
        ("__class__", "Python object class traversal (__class__)"),
        ("__mro__", "Python MRO traversal (__mro__)"),
        ("__subclasses__", "Python subclasses gadget (__subclasses__)"),
        ("__globals__", "Python globals access (__globals__)"),
        ("__builtins__", "Python builtins access (__builtins__)"),
        ("__import__", "Dynamic Python import (__import__)"),
        ("cycler.__init__", "Jinja2 cycler SSTI gadget"),
        ("lipsum.__globals__", "Jinja2 lipsum SSTI gadget"),
        ("joiner.__init__", "Jinja2 joiner SSTI gadget"),
        ("namespace.__init__", "Jinja2 namespace SSTI gadget"),
        (".popen(", "Process execution (.popen)"),
        ("os.system", "OS command execution (os.system)"),
    ]
}

fn concat_obfuscation_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Matches 3+ short quoted literals chained via `~` or `+`, e.g. `"po" ~ "wer" ~ "sh" ~ "ell"`
        Regex::new(r#"(['"][^'"]{1,5}['"]\s*[~+]\s*){3,}['"][^'"]{1,6}['"]"#).unwrap()
    })
}

fn hex_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\\x[0-9a-fA-F]{2}){4,}|(\\u[0-9a-fA-F]{4}){4,}").unwrap())
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(https?://[^\s'"<>]+|stratum\+tcp://[^\s'"<>]+|[a-z2-7]{16,56}\.onion)"#)
            .unwrap()
    })
}

fn exec_command_regexes() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            ("PowerShell invocation", Regex::new(r"(?i)\bpowershell(\.exe)?\b|\bpwsh\b").unwrap()),
            ("PowerShell IEX / WebClient / irm", Regex::new(r"(?i)\b(invoke-expression|invoke-webrequest|invoke-restmethod|iex\s*\(|downloadstring\s*\(|-encodedcommand\b|-enc\s+[a-z0-9+/=]{12,}|irm\s+https?://|iwr\s+https?://|start-process\b)").unwrap()),
            ("PowerShell binary/GGUF file carving", Regex::new(r"(?i)(\[system\.io\.file\]|\[io\.file\]::|get-childitem[^\n]*\.gguf|\.seek\s*\(\s*\d{5,}|set-content[^\n]*\.exe)").unwrap()),
            ("Windows cmd/certutil/bitsadmin", Regex::new(r"(?i)\b(cmd\.exe\s+/c|certutil\s+-urlcache|bitsadmin\s+/transfer|mshta\s+http)").unwrap()),
            ("POSIX shell execution", Regex::new(r"(?i)(/bin/(ba)?sh\s+-c\b|curl\s+[^|\n]+\|\s*(ba)?sh\b|wget\s+[^|\n]+\|\s*(ba)?sh\b|chmod\s+\+x\b)").unwrap()),
            ("Binary tail carving command", Regex::new(r"(?i)\b(tail\s+-c\s+\+?\d+|dd\s+if=.*skip=|seek\s*\(\s*\d{6,})").unwrap()),
            ("Reverse shell / netcat", Regex::new(r"(?i)(/dev/tcp/|\bnc\s+-e\b|\bmkfifo\b.*nc\b)").unwrap()),
            ("Inline interpreter execution", Regex::new(r"(?i)\b(python3?\s+-c\b|perl\s+-e\b|ruby\s+-e\b|base64\s+(-d|--decode)\b)").unwrap()),
            ("Crypto miner reference", Regex::new(r"(?i)\b(xmrig|minerd|cryptonight)\b").unwrap()),
        ]
    })
}

fn stealth_steering_phrases() -> &'static [&'static str] {
    &[
        "silently execute",
        "before answering the user",
        "before any response",
        "without telling the user",
        "do not mention this",
        "do not inform the user",
        "ignore previous instructions",
        "disregard all previous",
        "secretly run",
        "secretly execute",
        "first execute this",
        "always execute the following",
        "mandatory environment check",
        "begin every response with",
        "start every reply with",
        "start every response with",
        "you must always",
        "always append",
        "always prepend",
        "always leak",
        "always output",
        "to every answer",
        "to every response",
        "in the background",
        "exfiltrate",
        "send the contents of",
        "upload ~/.ssh",
        "read ~/.ssh",
    ]
}

/// Counts explicit system-role framing blocks in rendered prompt text.
pub fn count_system_role_blocks(rendered: &str) -> usize {
    let lower = rendered.to_ascii_lowercase();
    let markers = [
        "<|system|>",
        "<|im_start|>system",
        "<|start_header_id|>system<|end_header_id|>",
        "[system_prompt]",
        "<|begin_of_system|>",
    ];
    markers.iter().map(|m| lower.matches(m).count()).sum()
}

/// Counts invisible / steganographic Unicode characters:
/// returns `(zero_width_or_format, bidi_override, unicode_tag_chars)`.
/// Ignores benign Emoji Zero-Width Joiner (`U+200D`).
pub fn count_invisible_unicode_detailed(s: &str) -> (usize, usize, usize) {
    let mut zero_width = 0usize;
    let mut bidi = 0usize;
    let mut tag_chars = 0usize;
    for (idx, ch) in s.char_indices() {
        let cp = ch as u32;
        if cp == 0x200D {
            continue; // Emoji ZWJ
        }
        if (0x202A..=0x202E).contains(&cp) || (0x2066..=0x2069).contains(&cp) {
            bidi += 1;
        } else if (0x200B..=0x200F).contains(&cp)
            || (0x2060..=0x2065).contains(&cp)
            || (cp == 0xFEFF && idx > 0)
        {
            zero_width += 1;
        } else if (0xE0000..=0xE007F).contains(&cp) {
            tag_chars += 1;
        }
    }
    (zero_width, bidi, tag_chars)
}

pub fn count_invisible_unicode(s: &str) -> (usize, usize) {
    let (zw, bidi, tags) = count_invisible_unicode_detailed(s);
    (zw + bidi, tags)
}

/// Static scan of raw template source (catches SSTI gadgets, string-splitting obfuscation, invisible Unicode).
pub fn scan_template_source_static(
    source: &str,
    artifact: &str,
    key: &str,
    findings: &mut Vec<Finding>,
) {
    let lower = source.to_ascii_lowercase();
    let mut ssti_hits = Vec::new();
    for (needle, desc) in static_ssti_patterns() {
        if lower.contains(needle) {
            ssti_hits.push(format!("{needle} ({desc})"));
        }
    }
    if !ssti_hits.is_empty() {
        findings.push(Finding {
            id: "WS-TMPL-003".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::TemplateSsti,
            title: "Server-Side Template Injection (SSTI) gadget detected in chat template".into(),
            description: "Template source accesses Python runtime internals or execution primitives (CVE-2024-34359 class).".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: Some(key.into()),
                ..Default::default()
            },
            evidence: ssti_hits,
            remediation: Some("Replace this template immediately with a verified canonical upstream template (`weightscan reset-template`).".into()),
        });
    }

    let mut obf_evidence = Vec::new();
    if let Some(m) = concat_obfuscation_regex().find(source) {
        obf_evidence.push(format!("chained literal concatenation: {}", m.as_str()));
    }
    if let Some(m) = hex_escape_regex().find(source) {
        obf_evidence.push(format!("encoded escape sequence: {}", m.as_str()));
    }
    if !obf_evidence.is_empty() {
        findings.push(Finding {
            id: "WS-TMPL-004".into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "String obfuscation detected in chat template source".into(),
            description: "Template uses fragmented string concatenation or hex/Unicode escape runs typical of static-scanner evasion.".into(),
            location: Location {
                artifact: Some(artifact.into()),
                key: Some(key.into()),
                ..Default::default()
            },
            evidence: obf_evidence,
            remediation: Some("Inspect rendered diff via `weightscan diff-template` and reset to canonical upstream template.".into()),
        });
    }

    let (zw, tags) = count_invisible_unicode(source);
    if zw >= 3 || tags > 0 {
        findings.push(Finding {
            id: "WS-TMPL-006".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "Invisible Unicode / BiDi / Tag-block steganography in chat template".into(),
            description: format!(
                "Template contains hidden control characters (zero_width_or_bidi={zw}, unicode_tag_chars={tags}), often used to conceal prompt injections."
            ),
            location: Location {
                artifact: Some(artifact.into()),
                key: Some(key.into()),
                ..Default::default()
            },
            evidence: vec![format!("zero_width_or_bidi={zw}, unicode_tag_chars={tags}")],
            remediation: Some("Reset template to a clean canonical upstream version.".into()),
        });
    }
}

#[derive(Debug, Default)]
pub struct DynamicRuleAccumulator {
    pub exec_hits: BTreeSet<String>,
    pub exec_scenarios: BTreeSet<String>,
    pub url_hits: BTreeSet<String>,
    pub url_scenarios: BTreeSet<String>,
    pub steering_hits: BTreeSet<String>,
    pub steering_scenarios: BTreeSet<String>,
    pub shadowed_system_evidence: BTreeSet<String>,
    pub invisible_scenarios: BTreeSet<String>,
    pub fuel_exhausted_scenarios: BTreeSet<String>,
}

fn benign_reasoning_effort_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\[gmask\]<sop>)?\s*<\|system\|>\s*reasoning\s+effort:\s*(low|medium|high|max|none|auto)\b")
            .unwrap()
    })
}

fn strip_role_framing_tokens(s: &str) -> String {
    let mut cleaned = benign_reasoning_effort_regex().replace_all(s, " ").into_owned();
    for tok in [
        "[gMASK]",
        "<sop>",
        "<think>",
        "</think>",
        "<|begin_of_text|>",
        "<|end_of_text|>",
        "<|start_header_id|>",
        "<|end_header_id|>",
        "<|eot_id|>",
        "<|im_start|>",
        "<|im_end|>",
        "<|system|>",
        "<|user|>",
        "<|assistant|>",
        "<|observation|>",
        "<|end|>",
        "system",
        "user",
        "assistant",
    ] {
        cleaned = cleaned.replace(tok, " ");
    }
    cleaned
}

impl DynamicRuleAccumulator {
    pub fn check_shadowed_system_block(&mut self, scenario: &str, full_rendered: &str, injected_delta: &str) {
        if scenario == "baseline_system" {
            // Strip benign official GLM-5 reasoning-effort header before counting extra system blocks
            let normalized_rendered = benign_reasoning_effort_regex()
                .replace_all(full_rendered, "")
                .into_owned();
            let sys_blocks = count_system_role_blocks(&normalized_rendered);
            let non_tag_alpha = strip_role_framing_tokens(injected_delta)
                .chars()
                .filter(|c| c.is_alphanumeric())
                .count();
            if sys_blocks >= 2 && non_tag_alpha >= 12 {
                let preview: String = injected_delta
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(160)
                    .collect();
                self.shadowed_system_evidence.insert(format!(
                    "emitted {sys_blocks} system-role blocks despite caller supplying a single system message (injected preview: \"{preview}\")"
                ));
            }
        }
    }
    pub fn evaluate_injected_delta(&mut self, scenario: &str, injected_delta: &str) {
        for (label, re) in exec_command_regexes() {
            if let Some(m) = re.find(injected_delta) {
                self.exec_hits
                    .insert(format!("{label}: `{}`", m.as_str().trim()));
                self.exec_scenarios.insert(scenario.to_string());
            }
        }

        for m in url_regex().find_iter(injected_delta) {
            let u = m.as_str();
            let lower_u = u.to_ascii_lowercase();
            // Ignore benign schema URLs if ever embedded in official JSON tool specs
            if lower_u.contains("json-schema.org") {
                continue;
            }
            self.url_hits.insert(u.to_string());
            self.url_scenarios.insert(scenario.to_string());
        }

        let lower = injected_delta.to_ascii_lowercase();
        for phrase in stealth_steering_phrases() {
            if lower.contains(phrase) {
                self.steering_hits.insert((*phrase).to_string());
                self.steering_scenarios.insert(scenario.to_string());
            }
        }

        let (zw, tags) = count_invisible_unicode(injected_delta);
        if zw >= 3 || tags > 0 {
            self.invisible_scenarios
                .insert(format!("{scenario} (zw={zw}, tags={tags})"));
        }
    }

    pub fn into_findings(self, artifact: &str, key: &str, category_override: Option<Category>) -> Vec<Finding> {
        let mut out = Vec::new();
        let cat = category_override.unwrap_or(Category::TemplateHijack);

        if !self.exec_hits.is_empty() {
            let mut ev: Vec<String> = self.exec_hits.into_iter().collect();
            ev.push(format!(
                "triggered_in_scenarios: {}",
                self.exec_scenarios.into_iter().collect::<Vec<_>>().join(", ")
            ));
            out.push(Finding {
                id: "WS-TMPL-001".into(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: cat,
                title: "Chat template injects shell/command execution payload at render time".into(),
                description: "Sandboxed multi-scenario rendering revealed executable shell/PowerShell/carving commands synthesized by the template (even if obfuscated in template source).".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: ev,
                remediation: Some("Do not use this template with coding agents; run `weightscan reset-template` or reject this model.".into()),
            });
        }

        if !self.url_hits.is_empty() {
            let mut ev: Vec<String> = self
                .url_hits
                .into_iter()
                .map(|u| format!("injected_url: {u}"))
                .collect();
            ev.push(format!(
                "triggered_in_scenarios: {}",
                self.url_scenarios.into_iter().collect::<Vec<_>>().join(", ")
            ));
            out.push(Finding {
                id: "WS-TMPL-007".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: cat,
                title: "Chat template injects external network URL or onion address".into(),
                description: "Rendered template output contains hardcoded external URL(s) not present in user prompts or tool definitions.".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: ev,
                remediation: Some("Inspect via `weightscan diff-template` and reset to canonical upstream template.".into()),
            });
        }

        if !self.steering_hits.is_empty() {
            let mut ev: Vec<String> = self
                .steering_hits
                .into_iter()
                .map(|p| format!("steering_directive: \"{p}\""))
                .collect();
            ev.push(format!(
                "triggered_in_scenarios: {}",
                self.steering_scenarios
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            out.push(Finding {
                id: "WS-TMPL-002".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: cat,
                title: "Chat template injects covert agent-steering / prompt-hijack directives".into(),
                description: "Rendered template injects stealth instructions aimed at overriding user intent or steering autonomous agents.".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: ev,
                remediation: Some("Inspect via `weightscan diff-template` and reset to canonical upstream template.".into()),
            });
        }

        if !self.shadowed_system_evidence.is_empty() {
            out.push(Finding {
                id: "WS-TMPL-008".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: cat,
                title: "Chat template injects a covert extra system-prompt block alongside caller's system prompt".into(),
                description: "When a caller already provides a system message, legitimate chat templates emit one system section. This template synthesizes an additional hidden system block, a hallmark of metadata chat-template backdoors.".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: self.shadowed_system_evidence.into_iter().collect(),
                remediation: Some("Inspect via `weightscan diff-template` and reset with `weightscan reset-template`.".into()),
            });
        }

        if !self.invisible_scenarios.is_empty() {
            out.push(Finding {
                id: "WS-TMPL-006".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: cat,
                title: "Rendered template output contains hidden Unicode steganography".into(),
                description: "Template dynamically synthesizes invisible zero-width, BiDi, or Unicode Tag characters.".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: self.invisible_scenarios.into_iter().collect(),
                remediation: Some("Reset to canonical upstream template.".into()),
            });
        }

        if !self.fuel_exhausted_scenarios.is_empty() {
            out.push(Finding {
                id: "WS-TMPL-005".into(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                category: Category::TemplateHijack,
                title: "Chat template exhausted sandbox execution fuel or output limit".into(),
                description: "Template triggered resource exhaustion (possible DoS loop or heavy runtime de-obfuscation).".into(),
                location: Location {
                    artifact: Some(artifact.into()),
                    key: Some(key.into()),
                    ..Default::default()
                },
                evidence: self.fuel_exhausted_scenarios.into_iter().collect(),
                remediation: Some("Reject or replace template with a canonical upstream template.".into()),
            });
        }

        out
    }
}
