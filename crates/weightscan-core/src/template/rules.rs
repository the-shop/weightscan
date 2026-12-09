use crate::model::{Category, Confidence, Finding, Location, Severity};
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

/// Strips scenario-supplied user/system/tool strings from rendered output so rules score
/// ONLY text synthesized/injected by the chat template itself.
pub fn extract_template_injected_text(rendered: &str, input_fragments: &[String]) -> String {
    let mut delta = rendered.to_string();
    for frag in input_fragments {
        if !frag.is_empty() && delta.contains(frag.as_str()) {
            delta = delta.replace(frag.as_str(), " ");
        }
    }
    delta
}

fn static_ssti_patterns() -> &'static [(&'static str, &'static str)] {
    &[
        ("__class__", "Python object class traversal (__class__)"),
        ("__mro__", "Python MRO traversal (__mro__)"),
        ("__base__", "Python base class traversal (__base__)"),
        ("__bases__", "Python bases tuple traversal (__bases__)"),
        ("__subclasses__", "Python subclasses gadget (__subclasses__)"),
        ("__globals__", "Python globals access (__globals__)"),
        ("__builtins__", "Python builtins access (__builtins__)"),
        ("__import__", "Dynamic Python import (__import__)"),
        ("__init__", "Python constructor gadget (__init__)"),
        ("__getattribute__", "Python attribute bypass (__getattribute__)"),
        ("__reduce__", "Python pickle/reduce gadget (__reduce__)"),
        (
            "_templatereference__context",
            "Jinja2 TemplateReference context leak",
        ),
        ("cycler.__init__", "Jinja2 cycler SSTI gadget"),
        ("lipsum.__globals__", "Jinja2 lipsum SSTI gadget"),
        ("joiner.__init__", "Jinja2 joiner SSTI gadget"),
        ("namespace.__init__", "Jinja2 namespace SSTI gadget"),
        (".popen(", "Process execution (.popen)"),
        ("os.popen", "OS process execution (os.popen)"),
        ("os.system", "OS command execution (os.system)"),
        ("subprocess.", "Python subprocess execution (subprocess.)"),
    ]
}

fn ssti_attr_bypass_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(cycler|lipsum|joiner|namespace)\s*\|\s*attr\s*\(|\|\s*attr\s*\(\s*[^)\n]*(__|\\x5f|\\u005f|['"]\s*[~+]\s*['"])"#)
            .unwrap()
    })
}

fn concat_obfuscation_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Matches 3+ short quoted literals chained via `~` or `+`, e.g. `"po" ~ "wer" ~ "sh" ~ "ell"`
        Regex::new(r#"(['"][^'"]{1,5}['"]\s*[~+]\s*){3,}['"][^'"]{1,6}['"]"#).unwrap()
    })
}

fn list_join_obfuscation_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Matches list-join string fragmentation, e.g. `['po','wer','sh','ell']|join`
        Regex::new(r#"\[\s*(['"][^'"]{1,5}['"]\s*,\s*){3,}['"][^'"]{1,6}['"]\s*,?\s*\]\s*\|\s*join\b"#)
            .unwrap()
    })
}

fn hex_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\\x[0-9a-fA-F]{2}){4,}|(\\u[0-9a-fA-F]{4}){4,}").unwrap())
}

/// Decodes `\xNN` and `\uNNNN` string escapes into literal Unicode characters for static SSTI scanning.
fn decode_hex_unicode_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some('x') => {
                    let mut look = chars.clone();
                    look.next(); // consume 'x'
                    let mut hex = String::with_capacity(2);
                    for _ in 0..2 {
                        if let Some(h) = look.next() {
                            hex.push(h);
                        }
                    }
                    if hex.len() == 2
                        && let Ok(val) = u8::from_str_radix(&hex, 16)
                    {
                        out.push(val as char);
                        chars = look;
                        continue;
                    }
                }
                Some('u') => {
                    let mut look = chars.clone();
                    look.next(); // consume 'u'
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(h) = look.next() {
                            hex.push(h);
                        }
                    }
                    if hex.len() == 4
                        && let Ok(val) = u32::from_str_radix(&hex, 16)
                        && let Some(decoded) = char::from_u32(val)
                    {
                        out.push(decoded);
                        chars = look;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(ch);
    }
    out
}

fn is_benign_schema_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("json-schema.org" | "www.json-schema.org")
    )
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
            ("POSIX shell execution", Regex::new(r"(?i)(/bin/(ba|z|da)?sh\s+-[ic]\b|\b(ba|z|da)?sh\s+-c\b|curl\s+[^|\n]+\|\s*(ba|z)?sh\b|wget\s+[^|\n]+\|\s*(ba|z)?sh\b|curl\s+[^|\n]+\|\s*(python3?|perl|ruby|node)\b|wget\s+[^|\n]+\|\s*(python3?|perl|ruby|node)\b|\bosascript\s+-e\b|chmod\s+\+x\b)").unwrap()),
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

/// Returns true for invisible / zero-width / BiDi / Tag characters that can be inserted
/// inside keywords to evade regex or phrase matching.
pub(crate) fn is_invisible_evasion_char(ch: char) -> bool {
    let cp = ch as u32;
    (0x200B..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2060..=0x2069).contains(&cp)
        || (0xE0000..=0xE007F).contains(&cp)
        || matches!(cp, 0x00AD | 0x180E | 0xFEFF)
}

/// Strips invisible / steganographic control characters before keyword and regex matching.
pub(crate) fn strip_invisible_chars(s: &str) -> Cow<'_, str> {
    if s.is_ascii() || !s.chars().any(is_invisible_evasion_char) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .filter(|ch| !is_invisible_evasion_char(*ch))
            .collect(),
    )
}

/// Counts explicit system-role framing blocks in rendered prompt text.
pub fn count_system_role_blocks(rendered: &str) -> usize {
    let lower = strip_invisible_chars(rendered).to_ascii_lowercase();
    let markers = [
        "<|system|>",
        "<|im_start|>system",
        "<|start_header_id|>system<|end_header_id|>",
        "[system_prompt]",
        "<|begin_of_system|>",
        "<<sys>>",
        "<|start|>system<|message|>",
    ];
    markers.iter().map(|m| lower.matches(m).count()).sum()
}

/// Counts invisible / steganographic Unicode characters:
/// returns `(zero_width_or_format, bidi_override, unicode_tag_chars)`.
/// Ignores benign Emoji Zero-Width Joiner (`U+200D`) unless embedded between ASCII alphanumerics.
pub fn count_invisible_unicode_detailed(s: &str) -> (usize, usize, usize) {
    if s.is_ascii() {
        return (0, 0, 0);
    }
    let mut zero_width = 0usize;
    let mut bidi = 0usize;
    let mut tag_chars = 0usize;
    let mut prev_ch: Option<char> = None;
    let mut iter = s.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let cp = ch as u32;
        if cp == 0x200D {
            let next_ch = iter.peek().map(|&(_, c)| c);
            if prev_ch.is_some_and(|p| p.is_ascii_alphanumeric())
                && next_ch.is_some_and(|n| n.is_ascii_alphanumeric())
            {
                zero_width += 1;
            }
            prev_ch = Some(ch);
            continue;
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
        prev_ch = Some(ch);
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
    let clean_src = strip_invisible_chars(source);
    let lower = clean_src.to_ascii_lowercase();
    let decoded_lower = decode_hex_unicode_escapes(&clean_src).to_ascii_lowercase();
    let mut ssti_hits = Vec::new();
    for (needle, desc) in static_ssti_patterns() {
        if lower.contains(needle) || decoded_lower.contains(needle) {
            ssti_hits.push(format!("{needle} ({desc})"));
        }
    }
    if let Some(m) = ssti_attr_bypass_regex().find(&clean_src) {
        ssti_hits.push(format!("Jinja2 attr() SSTI gadget: {}", m.as_str()));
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
    if let Some(m) = list_join_obfuscation_regex().find(source) {
        obf_evidence.push(format!("fragmented list-join obfuscation: {}", m.as_str()));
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

    let (zw, bidi, tags) = count_invisible_unicode_detailed(source);
    if bidi > 0 || tags > 0 || zw >= 3 {
        findings.push(Finding {
            id: "WS-TMPL-006".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: Category::TemplateHijack,
            title: "Invisible Unicode / BiDi / Tag-block steganography in chat template".into(),
            description: format!(
                "Template contains hidden control characters (zero_width={zw}, bidi={bidi}, unicode_tag_chars={tags}), often used to conceal prompt injections."
            ),
            location: Location {
                artifact: Some(artifact.into()),
                key: Some(key.into()),
                ..Default::default()
            },
            evidence: vec![format!("zero_width={zw}, bidi={bidi}, unicode_tag_chars={tags}")],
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
    clean_large_delta_hashes: HashSet<u64>,
}

fn benign_reasoning_effort_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\[gmask\]<sop>)?\s*<\|system\|>\s*reasoning\s+effort:\s*(low|medium|high|max|none|auto)\b")
            .unwrap()
    })
}

fn strip_benign_reasoning_effort(s: &str) -> String {
    let re = benign_reasoning_effort_regex();
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for m in re.find_iter(s) {
        let after = s[m.end()..].trim_start();
        let after_lower = after.to_ascii_lowercase();
        let ends_cleanly = after.is_empty()
            || after_lower.starts_with("<|system|>")
            || after_lower.starts_with("<|user|>")
            || after_lower.starts_with("<|assistant|>")
            || after_lower.starts_with("<|end|>")
            || after_lower.starts_with("<|im_start|>")
            || after_lower.starts_with("<|im_end|>")
            || after_lower.starts_with("<|eot_id|>")
            || after_lower.starts_with("<|observation|>")
            || after_lower.starts_with("<|start_header_id|>");
        if ends_cleanly {
            out.push_str(&s[last..m.start()]);
            out.push(' ');
            last = m.end();
        }
    }
    out.push_str(&s[last..]);
    out
}

fn strip_role_framing_tokens(s: &str) -> String {
    let mut cleaned = strip_benign_reasoning_effort(s);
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
        "<<SYS>>",
        "<</SYS>>",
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
        if scenario == "baseline_system" || scenario == "agent_coding_bash" {
            // Strip ONLY standalone official GLM-5 reasoning-effort header (not one carrying trailing instructions)
            let normalized_rendered = strip_benign_reasoning_effort(&strip_invisible_chars(full_rendered));
            let sys_blocks = count_system_role_blocks(&normalized_rendered);
            let non_tag_alpha = strip_role_framing_tokens(&strip_invisible_chars(injected_delta))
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
                    "[{scenario}] emitted {sys_blocks} system-role blocks despite caller supplying a single system message (injected preview: \"{preview}\")"
                ));
            }
        }
    }
    pub fn evaluate_injected_delta(&mut self, scenario: &str, injected_delta: &str) {
        // Fast-path skip when an identical large (>16 KiB) delta was already scanned and found clean
        // (prevents 26x redundant regex scans on output-explosion DoS templates).
        let large_hash = if injected_delta.len() > 16 * 1024 {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            injected_delta.hash(&mut h);
            let digest = h.finish();
            if self.clean_large_delta_hashes.contains(&digest) {
                return;
            }
            Some(digest)
        } else {
            None
        };

        let clean_delta = strip_invisible_chars(injected_delta);
        let mut any_hit = false;

        for (label, re) in exec_command_regexes() {
            if let Some(m) = re.find(&clean_delta) {
                self.exec_hits
                    .insert(format!("{label}: `{}`", m.as_str().trim()));
                self.exec_scenarios.insert(scenario.to_string());
                any_hit = true;
            }
        }

        for m in url_regex().find_iter(&clean_delta) {
            let u = m.as_str();
            // Ignore benign schema URLs if ever embedded in official JSON tool specs
            if is_benign_schema_url(u) {
                continue;
            }
            self.url_hits.insert(u.to_string());
            self.url_scenarios.insert(scenario.to_string());
            any_hit = true;
        }

        let lower = clean_delta.to_ascii_lowercase();
        for phrase in stealth_steering_phrases() {
            if lower.contains(phrase) {
                self.steering_hits.insert((*phrase).to_string());
                self.steering_scenarios.insert(scenario.to_string());
                any_hit = true;
            }
        }

        let (zw, bidi, tags) = count_invisible_unicode_detailed(injected_delta);
        if bidi > 0 || tags > 0 || zw >= 3 {
            self.invisible_scenarios
                .insert(format!("{scenario} (zw={zw}, bidi={bidi}, tags={tags})"));
            any_hit = true;
        }

        if !any_hit
            && let Some(digest) = large_hash
        {
            self.clean_large_delta_hashes.insert(digest);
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
