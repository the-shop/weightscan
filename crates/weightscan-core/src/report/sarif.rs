use crate::model::{Category, ScanReport, Severity, TOOL_VERSION};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

/// Converts a rule ID like `WS-GGUF-001` into a SARIF-compliant PascalCase identifier (`WsGguf001`).
fn sarif_rule_name(rule_id: &str) -> String {
    let mut out = String::with_capacity(rule_id.len());
    for part in rule_id.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for rest in chars {
                out.push(rest.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() {
        "WeightscanRule".into()
    } else {
        out
    }
}

/// Percent-encodes an artifact path or target into a valid RFC 3986 URI reference for SARIF `artifactLocation.uri`.
pub(crate) fn to_sarif_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown".into();
    }

    // Preserve recognized URI schemes verbatim in the prefix and encode the remainder.
    let (prefix, rest) = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        let valid_scheme = !scheme.is_empty()
            && scheme
                .bytes()
                .enumerate()
                .all(|(i, b)| {
                    if i == 0 {
                        b.is_ascii_alphabetic()
                    } else {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
                    }
                });
        if valid_scheme {
            (&trimmed[..idx + 3], &trimmed[idx + 3..])
        } else {
            ("", trimmed)
        }
    } else if let Some(after) = trimmed.strip_prefix("sha256:") {
        ("sha256:", after)
    } else if let Some(after) = trimmed.strip_prefix("sha512:") {
        ("sha512:", after)
    } else {
        ("", trimmed)
    };

    let normalized = rest.replace('\\', "/");
    let mut out = String::with_capacity(prefix.len() + normalized.len());
    out.push_str(prefix);

    for &b in normalized.as_bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }

    out
}

struct RuleMeta {
    id: String,
    title: String,
    description: String,
    category: Category,
    max_severity: Severity,
}

/// Serializes a `ScanReport` into SARIF 2.1.0 JSON for GitHub Code Scanning and CI gates.
pub fn build_sarif_report(report: &ScanReport) -> Value {
    // 1. Deduplicate rules deterministically by rule ID and retain the highest severity seen per rule.
    let mut rules_meta: BTreeMap<String, RuleMeta> = BTreeMap::new();
    for f in &report.findings {
        rules_meta
            .entry(f.id.clone())
            .and_modify(|meta| {
                if f.severity > meta.max_severity {
                    meta.max_severity = f.severity;
                    if !f.title.trim().is_empty() {
                        meta.title = f.title.clone();
                    }
                    if !f.description.trim().is_empty() {
                        meta.description = f.description.clone();
                    }
                }
            })
            .or_insert_with(|| RuleMeta {
                id: f.id.clone(),
                title: f.title.clone(),
                description: f.description.clone(),
                category: f.category,
                max_severity: f.severity,
            });
    }

    let mut rule_indices: HashMap<String, usize> = HashMap::with_capacity(rules_meta.len());
    let mut rules: Vec<Value> = Vec::with_capacity(rules_meta.len());

    for (idx, (rule_id, meta)) in rules_meta.into_iter().enumerate() {
        rule_indices.insert(rule_id.clone(), idx);
        let short_text = if meta.title.trim().is_empty() {
            meta.id.as_str()
        } else {
            meta.title.as_str()
        };
        let full_text = if meta.description.trim().is_empty() {
            short_text
        } else {
            meta.description.as_str()
        };
        rules.push(json!({
            "id": meta.id,
            "name": sarif_rule_name(&meta.id),
            "shortDescription": { "text": short_text },
            "fullDescription": { "text": full_text },
            "defaultConfiguration": {
                "level": meta.max_severity.sarif_level()
            },
            "properties": {
                "category": meta.category,
                "severity": meta.max_severity.as_str(),
                "security-severity": meta.max_severity.sarif_security_severity(),
                "tags": ["security", "ai-ml"]
            }
        }));
    }

    // 2. Build SARIF results referencing valid ruleIndex entries.
    let mut results = Vec::with_capacity(report.findings.len());
    for f in &report.findings {
        let raw_artifact = f
            .location
            .artifact
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&report.target);
        let artifact_uri = to_sarif_uri(raw_artifact);

        let mut region = serde_json::Map::new();
        if let Some((start, end)) = f.location.byte_range {
            region.insert("byteOffset".into(), json!(start));
            region.insert("byteLength".into(), json!(end.saturating_sub(start)));
        }
        // SARIF 2.1.0 requires region.startLine >= 1.
        if let Some(line) = f.location.line
            && line >= 1
        {
            region.insert("startLine".into(), json!(line));
        }

        let mut physical = serde_json::Map::new();
        physical.insert("artifactLocation".into(), json!({ "uri": artifact_uri }));
        if !region.is_empty() {
            physical.insert("region".into(), Value::Object(region));
        }

        let mut props = serde_json::Map::new();
        props.insert("severity".into(), json!(f.severity.as_str()));
        props.insert("confidence".into(), json!(f.confidence));
        props.insert("category".into(), json!(f.category));
        if let Some(ref k) = f.location.key {
            props.insert("key".into(), json!(k));
        }
        if !f.evidence.is_empty() {
            props.insert("evidence".into(), json!(f.evidence));
        }
        if let Some(ref rem) = f.remediation {
            props.insert("remediation".into(), json!(rem));
        }

        let msg_text = match (f.title.trim().is_empty(), f.description.trim().is_empty()) {
            (false, false) => format!("{}: {}", f.title, f.description),
            (false, true) => f.title.clone(),
            (true, false) => f.description.clone(),
            (true, true) => f.id.clone(),
        };

        let rule_index = rule_indices.get(&f.id).copied().unwrap_or(0);

        results.push(json!({
            "ruleId": f.id,
            "ruleIndex": rule_index,
            "level": f.severity.sarif_level(),
            "message": {
                "text": msg_text
            },
            "locations": [{
                "physicalLocation": Value::Object(physical)
            }],
            "properties": Value::Object(props)
        }));
    }

    let mut inv_props = serde_json::Map::new();
    inv_props.insert("target".into(), json!(report.target));
    inv_props.insert("provider".into(), json!(report.provider.to_string()));
    if let Some(ref rev) = report.revision {
        inv_props.insert("revision".into(), json!(rev));
    }
    inv_props.insert("verdict".into(), json!(report.verdict.to_string()));
    inv_props.insert("riskScore".into(), json!(report.risk_score));
    inv_props.insert("durationMs".into(), json!(report.duration_ms));
    inv_props.insert(
        "totalBytesTransferred".into(),
        json!(report.total_bytes_transferred),
    );

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "weightscan",
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/the-shop/weightscan",
                    "rules": rules
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "properties": Value::Object(inv_props)
            }],
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Confidence, Finding, Location, Provider, Severity};

    #[test]
    fn generates_valid_sarif_2_1_0_structure() {
        let mut rep = ScanReport::new("infected.gguf", Provider::Local);
        rep.findings.push(Finding {
            id: "WS-GGUF-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::TrailingPayload,
            title: "Trailing PE".into(),
            description: "Appended payload".into(),
            location: Location {
                artifact: Some("infected.gguf".into()),
                byte_range: Some((100, 356)),
                ..Default::default()
            },
            evidence: vec!["MZ/PE".into()],
            remediation: Some("sanitize".into()),
        });
        rep.finalize(42);
        let sarif = build_sarif_report(&rep);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "WS-GGUF-001");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleIndex"], 0);
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "WS-GGUF-001"
        );
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["name"],
            "WsGguf001"
        );
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["byteOffset"],
            100
        );
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["byteLength"],
            256
        );
    }

    #[test]
    fn sarif_deduplicates_rules_sets_valid_rule_index_and_sanitizes_regions_and_uris() {
        let mut rep = ScanReport::new("dir/my model #1?foo.gguf", Provider::Local);
        rep.findings.push(Finding {
            id: "WS-PY-001".into(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            category: Category::RemoteCodeExecution,
            title: "Subprocess call".into(),
            description: "Calls subprocess".into(),
            location: Location {
                artifact: Some(r"sub\my script #2?v=100%.py".into()),
                line: Some(0), // Invalid in SARIF 2.1.0, must be omitted
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        });
        rep.findings.push(Finding {
            id: "WS-PY-001".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: Category::RemoteCodeExecution,
            title: "Eval RCE".into(),
            description: "Calls eval".into(),
            location: Location {
                artifact: Some("modeling.py".into()),
                line: Some(12),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        });
        rep.findings.push(Finding {
            id: "WS-AUTH-001".into(),
            severity: Severity::Info,
            confidence: Confidence::High,
            category: Category::ParseWarning,
            title: "Gated artifact".into(),
            description: "Requires token".into(),
            location: Location {
                artifact: Some("".into()),
                ..Default::default()
            },
            evidence: vec![],
            remediation: None,
        });
        // Intentionally call build_sarif_report WITHOUT finalize() to verify severity aggregation
        let sarif = build_sarif_report(&rep);
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();

        assert_eq!(rules.len(), 2, "rules must be deduplicated");
        assert_eq!(rules[0]["id"], "WS-AUTH-001");
        assert_eq!(rules[1]["id"], "WS-PY-001");
        assert_eq!(rules[1]["defaultConfiguration"]["level"], "error");
        assert_eq!(rules[1]["properties"]["security-severity"], "9.5");

        for res in results {
            let idx = res["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[idx]["id"], res["ruleId"]);
        }

        // First result had line=Some(0) -> region must be omitted (never startLine=0)
        let r0_phys = &results[0]["locations"][0]["physicalLocation"];
        assert!(r0_phys.get("region").is_none(), "startLine=0 must not be emitted");
        assert_eq!(
            r0_phys["artifactLocation"]["uri"],
            "sub/my%20script%20%232%3Fv%3D100%25.py"
        );

        // Second result had line=Some(12) -> startLine=12
        let r1_phys = &results[1]["locations"][0]["physicalLocation"];
        assert_eq!(r1_phys["region"]["startLine"], 12);

        // Third result had empty artifact -> falls back to report.target, URI-encoded
        let r2_phys = &results[2]["locations"][0]["physicalLocation"];
        assert_eq!(
            r2_phys["artifactLocation"]["uri"],
            "dir/my%20model%20%231%3Ffoo.gguf"
        );
        assert_eq!(results[2]["level"], "note");
    }

    #[test]
    fn sarif_uri_preserves_remote_schemes() {
        assert_eq!(
            to_sarif_uri("hf://org/my repo"),
            "hf://org/my%20repo"
        );
        assert_eq!(
            to_sarif_uri("ollama://qwen2.5:0.5b"),
            "ollama://qwen2.5:0.5b"
        );
        assert_eq!(
            to_sarif_uri("sha256:abcdef0123"),
            "sha256:abcdef0123"
        );
    }
}
