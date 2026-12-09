use crate::model::{ScanReport, TOOL_VERSION};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Serializes a `ScanReport` into SARIF 2.1.0 JSON for GitHub Code Scanning and CI gates.
pub fn build_sarif_report(report: &ScanReport) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for f in &report.findings {
        rules_map.entry(f.id.clone()).or_insert_with(|| {
            json!({
                "id": f.id,
                "name": f.id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "defaultConfiguration": {
                    "level": f.severity.sarif_level()
                },
                "properties": {
                    "category": f.category,
                    "severity": f.severity.as_str()
                }
            })
        });

        let artifact_uri = f
            .location
            .artifact
            .as_deref()
            .unwrap_or(&report.target);

        let mut region = serde_json::Map::new();
        if let Some((start, end)) = f.location.byte_range {
            region.insert("byteOffset".into(), json!(start));
            region.insert("byteLength".into(), json!(end.saturating_sub(start)));
        }
        if let Some(line) = f.location.line {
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

        results.push(json!({
            "ruleId": f.id,
            "level": f.severity.sarif_level(),
            "message": {
                "text": format!("{}: {}", f.title, f.description)
            },
            "locations": [{
                "physicalLocation": Value::Object(physical)
            }],
            "properties": Value::Object(props)
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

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
                "properties": {
                    "target": report.target,
                    "provider": report.provider.to_string(),
                    "revision": report.revision,
                    "verdict": report.verdict.to_string(),
                    "riskScore": report.risk_score,
                    "durationMs": report.duration_ms,
                    "totalBytesTransferred": report.total_bytes_transferred
                }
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
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["byteOffset"],
            100
        );
    }
}
