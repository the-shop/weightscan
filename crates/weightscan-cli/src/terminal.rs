use std::io::IsTerminal;
use weightscan_core::lockfile::VerifyReport;
use weightscan_core::lockfile::pull::PullResult;
use weightscan_core::remediate::RemediationReport;
use weightscan_core::repo::drift::{DriftReport, RepoCommitMeta};
use weightscan_core::template::TemplateAuditReport;
use weightscan_core::{ScanReport, Severity, Verdict};

fn use_color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, text: &str) -> String {
    if use_color() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn prefix_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn verdict_badge(v: Verdict) -> String {
    match v {
        Verdict::Clean => paint("1;32", "CLEAN"),
        Verdict::Advisory => paint("1;36", "ADVISORY"),
        Verdict::Suspicious => paint("1;33", "SUSPICIOUS"),
        Verdict::Malicious => paint("1;31", "MALICIOUS"),
    }
}

fn severity_badge(s: Severity) -> String {
    match s {
        Severity::Critical => paint("1;31", "CRITICAL"),
        Severity::High => paint("31", "HIGH"),
        Severity::Medium => paint("33", "MEDIUM"),
        Severity::Low => paint("36", "LOW"),
        Severity::Info => paint("2", "INFO"),
    }
}

pub fn print_scan_report(report: &ScanReport) {
    let total_artifact_bytes: u64 = report.artifacts.iter().map(|a| a.size).sum();
    let saved_str = if total_artifact_bytes > 0
        && report.total_bytes_transferred < total_artifact_bytes
    {
        let pct = 100.0
            * (1.0 - (report.total_bytes_transferred as f64 / total_artifact_bytes as f64));
        format!(
            "{} / {} ({:.1}% saved)",
            format_bytes(report.total_bytes_transferred),
            format_bytes(total_artifact_bytes),
            pct
        )
    } else {
        format_bytes(report.total_bytes_transferred)
    };

    println!("{}", paint("1", "=== weightscan Security Report ==="));
    println!("Target:      {}", report.target);
    println!("Provider:    {}", report.provider);
    if let Some(ref rev) = report.revision {
        println!("Revision:    {rev}");
    }
    println!(
        "Verdict:     {}  (Risk Score: {}/100)",
        verdict_badge(report.verdict),
        report.risk_score
    );
    println!(
        "Telemetry:   {} ms | Transferred: {}",
        report.duration_ms, saved_str
    );

    if !report.artifacts.is_empty() {
        println!("\n{}", paint("1", "Artifacts Scanned:"));
        for a in &report.artifacts {
            let mut extras = Vec::new();
            if let Some(ref arch) = a.architecture {
                extras.push(format!("arch={arch}"));
            }
            if let Some(ref fam) = a.canonical_template_match {
                extras.push(format!("template~={fam}"));
            }
            if let Some(eof) = a.expected_eof {
                let tail = a.size.saturating_sub(eof);
                if tail > 0 {
                    extras.push(format!("trailing={}", format_bytes(tail)));
                }
            }
            let extra_s = if extras.is_empty() {
                String::new()
            } else {
                format!(" [{}]", extras.join(", "))
            };
            println!(
                "  - {} ({}, {}){}",
                a.path,
                a.format,
                format_bytes(a.size),
                extra_s
            );
        }
    }

    if report.findings.is_empty() {
        println!("\n{}", paint("32", "No security findings detected."));
        return;
    }

    println!(
        "\n{} ({}):",
        paint("1", "Findings"),
        report.findings.len()
    );
    for f in &report.findings {
        let mut loc_parts = Vec::new();
        if let Some(ref art) = f.location.artifact {
            loc_parts.push(art.clone());
        }
        if let Some(ref key) = f.location.key {
            loc_parts.push(format!("key={key}"));
        }
        if let Some(line) = f.location.line
            && line >= 1
        {
            loc_parts.push(format!("line={line}"));
        }
        if let Some((s, e)) = f.location.byte_range {
            loc_parts.push(format!("bytes={s}..{e} ({})", format_bytes(e.saturating_sub(s))));
        }
        let loc_str = if loc_parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", loc_parts.join(", "))
        };

        println!(
            "\n  [{}] {} — {}{}",
            severity_badge(f.severity),
            paint("1", &f.id),
            f.title,
            loc_str
        );
        println!("    {}", f.description);
        for ev in &f.evidence {
            println!("    * {ev}");
        }
        if let Some(ref rem) = f.remediation {
            println!("    {} {rem}", paint("36", "Fix:"));
        }
    }
}

pub fn print_template_diffs(target: &str, reports: &[TemplateAuditReport]) {
    println!("{}", paint("1", "=== weightscan Template Diff ==="));
    println!("Target: {target}");
    if reports.is_empty() {
        println!("No chat templates found in target.");
        return;
    }
    for (i, rep) in reports.iter().enumerate() {
        println!(
            "\n--- Template #{} (dialect={}, sha256={}..., rendered={}/{}) ---",
            i + 1,
            rep.dialect,
            prefix_chars(&rep.template_sha256, 12),
            rep.scenarios_rendered,
            rep.scenarios_rendered + rep.scenarios_failed
        );
        if let Some(ref cd) = rep.canonical_diff {
            println!(
                "Closest canonical family: {} (similarity={:.1}%, +{} / -{} lines)",
                cd.family,
                cd.similarity * 100.0,
                cd.added_lines,
                cd.removed_lines
            );
            if cd.exact_match {
                println!("{}", paint("32", "Exact match with canonical upstream template."));
            } else {
                for line in cd.unified_diff.lines() {
                    if line.starts_with('+') && !line.starts_with("+++") {
                        println!("{}", paint("32", line));
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        println!("{}", paint("31", line));
                    } else if line.starts_with("@@") {
                        println!("{}", paint("36", line));
                    } else {
                        println!("{line}");
                    }
                }
            }
        }
        if !rep.findings.is_empty() {
            println!("Template findings ({}):", rep.findings.len());
            for f in &rep.findings {
                println!("  [{}] {} — {}", severity_badge(f.severity), f.id, f.title);
                for ev in &f.evidence {
                    println!("    * {ev}");
                }
            }
        }
    }
}

pub fn print_audit_history(
    target: &str,
    revision: Option<&str>,
    drift: &DriftReport,
    commits: &[RepoCommitMeta],
) {
    println!("{}", paint("1", "=== weightscan Supply-Chain History Audit ==="));
    println!("Target:   {target}");
    if let Some(rev) = revision {
        println!("HEAD SHA: {rev}");
    }
    if let Some(ts) = drift.latest_weight_commit {
        println!("Latest weight upload: {ts}");
    }
    if !drift.post_weight_edits.is_empty() {
        println!("\nPost-weight edits (>24h after latest weight upload):");
        for e in &drift.post_weight_edits {
            println!("  * {e}");
        }
    } else {
        println!("\nNo post-weight sensitive edits detected.");
    }
    if !commits.is_empty() {
        println!("\nRecent commits (up to 15):");
        for c in commits.iter().take(15) {
            let authors = if c.authors.is_empty() {
                "unknown".to_string()
            } else {
                c.authors.join(", ")
            };
            println!(
                "  {}  {}  [{}]  {}",
                prefix_chars(&c.id, 10),
                c.date.format("%Y-%m-%d %H:%M"),
                authors,
                c.title
            );
        }
    }
    for f in &drift.findings {
        println!("\n  [{}] {} — {}", severity_badge(f.severity), f.id, f.title);
        println!("    {}", f.description);
    }
}

pub fn print_remediation(rem: &RemediationReport) {
    println!("{}", paint("1;32", "=== Remediation Complete ==="));
    println!("Input:             {}", rem.input_path.display());
    println!("Output:            {}", rem.output_path.display());
    println!("Format:            {}", rem.format);
    println!("Trailing removed:  {}", format_bytes(rem.bytes_removed));
    println!("Template replaced: {}", rem.template_replaced);
    if let Some(ref fam) = rem.template_family {
        println!("Canonical family:  {fam}");
    }
    if let Some(ref ts) = rem.tensor_sha256 {
        println!("Tensor SHA-256:    {ts}");
    }
    println!("Output SHA-256:    {}", rem.output_sha256);
}

pub fn print_pull_result(res: &PullResult) {
    print_scan_report(&res.report);
    println!();
    if res.blocked {
        println!(
            "{} {}",
            paint("1;31", "PULL BLOCKED:"),
            res.reason.as_deref().unwrap_or("policy violation")
        );
        return;
    }
    println!("{}", paint("1;32", "PULL SUCCEEDED & LOCKED"));
    if let Some(ref lm) = res.locked_model {
        println!("Pinned revision: {}", lm.revision);
        for a in &lm.artifacts {
            let lp = a.local_path.as_deref().unwrap_or("(managed by runtime)");
            let sha_disp = if a.sha256.is_empty() {
                "(none)".to_string()
            } else {
                format!("{}...", prefix_chars(&a.sha256, 12))
            };
            println!(
                "  - {} -> {} (sha256={}, sanitized={})",
                a.path, lp, sha_disp, a.sanitized
            );
        }
    }
    if let Some(ref rp) = res.receipt_path {
        println!("AI-BOM receipt:  {}", rp.display());
    }
}

pub fn print_verify_report(rep: &VerifyReport) {
    println!("{}", paint("1", "=== weightscan Lockfile Verification ==="));
    println!("Lockfile:  {}", rep.lockfile);
    println!(
        "Checked:   {} model(s), {} artifact(s), upstream={}",
        rep.models_checked, rep.artifacts_checked, rep.upstream_checked
    );
    if rep.is_ok() {
        println!("\n{}", paint("1;32", "OK — All locked digests and revisions verified."));
        return;
    }
    println!("\n{} ({}):", paint("1;31", "ISSUES FOUND"), rep.issues.len());
    for i in &rep.issues {
        let art = i
            .artifact
            .as_deref()
            .map(|a| format!(" ({a})"))
            .unwrap_or_default();
        println!("  - [{}] {}{}: {}", paint("31", &i.kind), i.target, art, i.detail);
    }
}
