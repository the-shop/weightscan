use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_weightscan")
}

#[test]
fn end_to_end_fixtures_scan_sarif_diff_and_sanitize_flow() {
    let dir = TempDir::new().unwrap();
    let fix_dir = dir.path().join("fixtures");

    // 1. Generate inert synthetic fixtures
    let gen_out = Command::new(bin())
        .args(["fixtures", "--out-dir"])
        .arg(&fix_dir)
        .output()
        .unwrap();
    assert!(gen_out.status.success(), "stderr: {}", String::from_utf8_lossy(&gen_out.stderr));

    // 2. Clean GGUF exits 0
    let clean_gguf = fix_dir.join("clean.gguf");
    let clean_out = Command::new(bin())
        .args(["scan"])
        .arg(&clean_gguf)
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(clean_stdout.contains("CLEAN"), "stdout:\n{clean_stdout}");

    // 3. Infected GGUF exits 1 and emits valid SARIF 2.1.0
    let infected_gguf = fix_dir.join("infected_tail_and_template.gguf");
    let sarif_out = Command::new(bin())
        .args(["scan", "--format", "sarif"])
        .arg(&infected_gguf)
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "WS-GGUF-001"));
    assert!(results.iter().any(|r| r["ruleId"] == "WS-TMPL-001"));

    // 4. diff-template shows canonical diff
    let diff_out = Command::new(bin())
        .args(["diff-template", "--family", "qwen2.5"])
        .arg(&infected_gguf)
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(0));
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_text.contains("canonical/qwen2.5.jinja"));

    // 5. sanitize + reset-template heals infected GGUF cleanly
    let healed_gguf = dir.path().join("healed.gguf");
    let san_out = Command::new(bin())
        .args(["sanitize", "--reset-template", "--family", "qwen2.5", "-o"])
        .arg(&healed_gguf)
        .arg(&infected_gguf)
        .output()
        .unwrap();
    assert_eq!(san_out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&san_out.stderr));

    // 6. Re-scan healed GGUF -> exit 0 CLEAN!
    let rescan = Command::new(bin())
        .args(["scan"])
        .arg(&healed_gguf)
        .output()
        .unwrap();
    assert_eq!(rescan.status.code(), Some(0), "stdout: {}", String::from_utf8_lossy(&rescan.stdout));

    // 7. Infected SafeTensors and infected PyTorch ZIP both exit 1
    let st_out = Command::new(bin())
        .args(["scan"])
        .arg(fix_dir.join("infected.safetensors"))
        .output()
        .unwrap();
    assert_eq!(st_out.status.code(), Some(1));

    let pt_out = Command::new(bin())
        .args(["scan"])
        .arg(fix_dir.join("infected.pt"))
        .output()
        .unwrap();
    assert_eq!(pt_out.status.code(), Some(1));

    // 8. guard prints shell snippet cleanly
    let guard_out = Command::new(bin())
        .args(["guard", "--shell", "zsh"])
        .output()
        .unwrap();
    assert_eq!(guard_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&guard_out.stdout).contains("WEIGHTSCAN_BYPASS"));
}
