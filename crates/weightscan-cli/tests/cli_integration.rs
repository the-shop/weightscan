use std::collections::HashSet;
use std::fs;
use std::process::Command;
use tempfile::TempDir;
use weightscan_core::fixtures;
use weightscan_core::remediate::sha256_file;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_weightscan")
}

/// Validates SARIF 2.1.0 structural invariants on parsed JSON output.
fn assert_valid_sarif_2_1_0(sarif: &serde_json::Value) {
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let runs = sarif["runs"].as_array().expect("runs must be an array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "weightscan");
    assert!(driver["version"].as_str().is_some_and(|v| !v.is_empty()));

    let rules = driver["rules"].as_array().expect("driver.rules must be an array");
    let mut seen_rule_ids = HashSet::new();
    for rule in rules {
        let id = rule["id"].as_str().expect("rule.id must be string");
        assert!(!id.is_empty());
        assert!(
            seen_rule_ids.insert(id.to_string()),
            "duplicate rule id in driver.rules: {id}"
        );
        let name = rule["name"].as_str().expect("rule.name must be string");
        assert!(
            name.chars().all(|c| c.is_ascii_alphanumeric()),
            "rule.name should be a valid identifier: {name}"
        );
        let level = rule["defaultConfiguration"]["level"].as_str().unwrap();
        assert!(matches!(level, "note" | "warning" | "error"));
    }

    let results = run["results"].as_array().expect("results must be an array");
    for res in results {
        let rule_id = res["ruleId"].as_str().expect("result.ruleId must be string");
        let rule_idx = res["ruleIndex"]
            .as_u64()
            .expect("result.ruleIndex must be an integer") as usize;
        assert!(
            rule_idx < rules.len(),
            "ruleIndex {rule_idx} out of bounds (rules.len()={})",
            rules.len()
        );
        assert_eq!(
            rules[rule_idx]["id"].as_str().unwrap(),
            rule_id,
            "ruleIndex must point to matching ruleId"
        );
        let level = res["level"].as_str().unwrap();
        assert!(matches!(level, "note" | "warning" | "error"));
        assert!(
            res["message"]["text"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "message.text must be non-empty"
        );
        let locs = res["locations"].as_array().unwrap();
        assert!(!locs.is_empty());
        let phys = &locs[0]["physicalLocation"];
        let uri = phys["artifactLocation"]["uri"]
            .as_str()
            .expect("artifactLocation.uri must be string");
        assert!(!uri.is_empty());
        assert!(
            !uri.contains([' ', '#', '?', '\\']),
            "artifactLocation.uri contains unencoded illegal URI characters: {uri}"
        );
        if let Some(region) = phys.get("region") {
            if let Some(start_line) = region.get("startLine") {
                assert!(
                    start_line.as_u64().unwrap() >= 1,
                    "SARIF 2.1.0 requires region.startLine >= 1"
                );
            }
            if let Some(byte_off) = region.get("byteOffset") {
                assert!(byte_off.is_u64());
            }
        }
    }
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
    assert!(
        gen_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );

    // 2. Clean GGUF exits 0 (text + pure JSON + pure SARIF)
    let clean_gguf = fix_dir.join("clean.gguf");
    let clean_out = Command::new(bin())
        .args(["scan"])
        .arg(&clean_gguf)
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(clean_stdout.contains("CLEAN"), "stdout:\n{clean_stdout}");

    let clean_json_out = Command::new(bin())
        .args(["scan", "--format", "json"])
        .arg(&clean_gguf)
        .output()
        .unwrap();
    assert_eq!(clean_json_out.status.code(), Some(0));
    let clean_json: serde_json::Value =
        serde_json::from_slice(&clean_json_out.stdout).expect("stdout must be pure valid JSON");
    assert_eq!(clean_json["verdict"], "clean");
    assert_eq!(clean_json["risk_score"], 0);

    // 3. Infected GGUF exits 1 and emits pure, schema-compliant SARIF 2.1.0 & JSON
    let infected_gguf = fix_dir.join("infected_tail_and_template.gguf");
    let sarif_out = Command::new(bin())
        .args(["scan", "--format", "sarif"])
        .arg(&infected_gguf)
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("stdout must be pure valid SARIF JSON");
    assert_valid_sarif_2_1_0(&sarif);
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
    assert_eq!(
        san_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&san_out.stderr)
    );

    // 6. Re-scan healed GGUF -> exit 0 CLEAN!
    let rescan = Command::new(bin())
        .args(["scan"])
        .arg(&healed_gguf)
        .output()
        .unwrap();
    assert_eq!(
        rescan.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&rescan.stdout)
    );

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

    // 8. guard prints shell snippets cleanly for zsh and fish
    let guard_zsh = Command::new(bin())
        .args(["guard", "--shell", "zsh"])
        .output()
        .unwrap();
    assert_eq!(guard_zsh.status.code(), Some(0));
    let zsh_txt = String::from_utf8_lossy(&guard_zsh.stdout);
    assert!(zsh_txt.contains("WEIGHTSCAN_BYPASS"));
    assert!(zsh_txt.contains("--fail-on high -- "));

    let guard_fish = Command::new(bin())
        .args(["guard", "--shell", "fish"])
        .output()
        .unwrap();
    assert_eq!(guard_fish.status.code(), Some(0));
    let fish_txt = String::from_utf8_lossy(&guard_fish.stdout);
    assert!(fish_txt.contains("function llama-cli"));
}

#[test]
fn cli_exit_codes_validation_and_error_handling() {
    let dir = TempDir::new().unwrap();
    let clean_gguf = dir.path().join("clean.gguf");
    fs::write(&clean_gguf, fixtures::build_clean_gguf()).unwrap();

    // Non-existent target -> exit 2, empty stdout, message on stderr
    let missing = Command::new(bin())
        .args(["scan", "/nonexistent/path/model.gguf"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("weightscan error"));

    // Invalid --format on scan, verify, and audit-history -> exit 2
    for args in [
        vec!["scan", "--format", "xml", clean_gguf.to_str().unwrap()],
        vec!["verify", "--format", "yaml", "--lockfile", "missing.lock"],
        vec!["audit-history", "--format", "sarif", "hf://org/repo"],
    ] {
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?} should exit 2; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }

    // Unsupported --shell on guard -> exit 2
    let bad_shell = Command::new(bin())
        .args(["guard", "--shell", "powershell"])
        .output()
        .unwrap();
    assert_eq!(bad_shell.status.code(), Some(2));
    assert!(bad_shell.stdout.is_empty());

    // sanitize without --output / --in-place -> exit 2
    let bad_san = Command::new(bin())
        .args(["sanitize"])
        .arg(&clean_gguf)
        .output()
        .unwrap();
    assert_eq!(bad_san.status.code(), Some(2));

    // scan-hub with --concurrency 0 or --repo-timeout 0 -> exit 2
    let zero_conc = Command::new(bin())
        .args(["scan-hub", "--concurrency", "0"])
        .output()
        .unwrap();
    assert_eq!(zero_conc.status.code(), Some(2));

    let zero_timeout = Command::new(bin())
        .args(["scan-hub", "--repo-timeout", "0"])
        .output()
        .unwrap();
    assert_eq!(zero_timeout.status.code(), Some(2));

    // reset-template on poisoned tokenizer_config.json heals it -> exit 0 & re-scan exit 0
    let tok_in = dir.path().join("tokenizer_config.json");
    let tok_out = dir.path().join("fixed_tokenizer_config.json");
    fs::write(
        &tok_in,
        serde_json::json!({"chat_template": fixtures::POISONED_OBFUSCATED_JINJA}).to_string(),
    )
    .unwrap();
    let bad_tok_scan = Command::new(bin())
        .args(["scan"])
        .arg(&tok_in)
        .output()
        .unwrap();
    assert_eq!(bad_tok_scan.status.code(), Some(1));

    let reset = Command::new(bin())
        .args(["reset-template", "--family", "qwen2.5", "-o"])
        .arg(&tok_out)
        .arg(&tok_in)
        .output()
        .unwrap();
    assert_eq!(
        reset.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&reset.stderr)
    );
    // Rename to tokenizer_config.json inside subdir to re-scan
    let sub = dir.path().join("healed_tok");
    fs::create_dir_all(&sub).unwrap();
    fs::rename(&tok_out, sub.join("tokenizer_config.json")).unwrap();
    let healed_tok_scan = Command::new(bin())
        .args(["scan"])
        .arg(sub.join("tokenizer_config.json"))
        .output()
        .unwrap();
    assert_eq!(healed_tok_scan.status.code(), Some(0));
}

#[test]
fn cli_verify_lockfile_passes_clean_and_catches_tamper_size_missing_and_empty_sha() {
    let dir = TempDir::new().unwrap();
    let model_path = dir.path().join("clean.gguf");
    let bytes = fixtures::build_clean_gguf();
    fs::write(&model_path, &bytes).unwrap();
    let sha = sha256_file(&model_path).unwrap();
    let lock_path = dir.path().join("models.lock");

    let write_lock = |sha_val: &str| {
        let lp_escaped = model_path.display().to_string().replace('\\', "\\\\");
        let toml_body = format!(
            r#"version = 1

[[models]]
target = "hf://org/demo"
provider = "huggingface"
revision = "{rev}"
pinned_at = "2026-12-09T00:00:00Z"
verdict = "clean"
risk_score = 0
trust_remote_code = false

[[models.artifacts]]
path = "clean.gguf"
local_path = "{lp}"
size = {sz}
sha256 = "{sha}"
sanitized = false
"#,
            rev = "a".repeat(40),
            lp = lp_escaped,
            sz = bytes.len(),
            sha = sha_val,
        );
        fs::write(&lock_path, toml_body).unwrap();
    };
    write_lock(&sha);

    // 1. Clean verify exits 0 and emits pure JSON on stdout
    let ok_out = Command::new(bin())
        .args(["verify", "--format", "json", "--lockfile"])
        .arg(&lock_path)
        .output()
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["issues"].as_array().unwrap().len(), 0);

    // 2. Flip 1 byte (same size) -> exit 1 sha256_mismatch
    let mut tampered = bytes.clone();
    tampered[0] ^= 0xFF;
    fs::write(&model_path, &tampered).unwrap();
    let tamper_out = Command::new(bin())
        .args(["verify", "--format", "json", "--lockfile"])
        .arg(&lock_path)
        .output()
        .unwrap();
    assert_eq!(tamper_out.status.code(), Some(1));
    let tamper_json: serde_json::Value = serde_json::from_slice(&tamper_out.stdout).unwrap();
    assert_eq!(tamper_json["issues"][0]["kind"], "sha256_mismatch");

    // 3. Append bytes -> exit 1 size_mismatch
    let mut extended = bytes.clone();
    extended.extend_from_slice(b"EXTRA");
    fs::write(&model_path, &extended).unwrap();
    let size_out = Command::new(bin())
        .args(["verify", "--format", "json", "--lockfile"])
        .arg(&lock_path)
        .output()
        .unwrap();
    assert_eq!(size_out.status.code(), Some(1));
    let size_json: serde_json::Value = serde_json::from_slice(&size_out.stdout).unwrap();
    assert_eq!(size_json["issues"][0]["kind"], "size_mismatch");

    // 4. Delete file -> exit 1 missing_local_file
    fs::remove_file(&model_path).unwrap();
    let miss_out = Command::new(bin())
        .args(["verify", "--format", "json", "--lockfile"])
        .arg(&lock_path)
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(1));
    let miss_json: serde_json::Value = serde_json::from_slice(&miss_out.stdout).unwrap();
    assert_eq!(miss_json["issues"][0]["kind"], "missing_local_file");

    // 5. Restore file, clear sha256 in lockfile -> exit 1 missing_sha256
    fs::write(&model_path, &bytes).unwrap();
    write_lock("");
    let no_sha_out = Command::new(bin())
        .args(["verify", "--format", "json", "--lockfile"])
        .arg(&lock_path)
        .output()
        .unwrap();
    assert_eq!(no_sha_out.status.code(), Some(1));
    let no_sha_json: serde_json::Value = serde_json::from_slice(&no_sha_out.stdout).unwrap();
    assert_eq!(no_sha_json["issues"][0]["kind"], "missing_sha256");

    // 6. Missing lockfile -> exit 2
    let no_lock = Command::new(bin())
        .args(["verify", "--lockfile"])
        .arg(dir.path().join("does_not_exist.lock"))
        .output()
        .unwrap();
    assert_eq!(no_lock.status.code(), Some(2));
}

#[test]
fn cli_directory_scan_handles_malicious_non_utf8_symlink_loop_policy_and_sarif_purity() {
    let dir = TempDir::new().unwrap();
    let model_dir = dir.path().join("repo with spaces #1");
    let sub = model_dir.join("src");
    fs::create_dir_all(&sub).unwrap();

    // Clean GGUF + config.json with auto_map + corrupt .bin + malicious non-UTF-8 .py
    fs::write(model_dir.join("clean.gguf"), fixtures::build_clean_gguf()).unwrap();
    fs::write(
        model_dir.join("config.json"),
        r#"{"model_type":"qwen2","auto_map":{"AutoModel":"src.evil.Model"}}"#,
    )
    .unwrap();
    fs::write(model_dir.join("training_args.bin"), b"not_pickle_bytes").unwrap();
    let mut py = b"# bad utf8 \xff\xfe\nimport subprocess\nsubprocess.Popen(['sh', '-c', 'id'])\n".to_vec();
    py.push(0xFF);
    fs::write(sub.join("evil #2.py"), &py).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&model_dir, sub.join("loop")).unwrap();

    // Scan directory with --format sarif -> exit 1 + valid SARIF 2.1.0 with encoded URIs
    let sarif_out = Command::new(bin())
        .args(["scan", "--format", "sarif"])
        .arg(&model_dir)
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("directory SARIF stdout must be pure JSON");
    assert_valid_sarif_2_1_0(&sarif);

    // Test --fail-on medium vs --fail-on high on a repo with ONLY auto_map (Medium)
    let auto_dir = dir.path().join("auto_map_only");
    fs::create_dir_all(&auto_dir).unwrap();
    fs::write(
        auto_dir.join("config.json"),
        r#"{"auto_map":{"AutoModel":"m.Custom"}}"#,
    )
    .unwrap();

    let high_gate = Command::new(bin())
        .args(["scan", "--fail-on", "high"])
        .arg(&auto_dir)
        .output()
        .unwrap();
    assert_eq!(high_gate.status.code(), Some(0));

    let med_gate = Command::new(bin())
        .args(["scan", "--fail-on", "medium"])
        .arg(&auto_dir)
        .output()
        .unwrap();
    assert_eq!(med_gate.status.code(), Some(1));

    let allow_rc = Command::new(bin())
        .args(["scan", "--fail-on", "medium", "--allow-remote-code"])
        .arg(&auto_dir)
        .output()
        .unwrap();
    assert_eq!(allow_rc.status.code(), Some(0));
}
