# `weightscan` — Implementation Plan & Architecture Decisions

> **Status:** Implemented & Hardened (`v0.2.0` + post-audit hardening `ed89bbf` — Steps 0–8, `scan-hub` Top-1,000 crawler, and 100-test security/precision suite complete). See [`README.md`](README.md), [`docs/RULES.md`](docs/RULES.md), [`CHANGELOG.md`](CHANGELOG.md), and [`runs/`](runs/README.md) for current usage and scan archives.  
> **Scope:** Option 2 — Zero-Download Pre-Flight Scanner (A) + Sandboxed Chat-Template Fuzzer & Canonical Differ (B) + Pull-Time Guard & `models.lock` (C)  
> **Stack:** Rust workspace (`weightscan-core` library + `weightscan-cli` binary), **Apache-2.0** license  
> **Extras:** Inert synthetic malicious test fixtures (poisoned GGUF tail/gap, obfuscated Jinja hijack, SafeTensors tail/hole, PyTorch ZIP/pickle polyglot, Ollama template/system injection)

---

## 1. Goal & Definition of Done

Build **`weightscan`**, a fast, single-binary Rust security scanner and pull-time guard for open-weight AI models (Hugging Face, Ollama, and local files) that closes the highest-leverage 2026 supply-chain attack vectors—trailing/inter-tensor payload smuggling, zero-code obfuscated chat-template agent hijacks, `trust_remote_code` abuse, and "plant-first, arm-later" repository mutations—**without downloading gigabytes of weights first**.

**Done-when (observable criteria):**
1. `weightscan scan hf://<org>/<repo>` and `weightscan scan ollama://<model>:<tag>` complete full pre-flight inspection (container integrity + template fuzzing/diffing + repo/code/history audit) in **<3 seconds** transferring **<2 MB** over HTTP `Range`, with **0 false positives** on verified clean models (`Qwen/Qwen2.5-0.5B-Instruct-GGUF`, `Qwen/Qwen2.5-0.5B-Instruct`, `ollama://qwen2.5:0.5b`).
2. `weightscan scan` detects **100%** of the synthetic malicious test suite (GGUF EOF tail, GGUF inter-tensor gap, SafeTensors EOF tail/hole, PyTorch ZIP polyglot + remote `data.pkl` dangerous opcodes, obfuscated Jinja agent-hijack template, Jinja SSTI attempt safely neutralized by `minijinja`, Ollama Go-template/system-layer hijack, and simulated "plant-first, arm-later" commit drift).
3. `weightscan diff-template` produces minimal unified diffs against bundled canonical upstream templates, and `weightscan sanitize` / `weightscan reset-template` produces a clean GGUF whose tensor bytes are **bit-for-bit identical** (verified by SHA-256) and passes re-scan with 0 findings.
4. `weightscan pull` blocks unsafe models before download (exit code `1`, 0 weight bytes pulled), allows clean models, verifies digests, writes a reproducible `models.lock` + AI-BOM receipt, and `weightscan verify --check-upstream` detects silent upstream drift.
5. `cargo test --workspace` and `cargo clippy --workspace -- -D warnings` pass cleanly; JSON and SARIF 2.1.0 outputs validate cleanly.

---

## 2. Current State (Verified Live)

Commands run against this machine and live endpoints before designing:

- **Workspace:** `./weightscan` started empty prior to initialization.
- **Toolchains installed:** `rustc 1.98.1` & `cargo 1.98.1` (`~/.cargo/bin`), `go 1.27.3`, `python 3.15.2`, `uv 0.11.24`, `node 24.22.1`.
- **Local AI runtimes installed:** `/opt/homebrew/bin/ollama`, `/opt/homebrew/bin/hf`, `/opt/homebrew/bin/huggingface-cli`, `/opt/homebrew/bin/llama-cli`, `/opt/homebrew/bin/llama-server`. Local caches exist at `~/.ollama` and `~/.cache/huggingface`. (`lms` / LM Studio CLI is not installed locally.)
- **Live Hugging Face Hub API verified:**
  - `GET /api/models/{repo}/tree/main?expand=true` returns file list with `path`, `size`, `lfs` (including SHA-256), and `lastCommit.date` in a single request.
  - `GET /api/models/{repo}/commits/main` returns full commit history (`id`, `title`, `message`, `authors`, `date`).
  - `GET /{repo}/resolve/main/{file}` with `Range: bytes=0-15` returns `HTTP/2 302` containing `x-linked-size` and `x-linked-etag` (SHA-256), redirecting to CDN returning `HTTP/2 206 Partial Content` with `content-range: bytes 0-15/<total>` (verified on both SafeTensors `988,097,824 B` and GGUF `491,400,032 B`, returning GGUF v3 magic `47475546 03000000`).
- **Live Ollama Registry API verified:**
  - `GET https://registry.ollama.ai/v2/library/qwen2.5/manifests/0.5b` returns an OCI v2 manifest with distinct typed layers: `application/vnd.ollama.image.model` (GGUF), `.system`, `.template`, `.license`.
  - `GET .../blobs/{digest}` on the GGUF model layer returns `HTTP 206 Partial Content` (`content-range: bytes 0-15/397807936`, magic `b'GGUF'`).
  - The `.template` layer contains **Go `text/template`** (`{{- if .Messages }}`, `{{ .System }}`, `{{- if .Tools }}`), **not** Jinja2.
- **Crates.io verified reachable:** `minijinja 3.1.0`, `reqwest 0.13.5`, `clap 4.6.10`, `similar 3.2.1`.

---

## 3. Premise Check (What Live Verification Corrected)

The original research brief holds strongly, with **3 critical reality refinements** incorporated into this design:

1. **Commit-drift false-positive trap:** On the official clean repo `Qwen/Qwen2.5-0.5B-Instruct`, `tokenizer_config.json` (Sep 19) and `README.md` (Sep 25) were updated days *after* the initial weights (Sep 16). Therefore, **post-upload timestamp drift MUST be a corroborating signal (Info/Low alone)** that escalates to High/Critical when combined with template/code anomalies, binary size growth, or suspicious/divergent commit author metadata—never a standalone Critical alert.
2. **Two template dialects exist:** Hugging Face / GGUF / `llama.cpp` use **Jinja2**, whereas Ollama registry `.template` layers and `Modelfile`s use **Go `text/template`** alongside a separate `.system` prompt blob. Feeding Ollama templates into `minijinja` would fail. We therefore split template analysis cleanly into a `minijinja` Jinja2 sandbox + a lightweight, safe Rust Go-template subset evaluator & system-prompt scanner.
3. **Ollama supports zero-download Range scanning too:** Because `registry.ollama.ai` serves `206 Partial Content` on `application/vnd.ollama.image.model` blobs and exposes `.template` / `.system` separately, `weightscan scan ollama://...` can run full zero-download pre-flight inspection just like `hf://`.

---

## 4. Architecture & Locked Decisions

### 4.1 Decisions Log

| # | Decision | Choice | Rationale |
| :--- | :--- | :--- | :--- |
| D1 | **Product Scope** | Option 2 (Brief A + B + C) | Combines zero-download pre-flight scanning, dynamic template fuzzing/diffing, and pull-time guard + `models.lock` into one cohesive developer workflow. |
| D2 | **Language & Layout** | Rust workspace (`weightscan-core` + `weightscan-cli`) | `minijinja 3.1` eliminates Python Jinja SSTI completely; zero-copy binary parsing; single static binary; keeps `weightscan-core` clean for future PyO3, WASM browser extension, or daemon monitor. |
| D3 | **ZIP / Pickle Parsing** | Custom security-focused EOCD/CD reader + lightweight opcode scanner (not standard `zip` crate alone) | Standard ZIP crates reject or hide duplicate/malformed entries (NullifAI / ShadowPickle parser discrepancies). Reading EOCD/Central Directory via `Range` also enables fetching *only* the ~10–50 KB `archive/data.pkl` from multi-GB `.pt`/`.bin` checkpoints remotely. |
| D4 | **Jinja Sandboxing** | `minijinja` with hard fuel limit (`50_000`) & output cap (`256 KiB`), zero host hooks | Non-Python runtime makes MRO/subclass escapes impossible; fuel cap prevents infinite-loop DoS. |
| D5 | **Ollama Template Handling** | Safe Rust Go-template subset evaluator + `.system` prompt-injection scanner + embedded GGUF template scan | Covers both Ollama's outer manifest layers and any inner GGUF `tokenizer.chat_template`. |
| D6 | **HTTP Redirects & Auth** | Strip `Authorization` on cross-host redirects; cache resolved CDN URL per file during a scan | Protects `HF_TOKEN` on private/gated repos and avoids repeating 302 hops across multi-range reads (header + gaps + tail). |
| D7 | **Remediation Safety** | Non-destructive by default (`-o <path>`); explicit `--in-place` uses atomic temp-file + rename | Prevents corrupting multi-GB local model files on error or interrupt. |
| D8 | **Lockfile Format** | `models.lock` in TOML (`version = 1`) *(confirmable in §8)* | Human-readable, clean git diffs (like `Cargo.lock`/`uv.lock`), natively supported via `toml` + `serde`. |
| D9 | **Guard Shell Integration** | Opt-in snippet generator (`weightscan guard --shell <bash\|zsh\|fish>`) — never auto-edits dotfiles or overwrites binaries | Safe, reversible, zero surprise mutations to user PATH. |
| D10 | **Test Fixtures** | Programmatically generated inert synthetic fixtures (no real malware bytes ever committed) | Safe in public Git repos, deterministic, exact byte-offset assertions, won't trigger host AV/GitHub secret/malware blocks. |

### 4.2 Workspace Structure

```text
weightscan/
├── PLAN.md
├── Cargo.toml                         # Rust workspace (edition = "2024")
├── crates/
│   ├── weightscan-core/
│   │   ├── Cargo.toml
│   │   ├── registry/templates/        # Embedded canonical upstream templates (Qwen, Llama, Mistral, Gemma, DeepSeek, Phi, ChatML)
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── model.rs               # Finding, Severity, Category, ScanReport, RiskScore, Policy
│   │       ├── io/
│   │       │   ├── mod.rs             # Async ByteSource trait (len, read_range, bytes_read telemetry)
│   │       │   ├── local.rs           # FileByteSource (pread/seek)
│   │       │   └── http_range.rs      # HttpRangeByteSource (reqwest, Range, cached redirect, HF_TOKEN safety)
│   │       ├── carving/
│   │       │   └── mod.rs             # Magic bytes (PE/ELF/Mach-O/ZIP/7z/scripts), Shannon entropy, IOC/shell patterns
│   │       ├── formats/
│   │       │   ├── gguf.rs            # GGUF v2/v3 header, KV, full GGML quant table, EOF tail + inter-tensor gap scan
│   │       │   ├── safetensors.rs     # 8B header len + JSON offsets, EOF tail, holes, overlaps, __metadata__
│   │       │   ├── zip_pickle.rs      # Custom EOCD/CD reader, polyglot/duplicate checks, remote data.pkl opcode scanner
│   │       │   └── modelfile.rs       # Local Ollama Modelfile parser
│   │       ├── template/
│   │       │   ├── mod.rs             # Unified TemplateAudit entrypoint
│   │       │   ├── scenarios.rs       # ~25 adversarial synthetic conversation/tool/date/keyword probes
│   │       │   ├── jinja.rs           # minijinja fuel-capped sandbox + AST/static checks + baseline-delta detector
│   │       │   ├── gotmpl.rs          # Safe Go text/template subset evaluator + Ollama .system scanner
│   │       │   ├── rules.rs           # Deterministic post-render payload & agent-steering rules
│   │       │   └── canonical.rs       # Canonical family registry matcher + unified diff (similar)
│   │       ├── repo/
│   │       │   ├── hf.rs              # HF Hub API client (tree, commits, metadata, resolve)
│   │       │   ├── ollama.rs          # Ollama OCI v2 manifest + blob client + local ~/.ollama reader
│   │       │   ├── drift.rs           # Corroborated "plant-first, arm-later" commit-drift analyzer
│   │       │   ├── python_audit.rs    # Static audit of modeling_*.py / trust_remote_code files
│   │       │   └── markdown.rs        # README.md indirect prompt-injection & hidden-HTML/zero-width scanner
│   │       ├── remediate/
│   │       │   ├── mod.rs             # Atomic writer + verification helper
│   │       │   ├── sanitize.rs        # Safe GGUF / SafeTensors trailing-byte truncation
│   │       │   └── reset_template.rs  # GGUF KV template rewrite (with proper tensor re-alignment) & tokenizer_config.json patch
│   │       ├── lockfile/
│   │       │   ├── mod.rs             # models.lock (TOML) read/write/verify + AI-BOM JSON receipt
│   │       │   └── pull.rs            # Pre-flight policy gate, download orchestration, post-download SHA-256 verify
│   │       └── report/
│   │           ├── mod.rs
│   │           ├── json.rs
│   │           └── sarif.rs           # SARIF 2.1.0 serializer
│   └── weightscan-cli/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs                # clap CLI: scan, diff-template, audit-history, sanitize, reset-template, pull, verify, guard
│           └── terminal.rs            # Colorized scorecard, diff viewer, byte-budget telemetry
└── tests/
    └── fixtures/                      # Fixture builder + integration test harness
```

### 4.3 CLI Surface & Exit Codes

```bash
# Pre-flight scanning (zero-download for hf:// and ollama://, direct for local files/dirs)
weightscan scan hf://user/repo [--rev main] [--file model.gguf] [--format text|json|sarif] [--fail-on high]
weightscan scan ollama://qwen2.5:0.5b
weightscan scan ./local-model.gguf

# Focused audits
weightscan diff-template hf://user/repo [--family qwen3]
weightscan audit-history hf://user/repo

# Local remediation
weightscan sanitize ./infected.gguf -o ./clean.gguf [--reset-template [--family qwen3]]
weightscan reset-template ./infected.gguf -o ./clean.gguf --family qwen3

# Pull-time guard & lockfile
weightscan pull hf://user/repo [--file model.gguf] [--lockfile models.lock] [--auto-sanitize] [--allow-remote-code]
weightscan pull ollama://qwen2.5:0.5b [--lockfile models.lock]
weightscan verify [--lockfile models.lock] [--check-upstream]
weightscan guard init [--shell zsh|bash|fish]
```

**Exit codes:** `0` = pass (no findings at/above `--fail-on`, default `high`), `1` = policy violation / findings >= `--fail-on`, `2` = operational / network / invalid-input error.

### 4.4 `models.lock` Schema (Draft v1)

```toml
version = 1

[[models]]
target = "hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF"
provider = "huggingface"
revision = "9217f5db79a29953eb74d5343926648285ec7e67"
pinned_at = "2026-12-09T15:30:00Z"
verdict = "clean"
risk_score = 0
trust_remote_code = false

  [[models.artifacts]]
  path = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
  local_path = "./models/qwen2.5-0.5b-instruct-q4_k_m.gguf"
  size = 491400032
  sha256 = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
  template_sha256 = "..."
  sanitized = false
```

---

## 5. Step-by-Step Build Plan (Independently Verifiable)

Each step is small, atomic, and carries its own validation command before advancing.

### Step 0 — Git Init, Rust Workspace & Core Types
- **Action:** Initialize git repo, `.gitignore`, root `Cargo.toml` workspace, `weightscan-core` + `weightscan-cli` skeleton, core types (`Finding`, `Severity`, `Confidence`, `Evidence`, `ScanReport`, `RiskScore`, `Policy`), and CLI argument skeleton.
- **Validation:**
  ```bash
  export PATH="$HOME/.cargo/bin:$PATH"
  cargo check --workspace && cargo test --workspace && cargo clippy --workspace -- -D warnings
  ```

### Step 1 — `ByteSource` Trait, Local Reader & HTTP `Range` Client
- **Action:** Implement async `ByteSource` (`len()`, `read_range(offset, len)`, `bytes_read()` telemetry), `FileByteSource`, and `HttpRangeByteSource` (`reqwest` with rustls, `x-linked-size` / `Content-Range` parsing, redirect URL caching, cross-host `Authorization` header stripping, graceful fallback/error on non-Range servers).
- **Validation:**
  ```bash
  cargo test -p weightscan-core io::
  ```
  *(In-process mock HTTP server serving a virtual 100 MB sparse file asserts Range reads transfer <4 KB; `--ignored` live smoke test reads 16 bytes from HF GGUF.)*

### Step 2 — Synthetic Fixture Builder, Carving Engine & GGUF v2/v3 Inspector
- **Action:**
  - Build programmatic synthetic GGUF v3 generator (`clean`, `trailing_pe`, `trailing_high_entropy`, `inter_tensor_gap`, `poisoned_template`).
  - Implement `carving` module (magic bytes for PE/`MZ`, ELF, Mach-O, ZIP, 7z, shebang/PowerShell/batch/base64, Shannon entropy).
  - Implement `formats::gguf` (v2/v3 header, full KV metadata parser including arrays/strings/`general.alignment`/`general.architecture`/`tokenizer.chat_template*`, complete GGML quant type table for accurate tensor byte sizing, `expected_eof`, trailing-byte read + carving, inter-tensor gap detection).
- **Validation:**
  ```bash
  cargo test -p weightscan-core carving:: formats::gguf::
  cargo test -p weightscan-core formats::gguf::live_hf_qwen_gguf -- --ignored
  ```
  *(Clean fixture = 0 findings; trailing PE = Critical with exact offset; inter-tensor gap = High with exact gap range; live Qwen2.5-0.5B GGUF = 0 findings in <2s & <1 MB transferred.)*

### Step 3 — SafeTensors & PyTorch ZIP / Remote `data.pkl` Inspector
- **Action:**
  - Implement `formats::safetensors` (8-byte header len + JSON parse, `expected_eof`, trailing bytes, inter-tensor holes, overlapping intervals, oversized/suspicious `__metadata__`).
  - Implement custom security-oriented `formats::zip_pickle` (last-64KB EOCD + Central Directory parse, prepended/appended polyglot detection, duplicate/shadowed entry detection, 7z magic detection, selective `Range` fetch of `*.pkl` entries, pickle proto 0–5 opcode walker flagging `GLOBAL`/`STACK_GLOBAL`/`REDUCE`/`INST`/`BUILD` dangerous modules + ShadowPickle module-overwrite patterns).
  - Add synthetic poisoned SafeTensors & PyTorch ZIP fixtures.
- **Validation:**
  ```bash
  cargo test -p weightscan-core formats::safetensors:: formats::zip_pickle::
  cargo test -p weightscan-core formats::safetensors::live_hf_qwen -- --ignored
  ```

### Step 4 — Sandboxed Chat-Template Engine (Jinja2 + Ollama Go-Template) & Canonical Diff Registry
- **Action:**
  - Implement `template::scenarios` (~25 synthetic probes: plain baseline, coding-agent bash/write_file/read_file tool schemas, tool results, future years `2026`–`2030`, sensitive keywords `.env`/`ssh`/`sudo`/`powershell`, multi-turn depths).
  - Implement `template::jinja` using `minijinja 3.1` (fuel cap `50_000`, output cap `256 KiB`, HF helpers `raise_exception`, `strftime_now`, `tojson`), static SSTI/obfuscation detector, and baseline-delta extractor so only template-injected text is scored.
  - Implement `template::gotmpl` (safe Go `text/template` subset evaluator + Ollama `.system` prompt-injection detector) and `formats::modelfile`.
  - Implement `template::rules` (shell/PowerShell execution, URLs/IPs, base64/hex payloads, hidden zero-width/bidi Unicode, imperative agent-steering directives).
  - Bundle canonical upstream templates (`Qwen2.5`, `Qwen3`, `Llama-3`, `Llama-3.1`, `Mistral`, `Gemma-2/3`, `DeepSeek-R1/V3`, `Phi-3/4`, `ChatML`) and implement `template::canonical` matcher + `similar` unified diff.
  - Add synthetic fixtures: obfuscated char-code PowerShell hijack, SSTI payload, infinite-loop DoS template, poisoned Ollama `.template`/`.system`, and clean upstream templates.
- **Validation:**
  ```bash
  cargo test -p weightscan-core template::
  ```
  *(Obfuscated hijack detected after rendering; SSTI caught safely; DoS halted by fuel cap; all bundled canonical templates score 0.)*

### Step 5 — Hugging Face & Ollama Connectors, Commit-Drift & Repo Code/README Audit
- **Action:**
  - Implement `repo::hf` (`tree/main?expand=true`, `commits/main`, model metadata, file target selection & Range URL resolution).
  - Implement `repo::ollama` (OCI v2 manifest fetch, typed layer extraction for `.model`/`.template`/`.system`, plus local `~/.ollama/models` inspection).
  - Implement `repo::drift` (corroborated "plant-first, arm-later" scoring: compares weight `lastCommit` vs template/code/README `lastCommit`, escalates severity when combined with template/code findings, suspicious commit messages/authors, or LFS size bumps).
  - Implement `repo::python_audit` (`modeling_*.py` / `trust_remote_code` static checks for `subprocess`, `os.system`, `socket`, `eval`/`exec`, `base64`, dynamic imports) and `repo::markdown` (`README.md` hidden HTML comments, zero-width chars, agent prompt injections).
- **Validation:**
  ```bash
  cargo test -p weightscan-core repo::
  ```
  *(Mock HF server fixtures prove benign official-style post-upload README/tokenizer edits stay Low/Info while armed post-upload template edits hit Critical; live `--ignored` tests validate `hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF` and `ollama://qwen2.5:0.5b`.)*

### Step 6 — Local Remediation (`sanitize` & `reset-template`)
- **Action:**
  - Implement `remediate::sanitize`: truncates verified GGUF or SafeTensors trailing EOF bytes strictly to `expected_eof`, writing to `-o <path>` (or atomic `--in-place` with backup) and re-verifying structure.
  - Implement `remediate::reset_template`: updates `tokenizer.chat_template` inside a GGUF binary by rewriting the KV table and cleanly re-aligning the tensor data section (preserving every tensor byte identically!), or patches `tokenizer_config.json` with the verified canonical upstream template.
- **Validation:**
  ```bash
  cargo test -p weightscan-core remediate::
  ```
  *(Round-trip test: take poisoned GGUF with trailing PE + obfuscated Jinja → run `sanitize` + `reset-template` → re-scan returns 0 findings AND SHA-256 of tensor data section matches original tensor bytes 100%.)*

### Step 7 — Pull-Time Guard, `models.lock`, AI-BOM & Shell Guard Snippets
- **Action:**
  - Implement `lockfile` TOML read/write/merge + JSON AI-BOM security receipt emitter.
  - Implement `pull`: pre-flight scan → policy gate (`--fail-on`, default block on `trust_remote_code`) → download execution + streaming SHA-256 verification + optional `--auto-sanitize` / `--reset-template` → update `models.lock`.
  - Implement `verify`: checks local file SHA-256 & template hashes against `models.lock`; `--check-upstream` queries HF commit SHA / Ollama manifest digest to detect silent upstream re-arms.
  - Implement `guard init`: prints opt-in shell wrapper functions for `ollama`, `hf`, and `llama-cli`.
- **Validation:**
  ```bash
  cargo test -p weightscan-core lockfile:: && cargo test -p weightscan-cli pull_ verify_
  ```
  *(Mock registry tests: poisoned model is blocked with exit `1` and 0 weight bytes downloaded; clean model downloads, writes valid `models.lock`, passes `verify`, then fails `verify --check-upstream` when mock server advances commit SHA.)*

### Step 8 — CLI Reporters (Terminal, JSON, SARIF 2.1.0), End-to-End Tests & Docs
- **Action:**
  - Wire all subcommands in `weightscan-cli`, colorized terminal scorecard (showing bytes transferred & scan duration), JSON report, and SARIF 2.1.0 output.
  - Add `README.md` with install/usage, threat model, exit codes, and `models.lock` examples.
- **Validation:**
  ```bash
  cargo test --workspace
  cargo clippy --workspace -- -D warnings
  cargo run -p weightscan-cli -- scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF
  cargo run -p weightscan-cli -- scan ollama://qwen2.5:0.5b
  cargo run -p weightscan-cli -- scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF --format sarif | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["version"]=="2.1.0" and d["runs"]'
  ```

---

## 6. Risks & Non-Goals

### Key Risks & Mitigations
- **GGML quant type drift:** `llama.cpp` regularly adds new `ggml_type` enum IDs (e.g., `TQ1_0`, `MXFP4`). *Mitigation:* Cover the full current GGML enum table cleanly; if an unknown `ggml_type` ID is encountered, emit an explicit `Info`/`Warning` ("unknown quant type; exact EOF check skipped") instead of crashing or emitting a false Critical tail finding.
- **Large GGUF vocab metadata exceeding initial Range fetch:** Models with 150k–256k token vocabularies (Qwen3, Llama 3, Gemma) have GGUF metadata headers of 5–15 MB before the tensor info table. *Mitigation:* Adaptive chunked `HttpRangeByteSource` reader (starts at 256 KB, doubles buffer / streams sequentially up to a configurable cap like 32 MB only until the tensor table finishes, stopping immediately before tensor data).
- **Template false positives on legitimate agent/tool instructions:** Official Qwen/Llama/DeepSeek templates legitimately contain words like `"tool_call"`, `"function"`, `"system"`. *Mitigation:* Baseline-delta extraction + canonical-template exact/normalized match short-circuit + rule tuning verified against every bundled official template in CI.
- **Private/gated HF repos & rate limits:** Support `HF_TOKEN` env var (stripped on cross-host CDN redirects!) and clear rate-limit error messages with retry-after hints.
- **GGUF template rewrite alignment bug:** Changing `tokenizer.chat_template` length shifts `tensor_data_start`. *Mitigation:* Recompute `align_up(new_header_end, general.alignment)`, preserve every `tensor.offset` verbatim (since GGUF tensor offsets are relative to `tensor_data_start`!), stream-copy the tensor payload verbatim, and verify tensor payload SHA-256 in tests.

### Explicit Non-Goals (v0.1)
- Full Python pickle VM emulation (we do remote structural + opcode + ShadowPickle pattern scanning, not a `fickling` clone).
- Weight-space steganography / LoRA SVD spectral forensics (Brief Option D — cleanly deferred to a future `weightscan-forensics` module).
- GPU-backed behavioral backdoor probing (Brief Option F).
- Hosted public dashboard / continuous Hub crawler (Brief Option E).
- Auto-mutating user dotfiles (`~/.zshrc`) or replacing system binaries in `/opt/homebrew/bin`.

---

## 7. Pre-Mortem ("Shipped v0.1, adoption stalled or users hit bugs — why?")

1. **False positives killed trust on day 1:** Users ran `weightscan scan` on popular clean Qwen/Llama/DeepSeek quants and got noisy "High" alerts because of legitimate post-upload `README.md` edits or official tool-calling prompts. **Design fix baked in:** Corroborated commit-drift scoring + bundled canonical templates tested as 0-finding regression tests in CI.
2. **GGUF header parse failed on 150k-vocab models over HTTP:** Hardcoding a 256 KB Range read truncated `tokenizer.ggml.tokens` arrays on Qwen/Llama 3 models. **Design fix baked in:** Adaptive Range reader that streams header bytes on demand until tensor metadata completes.
3. **`ollama://` broke because templates aren't Jinja:** Feeding Go `text/template` into `minijinja` errored on every Ollama model. **Design fix baked in:** Dedicated safe Go-template subset evaluator + `.system` prompt scanner discovered during live verification.
4. **Someone broke a 20 GB local GGUF with `reset-template`:** In-place rewrite crashed mid-copy. **Design fix baked in:** Non-destructive `-o <path>` default and atomic temp-file + tensor-SHA-256 verification.

---

## 8. Finalized Contract Decisions

1. **`weightscan pull hf://...` download backend (Confirmed):** Native Rust streaming HTTP download into `--out-dir` by default (zero external CLI dependency, streaming SHA-256 verification + optional on-the-fly tail stripping), with an optional `--use-hf-cli` flag to delegate into `~/.cache/huggingface` via `hf download`. For `ollama://`, delegate to `ollama pull` after pre-flight passes.
2. **License (Confirmed):** `Apache-2.0`.
