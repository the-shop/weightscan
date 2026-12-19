# weightscan

**Zero-download malware scanner, sandboxed chat-template fuzzer, and pull-time guard for open-weight AI models.**

`weightscan` inspects multi-gigabyte Hugging Face repos, Ollama/OCI registry images, and local checkpoints in seconds—transferring only headers, offset tables, and anomalous byte ranges via HTTP `Range`—before your runtime or coding agent touches them.

---

## Featured Audit: Hugging Face Top-1,000 (2026-12-09)

[![Top 1,000 Hugging Face Zero-Download Security Audit](runs/2026-12-09-hf-top1000/deck-light.png)](runs/2026-12-09-hf-top1000/README.md)

We swept the **top 1,000 Hugging Face models** (500 trending + 500 by 30-day downloads) without downloading full weights—inspecting **4,063 artifacts totaling 15.01 TiB (16.50 TB)** while transferring only **5.84 GiB (99.96% saved)** in **232 seconds**—and validated every headline finding with 3 independent checks (Python `ast`, live HF REST API, and stdlib `pickletools`):

- **0** GGUF/SafeTensors trailing-byte malware payloads, **0** poisoned Jinja/Go chat templates, **0** malicious pickles.
- **4** major `trust_remote_code` OCR/SVG models (**6.73M** 30-day / **60.24M** all-time downloads) passing raw VLM output straight into Python `eval()`.

Read the full triaged report, pinned commit SHAs, and raw JSONL log in [`runs/2026-12-09-hf-top1000/`](runs/2026-12-09-hf-top1000/README.md) (index: [`runs/README.md`](runs/README.md)).

---

## What It Catches

| Attack Vector | How `weightscan` Detects It |
| :--- | :--- |
| **GGUF & SafeTensors Trailing / Inter-Tensor Smuggling** | Parses exact tensor offset tables over HTTP `Range` or local disk (GGUF v2/v3 including `n_tensors == 0` split shards & GGML quant types up through `NVFP4`/`Q1_0`/`Q2_0`/`F8_E4M3` [40–43]; SafeTensors JSON offsets including extensionless Ollama-v2 `.tensor` blobs). Carves EOF tails and inter-tensor gaps (head+tail sampling) for PE/ELF/Mach-O/Fat Mach-O/ZIP/7z/RFC 1952 Gzip/scripts + Shannon entropy, and flags overlapping tensors (`WS-GGUF-007`, `WS-ST-003`) and offset/shape overflows. |
| **Zero-Code Obfuscated Chat-Template Agent Hijacks** | Evaluates Jinja2 templates inside a fuel- and memory-capped Rust [`minijinja`](https://github.com/mitsuhiko/minijinja) sandbox (streaming `CappedWriter`, recursion cap `64`, zero Python runtime) across 26 adversarial coding-agent, tool, date, and keyword scenarios; inspects partial output even on `OutOfFuel` / `raise_exception`; subtracts scenario inputs safely to score only template-injected commands, URLs, covert extra system blocks (`WS-TMPL-008`), stealth directives, and BiDi/ZWJ/Unicode-tag steganography. Ships 9 canonical templates (`qwen2.5`, `qwen3`, `llama3`, `mistral`, `gemma2`, `deepseek_r1`, `phi3`, `glm5`, `chatml`). |
| **Ollama v1/v2 & Custom OCI Registries** | Fetches OCI v2 manifests from `registry.ollama.ai` or custom registries (`ollama://host:port/ns/model:tag`), strictly validates OCI digests, audits `.template` (expanded Go `text/template` evaluator supporting `else if` chains, `with`, `range..else`, `define`, pipelines, `print`/`printf`, and `\xNN` escapes), `.system`, and multi-template `.json` layers, and Range-scans both `.model` GGUF and `.tensor` SafeTensors blobs. |
| **Jinja2 SSTI & Template DoS** | Static SSTI gadget detection (`__class__`, `__globals__`, `|attr(...)` concat/escape bypasses, `\xNN` hex-escaped dunders, `cycler`, etc.) + hard execution fuel, nesting, and output caps (`WS-TMPL-003`, `WS-TMPL-005`). |
| **PyTorch ZIP / 7z Polyglots & Remote `data.pkl` RCE** | Reads ZIP EOCD + Central Directory (incl. ZIP64) remotely to catch NullifAI 7z wrappers, prepended/appended polyglots, path-normalized duplicate entries, LFH-vs-CD differentials, and DEFLATE bombs; selectively fetches `archive/data.pkl` (or raw protocol 0–5 pickle streams) and runs a typed Pickle VM (`PUT`/`GET`/`MEMOIZE` memo tracking, Python escape decoding, `EXT1/2/4`, ShadowPickle indicators). Distinguishes benign Ultralytics `getattr(Detect, 'forward')` (`WS-PKL-003` Low) via default-deny per-push accounting while keeping all malicious/trojanized `getattr` Critical (`WS-PKL-001`). |
| **`trust_remote_code` & Model-Card Prompt Injection** | Multiline UTF-8-safe lexical Python auditor skipping docstrings/doctests/comments while catching f-string `{eval(...)}` expressions, `eval`/`exec`/`builtins.eval`/`getattr(..., 'eval')`, `subprocess`, `os.system`/`exec*`, `importlib`, `pickle`/`dill`/`marshal.loads`, `ctypes`, `socket`, and `base64` payloads (with safe indent-0 top-level `def eval()` awareness); fence-aware `README.md` scanner for closed & unclosed `<!--` comments, hidden CSS/HTML tags, CommonMark link-ref comments, image exfil, and BiDi/Tag Unicode steganography. |
| **"Plant-First, Arm-Later" Supply-Chain Drift** | Corroborated Hugging Face commit-history audit (`WS-DRIFT-001`–`003` with divergent `.py` author attribution) + TOCTOU-safe commit-SHA-pinned pulls recorded in `models.lock`. |

See the complete rule catalog and risk-scoring model in [`docs/RULES.md`](docs/RULES.md).

---

## Build & Install

```bash
cargo build --release
# Binary at target/release/weightscan
```

Requires Rust (edition 2024 toolchain).

---

## Authentication & Token Discovery

For gated/private Hugging Face repositories or higher Hub API rate limits, `weightscan` resolves tokens automatically in this order (and never prints tokens or forwards `Authorization` headers across cross-origin CDN redirects):

1. `HF_TOKEN` environment variable
2. `HUGGING_FACE_HUB_TOKEN` environment variable
3. `$HF_HOME/token` (if `HF_HOME` is set), otherwise `~/.cache/huggingface/token`

Gated artifacts returning HTTP `401`/`403` across all formats (GGUF, SafeTensors, PyTorch `.pt`/`.bin`, JSON, Python, Markdown) emit unified `WS-AUTH-001` notices rather than parse errors.

---

## Quickstart & CLI Reference

```bash
# Zero-download pre-flight scan of Hugging Face or Ollama models (<3s)
weightscan scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF
weightscan scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf
weightscan scan ollama://qwen2.5:0.5b
weightscan scan ollama://localhost:5000/org/custom-model:v1

# Scan local model files, recursive directories (symlink-loop safe), Modelfiles, or tokenizer_config.json
weightscan scan ./model.gguf
weightscan scan ./models-dir --format sarif --fail-on high

# Unified diff against verified canonical upstream templates
weightscan diff-template hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF --family qwen2.5

# Audit Hugging Face commit timeline for post-upload mutations
weightscan audit-history hf://Qwen/Qwen2.5-0.5B-Instruct --format json

# Heal an infected local GGUF or SafeTensors file (atomic RAII temp commit; bit-for-bit identical tensors)
weightscan sanitize ./infected.gguf -o ./clean.gguf --reset-template --family qwen2.5
weightscan reset-template ./poisoned.gguf -o ./clean.gguf --family chatml

# Safe pull-time guard (commit-SHA pinned, path-traversal safe) + models.lock + AI-BOM receipt
weightscan pull hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf --out-dir ./models
weightscan verify --lockfile models.lock --check-upstream

# Opt-in flag-aware shell wrappers for ollama, hf, and llama-cli (prints snippet; never mutates dotfiles)
weightscan guard --shell zsh   # also supports --shell bash and --shell fish

# Generate inert synthetic clean & malicious fixtures to test locally
weightscan fixtures --out-dir ./demo-fixtures
weightscan scan ./demo-fixtures/infected_tail_and_template.gguf

# Zero-download sweep of the top N Hugging Face models by popularity + trending activity (resumable)
weightscan scan-hub --limit 1000 --sort blended --concurrency 6 \
  --output reports/hf-top1000.jsonl \
  --summary reports/hf-top1000-summary.md \
  --resume
```

---

## Security & Hardening Guarantees

- **Bounded HTTP & memory safety:** All `Range` (`206`), fallback `200 OK`, error bodies, HF API JSON responses, local text reads, and DEFLATE decompressions are strictly size-capped via streaming readers; redirects are bounded (`<= 10`), scheme-checked (`http`/`https`), and strip `Authorization` on cross-origin hops.
- **No TOCTOU or path traversal on `pull`:** Hugging Face pulls pin to the exact scanned commit SHA (refusing unpinned floating refs), reject path traversal / symlink escapes (`safe_join_under`), verify SHA-256 digests (including under `--use-hf-cli`), and commit files, lockfiles, and receipts atomically via `NamedTempFile` + `sync_all()` + `persist()`.
- **Clean machine output:** `--format json` and `--format sarif` emit strictly valid JSON / SARIF 2.1.0 (with deduplicated `driver.rules`, valid `ruleIndex`, `startLine >= 1`, and RFC 3986 URIs) on stdout; diagnostics go to stderr.
- **Safe risk-score calibration:** Low-only findings cap at `Advisory` (`<= 24`) and Medium-only findings cap at `Suspicious` (`<= 59`), preventing accumulation of low-severity advisories from escalating to `Malicious`.

---

## Continuous Hugging Face Top-1,000 Monitoring

This repository includes two GitHub Actions workflows with least-privilege `contents: read` permissions:

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — runs `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` on every push and PR.
- [`.github/workflows/hf-top1000-scan.yml`](.github/workflows/hf-top1000-scan.yml) — runs `weightscan scan-hub --limit 1000 --sort blended` weekly (or on demand via **Actions → Run workflow** with safely `env:`-bound inputs), posts the Markdown summary to the GitHub Job Summary, and uploads JSONL + Markdown artifacts. Add an optional `HF_TOKEN` repository secret for higher Hub rate limits.

---

## Testing & Verification

```bash
# Lint (zero warnings enforced)
cargo clippy --workspace --all-targets -- -D warnings

# Offline unit + CLI E2E test suite (100 tests: 96 weightscan-core + 4 weightscan-cli)
cargo test --workspace

# Live zero-download integration tests against Hugging Face Hub & Ollama Registry (4 tests)
cargo test --workspace -- --ignored
```

---

## Exit Codes

- `0` — Passed (no findings at or above `--fail-on`, default `high`)
- `1` — Policy violation, blocked pull, `--fail-on-malicious` hit in `scan-hub`, or `models.lock` verification drift/tamper
- `2` — Invalid CLI flags/arguments, operational, network, or parse error

---

## Documentation

- [`docs/RULES.md`](docs/RULES.md) — Complete `WS-*` detection rule catalog & risk-scoring model
- [`runs/README.md`](runs/README.md) — Dated Hugging Face Hub scan archives (latest: [`2026-12-09-hf-top1000`](runs/2026-12-09-hf-top1000/README.md))
- [`CHANGELOG.md`](CHANGELOG.md) — Release and hardening history
- [`PLAN.md`](PLAN.md) — Architecture & design decisions log

---

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) ([the-shop/mitnc](https://github.com/the-shop/mitnc)).
