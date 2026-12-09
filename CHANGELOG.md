# Changelog

All notable changes to `weightscan` are documented here.

## [Unreleased] — 2026-12-09 (Hardening & Hub Audit Release)

### Added
- **Dated Hugging Face Top-1,000 Scan Archive ([`runs/2026-12-09-hf-top1000/`](runs/2026-12-09-hf-top1000/README.md)):** Full zero-download sweep covering 1,000 top blended HF models (4,063 artifacts / 15.01 TiB scanned in 5.84 GiB, 99.96% saved) with 3× independent verification (`Python ast`, live HF REST API, and stdlib `pickletools`), raw `hf-top1000.jsonl`, `summary.md`, and light-mode 16:9 deck graphic.
- **Documentation:** Added [`docs/RULES.md`](docs/RULES.md) complete `WS-*` rule reference and expanded [`README.md`](README.md).
- **GGML Quantization Types 40–43:** Added verified upstream layouts `NVFP4` (40), `Q1_0` (41), `Q2_0` (42), and `F8_E4M3` (43) in `formats/gguf.rs`.
- **Custom OCI / Ollama Registry Support:** Added `ollama://host:port/ns/model:tag` parsing and routing in `repo/ollama.rs`.
- **64 New Unit & E2E Tests:** Expanded workspace test suite from 36 to **100 tests** (96 `weightscan-core` + 4 `weightscan-cli`) plus 4 live HF/Ollama network integration tests.

### Security & Bug Fixes
- **GitHub Actions (`.github/workflows/hf-top1000-scan.yml`, `ci.yml`):** Eliminated CWE-78 script injection via `workflow_dispatch` inputs by routing all parameters through `env:` and added least-privilege `permissions: contents: read`.
- **Lockfile & Pull Guard (`lockfile/pull.rs`, `lockfile/mod.rs`, `lockfile/guard.rs`):** Blocked remote path traversal and symlink escape (`safe_join_under`), refused floating-branch HF pulls without a pinned commit SHA, added SHA-256 verification under `--use-hf-cli`, added post-pull Ollama manifest digest re-checks, capped redirects (`<= 10`), switched to RAII atomic `NamedTempFile` writes, and hardened POSIX & Fish shell guards (`ollama`, `hf`, `llama-cli`) against flag/argument injection.
- **Format Parsers & Binary Carving (`carving/`, `formats/gguf.rs`, `formats/safetensors.rs`, `formats/zip_pickle.rs`, `formats/modelfile.rs`):**
  - Fixed UTF-8 char-boundary panic on binary payloads surrounding IOCs in `carving/mod.rs` and added Fat Mach-O / RFC 1952 Gzip carving.
  - Fixed `WS-GGUF-006` false positive on valid `n_tensors == 0` split-shard GGUF files (matching `llama.cpp`), closed dimension/offset overflow bypasses, forged `general.alignment` OOM, forged `ARRAY` CPU DoS, duplicate/oversized chat template bypasses, and overlapping tensors (`WS-GGUF-007`).
  - Closed SafeTensors shape/offset overflow bypasses, non-object `__metadata__` bypass, and inverted-interval cursor bugs.
  - Hardened Pickle VM across protocols 0–5 (`PUT`/`GET`/`MEMOIZE` memo tracking, Python `\xNN`/`\uNNNN` escape decoding, `EXT1/2/4`, oversized `BINUNICODE8`, proto-0 raw pickles, DEFLATE bomb defense, ZIP64 overflow checks, LFH-vs-CD differentials) and added default-deny per-push Ultralytics `getattr(Detect, 'forward')` precision (`WS-PKL-003` Low advisory).
- **HTTP & Remediation (`io/http_range.rs`, `io/mod.rs`, `io/local.rs`, `remediate/`):** Bounded streaming reads for `200 OK`, `206`, error bodies, and HF API JSON responses to eliminate OOM vectors; switched remediation to RAII `NamedTempFile` (`O_EXCL` + `sync_all` + atomic `persist`) and hardened GGUF template rewrites.
- **Template Sandboxes, Python/Markdown Auditors & Drift (`template/`, `repo/python_audit.rs`, `repo/markdown.rs`, `repo/drift.rs`):**
  - Fixed Jinja UTF-8 truncation & `strftime_now` panics; streamed rendering via `CappedWriter` so partial output before `OutOfFuel`/`raise_exception` is audited; expanded Go `text/template` evaluator (`else if`, `with`, `range..else`, `define`, `print`/`printf`, `\xNN` escapes, caps).
  - Fixed `"bash"` tool-name stripping bypass, ZWJ/single-BiDi evasion, `|attr(...)`/hex SSTI evasion, `json-schema.org` host spoofing, and GLM-5 `Reasoning Effort` suffix spoofing.
  - Replaced single-line Python string stripping with a multiline UTF-8-safe lexical scanner (fixing triple-quote parity, f-string `{eval(...)}`, and `def foo(): eval(...)` bypasses while eliminating docstring/doctest `WS-CODE-002` and top-level `def eval()` FPs).
  - Closed unclosed `<!--` Markdown comments, hidden CSS/HTML tags, and image-exfil vectors; prioritized divergent `.py` files + authors in `WS-DRIFT-002` and prevented Day-0 `.gguf` findings from falsely escalating later clean `README.md` edits to `WS-DRIFT-001`.
- **HF/Ollama Clients, Hub Crawler, SARIF & CLI (`repo/hf.rs`, `repo/ollama.rs`, `repo/hub_crawl.rs`, `scan.rs`, `model.rs`, `report/sarif.rs`, `weightscan-cli/`):**
  - Added automatic `~/.cache/huggingface/token` fallback, RFC 3986 URL encoding for HF paths/revisions, unified `WS-AUTH-001` across all 9 gated artifact types, and strict OCI digest validation (`validate_oci_digest`).
  - Made local directory scans recursive, symlink-loop-safe, and non-UTF-8-resilient; made `scan-hub --resume` crash-resilient against truncated non-UTF-8 lines and escaped Markdown summary tables.
  - Fixed SARIF 2.1.0 `ruleIndex`, `startLine >= 1`, and URI encoding; capped Low/Medium score escalation; eliminated terminal UTF-8 slice panics and pre-validated CLI flags.

## [0.2.0] — 2026-12-09

- Initial public release of `weightscan` (`weightscan-core` + `weightscan-cli`, Apache-2.0): zero-download HTTP `Range` scanner for GGUF, SafeTensors, PyTorch ZIP/7z/pickle, Ollama v1/v2 manifests, sandboxed `minijinja` + Go-template chat-template fuzzer, canonical template differ, non-destructive GGUF/SafeTensors remediation, pull-time guard + `models.lock`, SARIF 2.1.0 reporting, inert synthetic fixtures, and `scan-hub` Top-1,000 crawler.
