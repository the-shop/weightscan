# weightscan

**Zero-download malware scanner, sandboxed chat-template fuzzer, and pull-time guard for open-weight AI models.**

`weightscan` inspects multi-gigabyte Hugging Face repos, Ollama registry images, and local checkpoints in seconds—transferring only headers, offset tables, and anomalous byte ranges via HTTP `Range`—before your runtime or coding agent touches them.

## What It Catches

| Attack Vector | How `weightscan` Detects It |
| :--- | :--- |
| **GGUF & SafeTensors Trailing / Inter-Tensor Smuggling** | Parses exact tensor offset tables (GGUF v2/v3 full GGML quant table & SafeTensors JSON offsets, including extensionless Ollama-v2 `application/vnd.ollama.image.tensor` blobs) over HTTP `Range` or local disk, carves EOF tails and inter-tensor gaps for PE/ELF/Mach-O/ZIP/7z/scripts + entropy. |
| **Zero-Code Obfuscated Chat-Template Agent Hijacks** | Evaluates Jinja2 templates inside a fuel-capped Rust [`minijinja`](https://github.com/mitsuhiko/minijinja) sandbox (zero Python runtime) across 26 adversarial coding-agent, tool, date, and keyword scenarios; subtracts scenario inputs to score only template-injected commands, URLs, covert extra system blocks (`WS-TMPL-008`), stealth directives, and Unicode steganography. Includes canonical templates for Qwen2.5/3, Llama 3, Mistral, Gemma 2/3, DeepSeek-R1, Phi-3/4, GLM-5, and ChatML. |
| **Ollama v1 & v2 Registry / Local Blobs** | Fetches OCI v2 manifests from `registry.ollama.ai`, audits `.template` (safe Go `text/template` subset evaluator), `.system`, and `.json` chat templates, AND Range-scans both `.model` GGUF blobs and Ollama-v2 `.tensor` SafeTensors blobs before pulling. |
| **Jinja2 SSTI & Template DoS** | Static SSTI gadget detection (`__class__`, `__globals__`, `cycler`, etc.) + hard execution fuel & output caps. |
| **PyTorch ZIP / 7z Polyglots & Remote `data.pkl` RCE** | Reads ZIP EOCD + Central Directory remotely to detect NullifAI 7z wrappers, prepended/appended polyglots, duplicate/shadowed entries, and selectively fetches only `archive/data.pkl` to scan pickle opcodes & ShadowPickle indicators. |
| **`trust_remote_code` & Model-Card Prompt Injection** | Static audit of bundled `*.py` files (`os.system`, `subprocess`, `eval`/`exec`, `socket`, `base64`, miners) + `README.md` hidden HTML comments & Unicode tag steganography. |
| **"Plant-First, Arm-Later" Supply-Chain Drift** | Corroborated Hugging Face commit-history audit + TOCTOU-safe revision-pinned pulls recorded in `models.lock`. |

## Build & Install

```bash
cargo build --release
# Binary at target/release/weightscan
```

## Quickstart

```bash
# Zero-download pre-flight scan of Hugging Face or Ollama models (<3s)
weightscan scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF
weightscan scan hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf
weightscan scan ollama://qwen2.5:0.5b

# Scan local model files, directories, Modelfiles, or tokenizer_config.json
weightscan scan ./model.gguf
weightscan scan ./model.gguf --format sarif --fail-on high

# Unified diff against verified canonical upstream templates
weightscan diff-template hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF --family qwen2.5

# Audit Hugging Face commit timeline for post-upload mutations
weightscan audit-history hf://Qwen/Qwen2.5-0.5B-Instruct

# Heal an infected local GGUF (strip trailing bytes + reset template cleanly, bit-for-bit identical tensors)
weightscan sanitize ./infected.gguf -o ./clean.gguf --reset-template --family qwen2.5

# Safe pull-time guard + reproducible models.lock + AI-BOM receipt
weightscan pull hf://Qwen/Qwen2.5-0.5B-Instruct-GGUF:qwen2.5-0.5b-instruct-q4_k_m.gguf --out-dir ./models
weightscan verify --lockfile models.lock --check-upstream

# Opt-in shell wrappers for ollama, hf, and llama-cli (prints snippet; never mutates dotfiles)
weightscan guard --shell zsh

# Generate inert synthetic clean & malicious fixtures to test locally
weightscan fixtures --out-dir ./demo-fixtures
weightscan scan ./demo-fixtures/infected_tail_and_template.gguf

# Zero-download sweep of the top 1,000 Hugging Face models by popularity + trending activity
weightscan scan-hub --limit 1000 --sort blended --concurrency 6 \
  --output reports/hf-top1000.jsonl \
  --summary reports/hf-top1000-summary.md \
  --resume
```

## Continuous Hugging Face Top-1000 Monitoring

This repository ships with a GitHub Actions workflow (`.github/workflows/hf-top1000-scan.yml`) that runs `weightscan scan-hub --limit 1000 --sort blended` on a weekly schedule (or on-demand via **Actions → Run workflow**), writing the Markdown summary directly to the GitHub Job Summary and uploading the full JSONL + Markdown report as artifacts. Add an optional `HF_TOKEN` repository secret for higher Hugging Face API rate limits.

## Exit Codes

- `0` — Passed (no findings at or above `--fail-on`, default `high`)
- `1` — Policy violation, blocked pull, or `models.lock` verification drift/tamper
- `2` — Operational, network, or parse error

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
