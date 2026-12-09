# Hugging Face Top-1,000 Zero-Download Security Audit — 2026-12-09

![Top 1,000 Hugging Face Zero-Download Security Audit](./deck-light.png)

## Executive Summary

On **2026-12-09**, `weightscan` (`v0.2.0`) scanned the **top 1,000 Hugging Face Hub model repositories** (`sort=blended`: 500 top trending + 500 top by 30-day downloads, deduplicated) without downloading full model weights, followed by **3 independent verification checks** (direct Python `ast` & dataflow audit, live Hugging Face REST API recomputation, and independent `zipfile` + `pickletools` HTTP-Range disassembly).

| Metric | Verified Value |
| :--- | :--- |
| **Date (UTC)** | `2026-12-09` (`2026-12-09T17:15:45Z`) |
| **Repositories Scanned** | **1,000 unique repos** (`500` trending + `500` popularity; `0` errors) |
| **Access Breakdown** | `941` fully accessible non-gated · `59` gated weight repos (`58/59` still had public metadata/trees scanned; `12` repos had 0 scannable artifacts) |
| **Artifacts Inspected** | **4,063 files** totaling **15.01 TiB** (`16,501,876,304,943` bytes / `16.50 TB`) |
| **Network Transferred** | **5.84 GiB** (`6,268,559,670` bytes) — **99.96% bandwidth saved** |
| **Wall-Clock Duration** | **232 seconds** |
| **Raw Scanner Verdicts** | `906 CLEAN` · `0 ADVISORY` · `74 SUSPICIOUS` · `20 MALICIOUS` |
| **Weight / Template / Pickle Malware** | **0** GGUF/SafeTensors trailing-byte payloads · **0** poisoned Jinja/Go templates · **0** malicious pickles |
| **Verified Security Vulnerabilities** | **4** `trust_remote_code` OCR/SVG repos calling raw Python `eval()` on VLM outputs (**6.73M** 30-day / **60.24M** all-time downloads) |

> **Scope note:** `15.01 TiB` is the exact byte total of the `4,063` artifacts inspected under `weightscan`'s per-repo file cap (not every quantization shard in multi-quant repos). Additionally, `29` repos contained newer GGML quantization type IDs (`WS-GGUF-004`), for which headers and chat templates were scanned while exact EOF layout verification was skipped.

---

## Verified Findings: Copy-Pasted `eval()` on Raw VLM Output (4 Repos)

Direct source inspection and Python `ast` parsing against pinned `HEAD` commits confirmed **4 related OCR/SVG repositories** passing raw model output directly into Python's `eval()` inside `trust_remote_code` custom model scripts:

| # | Repository | Pinned `HEAD` SHA | Last 30-Day Downloads | All-Time Downloads | `eval()` Sinks | Code Similarity vs DeepSeek-OCR | `README.md` sets `save_results=True`? |
| :-: | :--- | :--- | ---: | ---: | :---: | :---: | :---: |
| 1 | [deepseek-ai/DeepSeek-OCR](https://huggingface.co/deepseek-ai/DeepSeek-OCR) | `9f30c71f441d` | 1,979,242 | 40,718,709 | **7** (`L65`, `L1000/1002/1005`, `L1013/1014`, `L1029`) | Origin (`1,037` LOC) | **Yes** (`L96`) |
| 2 | [baidu/Unlimited-OCR](https://huggingface.co/baidu/Unlimited-OCR) | `17613a82366d` | 4,368,699 | 18,678,676 | **7** (`L66`, `L1094/1096/1099`, `L1107/1108`, `L1123`) | `82.3%` (`1,294` LOC) | **Yes** (`L104/116/142`) |
| 3 | [baidu/Unlimited-OCR-2](https://huggingface.co/baidu/Unlimited-OCR-2) | `cb16b920ec22` | 352,536 | 813,873 | **1** (`L120`) | `53.4%` (`1,228` LOC) | **Yes** (`L107/114`) |
| 4 | [baidu/Unlimited-SVG](https://huggingface.co/baidu/Unlimited-SVG) | `b639846504cd` | 33,180 | 33,180 | **7** (`L65`, `L1000/1002/1005`, `L1013/1014`, `L1029`) | `99.1%` (`1,037` LOC) | No (`eval_mode=True`) |
| | **Combined (4 repos)** | | **6,733,657** | **60,244,438** | | | **3 of 4 in README quickstart** |

### Exact Vulnerable Code Paths

1. **Path 1 (all 4 repos)** — unrestricted `re.DOTALL` capture group `(.*?)` in `re_match()` flows straight into `eval(ref_text[2])`:
   ```python
   # modeling_deepseekocr.py L45, L65 (and modeling_unlimitedocr.py / modeling_unlimitedsvg.py)
   pattern = r'(<\|ref\|>(.*?)<\|/ref\|><\|det\|>(.*?)<\|/det\|>)'
   matches = re.findall(pattern, text, re.DOTALL)
   ...
   cor_list = eval(ref_text[2])
   ```
2. **Path 2 (`DeepSeek-OCR`, `Unlimited-OCR`, `Unlimited-SVG`; removed in `Unlimited-OCR-2`)** — raw decoded VLM output string evaluated 3× whenever `'line_type'` appears anywhere in `outputs`:
   ```python
   # modeling_deepseekocr.py L998-1005
   if 'line_type' in outputs:
       lines = eval(outputs)['Line']['line']
       line_type = eval(outputs)['Line']['line_type']
       endpoints = eval(outputs)['Line']['line_endpoint']
   ```

### Reachability & Remediation
- **Trigger conditions:** Requires loading with Hugging Face `transformers` (`trust_remote_code=True`) and calling `model.infer(..., save_results=True)` (the exact quickstart snippet in the `README.md` of `DeepSeek-OCR`, `Unlimited-OCR`, and `Unlimited-OCR-2`), combined with adversarial/injected document text or model output matching either path.
- **Not affected:** Serving via `vLLM` or running `model.infer(..., save_results=False)`.
- **Recommended fix:** Replace `eval(...)` with `ast.literal_eval(...)` (or strict JSON/coordinate parsing).
- **Prior public discussion:** `baidu/Unlimited-SVG` had an open community thread ([#1](https://huggingface.co/baidu/Unlimited-SVG/discussions/1), `2026-12-01`) noting `eval()` in `modeling_unlimitedsvg.py`.

---

## Independent Verification Exclusions (False Positives / Non-Exploitable Flags)

To avoid over-reporting, all remaining raw `MALICIOUS` (`16/20`) and `SUSPICIOUS` (`74`) flags were independently triaged:

- **`ZhengPeng7/BiRefNet` (`HEAD e2bf8e4460fc`, 768K 30d / 22.0M all-time) — Excluded from `eval()` RCE:** Python `ast` and source inspection confirmed `BiRefNet.__init__` (`birefnet.py` `L1998`) calls `self.config = Config()`, a hardcoded internal class (`L8–95`) rather than untrusted `config.json` inputs (`BiRefNet_config.py` only passes `bb_pretrained`). *(Note: `handler.py` `L115–118` performs `os.path.isfile(image_src)` / `requests.get(image_src)` if deployed as a Hugging Face Inference Endpoint — SSRF/file-check hygiene, not `eval()` RCE.)*
- **`Bingsu/adetailer` (7.45M 30d / 371.6M all-time) — Confirmed Benign Ultralytics Pickle Artifact:** Independent stdlib `zipfile` + `pickletools.genops` HTTP-Range disassembly across all 12 `.pt` files confirmed all 4 `-seg.pt` flags (`deepfashion2_yolov8s-seg.pt`, `person_yolov8{n,s,m}-seg.pt`) invoke the exact benign method lookup `getattr(ultralytics.nn.modules.head.Detect, 'forward')` — zero malicious opcodes, though still legacy `.pt` pickle format rather than SafeTensors.
- **10 repos with bundled helper/example/build/launcher scripts** (`nvidia/bigvgan_v2_*` CUDA JIT `load.py`, `MiniMaxAI/MiniMax-H3-Image` API `examples/*.py`, `XHToken/Spark-X2.6-4B-GGUF` quickstart, `AtomicChat/Inkling-2-Mini-Hermes-Agent-LoRA` repro script, `soketlabs/EKA-1` vLLM hotpatch, `PramaLLC/BEN3`, `cloud0day3/spero-1` ffmpeg wrapper, `antdigital-ai/LingDT-Decision-Fast-1.0` launcher, `sliderforthewin/Looped-Qwen3.8-27B` `sysctl` helper) — non-malicious auxiliary scripts.
- **4 repos flagged by pre-fix scanner precision rules** (`DavidAU/Qwen3.8-27B-...` plain zero-width spaces in `README.md`, `FunAudioLLM/Qwen-Audio-3.1-Jev*` string-literal `"requires eval()"`, `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` self-defined `def eval(args):`) — fixed in `153315f` and `ed89bbf`.
- **74 `SUSPICIOUS` repos:** `44` pure `WS-CODE-003` (`config.json` `auto_map` advisory), `15` `WS-CODE-002` (multimodal `requests.get`/`base64` handlers & doctests), `13` `WS-DRIFT-002` (post-weight team edits), `2` `WS-GGUF-006` (split-shard GGUF unaligned EOF).

> **Scanner hardening follow-up (`ed89bbf`):** Historical numbers above reflect the `v0.2.0` sweep as recorded on `2026-12-09`. Follow-up hardening in commit `ed89bbf` resolved and live-verified all real-world precision edge cases surfaced by this run: `unsloth` `n_tensors == 0` split-shard `WS-GGUF-006` (`clean 0`), `unsloth/Inkling-2-Mini-GGUF` GGML quant types 40/42 (`clean 0`, 0 `WS-GGUF-004`), `Bingsu/adetailer` benign Ultralytics `getattr` (`WS-PKL-003` Low advisory), `microsoft/Florence-2-base` `L2712` doctest (`0 WS-CODE-002`), `cross-encoder/mmarco-mMiniLMv2-L12-H384-v1` top-level `def eval(args):` (`clean 0`), and `facebook/sam3` gated `.pt` (`WS-AUTH-001`, 0 `WS-ZIP-ERR`).

---

## Run Artifacts

- [`summary.md`](./summary.md) — Raw Markdown summary emitted directly by `weightscan scan-hub`
- [`hf-top1000.jsonl`](./hf-top1000.jsonl) — Full machine-readable per-repo scan log (1,000 JSONL records, `855 KB`)
- [`deck-light.png`](./deck-light.png) — 16:9 light-mode summary slide (`3200×1800` PNG)
