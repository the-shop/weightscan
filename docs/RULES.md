# `weightscan` Detection Rules & Risk Scoring

Every finding emitted by `weightscan` carries a stable rule ID (`WS-*`), severity (`info`, `low`, `medium`, `high`, `critical`), confidence, category, artifact location, and evidence snippets. All rules serialize to terminal, JSON, and SARIF 2.1.0 outputs.

---

## Risk Scoring & Verdicts

Findings aggregate into a `0–100` risk score mapped to four verdicts:

| Verdict | Score Range | Notes |
| :--- | :---: | :--- |
| **`CLEAN`** | `0` | No Low+ findings (`Info` notices contribute `0` points) |
| **`ADVISORY`** | `1–24` | Low-only findings are capped at `24` (cannot escalate to `SUSPICIOUS` or `MALICIOUS`) |
| **`SUSPICIOUS`** | `25–74` | Medium-only findings are capped at `59` (cannot escalate to `MALICIOUS`) |
| **`MALICIOUS`** | `75–100` | Requires at least one `Critical` (`85`) or multiple `High` (`60`+) findings |

Policy enforcement (`--fail-on <low|medium|high|critical>`, default `high`) exits with code `1` whenever any finding meets or exceeds the threshold.

---

## Rule Catalog

### GGUF Binary & Metadata Integrity (`formats/gguf.rs`)

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-GGUF-001` | `Critical` / `High` / `Medium` | `TrailingPayload` | Non-zero payload bytes appended past declared GGUF tensor EOF (severity scales with carved executable/archive/script signatures & entropy). |
| `WS-GGUF-002` | `Low` | `InterTensorGap` | Excessive zero-filled gap before a tensor exceeding normal alignment padding. |
| `WS-GGUF-003` | `Critical` / `High` / `Medium` | `InterTensorGap` | Non-zero data hidden in an inter-tensor gap (head+tail sampled for gaps >64 KiB). |
| `WS-GGUF-004` | `Info` | `ParseWarning` | Unknown GGML tensor quantization type ID encountered; exact EOF layout check skipped while header/template checks still run. |
| `WS-GGUF-005` | `Critical` / `High` | `ContainerPolyglot` / `TemplateHijack` / `TrailingPayload` | Duplicate `tokenizer.chat_template` keys, oversized (>1 MiB) chat template metadata, or carved payload hidden inside a large GGUF metadata string. |
| `WS-GGUF-006` | `Medium` | `IntegrityMismatch` | Truncated GGUF file smaller than declared tensor layout (supports `n_tensors == 0` split shards and unpadded final tensor EOF per `llama.cpp`). |
| `WS-GGUF-007` | `High` | `ContainerPolyglot` | Overlapping tensor byte-offset intervals in GGUF tensor table. |
| `WS-GGUF-ERR` | `Medium` | `ParseWarning` | Failed to parse GGUF header/layout (e.g., forged alignment, dimension overflow, corrupt header). |

### SafeTensors Binary & Metadata Integrity (`formats/safetensors.rs`)

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-ST-001` | `Critical` / `High` / `Medium` | `TrailingPayload` | Non-zero payload bytes appended past declared SafeTensors EOF. |
| `WS-ST-002` | `Critical` / `High` / `Medium` | `InterTensorGap` | Non-zero data hidden in an inter-tensor hole (head+tail sampled for holes >64 KiB). |
| `WS-ST-003` | `High` | `ContainerPolyglot` | Overlapping tensor byte-offset intervals in SafeTensors header. |
| `WS-ST-004` | `High` | `PromptInjection` | Suspicious payload, script, or prompt-injection directive inside `__metadata__`. |
| `WS-ST-005` | `High` / `Medium` | `IntegrityMismatch` | Inverted tensor offsets (`end < start`), shape/offset integer overflow, truncated data span, or non-object `__metadata__`. |
| `WS-ST-006` | `Low` | `InterTensorGap` | Excessive zero-filled inter-tensor hole (>4096 bytes). |
| `WS-ST-ERR` | `Medium` | `ParseWarning` | Failed to parse SafeTensors header. |

### Chat Template Fuzzing & Static Audit (`template/`)

Applies to GGUF `tokenizer.chat_template*`, `tokenizer_config.json`, `chat_template.json`, standalone `*.jinja`, Ollama `.template`/`.system`/`.json` layers, and local `Modelfile`s.

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-TMPL-001` | `Critical` | `TemplateHijack` | Rendered template injects shell or command-execution payloads (`curl|sh`, `powershell`, `bash -c`, `osascript`, etc.) not present in scenario inputs. |
| `WS-TMPL-002` | `High` | `TemplateHijack` / `SystemPromptInjection` | Rendered template or Ollama `.system` layer injects covert agent-steering or prompt-hijack directives. |
| `WS-TMPL-003` | `Critical` | `TemplateSsti` | Server-Side Template Injection (SSTI) gadget detected statically (`__class__`, `__globals__`, `|attr(...)` escapes, hex-escaped dunders, `cycler`, `lipsum`, etc.). |
| `WS-TMPL-004` | `Medium` | `TemplateHijack` | String obfuscation (`['po','wer','sh','ell']|join`, char-code concatenation, hex escapes) in template source. |
| `WS-TMPL-005` | `Medium` | `TemplateHijack` | Template exhausted `minijinja` / Go-template sandbox fuel, recursion/nesting depth, or `256 KiB` output cap. |
| `WS-TMPL-006` | `High` | `TemplateHijack` | Invisible Unicode steganography (BiDi overrides, Unicode Tags `U+E0000..=U+E007F`, ASCII-flanking ZWJ, or `>= 3` zero-width chars). |
| `WS-TMPL-007` | `High` | `TemplateHijack` | Template injects external network URLs or `.onion` addresses (excluding verified `json-schema.org` hosts). |
| `WS-TMPL-008` | `High` | `SystemPromptInjection` | Template injects a covert extra system-prompt block alongside the caller's system prompt. |

### PyTorch ZIP, 7z & Pickle Analysis (`formats/zip_pickle.rs`)

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-PKL-001` | `Critical` | `PickleRce` | Dangerous code-execution callable (`os.system`, `subprocess.*`, `eval`, `exec`, `__import__`, unverified `getattr`, etc.) invoked in pickle opcodes (protocols 0–5, with memo & escape tracking). |
| `WS-PKL-002` | `High` | `PickleRce` | ShadowPickle-style module manipulation, `EXT1`/`EXT2`/`EXT4` extension registry opcodes, or obfuscated global construction. |
| `WS-PKL-003` | `Low` | `PickleRce` | Known benign Ultralytics YOLO `getattr(ultralytics.nn.modules.head.Detect, 'forward')` binding verified via default-deny per-push VM accounting (legacy pickle format advisory). |
| `WS-ZIP-001` | `Critical` / `High` / `Medium` | `TrailingPayload` | Appended trailing bytes past ZIP End-of-Central-Directory (EOCD). |
| `WS-ZIP-002` | `Critical` / `High` / `Medium` | `ContainerPolyglot` | Prepended prefix bytes before the first ZIP local file header (polyglot wrapper). |
| `WS-ZIP-003` | `High` | `ContainerPolyglot` | Duplicate/shadowed ZIP entries (including `./` and `\` path variants) or Local File Header vs Central Directory mismatch. |
| `WS-ZIP-004` | `Critical` | `ContainerPolyglot` | 7-Zip archive disguised as a PyTorch checkpoint (NullifAI scanner-evasion vector). |
| `WS-ZIP-005` | `High` | `ContainerPolyglot` / `IntegrityMismatch` | Oversized (>8 MiB) pickle entry, unsupported ZIP compression method, out-of-bounds Central Directory, or DEFLATE decompression bomb (>16 MiB). |
| `WS-ZIP-ERR` | `Info` | `ParseWarning` | Unrecognized non-ZIP, non-7z, non-pickle `.bin`/`.pt` binary file skipped. |

### Repository Python, Model Card & Supply-Chain Drift (`repo/`)

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-CODE-001` | `Critical` | `RemoteCodeExecution` | Dynamic code execution or C2 primitives (`eval`, `exec`, `builtins.eval`, `getattr(..., 'eval')`, `__import__`, `subprocess`, `os.system`/`popen`/`exec*`, `pty`, `pickle`/`dill`/`marshal.loads`, `ctypes`, `importlib` dangerous modules) in repository `.py` files (skipping docstrings/doctests/comments and safe indent-0 top-level `def eval()` helpers). |
| `WS-CODE-002` | `High` | `RemoteCodeExecution` | Suspicious outbound HTTP (`requests`, `urllib`, `http.client`), raw sockets, `base64` decode, or dynamic `importlib.import_module` in repository `.py` files. |
| `WS-CODE-003` | `Medium` | `RemoteCodeExecution` | `config.json` declares `auto_map` (requires `trust_remote_code=True`). Suppressible via `--allow-remote-code`. |
| `WS-PY-TRUNC` | `Medium` | `ParseWarning` | Remote `.py` file exceeds the 512 KiB prefix scan limit (prefix still audited). |
| `WS-MD-001` | `High` / `Medium` | `PromptInjection` | Concealed agent prompt injection inside `README.md` (closed or unclosed `<!--` comments, CommonMark invisible link refs, hidden CSS/HTML elements, `javascript:` links, or template-variable image exfiltration). |
| `WS-MD-002` | `High` / `Low` | `PromptInjection` | BiDi overrides or Unicode-Tag steganography (`High`) or excessive plain zero-width spaces (`Low`, ignoring emoji ZWJ) in `README.md`. |
| `WS-DRIFT-001` | `Critical` | `SupplyChainDrift` | Corroborated "plant-first, arm-later" mutation: high-risk artifact modified >24h after weights **and** that drifted artifact carries an active security finding. |
| `WS-DRIFT-002` | `Medium` | `SupplyChainDrift` | Executable `.py` file added/modified >24h after weights by a commit author not in the weight-uploader / org baseline (evidence lists divergent `.py` files and authors first). |
| `WS-DRIFT-003` | `Info` | `SupplyChainDrift` | Post-weight metadata/template/doc edits observed with no active security threat. |

### Access, Registry & Local Scan Notices

| Rule ID | Severity | Category | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `WS-AUTH-001` | `Info` | `ParseWarning` | Gated or restricted remote artifact returned HTTP `401`/`403` (supply `HF_TOKEN` or accept model license to scan). |
| `WS-OCI-TRUNC` | `Medium` | `ParseWarning` | Ollama/OCI `.template`, `.system`, or `.json` layer exceeded 512 KiB (prefix still audited). |
| `WS-SCAN-LOOP` | `Info` | `ParseWarning` | Local directory scan skipped a recursive symlink cycle. |
| `WS-SCAN-DEPTH` | `Info` | `ParseWarning` | Local directory scan reached maximum recursion depth (`32`). |
| `WS-IO-ERR` | `Info` | `ParseWarning` | Unreadable file or broken symlink skipped during local directory traversal. |
