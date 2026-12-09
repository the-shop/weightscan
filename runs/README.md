# Scheduled & Ad-Hoc Scan Runs

Dated Hugging Face Hub zero-download security sweeps produced by [`weightscan`](../README.md).

| Date | Scope | Artifacts Covered | Network Transferred | Key Findings | Report |
| :--- | :--- | ---: | ---: | :--- | :--- |
| **2026-12-09** | Top 1,000 blended HF models (500 trending + 500 30-day downloads) | 4,063 files · 15.01 TiB (16.50 TB) | 5.84 GiB (99.96% saved, 232s) | **0** weight/template/pickle malware; **4** OCR/SVG repos with copy-pasted `eval()` on raw VLM output (6.73M 30-day / 60.24M all-time downloads) | [2026-12-09-hf-top1000](./2026-12-09-hf-top1000/README.md) |
