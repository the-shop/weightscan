# Hugging Face Hub Zero-Download Security Scan Report

- **Generated:** 2026-12-09T17:15:45.276322+00:00 (`weightscan v0.2.0`)
- **Selection:** top 1000 models (`sort=Blended`, `filter=all`)
- **Duration:** 232s | **Bandwidth:** 5.84 GiB transferred vs 15.01 TiB covered (**99.96% saved**)

## Verdict Summary

| Status / Verdict | Count |
| :--- | ---: |
| **CLEAN** | 906 |
| **ADVISORY** | 0 |
| **SUSPICIOUS** | 74 |
| **MALICIOUS** | 20 |
| Skipped (gated) | 0 |
| Errors | 0 |

## Rule Frequency (Low+)

| Rule ID | Hits |
| :--- | ---: |
| `WS-CODE-001` | 17 |
| `WS-CODE-002` | 24 |
| `WS-CODE-003` | 64 |
| `WS-DRIFT-001` | 6 |
| `WS-DRIFT-002` | 14 |
| `WS-GGUF-006` | 2 |
| `WS-MD-002` | 1 |
| `WS-PKL-001` | 1 |

## Flagged Repositories (94)

| Repo | Feed | Downloads | Verdict | Score | Rules & Summary |
| :--- | :--- | ---: | :--- | ---: | :--- |
| [MiniMaxAI/MiniMax-H3-Image](https://huggingface.co/MiniMaxAI/MiniMax-H3-Image) | trending | 1461271 | **MALICIOUS** | 100 | `WS-CODE-002` (high), `WS-CODE-002` (high), `WS-CODE-002` (high), `WS-CODE-002` (high) |
| [XHToken/Spark-X2.6-4B-GGUF](https://huggingface.co/XHToken/Spark-X2.6-4B-GGUF) | trending | 995112 | **MALICIOUS** | 100 | `WS-CODE-001` (critical), `WS-DRIFT-001` (critical), `WS-CODE-002` (high) |
| [ZhengPeng7/BiRefNet](https://huggingface.co/ZhengPeng7/BiRefNet) | popularity | 768401 | **MALICIOUS** | 100 | `WS-CODE-001` (critical), `WS-DRIFT-001` (critical), `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [soketlabs/EKA-1](https://huggingface.co/soketlabs/EKA-1) | trending | 3940 | **MALICIOUS** | 100 | `WS-CODE-001` (critical), `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [FunAudioLLM/Qwen-Audio-3.1-Jev-Tiny](https://huggingface.co/FunAudioLLM/Qwen-Audio-3.1-Jev-Tiny) | trending | 2420 | **MALICIOUS** | 100 | `WS-CODE-001` (critical), `WS-DRIFT-001` (critical), `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [FunAudioLLM/Qwen-Audio-3.1-Jev](https://huggingface.co/FunAudioLLM/Qwen-Audio-3.1-Jev) | trending | 1294 | **MALICIOUS** | 100 | `WS-DRIFT-001` (critical), `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [sliderforthewin/Looped-Qwen3.8-27B](https://huggingface.co/sliderforthewin/Looped-Qwen3.8-27B) | trending | 0 | **MALICIOUS** | 100 | `WS-CODE-001` (critical), `WS-DRIFT-001` (critical) |
| [DavidAU/Qwen3.8-27B-TURBO-Fable-Cold-Fusion-735-882-Heretic-Uncensored-NEO-CODER-MAX-MTP-GGUF](https://huggingface.co/DavidAU/Qwen3.8-27B-TURBO-Fable-Cold-Fusion-735-882-Heretic-Uncensored-NEO-CODER-MAX-MTP-GGUF) | trending | 1953476 | **MALICIOUS** | 90 | `WS-DRIFT-001` (critical), `WS-MD-002` (high) |
| [AtomicChat/Inkling-2-Mini-Hermes-Agent-LoRA](https://huggingface.co/AtomicChat/Inkling-2-Mini-Hermes-Agent-LoRA) | trending | 171583 | **MALICIOUS** | 90 | `WS-CODE-001` (critical), `WS-CODE-002` (high) |
| [Bingsu/adetailer](https://huggingface.co/Bingsu/adetailer) | popularity | 7445894 | **MALICIOUS** | 85 | `WS-PKL-001` (critical) |
| [baidu/Unlimited-OCR](https://huggingface.co/baidu/Unlimited-OCR) | trending | 4368699 | **MALICIOUS** | 85 | `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [deepseek-ai/DeepSeek-OCR](https://huggingface.co/deepseek-ai/DeepSeek-OCR) | popularity | 1979242 | **MALICIOUS** | 85 | `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [nvidia/bigvgan_v2_22khz_80band_256x](https://huggingface.co/nvidia/bigvgan_v2_22khz_80band_256x) | popularity | 1947779 | **MALICIOUS** | 85 | `WS-CODE-001` (critical) |
| [nvidia/bigvgan_v2_44khz_128band_512x](https://huggingface.co/nvidia/bigvgan_v2_44khz_128band_512x) | popularity | 1587146 | **MALICIOUS** | 85 | `WS-CODE-001` (critical) |
| [cross-encoder/mmarco-mMiniLMv2-L12-H384-v1](https://huggingface.co/cross-encoder/mmarco-mMiniLMv2-L12-H384-v1) | popularity | 1449643 | **MALICIOUS** | 85 | `WS-CODE-001` (critical) |
| [baidu/Unlimited-OCR-2](https://huggingface.co/baidu/Unlimited-OCR-2) | trending | 352536 | **MALICIOUS** | 85 | `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [baidu/Unlimited-SVG](https://huggingface.co/baidu/Unlimited-SVG) | trending | 33180 | **MALICIOUS** | 85 | `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [PramaLLC/BEN3](https://huggingface.co/PramaLLC/BEN3) | trending | 1887 | **MALICIOUS** | 85 | `WS-CODE-001` (critical) |
| [cloud0day3/spero-1](https://huggingface.co/cloud0day3/spero-1) | trending | 457 | **MALICIOUS** | 85 | `WS-CODE-001` (critical) |
| [antdigital-ai/LingDT-Decision-Fast-1.0](https://huggingface.co/antdigital-ai/LingDT-Decision-Fast-1.0) | trending | 111 | **MALICIOUS** | 85 | `WS-CODE-001` (critical), `WS-CODE-003` (medium) |
| [microsoft/Florence-2-base](https://huggingface.co/microsoft/Florence-2-base) | popularity | 17727628 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [ukisai/Swift-1.5-Qwen3.8-Flash-Next-GSQ-RCO-GGUF](https://huggingface.co/ukisai/Swift-1.5-Qwen3.8-Flash-Next-GSQ-RCO-GGUF) | popularity | 2445525 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [ISTA-DASLab/DeepSeek-V4.1-Flash-1017-GSQ-RCO-GGUF](https://huggingface.co/ISTA-DASLab/DeepSeek-V4.1-Flash-1017-GSQ-RCO-GGUF) | popularity | 2278648 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [vikhyatk/moondream2](https://huggingface.co/vikhyatk/moondream2) | popularity | 2073978 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [DeepBeepMeep/Wan2.2](https://huggingface.co/DeepBeepMeep/Wan2.2) | popularity | 666580 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [deepseek-ai/DeepSeek-V4.1-Flash-1017](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) | trending | 523386 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [deepseek-ai/DeepSeek-V4.1-Flash](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash) | trending | 517720 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-DRIFT-002` (medium) |
| [dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-FP8](https://huggingface.co/dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED-FP8) | trending | 8708 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [inclusionAI/LingSante-3.1-air-VL](https://huggingface.co/inclusionAI/LingSante-3.1-air-VL) | trending | 7767 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [MoonMath-ai/DeepSeek-V4.1-Flash-1017-uncensored](https://huggingface.co/MoonMath-ai/DeepSeek-V4.1-Flash-1017-uncensored) | trending | 5246 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-BF16](https://huggingface.co/nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-BF16) | trending | 1943 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [inclusionAI/Ling-3.2-flash](https://huggingface.co/inclusionAI/Ling-3.2-flash) | trending | 1833 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [AI71ai/Sirocco-ASR-v1](https://huggingface.co/AI71ai/Sirocco-ASR-v1) | trending | 1615 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high), `WS-CODE-003` (medium) |
| [davanstrien/ocr-decision-0.8b](https://huggingface.co/davanstrien/ocr-decision-0.8b) | trending | 900 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [fabriciocarraro/Martelo-1](https://huggingface.co/fabriciocarraro/Martelo-1) | trending | 223 | **SUSPICIOUS** | 60 | `WS-CODE-002` (high) |
| [OpenGVLab/InternVL2-1B](https://huggingface.co/OpenGVLab/InternVL2-1B) | popularity | 1065190 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [jinaai/jina-embeddings-v3](https://huggingface.co/jinaai/jina-embeddings-v3) | popularity | 985793 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [jinaai/jina-reranker-v3](https://huggingface.co/jinaai/jina-reranker-v3) | popularity | 735383 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B-NVFP4](https://huggingface.co/nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B-NVFP4) | popularity | 719956 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [moonshotai/Kimi-K3](https://huggingface.co/moonshotai/Kimi-K3) | trending | 478776 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [mistralai/Mistral-Multimodal-Embed-1B](https://huggingface.co/mistralai/Mistral-Multimodal-Embed-1B) | trending | 10785 | **SUSPICIOUS** | 32 | `WS-CODE-003` (medium), `WS-DRIFT-002` (medium) |
| [Alibaba-NLP/gte-multilingual-base](https://huggingface.co/Alibaba-NLP/gte-multilingual-base) | popularity | 10159135 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [nomic-ai/nomic-embed-text-v1.5](https://huggingface.co/nomic-ai/nomic-embed-text-v1.5) | popularity | 9307530 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [deepseek-ai/DeepSeek-R1](https://huggingface.co/deepseek-ai/DeepSeek-R1) | popularity | 2004915 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Qwen/Qwen3-Coder-30B-A3B-Instruct](https://huggingface.co/Qwen/Qwen3-Coder-30B-A3B-Instruct) | popularity | 1788577 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [nvidia/NVIDIA-Nemotron-Parse-2.0](https://huggingface.co/nvidia/NVIDIA-Nemotron-Parse-2.0) | popularity | 1571076 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [nomic-ai/nomic-embed-text-v1](https://huggingface.co/nomic-ai/nomic-embed-text-v1) | popularity | 1198484 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [unsloth/Ornith-1.5-122B-GGUF](https://huggingface.co/unsloth/Ornith-1.5-122B-GGUF) | popularity | 1187351 | **SUSPICIOUS** | 16 | `WS-GGUF-006` (medium) |
| [openbmb/VoxCPM2](https://huggingface.co/openbmb/VoxCPM2) | trending | 1149706 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [Infomaniak-AI/vllm-translategemma-4b-it](https://huggingface.co/Infomaniak-AI/vllm-translategemma-4b-it) | popularity | 984329 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [conservationxlabs/miewid-msv3](https://huggingface.co/conservationxlabs/miewid-msv3) | popularity | 982749 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [deepseek-ai/DeepSeek-V3](https://huggingface.co/deepseek-ai/DeepSeek-V3) | popularity | 969370 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Qwen/Qwen3-Coder-30B-A3B-Instruct-FP8](https://huggingface.co/Qwen/Qwen3-Coder-30B-A3B-Instruct-FP8) | popularity | 962307 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [jinaai/jina-embeddings-v2-small-en](https://huggingface.co/jinaai/jina-embeddings-v2-small-en) | popularity | 935989 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [unsloth/DeepSeek-V4.1-Flash-1017-GGUF](https://huggingface.co/unsloth/DeepSeek-V4.1-Flash-1017-GGUF) | trending | 856057 | **SUSPICIOUS** | 16 | `WS-GGUF-006` (medium) |
| [jinaai/jina-bert-flash-implementation](https://huggingface.co/jinaai/jina-bert-flash-implementation) | popularity | 776278 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Qwen/Qwen2.5-Math-PRM-7B](https://huggingface.co/Qwen/Qwen2.5-Math-PRM-7B) | popularity | 711387 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-BF16](https://huggingface.co/nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-BF16) | popularity | 693489 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [deepseek-ai/DeepSeek-V4-Flash](https://huggingface.co/deepseek-ai/DeepSeek-V4-Flash) | popularity | 683808 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [jinaai/jina-reranker-v2-base-multilingual](https://huggingface.co/jinaai/jina-reranker-v2-base-multilingual) | popularity | 656027 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [LiquidAI/LFM3-1.7B](https://huggingface.co/LiquidAI/LFM3-1.7B) | trending | 151341 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [moonshotai/Kimi-K3.1-Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) | trending | 147459 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [MiniMaxAI/MiniMax-M3.1-Flash](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash) | trending | 134546 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [ACE-Music/Ace-Step1.5](https://huggingface.co/ACE-Music/Ace-Step1.5) | trending | 115346 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [PaddlePaddle/PaddleOCR-VL-1.8](https://huggingface.co/PaddlePaddle/PaddleOCR-VL-1.8) | trending | 41537 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [LiquidAI/LFM3-VL-2B](https://huggingface.co/LiquidAI/LFM3-VL-2B) | trending | 29907 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [XHToken/Spark-X2.6-4B](https://huggingface.co/XHToken/Spark-X2.6-4B) | trending | 26056 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [LiquidAI/LFM3-Omni-2B](https://huggingface.co/LiquidAI/LFM3-Omni-2B) | trending | 26003 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [m-a-p/YuE2-3B](https://huggingface.co/m-a-p/YuE2-3B) | trending | 18269 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [inclusionAI/Ming-3.0-tts-0.5B](https://huggingface.co/inclusionAI/Ming-3.0-tts-0.5B) | trending | 18022 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [LiquidAI/d1-2B](https://huggingface.co/LiquidAI/d1-2B) | trending | 17597 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [goldhub/YuE2-RS-FTW-4.6B](https://huggingface.co/goldhub/YuE2-RS-FTW-4.6B) | trending | 13116 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [vaultpls/LFM3-1.7B-Looped](https://huggingface.co/vaultpls/LFM3-1.7B-Looped) | trending | 9028 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [allenai/Molmo3-4B](https://huggingface.co/allenai/Molmo3-4B) | trending | 8200 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [InfiX-ai/InfiX-V1-base](https://huggingface.co/InfiX-ai/InfiX-V1-base) | trending | 5636 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [allenai/Molmo3-8B](https://huggingface.co/allenai/Molmo3-8B) | trending | 5248 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [openbmb/MiniCPM5-15B-A2.5B-DSpark](https://huggingface.co/openbmb/MiniCPM5-15B-A2.5B-DSpark) | trending | 4819 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [black-forest-labs/flung-8b](https://huggingface.co/black-forest-labs/flung-8b) | trending | 3656 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [caveman-so/caveling-2-mini](https://huggingface.co/caveman-so/caveling-2-mini) | trending | 2967 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [MinimaLabs/KLM-1.6-Chat](https://huggingface.co/MinimaLabs/KLM-1.6-Chat) | trending | 2838 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [sensenova/SenseNova-U1.6-8B-MoT](https://huggingface.co/sensenova/SenseNova-U1.6-8B-MoT) | trending | 2635 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [minishlab/shimmer](https://huggingface.co/minishlab/shimmer) | trending | 2286 | **SUSPICIOUS** | 16 | `WS-DRIFT-002` (medium) |
| [webbrain-one/WebBrain-LingLoop-8B-A1.3B](https://huggingface.co/webbrain-one/WebBrain-LingLoop-8B-A1.3B) | trending | 2016 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [PreTrainBench/gemini-4-neon-seed2](https://huggingface.co/PreTrainBench/gemini-4-neon-seed2) | trending | 1711 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Recension/Coatl-1](https://huggingface.co/Recension/Coatl-1) | trending | 838 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [rwb-ai/BerryLM-OS](https://huggingface.co/rwb-ai/BerryLM-OS) | trending | 588 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [AxiomicLabs/GPT-S3.1-3M](https://huggingface.co/AxiomicLabs/GPT-S3.1-3M) | trending | 537 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Akahsizrr/voltron-1.2-mini](https://huggingface.co/Akahsizrr/voltron-1.2-mini) | trending | 493 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [salesforce-sovereign-intelligence/SOV-Omni-1-Mini](https://huggingface.co/salesforce-sovereign-intelligence/SOV-Omni-1-Mini) | trending | 383 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [ernie-research/Beers-SFT](https://huggingface.co/ernie-research/Beers-SFT) | trending | 292 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [frisson-labs/Syte-80M](https://huggingface.co/frisson-labs/Syte-80M) | trending | 149 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [nex-agi/Nex-N3-266B-Base](https://huggingface.co/nex-agi/Nex-N3-266B-Base) | trending | 127 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [empero-ai/Quark-150M-1M-RL](https://huggingface.co/empero-ai/Quark-150M-1M-RL) | trending | 79 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
| [Nanbeige/Nanbeige4.3-3B](https://huggingface.co/Nanbeige/Nanbeige4.3-3B) | trending | 8 | **SUSPICIOUS** | 16 | `WS-CODE-003` (medium) |
