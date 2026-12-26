---
language:
  - en
license: apache-2.0
tags:
  - cybersecurity
  - sigma-rules
  - gguf
  - ollama
  - cpu-inference
  - grpo
  - pysigma
  - ml-bom
base_model: Qwen/Qwen2.5-3B-Instruct
quantization: Q4_K_M
---

# Model Card: `sigma-rlvr-3b` (`Q4_K_M` GGUF)

## 1. Model & Base-Checkpoint Inheritance
`sigma-rlvr-3b` is a `Q4_K_M` quantized GGUF export of `Qwen/Qwen2.5-3B-Instruct` post-trained with warm-start `SigmaHQ` SFT (`120` rules, `26.2s` / `$0.015`) followed by `40` steps of verifiable-reward GRPO (`$0.716`) on **1x AMD Instinct MI300X (`ROCm 10.2`)** in [sigma-rlvr-rocm](https://github.com/cygnus25/sigma-rlvr-rocm), packaged for zero-egress CPU-only inference via local Ollama (`127.0.0.1:11434`).

- **Base checkpoint & licence:** `Qwen/Qwen2.5-3B-Instruct` ([Apache 2.0](https://huggingface.co/Qwen/Qwen2.5-3B-Instruct/blob/main/LICENSE))
- **Artifact & format safety:** `sigma-rlvr-3b-q4_k_m.gguf` (**GGUF** binary tensor format — no Python `.pkl` pickle deserialization risk)
- **SHA-256:** `669eba162a9349e8bf5cf29ebb8f0f76461fa580aa2750fe09716b629dd1645c`
- **Inheritance risk disclosure:** Post-training updates Sigma rule syntax and false-positive discipline only; upstream web-scale pre-training weights and potential prompt-injection sensitivity remain inherited from `Qwen2.5-3B-Instruct`.

## 2. Compression & Quantization Transparency
- **Pre-quantization (`bfloat16` merged weights):** `~5.8 GB`
- **Post-quantization (`llama.cpp` `Q4_K_M` GGUF):** **`1,840.5 MiB` (`1.80 GiB`, ~3.2x size reduction)**; `2.2 GB` active RAM in `ollama ps` at `num_ctx=4096`.
- **Pruning:** None (quantization only; no parameter pruning).
- **Quantization caveat:** 4-bit quantization can degrade fine-grained logic and safety alignment relative to full `bfloat16` evaluation. Live CPU behavior on the quantized GGUF was audited directly (see Section 5 & Section 6).

## 3. ML-BOM, Data Provenance & PII Filtering
- **Training datasets (collected `2026-12-22`, Linux VM only):**
  - `SigmaHQ/sigma` ([DRL 1.1](https://github.com/SigmaHQ/sigma/blob/master/LICENSE.Detection.Rules.md)) — `120` `pySigma`+SQLite-valid rules for warm-start SFT
  - `OTRF/Security-Datasets` ([GPL-3.0](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE)) — `42` globally deduplicated Windows attack recordings (`zip_overlap = 0`)
  - `NextronSystems/evtx-baseline` `v0.8.5` ([MIT](https://github.com/NextronSystems/evtx-baseline/blob/main/LICENSE)) — `1,418` Win10 client benign train events (`1,471` Win2022 AD eval)
- **PII & secrets filtering:** Zero web scraping and zero personal/corporate telemetry. All training events come from public lab ranges; runtime inference runs strictly on `127.0.0.1` with zero outbound network egress.

## 4. Intended Use & Out-of-Scope Use
- **Intended use:** Zero-egress local Sigma rule drafting on thin-and-light CPU laptops, always paired with `sigma_copilot.py` (`pySigma` strict parse, SQLite compile, anti-cheat hygiene audit, optional JSONL event replay, and human SOC review).
- **Out-of-scope use:** Never deploy output directly into production SIEM alerting without event replay (`--attack-events` / `--benign-events`) and manual logic inspection.

## 5. Measured Evaluation (Pre-Quantization `bf16` & Live CPU `Q4_K_M`)

### MI300X Benchmark (`bf16`, Pre-Quantization)
- **Held-out OTRF ID (`n = 28`):** `42.9%` `pySigma` valid, `39.3%` SQLite compile, `4.8%` macro / `6.6%` micro F1, `14` TP / `61` FP (`1.76%` FPR — down from `136` FP / `3.93%` FPR after SFT alone).
- **Cross-dataset EVTX OOD (`n = 12`):** `25.0%` `pySigma` valid, `5.6%` macro / `10.9%` micro F1 (`9` TP / `60` FP).

### Live Local CPU Benchmark (`Q4_K_M`, `results/ryzen_7735u_bench.json`)
- **Hardware:** AMD Ryzen 7 7735U (8C/16T, CPU only, no discrete GPU), `14.8 GB` RAM
- **Throughput:** `5.1 tok/s` (`562` tokens, `124.03s` cold load + generation)
- **Memory (`ollama ps`):** `2.2 GB` (`100% CPU`, `4096` ctx, `llamacpp`)
- **Guardrails on benchmark prompt:** `Valid YAML: True`, `pySigma OK: True` (1st-try UUIDv4), `SQLite SQL: PASS`, `Hygiene: CLEAN (behavioral_predicates=4)`

## 6. Bias Assessment & Known Failure Modes (Observed Live)
- **Domain skew:** Trained exclusively on English Windows Sysmon/Security lab telemetry; does not generalize to Linux, macOS, cloud audit logs, or custom enterprise schemas.
- **Logic inversion (`filter:` bug):** On the live `T1059` encoded PowerShell benchmark prompt, the `3B` model placed `SQBFAFgA` (UTF-16LE base64 for `IEX`) inside `filter:` with `condition: selection and not filter`, suppressing the exact alert requested despite passing YAML, `pySigma`, SQLite, and hygiene checks.
- **SFT memorization & casing:** Emitted hallucinated `author: Nextron Systems` and Red Canary GitHub commit URLs memorized from `SigmaHQ` SFT rules, and wrote `category: Sysmon` / `product: Windows` instead of `category: process_creation` / `product: windows`.
- **Small-model ceiling:** As a `Q4_K_M` `3B` checkpoint, it trades multi-condition detection reasoning for `2.2 GB` offline portability.

## 7. Licence
CLI wrapper and `Modelfile` are released under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) (matching `Qwen/Qwen2.5-3B-Instruct`).
