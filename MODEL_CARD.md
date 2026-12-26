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
base_model: Qwen/Qwen2.5-3B-Instruct
quantization: Q4_K_M
---

# Model Card: `sigma-rlvr-3b` (`Q4_K_M` GGUF)

## Model Summary
`sigma-rlvr-3b` is a `Q4_K_M` quantized GGUF export (`1,840.5 MiB`) of `Qwen/Qwen2.5-3B-Instruct` post-trained with warm-start `SigmaHQ` SFT (`120` rules, `26.2s` / `$0.015`) followed by `40` steps of verifiable-reward GRPO (`$0.716`) on **1x AMD Instinct MI300X (`ROCm 10.2`)** in [sigma-rlvr-rocm](https://github.com/cygnus25/sigma-rlvr-rocm), packaged for offline CPU-only inference via local Ollama (`127.0.0.1:11434`).

- **Artifact:** `sigma-rlvr-3b-q4_k_m.gguf` (`1,840.5 MiB`)
- **SHA-256:** `669eba162a9349e8bf5cf29ebb8f0f76461fa580aa2750fe09716b629dd1645c`
- **Base model license:** Apache 2.0 (`Qwen/Qwen2.5-3B-Instruct`)
- **Runtime parameters (`Modelfile`):** `temperature 0.1`, `top_p 0.9`, `num_ctx 4096`, `num_predict 640`

## Intended Use & Out-of-Scope Use
- **Intended use:** Zero-egress local Sigma rule drafting on thin-and-light CPU laptops, always paired with `sigma_copilot.py` (`pySigma` strict validation, SQLite compilation, anti-cheat hygiene audit, optional JSONL event replay, and human SOC review).
- **Out-of-scope use:** Never deploy output directly into production SIEM rules without event replay (`--attack-events` / `--benign-events`) and manual logic inspection.

## Measured Evaluation & Local CPU Performance

### Offline MI300X Benchmark (Pre-Quantization, `bf16`)
- **Held-out OTRF ID (`n = 28`):** `42.9%` `pySigma` valid, `39.3%` SQLite compile, `4.8%` macro / `6.6%` micro F1, `14` TP / `61` FP (`1.76%` FPR — down from `136` FP / `3.93%` FPR after SFT alone).
- **Cross-dataset EVTX OOD (`n = 12`):** `25.0%` `pySigma` valid, `5.6%` macro / `10.9%` micro F1 (`9` TP / `60` FP).

### Live Local CPU Benchmark (`results/ryzen_7735u_bench.json`)
- **Hardware:** AMD Ryzen 7 7735U (8C/16T, CPU only, no discrete GPU), `14.8 GB` RAM
- **Throughput:** `5.1 tok/s` (`562` tokens, `124.03s` cold load + generation)
- **Memory (`ollama ps`):** `2.2 GB` (`100% CPU`, `4096` ctx, `llamacpp`)
- **Guardrails on benchmark prompt:** `Valid YAML: True`, `pySigma OK: True` (1st-try UUIDv4), `SQLite SQL: PASS`, `Hygiene: CLEAN (behavioral_predicates=4)`

## Known Failure Modes (Observed on Live CPU Run)
1. **Logic inversion (`filter:` bug):** On the `T1059` encoded PowerShell benchmark prompt, the `3B` model placed `SQBFAFgA` (UTF-16LE base64 for `IEX`) inside `filter:` with `condition: selection and not filter`, which would suppress the exact alert requested even though YAML, `pySigma`, SQLite, and hygiene all passed.
2. **SFT memorization & casing:** Emitted hallucinated `author: Nextron Systems` and Red Canary GitHub commit URLs memorized from `SigmaHQ` SFT rules, and wrote `category: Sysmon` / `product: Windows` instead of `category: process_creation` / `product: windows`.
3. **Capacity ceiling:** As a `Q4_K_M` `3B` model, it is intended for offline drafting convenience on constrained laptops; `32B`–`72B` models remain substantially stronger on multi-condition rule semantics.
