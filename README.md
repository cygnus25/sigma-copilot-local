# sigma-copilot-local

Offline Detection Engineering Copilot built for a thin-and-light CPU laptop (**no GPU, no cloud credits, zero data egress**).

- **Model:** `sigma-rlvr-3b` (`Qwen2.5-3B-Instruct` trained with GRPO/RLVR against `pySigma` + `NextronSystems/evtx-baseline` + `OTRF`, quantized to `Q4_K_M` GGUF, `~1.9 GB` — see [MODEL_CARD.md](MODEL_CARD.md))
- **Runtime:** Local Ollama (`http://127.0.0.1:11434`) on CPU (`Ryzen 7 7735U`, `14.8 GB` RAM)
- **Deterministic Guardrails:** Reuses [sigma-rlvr-rocm](https://github.com/cygnus25/sigma-rlvr-rocm) (`pySigma` strict parse, `pysigma-backend-sqlite` compilation, anti-cheat hygiene audit, optional JSONL replay)

![sigma-copilot-local Ryzen 7 7735U offline CPU benchmark and semantic audit](assets/sigma-copilot-local-bench.jpg)

## Live Ryzen 7 7735U Benchmark (Offline CPU, \$0.00)

Raw JSON: [results/ryzen_7735u_bench.json](results/ryzen_7735u_bench.json). Run via `sigma_copilot.py bench` against `sigma-rlvr-3b:latest` (`Q4_K_M` GGUF, `1,840.5 MiB`, SHA-256 `669eba16...`):

| Metric | Value |
| :--- | :--- |
| Speed (cold load + gen) | `124.03s`, `562 tokens`, **`5.1 tok/s`** |
| Memory (`ollama ps`) | **`2.2 GB`**, `100% CPU`, `4096` ctx (`llamacpp`) |
| Valid YAML / `pySigma` / UUIDv4 | **PASS** (1st try) |
| SQLite compile / Anti-cheat hygiene | **PASS** / **CLEAN** (`behavioral_predicates=4`) |

> [!WARNING]
> **Two honest semantic bugs caught by SOC review** (why `--attack-events` / `--benign-events` replay and human review are mandatory even when `pySigma` passes):
> 1. **Logic inversion:** Put `SQBFAFgA` (UTF-16LE base64 for `IEX`) inside `filter:` with `condition: selection and not filter`, which would **suppress** the exact alert requested.
> 2. **SFT memorization & casing:** Hallucinated `author: Nextron Systems` and Red Canary GitHub commit URLs from `SigmaHQ` SFT data, and emitted `category: Sysmon` / `product: Windows` instead of `category: process_creation` / `product: windows`.

## Setup
```powershell
ollama create sigma-rlvr-3b -f Modelfile
```

## Usage (using the `sigma-rlvr-rocm` Python venv)
```powershell
$py = "..\sigma-rlvr-rocm\.venv\Scripts\python.exe"

# Measure local CPU tok/s + pySigma validity
& $py sigma_copilot.py bench

# Draft & verify a rule from an inline alert (with optional 1-shot pySigma repair)
& $py sigma_copilot.py draft --mitre T1059 --repair --text "EventID=1 | Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | CommandLine=powershell.exe -enc SQBFAFgA"

# Verify any existing Sigma YAML file
& $py sigma_copilot.py verify path\to\rule.yml
```
