# sigma-copilot-local

Offline Detection Engineering Copilot built for a thin-and-light CPU laptop (**no GPU, no cloud credits, zero data egress**).

- **Model:** `sigma-rlvr-3b` (`Qwen2.5-3B-Instruct` trained with GRPO/RLVR against `pySigma` + `NextronSystems/evtx-baseline` + `OTRF`, quantized to `Q4_K_M` GGUF, `~1.9 GB`)
- **Runtime:** Local Ollama (`http://127.0.0.1:11434`) on CPU (`Ryzen 7 7735U`, `14.8 GB` RAM)
- **Deterministic Guardrails:** Reuses [sigma-rlvr-rocm](https://github.com/cygnus25/sigma-rlvr-rocm) (`pySigma` strict parse, `pysigma-backend-sqlite` compilation, anti-cheat hygiene audit, optional JSONL replay)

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
