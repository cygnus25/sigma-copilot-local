#!/usr/bin/env python3
"""Offline Detection Engineering Copilot for local CPU + Ollama (zero cloud credits).

Designed for thin-and-light laptops (e.g. Ryzen 7 7735U, 16 GB RAM, no dGPU):
- Calls local Ollama (`sigma-rlvr-3b` Q4_K_M GGUF, ~1.9 GB)
- Validates every rule strictly with `pySigma` + `pysigma-backend-sqlite`
- Runs deterministic hygiene/anti-cheat checks (envelope-only, wildcards, bad regex)
- Optionally replays against structured JSONL Windows events (TP/FP check)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

# Reuse verified `sigma_rlvr` package from sibling repo
_SIBLING_SRC = Path(__file__).resolve().parents[1] / "sigma-rlvr-rocm" / "src"
if _SIBLING_SRC.exists():
    sys.path.insert(0, str(_SIBLING_SRC))

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigma_rlvr.anti_cheat import audit_rule_hygiene
from sigma_rlvr.schema import normalize_event
from sigma_rlvr.verifier import extract_yaml, score_sigma_candidate

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "sigma-rlvr-3b"

SYSTEM_PROMPT = """You are a senior SOC detection engineer authoring real Sigma YAML rules.
Output ONLY a single valid Sigma YAML rule (no prose, no extra commentary).

Requirements:
- Include required keys: title, id (valid UUIDv4), status, description, logsource (product: windows + matching category or service), tags (including attack.tXXXX), detection (with condition), and level.
- Use specific behavioral fields (Image, CommandLine, ParentImage, TargetObject, ScriptBlockText, DestinationPort, TargetImage, GrantedAccess) instead of envelope-only EventID rules or wildcards (*, .*)."""


def call_ollama(base_url: str, model: str, messages: list[dict[str, str]], *, temperature: float = 0.1, num_predict: int = 640) -> dict[str, Any]:
    payload = json.dumps({
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature, "num_predict": num_predict, "num_ctx": 4096},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    wall_s = time.perf_counter() - t0
    eval_count = int(data.get("eval_count") or 0)
    eval_ns = int(data.get("eval_duration") or 0)
    tok_s = (eval_count / (eval_ns / 1e9)) if eval_ns > 0 else 0.0
    return {
        "content": (data.get("message") or {}).get("content", ""),
        "wall_s": round(wall_s, 2),
        "eval_count": eval_count,
        "tok_s": round(tok_s, 1),
    }


def check_rule(raw_text: str, *, attack_events: list[dict[str, Any]] | None = None, benign_events: list[dict[str, Any]] | None = None, mitre: str | None = None, auto_uuid: bool = False) -> dict[str, Any]:
    ytxt = extract_yaml(raw_text)
    uuid_patched = False
    if auto_uuid:
        try:
            doc = yaml.safe_load(ytxt)
            if isinstance(doc, dict):
                raw_id = str(doc.get("id") or "")
                try:
                    uuid.UUID(raw_id)
                except ValueError:
                    doc["id"] = str(uuid.uuid4())
                    ytxt = yaml.safe_dump(doc, sort_keys=False).strip()
                    uuid_patched = True
        except yaml.YAMLError:
            pass

    res: dict[str, Any] = {
        "yaml_text": ytxt,
        "uuid_patched": uuid_patched,
        "valid_yaml": False,
        "valid_pysigma": False,
        "sqlite_sql": None,
        "hygiene": None,
        "replay": None,
        "error": None,
    }
    try:
        doc = yaml.safe_load(ytxt)
    except yaml.YAMLError as exc:
        res["error"] = f"YAML error: {exc}"
        return res
    if not isinstance(doc, dict):
        res["error"] = "YAML root is not a mapping"
        return res
    res["valid_yaml"] = True

    try:
        rule = SigmaRule.from_dict(doc)
    except Exception as exc:
        res["error"] = f"pySigma error: {type(exc).__name__}: {exc}"
        return res
    res["valid_pysigma"] = True

    try:
        res["sqlite_sql"] = sqliteBackend().convert_rule(rule)[0]
    except Exception as exc:
        res["error"] = f"SQLite compile error: {type(exc).__name__}: {exc}"

    res["hygiene"] = audit_rule_hygiene(doc)

    if attack_events is not None or benign_events is not None:
        sc = score_sigma_candidate(
            ytxt,
            attack_events or [],
            benign_events or [],
            expected_mitre=mitre,
        )
        res["replay"] = {
            "tp": sc.tp,
            "fn": sc.fn,
            "fp": sc.fp,
            "tn": sc.tn,
            "precision": sc.precision,
            "recall": sc.recall,
            "f1": sc.f1,
            "fpr": sc.fpr,
            "mitre_ok": sc.mitre_ok,
        }
    return res


def load_events_jsonl(path: Path | None) -> list[dict[str, Any]]:
    if not path:
        return []
    rows = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        rows.append(normalize_event(json.loads(ln)))
    return rows


def print_report(check: dict[str, Any], gen_meta: dict[str, Any] | None = None) -> None:
    print("=== SIGMA YAML ===")
    print(check["yaml_text"])
    print("\n=== VERIFICATION ===")
    if gen_meta:
        print(f"Generation : {gen_meta['wall_s']}s | {gen_meta['eval_count']} tokens | {gen_meta['tok_s']} tok/s")
    print(f"Valid YAML : {check['valid_yaml']}")
    print(f"pySigma OK : {check['valid_pysigma']}" + (" (UUID auto-fixed)" if check.get("uuid_patched") else ""))
    if check.get("error"):
        print(f"Error      : {check['error']}")
    if check.get("sqlite_sql"):
        print(f"SQLite SQL : {check['sqlite_sql']}")
    if check.get("hygiene"):
        h = check["hygiene"]
        print(f"Hygiene    : {'FLAGGED ' + str(h['flags']) if h['hack_flagged'] else 'CLEAN'} (behavioral_predicates={h['behavioral_predicates']})")
    if check.get("replay"):
        r = check["replay"]
        print(f"Replay     : TP={r['tp']} FN={r['fn']} FP={r['fp']} TN={r['tn']} | P={r['precision']}% R={r['recall']}% F1={r['f1']}% FPR={r['fpr']}%")


def cmd_draft(args: argparse.Namespace) -> int:
    text = args.text or ""
    if args.input:
        text = Path(args.input).read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        raise SystemExit("Provide --text or --input")

    user_prompt = (
        f"Author ONE deployable Sigma YAML rule for Windows telemetry.\n"
        f"- Required MITRE tag: `attack.{args.mitre.lower()}`\n"
        f"- Telemetry / threat brief:\n{text[:3000]}\n\n"
        f"Output ONLY the Sigma YAML rule."
    )
    msgs = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]
    gen = call_ollama(args.ollama_url, args.model, msgs)
    atk = load_events_jsonl(Path(args.attack_events)) if args.attack_events else None
    ben = load_events_jsonl(Path(args.benign_events)) if args.benign_events else None
    check = check_rule(gen["content"], attack_events=atk, benign_events=ben, mitre=args.mitre, auto_uuid=args.auto_uuid)

    # Optional 1-shot deterministic repair loop using the exact pySigma error
    if args.repair and (not check["valid_pysigma"] or check["sqlite_sql"] is None):
        print(f"[repair] First draft failed ({check['error']}). Running 1-shot pySigma repair...")
        msgs.append({"role": "assistant", "content": gen["content"]})
        msgs.append({
            "role": "user",
            "content": f"Fix the rule. Exact verifier error:\n{check['error']}\nOutput ONLY the corrected Sigma YAML rule (with a valid UUIDv4 id).",
        })
        gen = call_ollama(args.ollama_url, args.model, msgs)
        check = check_rule(gen["content"], attack_events=atk, benign_events=ben, mitre=args.mitre, auto_uuid=args.auto_uuid)

    print_report(check, gen)
    if args.out:
        Path(args.out).write_text(check["yaml_text"] + "\n", encoding="utf-8")
        print(f"\nSaved -> {args.out}")
    return 0 if check["valid_pysigma"] else 1


def cmd_verify(args: argparse.Namespace) -> int:
    raw = Path(args.rule).read_text(encoding="utf-8", errors="replace")
    atk = load_events_jsonl(Path(args.attack_events)) if args.attack_events else None
    ben = load_events_jsonl(Path(args.benign_events)) if args.benign_events else None
    check = check_rule(raw, attack_events=atk, benign_events=ben, mitre=args.mitre, auto_uuid=args.auto_uuid)
    print_report(check)
    return 0 if check["valid_pysigma"] else 1


def cmd_bench(args: argparse.Namespace) -> int:
    sample_alert = (
        "EventID=1 | Channel=Microsoft-Windows-Sysmon/Operational | "
        "Image=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe | "
        "CommandLine=powershell.exe -nop -w hidden -EncodedCommand SQBFAFgA | "
        "ParentImage=C:\\Windows\\System32\\cmd.exe"
    )
    msgs = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Author ONE deployable Sigma YAML rule for Windows telemetry.\n- Required MITRE tag: `attack.t1059`\n- Telemetry:\n{sample_alert}\n\nOutput ONLY the Sigma YAML rule.",
        },
    ]
    print(f"Benchmarking `{args.model}` on local Ollama ({args.ollama_url})...")
    gen = call_ollama(args.ollama_url, args.model, msgs)
    check = check_rule(gen["content"], mitre="T1059")
    print_report(check, gen)
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline Sigma Detection Engineering Copilot (Ollama + pySigma)")
    ap.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_d = sub.add_parser("draft", help="Draft and verify a Sigma rule from a log or threat brief")
    p_d.add_argument("--input", help="Path to text/JSON alert or threat report")
    p_d.add_argument("--text", help="Inline alert/log text")
    p_d.add_argument("--mitre", default="T1059")
    p_d.add_argument("--attack-events", help="Optional JSONL attack events for replay")
    p_d.add_argument("--benign-events", help="Optional JSONL benign events for FP check")
    p_d.add_argument("--repair", action="store_true", help="Run 1-shot pySigma error-feedback repair")
    p_d.add_argument("--auto-uuid", action="store_true", help="Deterministically patch missing/non-UUID rule id")
    p_d.add_argument("--out", help="Write resulting YAML rule to file")
    p_d.set_defaults(func=cmd_draft)

    p_v = sub.add_parser("verify", help="Verify an existing Sigma YAML rule with pySigma + anti-cheat")
    p_v.add_argument("rule")
    p_v.add_argument("--mitre", default=None)
    p_v.add_argument("--attack-events", default=None)
    p_v.add_argument("--benign-events", default=None)
    p_v.add_argument("--auto-uuid", action="store_true")
    p_v.set_defaults(func=cmd_verify)

    p_b = sub.add_parser("bench", help="Benchmark local CPU generation speed & pySigma validity")
    p_b.set_defaults(func=cmd_bench)

    args = ap.parse_args()
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()
