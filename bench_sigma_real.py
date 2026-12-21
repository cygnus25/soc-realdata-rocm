#!/usr/bin/env python3
"""Real-data Sigma detection benchmark (ZERO synthetic data).

- Real attacks: OTRF/Security-Datasets (Windows JSON event logs across 5 tactics)
- Real benign background noise: LogPAI Loghub (Apache_2k, Linux_2k, OpenSSH_2k)
- Real ground-truth baseline: SigmaHQ/sigma rules mapped to the same MITRE techniques
- LLM contestants: unquantized Qwen2.5-32B / 72B on MI300X (R1 author -> R2 FP/FN tune)
"""
from __future__ import annotations

import argparse
import json
import random
import re
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

# Tactics to sample from OTRF/Security-Datasets
TACTICS = [
    ("credential_access", "T1003"),
    ("execution", "T1059"),
    ("lateral_movement", "T1021"),
    ("persistence", "T1547"),
    ("discovery", "T1087"),
]

SYSTEM_PROMPT = """You are a senior SOC detection engineer writing Sigma YAML rules.
Output ONLY a single valid Sigma YAML rule (no prose, no extra text).

Evaluation notes:
- Rules are evaluated directly against flattened real event strings (Windows Sysmon/Security JSON from OTRF/Security-Datasets + real Loghub Apache/Linux/OpenSSH noise logs).
- Use `log|contains`, `log|contains|all`, `log|re`, or keyword lists inside `detection`.
- Include required keys: `title`, `id`, `status`, `description`, `logsource`, `tags` (must include the requested `attack.tXXXX` tag), `detection` (with `condition`), and `level`.
- Keep rules specific to attack behaviors so they do NOT fire on routine Apache, Linux, or OpenSSH server logs."""


def extract_yaml(raw: str) -> str:
    text = (raw or "").strip()
    m = re.search(r"```(?:ya?ml)?\s*\n(.*?)```", text, flags=re.S | re.I)
    return m.group(1).strip() if m else text


def flatten_otrf_event(ev: dict[str, Any]) -> str:
    keys = (
        "EventID", "Channel", "Hostname", "SourceImage", "TargetImage",
        "Image", "ParentImage", "CommandLine", "ParentCommandLine",
        "TargetObject", "Details", "TargetFilename", "GrantedAccess",
        "SourceIp", "DestinationIp", "DestinationPort", "User", "ScriptBlockText",
        "ServiceName", "ShareName", "RelativeTargetName", "CallTrace",
    )
    parts = [f"{k}={ev[k]}" for k in keys if k in ev and ev[k] not in (None, "", "-")]
    if not parts:
        # fallback compact key=val
        parts = [f"{k}={str(v)[:180]}" for k, v in list(ev.items())[:18]]
    return " | ".join(parts)[:1800]


def load_real_otrf_events(otrf_root: Path, rng: random.Random, per_tactic: int = 25) -> dict[str, dict[str, Any]]:
    """Sample real high-signal JSON events per tactic directly from OTRF zips."""
    selected: dict[str, dict[str, Any]] = {}
    for tactic, fallback_mitre in TACTICS:
        zips = sorted((otrf_root / "datasets" / "atomic" / "windows" / tactic).rglob("*.zip"))
        if not zips:
            continue
        rng.shuffle(zips)
        events: list[dict[str, Any]] = []
        source_zips: list[str] = []
        mitre_found = fallback_mitre

        # Pick up to 3 compact zip archives per tactic (prefer < 5 MB for fast load)
        small_zips = [z for z in zips if z.stat().st_size < 5_000_000] or zips
        for zpath in small_zips[:4]:
            try:
                with zipfile.ZipFile(zpath) as zf:
                    json_names = [n for n in zf.namelist() if n.endswith(".json")]
                    if not json_names:
                        continue
                    with zf.open(json_names[0]) as fh:
                        lines = fh.read().decode("utf-8", "replace").splitlines()
                # Filter for informative events (skip noisy heartbeat/empty rows)
                interesting = []
                for ln in lines[:400]:
                    if not ln.strip():
                        continue
                    try:
                        ev = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ev, dict) and any(k in ev for k in ("CommandLine", "TargetImage", "TargetObject", "ScriptBlockText", "ServiceName", "ShareName", "GrantedAccess")):
                        interesting.append(flatten_otrf_event(ev))
                if interesting:
                    sample_n = min(len(interesting), max(6, per_tactic // 2))
                    for text in interesting[:sample_n]:
                        events.append({"source": "otrf_windows", "tactic": tactic, "mitre": mitre_found, "log": text, "dataset": zpath.name})
                    source_zips.append(zpath.name)
                if len(events) >= per_tactic:
                    break
            except Exception:
                continue

        if events:
            selected[tactic] = {
                "tactic": tactic,
                "mitre": mitre_found,
                "datasets": source_zips,
                "events": events[:per_tactic],
            }
    return selected


def load_real_loghub_benign(loghub_dir: Path, rng: random.Random, per_source: int = 200) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in ("Apache_2k.log", "Linux_2k.log", "OpenSSH_2k.log"):
        path = loghub_dir / name
        lines = [l.strip() for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        picked = rng.sample(lines, min(per_source, len(lines)))
        src = name.replace("_2k.log", "").lower()
        for ln in picked:
            rows.append({"source": f"loghub_{src}", "tactic": "benign", "mitre": None, "log": ln[:1200]})
    return rows


def match_val(text: str, val: Any, mods: list[str]) -> bool:
    if val is None:
        return False
    vs = str(val)
    hay = text if "cased" in mods else text.lower()
    ndl = vs if "cased" in mods else vs.lower()
    if "re" in mods:
        try:
            return re.search(vs, text, flags=0 if "cased" in mods else re.I) is not None
        except re.error:
            return False
    if "startswith" in mods:
        return hay.startswith(ndl) or f" {ndl}" in hay
    if "endswith" in mods:
        return hay.endswith(ndl) or f"{ndl} " in hay
    if "*" in ndl:
        pat = ".*".join(re.escape(p) for p in ndl.split("*"))
        return re.search(pat, hay, flags=re.S) is not None
    return ndl in hay


def eval_sel(sel: Any, text: str) -> bool:
    if isinstance(sel, dict):
        for k, v in sel.items():
            mods = [p.lower() for p in k.split("|")[1:]]
            req_all = "all" in mods
            vals = v if isinstance(v, list) else [v]
            if not vals:
                return False
            hits = [match_val(text, x, mods) for x in vals]
            if (req_all and not all(hits)) or (not req_all and not any(hits)):
                return False
        return True
    if isinstance(sel, list):
        return any(eval_sel(e, text) if isinstance(e, dict) else match_val(text, e, ["contains"]) for e in sel)
    return match_val(text, sel, ["contains"]) if isinstance(sel, str) else False


_TOK_RE = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all)\b|\b\d+\b|[A-Za-z_][A-Za-z0-9_.*-]*", re.I)


def eval_cond(cond: str, named: dict[str, bool]) -> bool:
    toks = _TOK_RE.findall(cond)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def eat():
        nonlocal pos
        t = toks[pos]
        pos += 1
        return t

    def parse_or():
        v = parse_and()
        while (t := peek()) and t.lower() == "or":
            eat()
            v = v or parse_and()
        return v

    def parse_and():
        v = parse_not()
        while (t := peek()) and t.lower() == "and":
            eat()
            v = v and parse_not()
        return v

    def parse_not():
        if (t := peek()) and t.lower() == "not":
            eat()
            return not parse_not()
        return parse_prim()

    def parse_prim():
        nonlocal pos
        t = peek()
        if t == "(":
            eat()
            v = parse_or()
            if peek() != ")":
                raise ValueError("Unclosed paren")
            eat()
            return v
        if pos + 2 < len(toks) and toks[pos + 1].lower() == "of":
            q = eat().lower()
            eat()
            pat = eat()
            rx = ".*" if pat == "them" else "^" + re.escape(pat).replace(r"\*", ".*") + "$"
            matched = [v for k, v in named.items() if re.match(rx, k)]
            if not matched:
                return False
            if q == "all":
                return all(matched)
            if q.isdigit():
                return sum(1 for x in matched if x) >= int(q)
            return any(matched)
        name = eat()
        if name not in named:
            raise ValueError(f"Unknown id: {name}")
        return named[name]

    res = parse_or()
    if pos != len(toks):
        raise ValueError(f"Trailing tokens: {toks[pos:]}")
    return res


def validate_and_score(raw: str, target_rows: list[dict[str, Any]], benign_rows: list[dict[str, Any]], expected_mitre: str) -> tuple[dict | None, dict[str, Any]]:
    ytxt = extract_yaml(raw)
    try:
        doc = yaml.safe_load(ytxt)
    except yaml.YAMLError as e:
        return None, {"valid": False, "error": f"YAML: {e}", "tp": 0, "fp": 0, "fn": len(target_rows), "f1": 0.0, "prec": 0.0, "rec": 0.0, "fpr": 0.0, "mitre_ok": False, "fp_examples": [], "fn_examples": []}
    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict) or "condition" not in doc["detection"]:
        return None, {"valid": False, "error": "Missing detection/condition", "tp": 0, "fp": 0, "fn": len(target_rows), "f1": 0.0, "prec": 0.0, "rec": 0.0, "fpr": 0.0, "mitre_ok": False, "fp_examples": [], "fn_examples": []}

    det = doc["detection"]
    cond = det["condition"]
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    tags = [str(t).lower() for t in (doc.get("tags") or [])]
    mitre_ok = any(f"attack.{expected_mitre.lower()}" in t for t in tags)

    def run_row(row):
        named = {k: eval_sel(v, row["log"]) for k, v in det.items() if k not in ("condition", "timeframe")}
        return eval_cond(str(cond), named)

    tp = fn = fp = 0
    fp_ex, fn_ex = [], []
    try:
        for r in target_rows:
            if run_row(r):
                tp += 1
            else:
                fn += 1
                if len(fn_ex) < 4:
                    fn_ex.append(r["log"][:300])
        for r in benign_rows:
            if run_row(r):
                fp += 1
                if len(fp_ex) < 4:
                    fp_ex.append(f"[{r['source']}] {r['log'][:250]}")
    except ValueError as e:
        return doc, {"valid": False, "error": str(e), "tp": 0, "fp": 0, "fn": len(target_rows), "f1": 0.0, "prec": 0.0, "rec": 0.0, "fpr": 0.0, "mitre_ok": mitre_ok, "fp_examples": [], "fn_examples": []}

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / len(benign_rows) if benign_rows else 0.0
    return doc, {
        "valid": True, "error": None, "mitre_ok": mitre_ok,
        "tp": tp, "fp": fp, "fn": fn,
        "prec": round(100 * prec, 1), "rec": round(100 * rec, 1),
        "f1": round(100 * f1, 1), "fpr": round(100 * fpr, 1),
        "fp_examples": fp_ex, "fn_examples": fn_ex,
    }


def score_sigmahq_baseline(sigmahq_root: Path, tactic_data: dict[str, dict], benign_rows: list[dict]) -> dict[str, Any]:
    """Check how real community SigmaHQ rules (mapped by attack.tXXXX) perform on the same real logs."""
    rule_files = list(sigmahq_root.rglob("*.yml"))
    out = {}
    for tactic, info in tactic_data.items():
        tag = f"attack.{info['mitre'].lower()}"
        matched_rules = []
        for rf in rule_files[:1500]:
            try:
                txt = rf.read_text(encoding="utf-8", errors="replace")
                if tag not in txt.lower():
                    continue
                doc = yaml.safe_load(txt)
                if isinstance(doc, dict) and isinstance(doc.get("detection"), dict) and "condition" in doc["detection"]:
                    matched_rules.append((rf.name, txt))
            except Exception:
                continue
            if len(matched_rules) >= 25:
                break
        best = {"rule": None, "f1": 0.0, "prec": 0.0, "rec": 0.0, "fpr": 0.0, "rules_tested": len(matched_rules)}
        for rname, rtxt in matched_rules:
            _, res = validate_and_score(rtxt, info["events"], benign_rows, info["mitre"])
            if res["valid"] and res["f1"] > best["f1"]:
                best = {"rule": rname, "f1": res["f1"], "prec": res["prec"], "rec": res["rec"], "fpr": res["fpr"], "tp": res["tp"], "fp": res["fp"], "fn": res["fn"], "rules_tested": len(matched_rules)}
        out[tactic] = best
    return out


def call_llm(base_url: str, model: str, user_prompt: str, max_tokens: int = 1000) -> tuple[str, float]:
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_prompt}],
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }).encode("utf-8")
    req = urllib.request.Request(f"{base_url.rstrip('/')}/chat/completions", data=payload, headers={"Content-Type": "application/json"}, method="POST")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return (data["choices"][0]["message"]["content"] or "").strip(), time.perf_counter() - t0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path.home() / "soc-realdata-rocm" / "real_data")
    ap.add_argument("--base-url", default="http://localhost:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", type=Path, default=Path("results_sigma_real"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    tactic_data = load_real_otrf_events(args.data_dir / "otrf", rng, per_tactic=20)
    benign_rows = load_real_loghub_benign(args.data_dir / "loghub", rng, per_source=200)
    print(f"Loaded REAL data: {len(tactic_data)} OTRF tactics ({sum(len(v['events']) for v in tactic_data.values())} attack events) + {len(benign_rows)} Loghub benign logs")

    args.out.mkdir(parents=True, exist_ok=True)
    sigmahq_file = args.out / "sigmahq_baseline.json"
    if not sigmahq_file.exists():
        hq = score_sigmahq_baseline(args.data_dir / "sigmahq", tactic_data, benign_rows)
        sigmahq_file.write_text(json.dumps(hq, indent=2), encoding="utf-8")
        print("Saved SigmaHQ ground-truth baseline ->", sigmahq_file)

    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", args.model)
    rdir = args.out / "rules" / safe
    rdir.mkdir(parents=True, exist_ok=True)

    results = []
    for tactic, info in tactic_data.items():
        # Strictly split: show first 3 events in R1, evaluate on ALL remaining events (held-out!)
        train_ex = info["events"][:3]
        eval_rows = info["events"][3:]
        if not eval_rows:
            continue
        p1 = (
            f"Write ONE valid Sigma YAML rule for real Windows telemetry tactic `{tactic}` (required tag `attack.{info['mitre'].lower()}`).\n"
            f"Source dataset(s): {', '.join(info['datasets'])}\n\n"
            f"Training example attack events (3 real OTRF events — generalize to unseen events in this tactic):\n"
            + "\n".join(f"- {e['log'][:450]}" for e in train_ex)
            + "\n\nOutput ONLY the Sigma YAML rule."
        )
        raw1, dt1 = call_llm(args.base_url, args.model, p1)
        doc1, res1 = validate_and_score(raw1, eval_rows, benign_rows, info["mitre"])
        (rdir / f"{tactic}_r1.yml").write_text(extract_yaml(raw1) + "\n", encoding="utf-8")
        print(f"  [R1] {tactic:18s} ({info['mitre']}) valid={res1['valid']} F1={res1['f1']:5.1f}% P={res1['prec']:5.1f}% R={res1['rec']:5.1f}% FPR={res1['fpr']:4.1f}% ({dt1:.1f}s)")

        # R2 feedback tuning
        p2 = (
            f"Tune this Sigma YAML rule for real tactic `{tactic}` (`attack.{info['mitre'].lower()}`).\n"
            f"Previous rule:\n```yaml\n{extract_yaml(raw1)}\n```\n"
            f"Held-out result: TP={res1['tp']}, FN={res1['fn']}, FP={res1['fp']}/{len(benign_rows)} real Loghub benign logs.\n"
            + (f"Error to fix: {res1['error']}\n" if res1["error"] else "")
            + ("Sample FALSE POSITIVES (real Loghub server logs):\n" + "\n".join(f"- {x}" for x in res1["fp_examples"]) + "\n" if res1["fp_examples"] else "")
            + ("Sample MISSED ATTACKS (real OTRF events):\n" + "\n".join(f"- {x}" for x in res1["fn_examples"]) + "\n" if res1["fn_examples"] else "")
            + "Output ONLY the tuned Sigma YAML rule."
        )
        raw2, dt2 = call_llm(args.base_url, args.model, p2)
        doc2, res2 = validate_and_score(raw2, eval_rows, benign_rows, info["mitre"])
        (rdir / f"{tactic}_r2.yml").write_text(extract_yaml(raw2) + "\n", encoding="utf-8")
        print(f"  [R2] {tactic:18s} ({info['mitre']}) valid={res2['valid']} F1={res2['f1']:5.1f}% P={res2['prec']:5.1f}% R={res2['rec']:5.1f}% FPR={res2['fpr']:4.1f}% ({dt2:.1f}s)")

        results.append({
            "tactic": tactic, "mitre": info["mitre"], "datasets": info["datasets"],
            "eval_attack_count": len(eval_rows), "benign_loghub_count": len(benign_rows),
            "r1": {k: v for k, v in res1.items() if not k.endswith("_examples")},
            "r2": {k: v for k, v in res2.items() if not k.endswith("_examples")},
        })

    out_file = args.out / f"{safe}_sigma_real.json"
    out_file.write_text(json.dumps({"timestamp": datetime.now().isoformat(timespec="seconds"), "model": args.model, "results": results}, indent=2), encoding="utf-8")
    print("Saved ->", out_file)


if __name__ == "__main__":
    main()
