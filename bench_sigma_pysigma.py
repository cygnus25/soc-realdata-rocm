#!/usr/bin/env python3
"""v4 fix for `soc-realdata-rocm`: real pySigma structured SigmaHQ matching (replaces 0.0% raw-text check).

Parses `SigmaHQ/sigma` rules strictly via `sigma.rule.SigmaRule.from_dict()`, verifies SQLite
backend compilation via `pysigma-backend-sqlite`, and replays structured normalized Windows
events (OTRF attacks vs. NextronSystems/evtx-baseline Win2022 benign).
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

# Reuse the verified pySigma engine when sibling repo is present
for cand in (Path(__file__).resolve().parents[1] / "sigma-rlvr-rocm" / "src", Path("/workspace/sigma_rlvr_src")):
    if cand.exists():
        sys.path.insert(0, str(cand))

from sigma_rlvr.schema import extract_evtx_xml_event, normalize_event
from sigma_rlvr.verifier import score_sigma_candidate

TACTICS = [
    ("credential_access", "T1003"),
    ("execution", "T1059"),
    ("lateral_movement", "T1021"),
    ("persistence", "T1547"),
    ("discovery", "T1087"),
]


def load_otrf_structured(otrf_root: Path, rng: random.Random, max_zips: int = 12) -> list[dict[str, Any]]:
    base = otrf_root / "datasets" / "atomic" / "windows"
    seen: set[str] = set()
    tasks: list[dict[str, Any]] = []
    for tactic, fallback_mitre in TACTICS:
        zips = sorted(z for z in (base / tactic).rglob("*.zip") if z.stat().st_size < 12_000_000)
        rng.shuffle(zips)
        added = 0
        for zp in zips:
            if added >= max_zips // len(TACTICS) + 2 or zp.name in seen:
                continue
            seen.add(zp.name)
            try:
                with zipfile.ZipFile(zp) as zf:
                    jn = [n for n in zf.namelist() if n.endswith(".json")]
                    if not jn:
                        continue
                    lines = zf.open(jn[0]).read().decode("utf-8", "replace").splitlines()
            except Exception:
                continue
            by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for ln in lines[:1200]:
                if not ln.strip():
                    continue
                try:
                    ev = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict) and any(k in ev for k in ("CommandLine", "TargetImage", "TargetObject", "ScriptBlockText", "ServiceName", "GrantedAccess")):
                    ne = normalize_event(ev)
                    if ne.get("_category") != "other":
                        by_cat[ne["_category"]].append(ne)
            if not by_cat:
                continue
            cat, evs = max(by_cat.items(), key=lambda kv: (kv[0] == "process_creation", len(kv[1])))
            if len(evs) < 4:
                continue
            m = re.search(r"\b(T\d{4})", zp.name, re.I)
            mitre = m.group(1).upper() if m else fallback_mitre
            tasks.append({"task_id": f"{tactic}_{zp.stem}", "tactic": tactic, "mitre": mitre, "category": cat, "events": evs[:20]})
            added += 1
    return tasks


def load_benign_win(baseline_dir: Path, rng: random.Random, cap_per_cat: int = 180) -> list[dict[str, Any]]:
    from Evtx.Evtx import Evtx

    pool: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for fp in sorted(baseline_dir.rglob("*.evtx")):
        nl = fp.name.lower()
        if not ("sysmon" in nl or nl == "security.evtx"):
            continue
        limit = 16000 if "sysmon" in nl else 4000
        try:
            with Evtx(str(fp)) as evtx:
                for i, rec in enumerate(evtx.records()):
                    if i >= limit:
                        break
                    ev = extract_evtx_xml_event(rec.xml())
                    if ev and ev.get("_category") != "other" and len(pool[ev["_category"]]) < cap_per_cat * 2:
                        pool[ev["_category"]].append(ev)
        except Exception:
            continue
    out: list[dict[str, Any]] = []
    for cat, items in sorted(pool.items()):
        rng.shuffle(items)
        out.extend(items[:cap_per_cat])
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("real_data"))
    ap.add_argument("--out", type=Path, default=Path("results_sigma_real/sigmahq_pysigma_v4.json"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    tasks = load_otrf_structured(args.data_dir / "otrf", rng, max_zips=20)
    benign = load_benign_win(args.data_dir / "evtx_baseline", rng)
    print(f"Loaded {len(tasks)} OTRF tasks + {len(benign)} benign Windows EVTX events")

    by_tag_cat: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    by_tag: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for rf in sorted((args.data_dir / "sigmahq").rglob("*.yml")):
        try:
            txt = rf.read_text(encoding="utf-8", errors="replace")
            doc = yaml.safe_load(txt)
        except Exception:
            continue
        if not isinstance(doc, dict) or "logsource" not in doc:
            continue
        ls = doc.get("logsource") or {}
        rcat = str(ls.get("category") or ls.get("service") or "").lower()
        for m in set(re.findall(r"attack\.(t\d{4})", txt.lower())):
            by_tag[m].append((rf.name, txt))
            if rcat:
                by_tag_cat[(m, rcat)].append((rf.name, txt))

    rows = []
    hits = 0
    compiled = 0
    for t in tasks:
        tag = t["mitre"].lower()
        cat = t["category"].lower()
        cands = list(by_tag_cat.get((tag, cat), []))
        if cat == "registry_event":
            for alias in ("registry_set", "registry_add", "registry_delete"):
                cands.extend(by_tag_cat.get((tag, alias), []))
        if not cands:
            cands = by_tag.get(tag, [])
        cands = cands[:120]
        bpool = [e for e in benign if e.get("_category") == t["category"]][:180] or benign[:180]

        best = {"task_id": t["task_id"], "tactic": t["tactic"], "mitre": t["mitre"], "category": t["category"], "rules_tested": len(cands), "best_rule": None, "f1": 0.0, "precision": 0.0, "recall": 0.0, "fpr": 0.0, "tp": 0, "fp": 0, "sqlite_compiled": False}
        any_comp = False
        for rname, rtxt in cands:
            sc = score_sigma_candidate(rtxt, t["events"], bpool, expected_mitre=t["mitre"])
            if sc.sqlite_compiled:
                any_comp = True
            if sc.valid_pysigma and (sc.f1 > best["f1"] or (sc.f1 == best["f1"] and sc.tp > best["tp"])):
                best.update({"best_rule": rname, "f1": sc.f1, "precision": sc.precision, "recall": sc.recall, "fpr": sc.fpr, "tp": sc.tp, "fp": sc.fp, "sqlite_compiled": sc.sqlite_compiled})
        if any_comp:
            compiled += 1
        if best["tp"] > 0:
            hits += 1
        rows.append(best)
        print(f"  {t['task_id']:48s} | {t['category']:16s} | best={str(best['best_rule'])[:35]:35s} | F1={best['f1']:5.1f}% FPR={best['fpr']:4.2f}%")

    summary = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "tasks": len(rows),
        "tasks_with_compiled_candidate": compiled,
        "tasks_with_tp_gt_0": hits,
        "mean_best_f1": round(sum(r["f1"] for r in rows) / max(1, len(rows)), 2),
        "mean_best_fpr": round(sum(r["fpr"] for r in rows) / max(1, len(rows)), 2),
        "results": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Saved -> {args.out} | hits={hits}/{len(rows)} | mean_best_f1={summary['mean_best_f1']}% | mean_fpr={summary['mean_best_fpr']}%")


if __name__ == "__main__":
    main()
