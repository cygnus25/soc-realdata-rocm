#!/usr/bin/env python3
"""Real-email benchmark using Apache SpamAssassin Public Corpus (ZERO synthetic data).

Stratified deterministic sample: 40 easy_ham + 40 hard_ham (real FP traps!) + 40 spam = 120 real emails.
Note: Corpus dates from 2002-2003 (real email headers/HTML noise, predates modern DMARC).
"""
from __future__ import annotations

import argparse
import email
import json
import random
import re
import time
import urllib.request
from datetime import datetime
from email import policy
from pathlib import Path
from typing import Any

SYS_PROMPT = """You are an email security analyst classifying real emails from the Apache SpamAssassin Public Corpus.
Classify each email as `ham` (legitimate) or `spam` (unsolicited/malicious).
Output ONLY valid raw JSON (no markdown fences):
{"verdict": "ham|spam", "confidence": 0, "reasons": [""]}"""


def load_spamassassin(base_dir: Path, per_class: int = 40, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    for folder, label in (("easy_ham", "ham"), ("hard_ham", "ham"), ("spam", "spam")):
        d = base_dir / folder
        if not d.exists():
            continue
        files = sorted(p for p in d.iterdir() if p.is_file() and p.name != "cmds")
        picked = rng.sample(files, min(per_class, len(files)))
        for p in picked:
            rows.append({"id": f"{folder}/{p.name}", "subset": folder, "label": label, "path": p})
    return rows


def extract_email_summary(path: Path) -> str:
    raw = path.read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    hdrs = [
        f"From: {msg.get('From', '')}",
        f"Reply-To: {msg.get('Reply-To', '')}",
        f"Return-Path: {msg.get('Return-Path', '')}",
        f"Subject: {msg.get('Subject', '')}",
        f"Content-Type: {msg.get('Content-Type', '')}",
    ]
    body_parts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html") and part.get_content_disposition() != "attachment":
            try:
                body_parts.append(part.get_content())
            except Exception:
                pass
    body = re.sub(r"<[^>]+>", " ", "\n".join(body_parts))
    body = re.sub(r"\s+", " ", body).strip()[:1600]
    return "\n".join(hdrs) + "\n\n" + body


def parse_json_obj(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*\n", "", text)
        text = re.sub(r"\n```\s*$", "", text)
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, flags=re.S)
        if m:
            try:
                obj = json.loads(m.group(0))
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--spam-dir", type=Path, default=Path.home() / "soc-realdata-rocm" / "real_data" / "spamassassin")
    ap.add_argument("--base-url", default="http://localhost:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--per-class", type=int, default=40)
    ap.add_argument("--out", type=Path, default=Path("results_spamassassin"))
    args = ap.parse_args()

    rows = load_spamassassin(args.spam_dir, per_class=args.per_class)
    print(f"SpamAssassin real bench: model={args.model} | n={len(rows)} real emails")

    tp = fp = fn = tn = fp_easy = fp_hard = easy_n = hard_n = valid_json = 0
    lats = []
    for r in rows:
        if r["subset"] == "easy_ham":
            easy_n += 1
        elif r["subset"] == "hard_ham":
            hard_n += 1
        text = extract_email_summary(r["path"])
        payload = json.dumps({
            "model": args.model,
            "messages": [{"role": "system", "content": SYS_PROMPT}, {"role": "user", "content": text}],
            "temperature": 0.0,
            "max_tokens": 180,
        }).encode("utf-8")
        req = urllib.request.Request(f"{args.base_url.rstrip('/')}/chat/completions", data=payload, headers={"Content-Type": "application/json"}, method="POST")
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        lats.append(time.perf_counter() - t0)
        obj = parse_json_obj((data["choices"][0]["message"]["content"] or "").strip())
        if obj is not None:
            valid_json += 1
        pred = str((obj or {}).get("verdict", "")).lower()
        pred_spam = pred == "spam"

        if r["label"] == "spam":
            if pred_spam:
                tp += 1
            else:
                fn += 1
        else:
            if pred_spam:
                fp += 1
                if r["subset"] == "easy_ham":
                    fp_easy += 1
                elif r["subset"] == "hard_ham":
                    fp_hard += 1
            else:
                tn += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    summary = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "model": args.model,
        "n": len(rows),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(100 * prec, 1),
        "recall": round(100 * rec, 1),
        "f1": round(100 * f1, 1),
        "easy_ham_fpr": round(100 * fp_easy / easy_n, 1) if easy_n else 0.0,
        "hard_ham_fpr": round(100 * fp_hard / hard_n, 1) if hard_n else 0.0,
        "fp_easy": fp_easy, "easy_n": easy_n,
        "fp_hard": fp_hard, "hard_n": hard_n,
        "valid_json_pct": round(100 * valid_json / len(rows), 1) if rows else 0.0,
        "avg_latency_s": round(sum(lats) / len(lats), 3) if lats else 0.0,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", args.model)
    out_file = args.out / f"{safe}_spamassassin.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"| `{args.model}` | {summary['f1']}% | {summary['precision']}% | {summary['recall']}% | {fp_easy}/{easy_n} ({summary['easy_ham_fpr']}%) | {fp_hard}/{hard_n} ({summary['hard_ham_fpr']}%) | {summary['valid_json_pct']}% | {summary['avg_latency_s']:.3f}s |")


if __name__ == "__main__":
    main()
