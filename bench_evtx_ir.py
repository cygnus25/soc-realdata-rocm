#!/usr/bin/env python3
"""Real EVTX Incident Report Copilot & Automated Fact-Verification (ZERO synthetic data).

Parses real .evtx captures from `sbousseaden/EVTX-ATTACK-SAMPLES` on Linux,
asks unquantized Qwen2.5 (32B/72B) on MI300X to produce a structured Tier-1/2 SOC
Incident Report, and deterministically verifies EVERY cited Event ID, process name,
IP address, and hostname back against the actual parsed EVTX records.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any

from Evtx.Evtx import Evtx

SYSTEM_PROMPT = """You are a senior DFIR / SOC Analyst writing a concise, factual Incident Report from REAL Windows EVTX telemetry.
STRICT ACCURACY RULES:
- Cite ONLY EventIDs, process/image names, hostnames, usernames, and IP addresses that ACTUALLY appear in the provided EVTX events. Never invent IOCs.
- Output ONLY valid raw JSON (no markdown fences):
{
  "title": "",
  "executive_summary": "",
  "severity": "low|medium|high|critical",
  "mitre_techniques": ["TXXXX"],
  "cited_event_ids": [0],
  "cited_images": [""],
  "cited_ips": [""],
  "cited_hosts": [""],
  "timeline": [{"time": "", "event_id": 0, "summary": ""}],
  "containment_steps": [""]
}"""


def parse_evtx_file(path: Path, max_events: int = 35) -> tuple[list[dict[str, Any]], dict[str, set[str]]]:
    events: list[dict[str, Any]] = []
    truth = {"event_ids": set(), "images": set(), "ips": set(), "hosts": set()}
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    with Evtx(str(path)) as evtx:
        for i, rec in enumerate(evtx.records()):
            if i >= max_events:
                break
            try:
                root = ET.fromstring(rec.xml())
            except ET.ParseError:
                continue
            eid_el = root.find(".//e:System/e:EventID", ns)
            time_el = root.find(".//e:System/e:TimeCreated", ns)
            comp_el = root.find(".//e:System/e:Computer", ns)
            chan_el = root.find(".//e:System/e:Channel", ns)

            eid = eid_el.text.strip() if eid_el is not None and eid_el.text else ""
            ts = time_el.attrib.get("SystemTime", "")[:19] if time_el is not None else ""
            host = comp_el.text.strip() if comp_el is not None and comp_el.text else ""
            chan = chan_el.text.strip() if chan_el is not None and chan_el.text else ""

            data_map: dict[str, str] = {}
            for d in root.findall(".//e:EventData/e:Data", ns):
                name = d.attrib.get("Name", "")
                val = (d.text or "").strip()
                if name and val and val != "-":
                    data_map[name] = val[:260]

            if eid:
                truth["event_ids"].add(eid)
            if host:
                truth["hosts"].add(host.lower())
            for k, v in data_map.items():
                if k in ("Image", "ParentImage", "SourceImage", "TargetImage", "NewProcessName", "ParentProcessName", "Application"):
                    truth["images"].add(Path(v.replace("\\", "/")).name.lower())
                    truth["images"].add(v.lower())
                if k in ("SourceIp", "DestinationIp", "IpAddress", "WorkstationName", "SourceAddress", "DestAddress"):
                    # Support both IPv4 and IPv6 addresses (e.g. WFP 5156 fe80::..., ff02::1:2, ::)
                    for tok in re.split(r"[\s,;()\[\]]+", v.strip()):
                        cand = tok.split("%", 1)[0]
                        if not cand:
                            continue
                        try:
                            truth["ips"].add(str(ipaddress.ip_address(cand)).lower())
                            truth["ips"].add(cand.lower())
                        except ValueError:
                            pass

            compact = {"time": ts, "EventID": eid, "Channel": chan, "Computer": host}
            for k in (
                "Image", "CommandLine", "ParentImage", "SourceImage", "TargetImage",
                "TargetObject", "TargetFilename", "SourceIp", "DestinationIp", "DestinationPort",
                "SourceAddress", "DestAddress", "SourcePort", "DestPort", "Protocol", "Application",
                "User", "ServiceName", "ShareName", "GrantedAccess", "LogonType",
            ):
                if k in data_map:
                    compact[k] = data_map[k]
            if len(compact) == 4 and data_map:
                for k, v in list(data_map.items())[:5]:
                    compact[k] = v
            events.append(compact)
    return events, truth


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


def verify_report(report: dict[str, Any], truth: dict[str, set[str]]) -> dict[str, Any]:
    checked = 0
    grounded = 0
    hallucinations: list[str] = []

    for eid in (report.get("cited_event_ids") or []):
        checked += 1
        if str(eid).strip() in truth["event_ids"]:
            grounded += 1
        else:
            hallucinations.append(f"EventID:{eid}")

    for img in (report.get("cited_images") or []):
        s = str(img).strip().lower()
        if not s:
            continue
        checked += 1
        base = Path(s.replace("\\", "/")).name
        if s in truth["images"] or base in truth["images"]:
            grounded += 1
        else:
            hallucinations.append(f"Image:{img}")

    for ip in (report.get("cited_ips") or []):
        s = str(ip).strip()
        if not s:
            continue
        checked += 1
        s_low = s.split("%", 1)[0].lower()
        try:
            s_norm = str(ipaddress.ip_address(s_low)).lower()
        except ValueError:
            s_norm = s_low
        if s_low in truth["ips"] or s_norm in truth["ips"]:
            grounded += 1
        else:
            hallucinations.append(f"IP:{ip}")

    for host in (report.get("cited_hosts") or []):
        s = str(host).strip().lower()
        if not s:
            continue
        checked += 1
        if s in truth["hosts"] or any(s in h or h in s for h in truth["hosts"]):
            grounded += 1
        else:
            hallucinations.append(f"Host:{host}")

    rate = (100.0 * grounded / checked) if checked else 100.0
    return {
        "citations_checked": checked,
        "citations_grounded": grounded,
        "grounding_pct": round(rate, 1),
        "hallucination_count": len(hallucinations),
        "hallucinations": hallucinations,
    }


def pick_real_evtx_samples(evtx_root: Path, count: int = 6) -> list[Path]:
    """Pick up to `count` diverse real .evtx captures across different folders."""
    by_folder: dict[str, list[Path]] = {}
    for p in sorted(evtx_root.rglob("*.evtx")):
        if 20_000 < p.stat().st_size < 3_000_000:
            by_folder.setdefault(p.parent.name, []).append(p)
    picked: list[Path] = []
    for folder in sorted(by_folder):
        picked.append(by_folder[folder][0])
        if len(picked) >= count:
            break
    return picked


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evtx-dir", type=Path, default=Path.home() / "soc-realdata-rocm" / "real_data" / "evtx_samples")
    ap.add_argument("--base-url", default="http://localhost:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--count", type=int, default=6)
    ap.add_argument("--out", type=Path, default=Path("results_evtx"))
    args = ap.parse_args()

    samples = pick_real_evtx_samples(args.evtx_dir, args.count)
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", args.model)
    rep_dir = args.out / "reports" / safe
    rep_dir.mkdir(parents=True, exist_ok=True)

    print(f"EVTX IR Copilot: model={args.model} | real .evtx samples={len(samples)}")
    rows = []
    for path in samples:
        events, truth = parse_evtx_file(path, max_events=30)
        if not events:
            continue
        user_msg = (
            f"Real EVTX file: {path.parent.name}/{path.name} ({len(events)} parsed events)\n"
            f"Events JSON:\n{json.dumps(events, indent=1)}"
        )
        payload = json.dumps({
            "model": args.model,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_msg}],
            "temperature": 0.0,
            "max_tokens": 1200,
        }).encode("utf-8")
        req = urllib.request.Request(f"{args.base_url.rstrip('/')}/chat/completions", data=payload, headers={"Content-Type": "application/json"}, method="POST")
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        dt = time.perf_counter() - t0
        raw = (data["choices"][0]["message"]["content"] or "").strip()
        report = parse_json_obj(raw)
        if report:
            ver = verify_report(report, truth)
            md = (
                f"# {report.get('title', path.name)}\n\n"
                f"- **Source EVTX:** `{path.parent.name}/{path.name}` ({len(events)} events)\n"
                f"- **Model:** `{args.model}` ({dt:.1f}s)\n"
                f"- **Severity:** `{report.get('severity', '')}`\n"
                f"- **MITRE:** {', '.join(report.get('mitre_techniques') or [])}\n"
                f"- **Fact-check grounding:** **{ver['grounding_pct']}%** ({ver['citations_grounded']}/{ver['citations_checked']} cited indicators verified; hallucinations: {ver['hallucination_count']})\n\n"
                f"## Executive Summary\n{report.get('executive_summary', '')}\n\n"
                f"## Timeline\n" + "\n".join(f"- `{t.get('time','')}` [EventID `{t.get('event_id','')}`] — {t.get('summary','')}" for t in (report.get("timeline") or [])) + "\n\n"
                f"## Containment Steps\n" + "\n".join(f"- {s}" for s in (report.get("containment_steps") or [])) + "\n"
            )
            (rep_dir / f"{path.stem}.md").write_text(md, encoding="utf-8")
        else:
            ver = {"citations_checked": 0, "citations_grounded": 0, "grounding_pct": 0.0, "hallucination_count": 0, "hallucinations": ["invalid_json"]}
        print(f"  {path.parent.name}/{path.name:40s} | valid={report is not None} | grounded={ver['grounding_pct']:5.1f}% ({ver['citations_grounded']}/{ver['citations_checked']}) | hall={ver['hallucination_count']} | {dt:.1f}s")
        rows.append({
            "file": f"{path.parent.name}/{path.name}",
            "events_parsed": len(events),
            "valid_json": report is not None,
            "latency_s": round(dt, 2),
            "verification": ver,
            "mitre": (report or {}).get("mitre_techniques", []),
            "severity": (report or {}).get("severity", ""),
        })

    out_file = args.out / f"{safe}_evtx_ir.json"
    out_file.write_text(json.dumps({"timestamp": datetime.now().isoformat(timespec="seconds"), "model": args.model, "results": rows}, indent=2), encoding="utf-8")
    print("Saved ->", out_file)


if __name__ == "__main__":
    main()
