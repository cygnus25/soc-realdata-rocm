# Real-Data SOC Benchmarks on AMD MI300X (ROCm 10.2 + vLLM)

**Zero synthetic data.** Four offline defensive cybersecurity benchmarks evaluating unquantized (`bfloat16`) **`Qwen2.5-7B / 32B / 72B-Instruct`** served via **`vLLM 0.32.1`** on **1× AMD Instinct MI300X (192 GB HBM3, ROCm 10.2)** against **5 real, public, open-licensed security datasets**.

Built specifically to remove the *"synthetic dataset caveat"* from earlier benchmarks ([private-log-triage](https://github.com/cygnus25/private-log-triage), [sigma-rocm-bench](https://github.com/cygnus25/sigma-rocm-bench), [phish-triage-rocm](https://github.com/cygnus25/phish-triage-rocm)) — and measure what **actually happens** when LLMs meet messy real-world telemetry.

> **Safety & Windows Defender note:** Raw attack datasets (especially `.evtx` captures) are downloaded and parsed **strictly inside Linux** via [fetch_datasets.sh](fetch_datasets.sh) and excluded by `.gitignore`.

---

## Real Public Datasets Used (Zero Synthetic Rows)

| Dataset | Source | Role in Suite |
| :--- | :--- | :--- |
| **LogPAI Loghub (`2k`)** | [logpai/loghub](https://github.com/logpai/loghub) | Real `Apache_2k.log`, `Linux_2k.log`, and `OpenSSH_2k.log` (normal noise + real failed-login attacks `T1110`) |
| **OTRF / Mordor** | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Real recorded Windows attack JSON events (`T1003`, `T1059`, `T1021`, `T1547`, `T1087`) |
| **EVTX-ATTACK-SAMPLES** | [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 6 real Windows `.evtx` attack captures parsed to XML/JSON on Linux |
| **SigmaHQ** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Real community Sigma YAML rules tested as ground-truth baseline |
| **SpamAssassin Public Corpus** | [Apache SpamAssassin](https://spamassassin.apache.org/old/publiccorpus/) | 120 real emails (`40 easy_ham`, `40 hard_ham` FP traps, `40 spam`) — *caveat: 2002–2003 mail, predates DMARC* |

---

## 1. Private Security Log Triage v3 — Real Telemetry (`192` Real Logs)

**Dataset:** `120` real benign (`40 Apache_2k`, `40 Linux_2k`, `40 normal OpenSSH_2k`) + `72` real attack-trace rows (`20` real `OpenSSH_2k` failed-auth/invalid-user `T1110` + `52` real `OTRF` Windows attack events across `T1003`/`T1059`/`T1021`/`T1547`/`T1087`).  
**Cost rate:** **\$1.99 / GPU / hr** (actual MI300X cloud Droplet rate).

| Model | Mode | Acc | F1 | Prec | Rec | FPR ↓ | Apache / Linux / OpenSSH FP | MITRE Exact | Dep. `T1086` | Strict Schema | Med Lat. | Est. \$/1k |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | `baseline` | 74.0% | 46.8% | 100.0% | 30.6% | **0.0%** | `0/40 · 0/40 · 0/40` | 0.0% | 0 | 100.0% | 0.204s | \$0.10 |
| `Qwen2.5-7B-Instruct` | `hardened` | 71.9% | 47.1% | 80.0% | 33.3% | 5.0% | `0/40 · 0/40 · 6/40` | 31.9% | 0 | 99.5% | **0.192s** | \$0.11 |
| `Qwen2.5-32B-Instruct` | `baseline` | 72.4% | 46.5% | 85.2% | 31.9% | 3.3% | `0/40 · 2/40 · 2/40` | 29.2% | 0 | 100.0% | 0.982s | \$0.54 |
| `Qwen2.5-32B-Instruct` | `hardened` | 68.2% | 49.6% | 61.2% | 41.7% | 15.8% | `0/40 · 4/40 · 15/40` | 37.5% | 0 | 100.0% | 0.713s | \$0.41 |
| **`Qwen2.5-72B-Instruct`** | **`baseline`** | **76.6%** | **62.8%** | 77.6% | **52.8%** | 9.2% | `0/40 · 0/40 · 11/40` | 41.7% | **1** | 100.0% | 1.974s | \$1.09 |
| `Qwen2.5-72B-Instruct` | `hardened` | 72.4% | 58.3% | 67.3% | 51.4% | 15.0% | `0/40 · 4/40 · 14/40` | **45.8%** | **0** | 100.0% | 1.563s | \$0.91 |

> **Why this matters (synthetic vs. real):** On synthetic `logs_v2.jsonl`, `Qwen2.5-32B [hardened]` scored **`99.3%` F1 / `0.5%` FPR**. On untouched **real telemetry**, it dropped to **`49.6%` F1 / `15.8%` FPR**. Almost every false positive came from ambiguous **`OpenSSH_2k.log`** lines (`14–15/40` on `hardened`), while `Apache_2k.log` stayed **`0/40` across all 6 runs**. Hardened MITRE grounding still lifted MITRE accuracy on every model (`7B: 0→31.9%`, `32B: 29.2→37.5%`, `72B: 41.7→45.8%`) and removed `72B`'s deprecated `T1086` citation (`1 → 0`).

---

## 2. Apache SpamAssassin Real Email Benchmark (`120` Real Emails)

Stratified sample: `40 easy_ham`, **`40 hard_ham` (legitimate emails with spam-like HTML/marketing formatting)**, and `40 spam`.

| Model | F1 | Precision | Recall | `easy_ham` FP | `hard_ham` FP | Valid JSON | Avg Latency |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | 79.2% | 67.9% | 95.0% | 10/40 (25.0%) | 8/40 (20.0%) | 100.0% | **0.165s** |
| `Qwen2.5-32B-Instruct` | 93.8% | 92.7% | 95.0% | **0/40 (0.0%)** | 3/40 (7.5%) | 98.3% | 1.138s |
| **`Qwen2.5-72B-Instruct`** | **97.4%** | **100.0%** | **95.0%** | **0/40 (0.0%)** | **0/40 (0.0%)** | **100.0%** | 2.503s |

*(Caveat: SpamAssassin is historical 2002–2003 email — strong test of real HTML/text noise and `hard_ham` FPR, not modern M365/OAuth phishing.)*

---

## 3. Real `.evtx` Incident Report Copilot + Fact-Check Verifier

Parsed **6 real `.evtx` captures** from `sbousseaden/EVTX-ATTACK-SAMPLES` on Linux, generated structured 1-page Incident Reports (saved in [results_evtx/reports/](results_evtx/reports/)), and verified every cited `EventID`, `Image`, `IP`, and `Computer` against the real telemetry.

| EVTX Capture | `32B` Valid / Grounded | `72B` Valid / Grounded |
| :--- | :---: | :---: |
| `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` | ✅ **`100.0%` (`9/9`)** | ❌ truncated (`max_tokens=1200`) |
| `Command and Control/DE_RDP_Tunnel_5156.evtx` | ✅ `60.0%` (`9/15`)\* | ❌ truncated (`max_tokens=1200`) |
| `Credential Access/4794_DSRM_password_change_t1098.evtx` | ✅ **`100.0%` (`2/2`)** | ✅ **`100.0%` (`2/2`)** |
| `Defense Evasion/DE_104_system_log_cleared.evtx` | ✅ **`100.0%` (`2/2`)** | ✅ **`100.0%` (`2/2`)** |
| `Discovery/4799_remote_local_groups_enumeration.evtx` | ✅ **`100.0%` (`2/2`)** | ✅ **`100.0%` (`2/2`)** |
| `Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` | ✅ **`100.0%` (`9/9`)** | ✅ **`100.0%` (`10/10`)** |

*\*Honest verifier audit catch: The 6 flagged items on `DE_RDP_Tunnel_5156.evtx` (`svchost.exe`, `lsass.exe`, `System`, `10.0.2.17`, `10.255.255.255`, `127.0.0.2`) were **real Windows Filtering Platform Event ID `5156` values** stored under `Application` / `SourceAddress` / `DestAddress` — our verifier only indexed `Image` / `SourceIp`!*

---

## 4. Real-Data Sigma Rules (`OTRF` + `600` Real `Loghub` Logs vs. `SigmaHQ`)

`90` real `OTRF` attack events across 5 tactics (3 training events/tactic, remainder held out) tested against **`600` real Loghub server noise logs** (`200` each from Apache, Linux, OpenSSH).

| Tactic (`MITRE`) | `32B` R1 → R2 F1 (FPR) | `72B` R1 → R2 F1 (FPR) |
| :--- | :---: | :---: |
| `credential_access` (`T1003`) | **`100.0%` (`0.0%`) → `100.0%` (`0.0%`)** | `11.1%` (`0.0%`) → `0.0%` (`0.0%`) |
| `execution` (`T1059`) | `5.2%` (**`91.7%`**) → `5.2%` (**`91.7%`**) | **`52.2%` (`0.0%`)** → invalid R2 |
| `lateral_movement` (`T1021`) | `0.0%` (`0.0%`) → `0.0%` (`0.0%`) | `25.0%` (`0.0%`) → invalid R2 |
| `persistence` (`T1547`) | invalid → `30.0%` (`0.0%`) | `0.0%` (`0.0%`) → **`38.1%` (`0.0%`)** |
| `discovery` (`T1087`) | invalid → `7.8%` (**`59.2%`**) | `0.0%` (`0.0%`) → `0.0%` (`0.0%`) |

- **Real SigmaHQ baseline (`105` community rules tested):** All hit `0.0%` under naive raw-text evaluation because real SigmaHQ rules depend on **structured SIEM field names** (`pySigma` / Winlogbeat mappings) — proof that production detection engineering requires structured parsers, not substring grep.
- **`72B` kept `0.0%` FPR across all 600 real Loghub logs on every valid rule**, while `32B` blew up to `91.7%` FPR on `execution` and `59.2%` on `discovery`.

---

## Reproducing on Linux (AMD MI300X / ROCm 10.2)

```bash
chmod +x fetch_datasets.sh run_mi300x.sh
./fetch_datasets.sh
./run_mi300x.sh start Qwen/Qwen2.5-72B-Instruct 32768
python3 bench_log_triage_real.py --model Qwen/Qwen2.5-72B-Instruct --mode hardened --hourly-rate 1.99
python3 bench_spamassassin.py --model Qwen/Qwen2.5-72B-Instruct --per-class 40
python3 bench_sigma_real.py --model Qwen/Qwen2.5-72B-Instruct
python3 bench_evtx_ir.py --model Qwen/Qwen2.5-72B-Instruct --count 6
./run_mi300x.sh stop
```

*(Destroy the cloud GPU VM immediately after pulling results — powering off does not stop billing.)*
