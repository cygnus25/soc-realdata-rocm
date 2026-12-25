# Real-Data SOC Benchmarks on AMD MI300X (ROCm 10.2 + vLLM)

**Zero synthetic data.** Four offline defensive cybersecurity benchmarks evaluating unquantized (`bfloat16`) **`Qwen2.5-7B / 32B / 72B-Instruct`** via **`vLLM 0.32.1`** on **1× AMD Instinct MI300X (192 GB HBM3, ROCm 10.2)** across **5 real, public security datasets**.

Companion repos: [private-log-triage](https://github.com/cygnus25/private-log-triage), [sigma-rocm-bench](https://github.com/cygnus25/sigma-rocm-bench), [phish-triage-rocm](https://github.com/cygnus25/phish-triage-rocm), and [log-triage-lora-rocm](https://github.com/cygnus25/log-triage-lora-rocm).

![Real-data SOC benchmarks: synthetic vs. real F1 and v4/IPv6 verifier fixes](assets/soc-realdata-findings.svg)

> [!WARNING]
> Run `fetch_datasets.sh` **strictly on Linux**. Real attack captures (`.evtx`) may trigger Windows Defender quarantine on local PCs and are excluded by `.gitignore`.

## Real Public Datasets

| Dataset | Source | Role |
| :--- | :--- | :--- |
| **LogPAI Loghub (`2k`)** | [logpai/loghub](https://github.com/logpai/loghub) | Real `Apache_2k.log`, `Linux_2k.log`, and `OpenSSH_2k.log` (noise + real `T1110` failed-login attacks) |
| **OTRF / Mordor** | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Real recorded Windows attack JSON events (`T1003`, `T1059`, `T1021`, `T1547`, `T1087`) |
| **EVTX-ATTACK-SAMPLES** | [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 6 real Windows `.evtx` attack captures parsed on Linux |
| **SigmaHQ** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | 105 community Sigma YAML rules tested as ground-truth baseline |
| **SpamAssassin Public Corpus** | [Apache SpamAssassin](https://spamassassin.apache.org/old/publiccorpus/) | 120 real emails (`40 easy_ham`, `40 hard_ham`, `40 spam`) — *2002–2003 mail, predates DMARC* |

## 1. Private Security Log Triage v3 (`192` Real Logs, `$1.99/GPU/hr`)

| Model | Mode | Acc | F1 | Prec | Rec | FPR ↓ | Apache / Linux / OpenSSH FP | MITRE Exact | Dep. `T1086` | Strict Schema | Med Lat. | Est. $/1k |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | `baseline` | 74.0% | 46.8% | 100.0% | 30.6% | **0.0%** | `0/40 · 0/40 · 0/40` | 0.0% | 0 | 100.0% | 0.204s | $0.10 |
| `Qwen2.5-7B-Instruct` | `hardened` | 71.9% | 47.1% | 80.0% | 33.3% | 5.0% | `0/40 · 0/40 · 6/40` | 31.9% | 0 | 99.5% | **0.192s** | $0.11 |
| `Qwen2.5-32B-Instruct` | `baseline` | 72.4% | 46.5% | 85.2% | 31.9% | 3.3% | `0/40 · 2/40 · 2/40` | 29.2% | 0 | 100.0% | 0.982s | $0.54 |
| `Qwen2.5-32B-Instruct` | `hardened` | 68.2% | 49.6% | 61.2% | 41.7% | 15.8% | `0/40 · 4/40 · 15/40` | 37.5% | 0 | 100.0% | 0.713s | $0.41 |
| **`Qwen2.5-72B-Instruct`** | **`baseline`** | **76.6%** | **62.8%** | 77.6% | **52.8%** | 9.2% | `0/40 · 0/40 · 11/40` | 41.7% | **1** | 100.0% | 1.974s | $1.09 |
| `Qwen2.5-72B-Instruct` | `hardened` | 72.4% | 58.3% | 67.3% | 51.4% | 15.0% | `0/40 · 4/40 · 14/40` | **45.8%** | **0** | 100.0% | 1.563s | $0.91 |

> [!IMPORTANT]
> **Synthetic vs. real wake-up call:** On synthetic `logs_v2.jsonl`, `Qwen2.5-32B [hardened]` scored **99.3% F1 / 0.5% FPR**. On untouched real telemetry, it dropped to **49.6% F1 / 15.8% FPR** — almost every FP came from ambiguous `OpenSSH_2k.log` lines (`14–15/40`), while `Apache_2k.log` stayed `0/40` across all 6 runs. Hardened MITRE grounding still lifted MITRE accuracy on every model and removed `72B`'s deprecated `T1086` citation (`1 → 0`).

## 2. Apache SpamAssassin Public Corpus (`120` Real Emails)

| Model | F1 | Precision | Recall | `easy_ham` FP | `hard_ham` FP | Valid JSON | Avg Latency |
| :--- | ---: | ---: | ---: | :---: | :---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | 79.2% | 67.9% | 95.0% | 10/40 (25.0%) | 8/40 (20.0%) | 100.0% | **0.165s** |
| `Qwen2.5-32B-Instruct` | 93.8% | 92.7% | 95.0% | **0/40 (0.0%)** | 3/40 (7.5%) | 98.3% | 1.138s |
| **`Qwen2.5-72B-Instruct`** | **97.4%** | **100.0%** | **95.0%** | **0/40 (0.0%)** | **0/40 (0.0%)** | **100.0%** | 2.503s |

## 3. Real `.evtx` Incident Report Copilot + Fact-Check Verifier

| EVTX Capture | `32B` Valid / Grounded | `72B` Valid / Grounded |
| :--- | :---: | :---: |
| `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` | **100.0% (`9/9`)** | truncated (`max_tokens=1200`) |
| `Command and Control/DE_RDP_Tunnel_5156.evtx` | `60.0%` (`9/15`)* | truncated (`max_tokens=1200`) |
| `Credential Access/4794_DSRM_password_change_t1098.evtx` | **100.0% (`2/2`)** | **100.0% (`2/2`)** |
| `Defense Evasion/DE_104_system_log_cleared.evtx` | **100.0% (`2/2`)** | **100.0% (`2/2`)** |
| `Discovery/4799_remote_local_groups_enumeration.evtx` | **100.0% (`2/2`)** | **100.0% (`2/2`)** |
| `Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` | **100.0% (`9/9`)** | **100.0% (`10/10`)** |

> [!NOTE]
> *Audit catch:* All 6 flagged items on `DE_RDP_Tunnel_5156.evtx` were real Windows Filtering Platform Event ID `5156` values stored under `Application` / `SourceAddress` / `DestAddress` — the verifier only indexed `Image` / `SourceIp`.

## 4. Real-Data Sigma Rules (`OTRF` + `600` Real `Loghub` Logs vs. `SigmaHQ`)

| Tactic (`MITRE`) | `32B` R1 → R2 F1 (FPR) | `72B` R1 → R2 F1 (FPR) |
| :--- | :---: | :---: |
| `credential_access` (`T1003`) | **100.0% (`0.0%`) → 100.0% (`0.0%`)** | `11.1%` (`0.0%`) → `0.0%` (`0.0%`) |
| `execution` (`T1059`) | `5.2%` (`91.7%`) → `5.2%` (`91.7%`) | **52.2% (`0.0%`)** → invalid R2 |
| `lateral_movement` (`T1021`) | `0.0%` (`0.0%`) → `0.0%` (`0.0%`) | `25.0%` (`0.0%`) → invalid R2 |
| `persistence` (`T1547`) | invalid → `30.0%` (`0.0%`) | `0.0%` (`0.0%`) → **38.1% (`0.0%`)** |
| `discovery` (`T1087`) | invalid → `7.8%` (`59.2%`) | `0.0%` (`0.0%`) → `0.0%` (`0.0%`) |

All 105 tested `SigmaHQ` rules scored `0.0%` under naive raw-text matching because real rules require **structured SIEM field mapping** (`pySigma` / Winlogbeat).

## v4 Fixes (2026-12-24)

Both open bugs documented in the initial run are now resolved and verified on real data (MI300X, `ROCm 10.2`):

1. **Real `pySigma` structured `SigmaHQ` matching** ([bench_sigma_pysigma.py](bench_sigma_pysigma.py), `results_sigma_real/sigmahq_pysigma_v4.json`):
   - Replaces the old `0.0%` raw-text matcher with `pysigma==2.5.0` + `pysigma-backend-sqlite==2.3.0` against real `NextronSystems/evtx-baseline` Windows benign events.
   - Jumped **`0.0% -> 21.2%` mean best F1** (`7/21` real OTRF tasks hit, **`0.00%` FPR** across all 21 tasks), including `proc_creation_win_net_groups_and_accounts_recon.yml` (**`100.0%` F1**), `proc_creation_win_winrm_remote_powershell_session_process.yml` (**`88.9%` F1**), `proc_creation_win_susp_local_system_owner_account_discovery.yml` (**`80.0%` F1**), `proc_creation_win_pua_seatbelt.yml` (**`66.7%` F1**), and `proc_creation_win_hktl_rubeus.yml` (**`50.0%` F1**).
2. **WFP `5156` EVTX IR verifier fix** ([bench_evtx_ir.py](bench_evtx_ir.py), `results_evtx_v4/`):
   - Added `SourceAddress`, `DestAddress`, `SourcePort`, `DestPort`, `Protocol`, and `Application` extraction.
   - `Qwen2.5-7B-Instruct`: **`15/15` (`100.0%`)** grounded on `DE_RDP_Tunnel_5156.evtx` (**`42/42` grounded** across all 7 valid-JSON captures; 1 invalid JSON on `PanacheSysmon`).
   - `Qwen2.5-32B-Instruct`: **`8/8` valid JSON**, **`55/55` (`100.0%`)** grounded across 7 of 8 captures, and **`16/19` (`84.2%`)** on `DE_RDP_Tunnel_5156.evtx` (the remaining 3 flagged tokens were real IPv6 addresses `fe80::80ac:4126:fa58:1b81`, `ff02::1:2`, and `::` missed by the old IPv4-only regex).
3. **IPv6 verifier fix (`ipaddress.ip_address()`, [results_evtx_v4/ipv6_5156_recheck.json](results_evtx_v4/ipv6_5156_recheck.json)):**
   - Replaced the IPv4-only check in [bench_evtx_ir.py](bench_evtx_ir.py) with stdlib `ipaddress.ip_address()`.
   - Re-verified on `DE_RDP_Tunnel_5156.evtx` (`30` events, `11` ground-truth IPs including `::`, `fe80::80ac:4126:fa58:1b81`, `ff02::1:2`, `ff02::1:3`): **`4/4` (`100.0%`) grounded, `0` hallucinations**.

## Quick Start (Linux MI300X)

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
