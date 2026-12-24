# Potential RDP Tunneling and Command and Control Activity

- **Source EVTX:** `Command and Control/DE_RDP_Tunnel_5156.evtx` (30 events)
- **Model:** `Qwen/Qwen2.5-7B-Instruct` (3.2s)
- **Severity:** `medium`
- **MITRE:** T1021, T1041
- **Fact-check grounding:** **100.0%** (15/15 cited indicators verified; hallucinations: 0)

## Executive Summary
The system exhibits signs of potential command and control activity through Remote Desktop Protocol (RDP) tunneling. The events indicate that an internal user account (user01) is initiating network connections to external IPs and engaging in unusual port scanning behavior.

## Timeline
- `2019-02-13 18:01:41` [EventID `1102`] — Security event logged
- `2019-02-13 18:01:47` [EventID `5156`] — Network communication detected between fe80::80ac:4126:fa58:1b81 and ff02::1:2
- `2019-02-13 18:01:47` [EventID `4688`] — Process created by PC01$
- `2019-02-13 18:02:04` [EventID `5156`] — Network communication detected between 10.0.2.17 and 10.0.2.15 on port 88
- `2019-02-13 18:02:04` [EventID `4648`] — Logon event for PC01$
- `2019-02-13 18:02:04` [EventID `4624`] — Logon type 11 event

## Containment Steps
- Isolate the affected host (PC01.example.corp) from the network.
- Review the lsass.exe and svchost.exe processes for any suspicious activity.
- Check for any unauthorized or unexpected network connections initiated by user01.
- Perform a full system scan using reputable antivirus software.
