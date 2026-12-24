# Multiple RDP Time Zone Bias Events Detected

- **Source EVTX:** `Lateral Movement/DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.evtx` (21 events)
- **Model:** `Qwen/Qwen2.5-32B-Instruct` (20.4s)
- **Severity:** `medium`
- **MITRE:** T1021
- **Fact-check grounding:** **100.0%** (2/2 cited indicators verified; hallucinations: 0)

## Executive Summary
The system MSEDGEWIN10 has recorded multiple instances of RDP time zone bias events, indicating potential lateral movement or remote access activity. Further investigation is required to determine the source and intent of these connections.

## Timeline
- `2020-07-09 19:47:00` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 20:06:31` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 20:43:29` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:07:05` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:28:47` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:29:04` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:29:24` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:30:53` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:49:03` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:49:20` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:49:32` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:49:52` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:55:18` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:55:33` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:55:49` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 21:56:04` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 22:00:10` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 22:00:25` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 22:00:40` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-09 22:00:58` [EventID `104`] — RDP time zone bias event detected.
- `2020-07-10 10:20:33` [EventID `104`] — RDP time zone bias event detected.

## Containment Steps
- Review RDP logs for additional suspicious activity.
- Enable Network Level Authentication (NLA) on RDP sessions.
- Monitor for any unusual user behavior or data exfiltration attempts.
- Consider implementing multi-factor authentication (MFA) for RDP access.
