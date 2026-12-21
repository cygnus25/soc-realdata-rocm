# Suspicious Service Creation and Registry Manipulation on MSEDGEWIN10

- **Source EVTX:** `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` (30 events)
- **Model:** `Qwen/Qwen2.5-32B-Instruct` (17.5s)
- **Severity:** `high`
- **MITRE:** T1050, T1060
- **Fact-check grounding:** **100.0%** (9/9 cited indicators verified; hallucinations: 0)

## Executive Summary
An incident involving the creation of a suspicious service named 'AtomicTestService' and subsequent registry modifications was detected on the host MSEDGEWIN10. The actions were performed by the user 'MSEDGEWIN10\IEUser'. The service binary is located at 'C:\AtomicRedTeam\atomics\T1050\bin\AtomicService.exe', which is indicative of potential malicious activity.

## Timeline
- `2019-07-19 14:42:53` [EventID `1`] — cmd.exe launched by explorer.exe under user IEUser.
- `2019-07-19 14:43:03` [EventID `1`] — powershell.exe launched by cmd.exe under user IEUser.
- `2019-07-19 14:43:46` [EventID `11`] — powershell.exe created a DLL file at C:\Users\IEUser\AppData\Local\Temp\phvj2yfb\phvj2yfb.dll.
- `2019-07-19 14:44:08` [EventID `1`] — cmd.exe executed sc.exe to create a new service 'AtomicTestService' with binary path C:\AtomicRedTeam\atomics\T1050\bin\AtomicService.exe.
- `2019-07-19 14:44:08` [EventID `13`] — services.exe modified registry keys related to the new service 'AtomicTestService'.
- `2019-07-19 14:44:08` [EventID `1`] — AtomicService.exe started as a service under SYSTEM account.
- `2019-07-19 14:44:53` [EventID `1`] — cmd.exe executed reg.exe to add a persistent entry in the Run key for 'Atomic Red Team'.
- `2019-07-19 14:44:53` [EventID `12`] — reg.exe deleted the persistent entry in the Run key for 'Atomic Red Team'.
- `2019-07-19 14:45:06` [EventID `1`] — cmd.exe executed reg.exe to add a persistent entry in the RunOnceEx key for 'AtomicRedTeam.dll'.

## Containment Steps
- Isolate the affected host MSEDGEWIN10 from the network.
- Terminate the suspicious service 'AtomicTestService'.
- Remove the service 'AtomicTestService' from the system.
- Delete any registry entries related to 'Atomic Red Team' or 'AtomicRedTeam.dll'.
- Scan the system for any other potentially malicious files or processes.
- Review and update system defenses and monitoring to prevent future incidents.
