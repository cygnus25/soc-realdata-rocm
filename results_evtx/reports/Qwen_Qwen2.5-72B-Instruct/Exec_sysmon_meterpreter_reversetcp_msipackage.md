# Suspicious MSI Installation and Command Execution on IEWIN7

- **Source EVTX:** `Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` (8 events)
- **Model:** `Qwen/Qwen2.5-72B-Instruct` (33.9s)
- **Severity:** `high`
- **MITRE:** T1123, T1059, T1078
- **Fact-check grounding:** **100.0%** (10/10 cited indicators verified; hallucinations: 0)

## Executive Summary
A series of events indicate a potential malicious MSI installation followed by command execution on the host IEWIN7. The user IEUser executed an MSI package, which led to the creation of a temporary file and subsequent command-line activity, including the execution of 'whoami'. This behavior is consistent with a Meterpreter reverse TCP payload delivery mechanism.

## Timeline
- `2019-04-30 22:48:58` [EventID `2`] — msiexec.exe created the file C:\Users\IEUser\AppData\Local\Temp\302a23.msi
- `2019-04-30 22:48:59` [EventID `1`] — vssvc.exe (parent: services.exe) executed by NT AUTHORITY\SYSTEM
- `2019-04-30 22:49:08` [EventID `2`] — msiexec.exe created the file C:\Windows\Installer\304d1c.msi
- `2019-04-30 22:49:09` [EventID `13`] — msiexec.exe accessed the registry key HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress\(Default)
- `2019-04-30 22:49:09` [EventID `1`] — MSI4FFD.tmp (parent: msiexec.exe) executed by IEUser
- `2019-04-30 22:49:09` [EventID `7`] — msiexec.exe terminated
- `2019-04-30 22:49:10` [EventID `1`] — cmd.exe (parent: MSI4FFD.tmp) executed by IEUser
- `2019-04-30 22:52:27` [EventID `1`] — whoami.exe (parent: cmd.exe) executed by IEUser

## Containment Steps
- Isolate the affected host IEWIN7 from the network to prevent further communication with any potential command and control servers.
- Conduct a full system scan using up-to-date antivirus software to identify and remove any malicious files or processes.
- Review and analyze the contents of the temporary files (e.g., C:\Users\IEUser\AppData\Local\Temp\302a23.msi, C:\Windows\Installer\304d1c.msi) for signs of malicious content.
- Change the passwords for the user IEUser and any other accounts that may have been compromised.
- Monitor the system for any unusual activity and review logs for additional suspicious events.
