# DSRM Password Change Detected

- **Source EVTX:** `Credential Access/4794_DSRM_password_change_t1098.evtx` (1 events)
- **Model:** `Qwen/Qwen2.5-72B-Instruct` (11.4s)
- **Severity:** `high`
- **MITRE:** T1098
- **Fact-check grounding:** **100.0%** (2/2 cited indicators verified; hallucinations: 0)

## Executive Summary
An event indicating a change to the Directory Services Restore Mode (DSRM) password was detected on the domain controller '2016dc.hqcorp.local'. The change was performed by the local administrator account.

## Timeline
- `2017-06-09 19:21:26` [EventID `4794`] — The DSRM password was changed by the local administrator account on the domain controller '2016dc.hqcorp.local'.

## Containment Steps
- Review the recent activity of the 'administrator' account for any unauthorized actions.
- Verify the legitimacy of the DSRM password change with authorized personnel.
- Change the DSRM password immediately if the change was not authorized.
- Conduct a thorough review of the domain controller for any signs of compromise.
- Enable and review additional logging to detect any further suspicious activities.
