# MITRE ATT&CK mapping

MITRE ATT&CK is a shared catalogue of attacker behaviour. Each technique has an ID, so that defenders everywhere can describe the same behaviour in the same way. This mapping uses **ATT&CK v20.1**, the current version when this report was written (released 13 October 2026). The definitions were checked on the ATT&CK website on 22 December 2026.

A technique is listed as observed only if log lines support it. Techniques that looked tempting but could not be supported are listed further down, with the reason.

## What the log supports

| Technique | Tactic (the attacker's goal) | What the log shows | Status | Confidence | Evidence |
|---|---|---|---|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | Credential Access | 344,605 failed guesses from 1,000 addresses. `root` alone was tried 323,826 times | Observed | **High** | [E02](../evidence/extracts/E02_busiest_source.txt), [E03](../evidence/extracts/E03_how_attempts_are_counted.txt), [T09](dry-tests/T09.md) |
| [T1595](https://attack.mitre.org/techniques/T1595/) Active Scanning | Reconnaissance | 860 connections from 167 addresses checked for a service without trying to log in. Some sent web requests to the SSH port | Observed | **Moderate** | [E10](../evidence/extracts/E10_probes.txt) |
| [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services | Initial Access, Persistence | The attack was aimed at an SSH service open to the internet on ports 22, 447 and 902 | Attempted, no success seen | **Moderate** | [E01](../evidence/extracts/E01_exposed_ports.txt) |
| [T1078.001](https://attack.mitre.org/techniques/T1078/001/) Valid Accounts: Default Accounts | Initial Access and others | Names that devices ship with, such as `pi`, `ubnt`, `admin` and `support`, were tried repeatedly | Attempted, no success seen | **Moderate** | [E05](../evidence/extracts/E05_same_list_eight_addresses.txt), [usernames.csv](../results/usernames.csv) |
| [T1584.005](https://attack.mitre.org/techniques/T1584/005/) Compromise Infrastructure: Botnet | Resource Development | Eight addresses at unrelated internet providers ran exactly the same 61-step list | Possible | **Low** | [E05](../evidence/extracts/E05_same_list_eight_addresses.txt) |

Why these ratings:

- **T1110.001 is High** because the failures are visible line by line, and a second component of the server counted them separately with almost the same result.
- **T1595 is Moderate** because a connection that never logs in is usually a scan, but it can also be a broken client.
- **T1133 and T1078.001 are Moderate** because the target and the usernames are clear, while the intention behind them is inferred.
- **T1584.005 is Low** because a botnet would explain the pattern well, but so would eight people using the same free tool.

## Considered and not claimed

| Technique | Why it is not claimed |
|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | This would mean an attacker logged in with a working account. All 182 successful logins were reviewed and none fits a guessed password, although two still need to be confirmed with their owners. See [E07](../evidence/extracts/E07_successful_logins.txt) |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Spraying means trying a few common passwords across many accounts. SSH logs never record the password, so this can be neither shown nor ruled out |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) Credential Stuffing | This needs signs of leaked username and password pairs. No outside address ever tried one of the nine staff accounts in use, which points away from it |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) Remote Services: SSH | It is tempting because it says "SSH", but it describes moving between machines after a break-in. No break-in was found |

## How the detection rules cover these techniques

| Rule | What triggers it | Severity | Technique | Alerts on this log |
|---|---|---|---|---|
| R1 Burst of failed logins | 10 or more failures from one address in 10 minutes | High | T1110.001 | 283 |
| R2 Many usernames tried | 5 or more usernames from one address in 10 minutes | High | T1110.001, T1078.001 | 177 |
| R3 Break-in suspected | A login succeeds after 10 or more failures from the same address in 24 hours | Critical | T1110 leading to T1078 | 0 |
| R4 Slow guessing | 10 or more failures from one address in 24 hours, too slow for R1 | Medium | T1110.001 | 101 |

R3 never fired on this log. Dry test [T05](dry-tests/T05.md) shows that it does fire when it should.

These rules do not cover T1595. Scans are recorded and counted, but alerting on every scan of an internet-facing server would bury the alerts that matter.

## Defences that ATT&CK recommends for these techniques

| Mitigation | What it means for this server |
|---|---|
| M1042 Disable or Remove Feature or Program | Turn off password login. Close ports 447 and 902 if nobody needs them |
| M1032 Multi-factor Authentication | Ask for a second proof of identity at login |
| M1035 Limit Access to Resource Over Network | Allow SSH only through a VPN or from approved addresses |
| M1036 Account Use Policies | Block an address after repeated failures |
| M1030 Network Segmentation | Limit which internal machines this server can reach |
| M1027 Password Policies | Until password login is off, require long and unique passwords |

The incident report turns these into a prioritised list of actions.
