# Incident report: brute force attack on an SSH server

| | |
|---|---|
| **Report** | IR-2026-001, 22 December 2026 |
| **Analyst** | Srijata Nandy |
| **Affected system** | LabSZ, an SSH server in a research lab, open to the internet |
| **Period covered** | 10 December 2017, 06:55 to 7 January 2018, 17:22 (server time) |
| **Severity** | Medium: sustained attack, no sign of a break-in, weaknesses still open |
| **Status** | Analysis complete. Two logins still need to be confirmed with their owners |
| **Evidence** | OpenSSH log from the public Loghub dataset (CC BY 4.0) |

> This is an after-the-fact investigation of a real attack recorded in a public dataset. The server belongs to someone else, so the response actions below are recommendations, not steps that were taken.

## 1. Summary

Over four weeks, 1,000 outside addresses made 344,605 failed attempts to guess a password on LabSZ. The busiest address, **59.63.188.30**, made a quarter of them. It belongs to a group of 16 addresses that behaved in the same way and together made 62.7% of all attempts. Fifteen of the 16 are in the network of one provider, China Telecom in Jiangxi province.

**No sign was found that any attacker got in.** All 182 successful logins were reviewed. None fits a guessed password, and no outside address ever tried any of the nine staff accounts in use.

The server was open to this kind of attack. It accepted password logins on three ports, and nothing in the log shows it blocking anyone. A simple detection rule would have raised an alert on the busiest attacker after 30 seconds, yet that attacker continued for 50 hours. The most important fix is to turn off password login and use SSH keys instead.

## 2. Findings and confidence

Each finding has a rating, so that facts and judgements stay separate.

- **High:** visible directly in the log and backed up in a second, independent way.
- **Moderate:** well supported, but another explanation is possible.
- **Low:** possible, but the evidence is thin.

| # | Finding | Confidence | Reason for the rating | Evidence |
|---|---|---|---|---|
| F1 | The server was under a password guessing attack: 344,605 attempts from 1,000 addresses | **High** | Two parts of the server recorded the failures separately. They differ by 12 in 344,631 | [T09](dry-tests/T09.md), [E03](../evidence/extracts/E03_how_attempts_are_counted.txt) |
| F2 | 59.63.188.30 was the busiest source, with 86,294 attempts (25.0%) | **High** | Counted directly from the log | [E02](../evidence/extracts/E02_busiest_source.txt) |
| F3 | No password guess led to a login in the time the log covers | **High** | No login followed a burst of guesses, no attacker tried a staff account, and the break-in alarm is proven to work. The gaps in section 9 still apply | [E07](../evidence/extracts/E07_successful_logins.txt), [T05](dry-tests/T05.md) |
| F4 | 183.62.140.253 and 139.219.191.138 used the same attack list, 20 days apart | **High** | All 10,852 usernames match, in the same order | [E04](../evidence/extracts/E04_same_list_two_addresses.txt), [T11](dry-tests/T11.md) |
| F5 | Password login was on, three ports were open, and repeated failures were not blocked | **High** | 182 password logins, the start-up lines, and 50 hours of uninterrupted guessing | [E01](../evidence/extracts/E01_exposed_ports.txt), [E02](../evidence/extracts/E02_busiest_source.txt) |
| F6 | The attack took place in December 2017 and January 2018 | **High** | The log has no year, but the archive shows it was last saved on 7 January 2018, the date of its final entry | [E12](../evidence/extracts/E12_which_year.txt) |
| F7 | One tool, and probably one operator, was behind the group of 16 addresses | **Moderate** | The same behaviour and rhythm, and 15 share one provider. But the behaviour is not rare, and the log cannot show who controlled them | [E13](../evidence/extracts/E13_main_source_group.txt), [T11](dry-tests/T11.md) |
| F8 | That provider is China Telecom, Jiangxi | **Moderate** | Registry records agree. Those for two of its four address ranges have not changed since 2008, but the other two were edited in 2021 | [E13](../evidence/extracts/E13_main_source_group.txt) |
| F9 | A break-in could have reached internal machines | **Moderate** | People who were logged in tried to connect onwards to a private network. The log does not show how often that worked | [E09](../evidence/extracts/E09_way_into_internal_network.txt) |
| F10 | Two logins from the United States were made by someone other than the account owner | **Low** | The other 180 logins came from mainland China or Hong Kong. But there were no failed guesses, and only the owners can settle this | [E08](../evidence/extracts/E08_logins_to_confirm.txt) |

## 3. Timeline

All times are server time, which was probably UTC+8.

| When | What happened | Evidence |
|---|---|---|
| 10 Dec, 06:55 | The log begins with an attack already in progress, so the real start is unknown | Log line 1 |
| 10 Dec, 07:28 | The first High alert would have fired here, 32 minutes into the log | [alerts.csv](../results/alerts.csv) |
| 10 Dec, 10:54 to 17:19 | 183.62.140.253 makes 10,852 attempts with 51 usernames | [E04](../evidence/extracts/E04_same_list_two_addresses.txt) |
| 12 Dec, 01:18 | 193.201.224.232 makes the first of 8 visits, each with exactly 374 attempts on `admin` | [E06](../evidence/extracts/E06_returning_source.txt) |
| 23 Dec, 10:20 to 26 Dec, 10:55 | No log entries. The SSH service then restarts | [E11](../evidence/extracts/E11_gaps_in_the_log.txt) |
| 26 Dec, 13:31 to 29 Dec, 17:24 | No log entries | [E11](../evidence/extracts/E11_gaps_in_the_log.txt) |
| 30 Dec, 04:23 to 11:33 | 139.219.191.138 repeats the 10 December list exactly | [E04](../evidence/extracts/E04_same_list_two_addresses.txt) |
| 1 Jan, 08:48 | The heaviest phase begins when 58.242.83.25 arrives | [E13](../evidence/extracts/E13_main_source_group.txt) |
| 3 Jan, 10:07 | 59.63.188.30 starts. An alert would have fired 30 seconds later | [T03](dry-tests/T03.md) |
| 4 Jan | The busiest day, with 77,388 attempts | [hourly.csv](../results/hourly.csv) |
| 5 Jan, 12:22 | 59.63.188.30 stops after 50 hours | [E02](../evidence/extracts/E02_busiest_source.txt) |
| 7 Jan, 17:07 | The last recorded attempt, 15 minutes before the log ends. The attack had not stopped | Log line 655142 |

![Attack attempts per day](images/attempts_per_day.svg)

## 4. Where the attack came from

The ten busiest addresses made 74.9% of all attempts.

| Rank | Address | Attempts | Share | Network owner (looked up December 2026) | Main group |
|---|---|---|---|---|---|
| 1 | 59.63.188.30 | 86,294 | 25.0% | China Telecom, Jiangxi | Yes |
| 2 | 58.242.83.25 | 43,147 | 12.5% | China Unicom, Anhui | Yes |
| 3 | 218.65.30.30 | 25,102 | 7.3% | China Telecom, Jiangxi | Yes |
| 4 | 218.87.109.156 | 21,377 | 6.2% | China Telecom, Jiangxi | Yes |
| 5 | 182.100.67.120 | 18,513 | 5.4% | China Telecom, Jiangxi | Yes |
| 6 | 183.63.110.206 | 17,340 | 5.0% | China Telecom, Guangdong | |
| 7 | 183.238.178.195 | 14,519 | 4.2% | China Mobile | |
| 8 | 183.62.140.253 | 10,852 | 3.1% | Shenzhen Hi-Tech Park network | |
| 9 | 139.219.191.138 | 10,852 | 3.1% | Shanghai Blue Cloud (cloud provider) | |
| 10 | 182.100.67.52 | 10,198 | 3.0% | China Telecom, Jiangxi | Yes |

### Addresses that belong together

Blocking one address achieves little if the same attacker uses others, so the sources were compared with each other.

- **The main group: 16 addresses, 216,156 attempts (62.7%).** Each one only tried `root`, almost always used all six guesses until the server hung up, left no goodbye text, and opened a new connection about every 16 seconds. The least certain member is 58.242.83.25, the only one with a different provider. Without it, the group made 173,009 attempts (50.2%). Two smaller addresses, 113.195.145.79 and 218.65.30.134, fit the group but made only 374 attempts together, so they are not counted.
- **The repeated list: 2 addresses, 10,852 attempts each.** One is in a Shenzhen business network and the other is at a cloud provider. They used an identical list 20 days apart.
- **Three runs of exactly 8,670 attempts on `root`** came from 183.238.178.195, 183.129.154.138 and 183.192.189.131. This suggests a shared password list.
- **Eight addresses at unrelated providers** used the same 61-step list of device and service names. This looks like a small botnet, but that is a low-confidence judgement.

### What "source" means here

An IP address identifies a connection, not a person. Attackers often work through machines they have already broken into, whose owners may be victims themselves. This report identifies the networks the attack came through. It does not identify who was behind it, and it does not suggest that the network owners took part.

## 5. What the attackers tried

- **`root` took 94.0% of all attempts** (323,826). Every Linux system has this account, and it controls everything.
- `admin` came second with 8,073 attempts from 440 addresses.
- The most tried of the other 1,741 usernames were devices and services, such as `pi`, `ubnt`, `oracle`, `postgres` and `nagios`. Many of the rest were people's names, such as `wanglei` or `david`.
- 19,852 attempts used accounts that do not exist on this server, which shows that the attackers were guessing without inside knowledge.

## 6. Did anyone get in?

No sign of it was found. Four checks support this:

1. **All 182 successful logins were reviewed.** They came from 42 addresses and 9 accounts.
2. **No login followed a burst of guesses.** The most wrong passwords from any address in the 24 hours before a successful login was 6. The alarm limit is 10.
3. **Attackers never found a staff username.** No outside address tried any of the nine accounts in use.
4. **The alarm works.** It stayed silent on this log, and dry test [T05](dry-tests/T05.md) shows that it fires when a break-in is simulated.

These were looked at more closely:

- **Two logins to confirm.** `staff-3` logged in once from the United States at 04:40 on 14 December, the only one of that account's 63 logins between midnight and 08:00. `staff-9` has a single login in the whole log, from the same US internet provider on 5 January. The other 180 logins all came from mainland China or Hong Kong. Neither address made a wrong guess, so neither looks like a result of this attack. The account owners should still be asked.
- **One failed `root` attempt from a staff address** on 2 January. Three staff members use that address, so this is most likely a colleague doing administration.

Staff names and addresses are masked in this report because the public log contains the details of real people. Line numbers in the evidence files lead back to the original entries.

## 7. MITRE ATT&CK mapping

| Technique | Status | Confidence |
|---|---|---|
| T1110.001 Brute Force: Password Guessing | Observed | High |
| T1595 Active Scanning | Observed | Moderate |
| T1133 External Remote Services | Attempted, no success seen | Moderate |
| T1078.001 Valid Accounts: Default Accounts | Attempted, no success seen | Moderate |
| T1584.005 Compromise Infrastructure: Botnet | Possible | Low |

This uses ATT&CK v20.1. The [full mapping](MITRE_MAPPING.md) gives the evidence for each technique and explains why four others were considered and left out, including Valid Accounts and Remote Services: SSH.

## 8. Recommendations

| Priority | Action | Why, based on this investigation |
|---|---|---|
| **1. Now** | Turn off password login and use SSH keys | Every attempt was a password guess. With key-only login, none of them could have worked |
| **2. Now** | Stop `root` from logging in directly | 94% of the attack was aimed at this one account |
| **3. Now** | Ask the owners of `staff-3` and `staff-9` about the two logins in section 6 | If either login was not theirs, the severity becomes Critical |
| **4. This week** | Allow SSH only through a VPN or from approved addresses. Close ports 447 and 902 if nobody needs them | 1,000 outside addresses reached the login prompt, while staff used only 42 |
| **5. This week** | Block an address for 24 hours after 10 failures in 10 minutes, for example with Fail2ban | Replayed on this log, this stops 96.6% of the attack and locks out no staff. A limit of 5 would have locked out a real user ([T10](dry-tests/T10.md)) |
| **6. This month** | Require a second factor for remote logins | Protects accounts even when a password or key is stolen |
| **7. This month** | Send logs to a separate server, alert on rules R1 to R4, and alert when the log goes quiet | More than six days are missing, and nobody can say what happened in them |
| **8. This month** | Record full dates in the log and turn off the compression of repeated messages | A simple count of this log misses 43% of the failed logins, and the year had to be worked out |
| **9. This month** | Limit which internal machines this server can reach | Staff use it as a stepping stone, so an intruder could too |

## 9. Limits of this investigation

- **Missing time.** Two gaps cover 6 days and 4 hours. Nothing can be concluded about them.
- **No clear beginning or end.** The attack was running when the log starts and still running when it ends.
- **One source of evidence.** Only the SSH log was available. A break-in by another route would not appear in it.
- **No passwords.** SSH does not record the passwords that were tried, so the lists cannot be compared directly.
- **Late lookups.** Network owners were looked up nine years after the attack, and some records have changed since.
- **Unknown handling before publication.** What happened to the log before it was published cannot be checked. See the [chain of custody](../evidence/CHAIN_OF_CUSTODY.md).

## Appendix: severity scale

| Severity | Meaning |
|---|---|
| Critical | A break-in is confirmed |
| High | A break-in is suspected |
| **Medium** | **Sustained attack with no sign of a break-in, but the weakness is still open** |
| Low | Background noise with no realistic chance of success |

## Appendix: evidence index

Each E number is a file in `evidence/extracts`, with original log line numbers. Each T number is a dry test report in `reports/dry-tests`. The `.csv` files are in `results`.

| Reference | What it contains |
|---|---|
| E01 | The three open ports |
| E02 | The busiest source, 59.63.188.30 |
| E03 | How attempts are counted, shown on one connection |
| E04 | The two addresses that used the same list |
| E05 | The eight addresses that used the same device list |
| E06 | The source that came back 8 times |
| E07 | Every successful login, reviewed |
| E08 | The two logins to confirm |
| E09 | Attempts to connect onwards to internal machines |
| E10 | Connections that never tried to log in |
| E11 | The gaps in the log |
| E12 | How the year was worked out |
| E13 | The main group of 16 addresses |
| T03, T05, T09, T10, T11 | Tests of the burst alert, the break-in alarm, the totals, the blocking limit and the linking of sources |

## Appendix: data credit

Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448). IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023. Dataset licensed under CC BY 4.0.
