# Week 1 · Day 2 — Wazuh SIEM: First Alerts, Brute-Force Detection & Rule Improvements

**Date:** Dec 28–30, 2026 · **Lab:** VMware, VMnet8 (192.168.200.0/24)
**Wazuh version:** 4.14.x (agent 4.14.7)

## Objective
Verify the Wazuh SIEM, generate authentication attacks against Linux and Windows hosts in my lab, find and interpret the alerts, and improve my own custom detection rules.

## Lab Environment

| Host | IP | Role |
|---|---|---|
| wazuh | 192.168.200.10 | Wazuh all-in-one (manager, indexer, dashboard), agent 000 |
| blueteam-linux-sentinel (ubuntu) | 192.168.200.20 | Ubuntu server, Wazuh agent 002 |
| win-server-30 | 192.168.200.30 | Windows Server 2022, Wazuh agent 003 |
| My PC (host) | 192.168.200.1 | "Attacker" for SSH tests |
| pfSense | VMnet2 | Firewall (separate network) |

**All three Wazuh services running:**

![Wazuh manager](Socday2/01-wazuh-manager-status.png)
![Wazuh indexer](Socday2/02-wazuh-indexer-status.png)
![Wazuh dashboard](Socday2/03-wazuh-dashboard-status.png)

**Ubuntu agent (192.168.200.20) connected and sending events.** The first events were noise from an automatic kernel update (dpkg, rule 2904, fired 333 times), which hid the interesting alerts until I filtered by `rule.groups: authentication_failed`.

![Ubuntu agent events](Socday2/04-agent-ubuntu-events.png)

---

## Part B — Exploring Agent 000 (Top Rules, last 24 h)

| # | Rule description | ~Count | Interpretation |
|---|---|---|---|
| 1 | Host-based anomaly detection event (rootcheck) | ~80 | Largest source; likely known noise, review in Week 2 baseline |
| 2 | PAM: Login session opened | ~19 | My own admin activity |
| 3 | PAM: Login session closed | ~17 | My own admin activity |
| 4 | Successful sudo to ROOT executed | ~15 | My own `sudo` commands |
| 5 | AppArmor DENIED | ~9 | Worth investigating: which program was blocked? |

**Observation:** most events on a quiet server are routine admin activity (baseline noise). My own actions (sudo, SSH) appear in the SIEM too.

![Top rules agent 000](Socday2/07-top-rules-agent000.png)

---

## Part C — Generated Attacks & Alerts

### Linux (SSH from 192.168.200.1)

| Rule ID | Description | Level | MITRE | Triggered by |
|---|---|---|---|---|
| 5760 | sshd: authentication failed | 5 | T1110.001, T1021.004 | Each wrong password for a real user |
| 5557 | unix_chkpwd: Password check failed | 5 | — | Linux password checker |
| 5503 | PAM: User login failed | 5 | — | PAM login system |
| 2502 | syslog: User missed the password more than one time | 10 | T1110 | PAM "more authentication failures" |
| 5710 | sshd: Attempt to login using a non-existent user | 5 | T1110.001, T1021.004 | Login as `fakeuserrrrrrr` |
| **5763** | **sshd: brute force trying to get access to the system** | **10** | T1110 | **8 failures in 39 s from one IP** |

**Rule 5763 (correlation)** = `frequency=8`, `timeframe=120`, `if_matched_sid=5760`, `same_source_ip`, `ignore=60`.
Evidence: 8 failures between 07:43:48 and 07:44:27 UTC from 3 SSH connections (PIDs 5507, 5512, 5517), same source 192.168.200.1.
*Lesson:* my first attempt (3 failures) correctly did **not** trigger it — the rule needs 8 × 5760 within 2 minutes. Fake-user attempts (5710) do not count toward it.

![Linux failed logins](Socday2/08-linux-auth-failed.png)
![Rule 5763 brute force](Socday2/09-rule-5763.png)

### Windows (win-server-30)

| Rule ID | Description | Level | Triggered by |
|---|---|---|---|
| 100000 | Windows failed logon attempt (custom) | 5 | Each 4625 |
| 100001 | Windows brute force: 4 failed logons, same account + source, 120 s (custom) | 10 | 4 × wrong password |
| 100002 | Successful Windows logon after brute force (custom, improved) | 12 | Correct password after brute force |
| 60107 | Failed attempt to perform a privileged operation (4673) | 4 | Background noise from lsass / OpenSSH service (Benign True Positive) |

![Windows 4625 failed logons](Socday2/05-windows-4625-alerts.png)

### Wrong password vs. non-existent user

| | Wrong password (real user) | User does not exist |
|---|---|---|
| Windows 4625 subStatus | `0xc000006a` | `0xc0000064` |
| Linux rule | 5760 | 5710 (group `invalid_login`) |
| What attacker sees | "Permission denied" | "Permission denied" (same — prevents user enumeration) |

### Windows logon details observed

| Test | logonType | logonProcess | Source |
|---|---|---|---|
| Lock screen wrong password | 2 | User32 | 127.0.0.1 |
| `runas /user:...` | 2 | seclogo | ::1 |

**Key insights**
- One wrong password creates **several alerts** (sshd + PAM + unix_chkpwd) → count *attempts*, not alerts.
- Linux agent reads from **journald**, not `/var/log/auth.log`.
- Log time (UTC) vs. dashboard time (Yerevan, UTC+4) — always state the timezone in tickets.
- Ingestion delay: ~30 s between the event and Wazuh receiving it.

---

## Detection Engineering — Improving My Custom Rules

I wrote a custom Windows ruleset (files `900`–`913` in `/var/ossec/etc/rules/`, organised by MITRE tactic). I reviewed `900-windows-authentication.xml` and tested it against real attacks.
**Safe process:** backup → read → change one thing → `wazuh-analysisd -t` → restart → attack the lab → verify → document.

### Weaknesses found

| # | Problem | Status |
|---|---|---|
| 1 | 100002 did not check the same account → false positives from normal system logons | ✅ Fixed |
| 2 | No password-spray rule (100001 requires the same user) | ⬜ Planned |
| 3 | 100010 expects logonType 10, but RDP with NLA logs type 3 | ⬜ To test |
| 4 | Wrong password and non-existent user treated the same | ⬜ Planned |
| 5 | 100000–100002 had no MITRE IDs | ✅ Fixed |
| 6 | Missing `authentication_failed` group → Windows failures invisible in group searches | ✅ Fixed |
| 7 | 100001 fires repeatedly during one attack (no `ignore`) | ⬜ Planned (compare: 5763 uses `ignore="60"`) |

### Change #1 — MITRE IDs and groups (rules 100000–100002)
- **Before:** search `rule.groups: authentication_failed` for Windows → 0 hits; no MITRE mapping.
- **After:** `rule.groups: windows, authentication, authentication_failed`, `rule.mitre.id: T1110` (Credential Access).
- **Test:** `runas /user:fakeuser cmd` → new alert visible in the group search ✅

![Change 1 in the rule file](Socday2/06-rule-file-change1.png)

### Change #2 — Rule 100002 must match the same account
- **Problem:** any successful logon (4624) within 5 min of a brute force could trigger a level-12 alert.
- **Change:** added `<same_field>win.eventdata.targetUserName</same_field>`, removed redundant checks, account name in the description, MITRE T1110 + T1078.
- **Test:** 4 wrong passwords + 1 correct for `testuser`:

| Time (UTC) | Event | Rule | Level |
|---|---|---|---|
| 07:11:03–07:11:13 | 4 × failed logon (testuser) | 100000 | 5 |
| 07:11:13 | Brute force | 100001 | 10 |
| 07:15:11 | **Successful logon for testuser after brute force** | **100002** | **12** |

Result ✅ — description shows the account name; `rule.mail: true` (level 12 triggers email alerting).

![Change 2: rule 100002 alert](Socday2/10-rule-100002.png)

---

## Troubleshooting Log

**1. Agent VM had no IPv4 address**
- Symptom: `ens33` showed only an IPv6 link-local address.
- Cause: VM attached to the wrong VMware network.
- Fix: moved to VMnet8, set static IP `192.168.200.20/24`, gateway `192.168.200.2` via netplan.
- Lesson: `dynamic` = DHCP address; servers need static IPs.

**2. Windows Server clock ~12 hours wrong**
- Symptom: `systemTime` (2026-12-27T23:17Z) vs. Wazuh `timestamp` (Dec 28 14:44) — ~11.5 h gap.
- Cause: time zone set to Pacific, never synced (`Source: Local CMOS Clock`). The screen looked right, but UTC in the logs was wrong.
- Fix: `tzutil /s "Caucasus Standard Time"` + `Set-Date`. After: gap = exactly 4 h (UTC vs. Yerevan) ✅
- Lesson: wrong clocks break timelines and correlation rules.

| | systemTime (UTC) | timestamp (Yerevan) | Gap |
|---|---|---|---|
| Before | 2026-12-27T23:17Z | Dec 28 14:44 | ~11.5 h ❌ |
| After | 2026-12-28T18:17Z | Dec 28 22:18 | 4 h ✅ |

**3. Dashboard HTTP 500 after changing the admin password**
- Checks: `curl` to the indexer with the new password ✅, `filebeat test output` ✅, dashboard log showed `Authentication Exception`.
- Cause: Chrome kept an old session cookie and prefetched page.
- Fix: cleared Chrome cookies + cache, opened `/app/login`.
- Lesson: test each component separately until the broken link is found.

---

## Analyst Questions (my own answers)
**1. Explain the roles of the Wazuh agent, manager, indexer and dashboard in one sentence each.**
The agent is installed on each machine I want to watch (my Ubuntu server and Windows Server) and sends their logs to Wazuh. The manager is the brain: it decodes the logs and checks them against rules to decide what becomes an alert. The indexer stores all the alerts so I can search them later. The dashboard is the web page where I actually see and investigate the alerts.

**2. What is a decoder and what is a rule in Wazuh? Which one runs first?**
A decoder reads a raw log line and pulls out the useful pieces into fields, for example the source IP, the username and the program name. A rule then looks at those fields and decides if this is something worth alerting on and how serious it is. The decoder always runs first, because a rule can't check a field that hasn't been extracted yet. I saw this in my lab: the sshd decoder pulled out srcip and dstuser, and then rule 5760 used them to create the "authentication failed" alert.

**3. Why did the non-existent user login create a different rule than the wrong-password login? Why does that difference matter to an analyst?**
Because the log message itself is different. For a real user, sshd writes "Failed password for diana_mikayelyan", which matches rule 5760. For a fake user it writes "invalid user fakeuserrrrrrr", which matches rule 5710. On Windows I saw the same idea in the sub-status code: 0xc000006a means the user exists but the password is wrong, and 0xc0000064 means the user doesn't exist. This matters because it tells two different stories. Many attempts with usernames that don't exist usually means someone is guessing usernames from outside, like a scanner. Many wrong passwords for a real account means someone already knows a valid username and is targeting it, which is more dangerous, especially if a successful login follows.

**4. Which field would you use to quickly see the attacker's source IP in these alerts?**
On Linux it's data.srcip, which showed 192.168.200.1 (my PC acting as the attacker). On Windows the same information is in data.win.eventdata.ipAddress. For my local tests that showed 127.0.0.1 or ::1, which means the attempt came from the machine itself.

**5. Which MITRE ATT&CK technique is mapped to the multiple failed logins alert?**
T1110 – Brute Force, under the Credential Access tactic. The single SSH failure alerts were mapped more specifically to T1110.001 – Password Guessing. And for my improved rule 100002, where the brute force was followed by a successful login, I also added T1078 – Valid Accounts, because at that point the attacker is using a real working account.

---
## Next Steps
- Password-spray detection rule (improvement #2)
- Review custom rule files 901–913
- Investigate rootcheck (~80/day) and AppArmor DENIED alerts in the Week 2 baseline
- Day 3: Sysmon on win-server-30
