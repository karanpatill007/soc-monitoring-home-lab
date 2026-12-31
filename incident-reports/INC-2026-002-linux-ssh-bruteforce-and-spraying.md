# Incident Investigation Report — INC-2026-002

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-2026-002` |
| **Title** | Linux SSH Brute Force and Multi-User Password Spraying Indicators |
| **Date / Time Investigated** | `2026-12-31 13:15 IST` |
| **Incident Window** | `2026-12-25 18:43:44 IST` – `18:44:57 IST` |
| **Alerts Triggered** | `SOC-LNX-01` (Multiple Linux SSH Failed Logons) |
| **Affected Host** | `kali` (`192.168.64.11` — Kali Linux, ARM64 / `aarch64`) |
| **Data Source** | `index=linux_logs`, `sourcetype="linux_secure"` (`/var/log/auth.log`) |
| **Severity** | **Lab:** Low *(Authorized Simulation)* / **Production Equivalent:** **P2 — High** |
| **Verdict** | **Benign True Positive (BTP)** — Controlled Home Lab Attack Simulation |
| **Analyst** | SOC L1 Analyst (Home Lab) |

---

## 1. Executive Summary
Immediately following a `sudo` command starting the SSH service (`systemctl start ssh`), Splunk detected **4 consecutive failed SSH authentication attempts** against invalid user `fake_ssh_user` from `127.0.0.1` within **53 seconds** (`sshd-session`). This was followed by a **password spraying / user enumeration pattern** targeting distinct invalid accounts (`admin`, `root_test`, `guest`, `oracle`). **Zero successful SSH logins (`Accepted password`)** occurred during or after the burst. Confirmed as an **authorized SOC home lab simulation**; SSH service was stopped post-test.

---

## 2. Five Ws (Initial Triage Summary)
- **Who:** Local user `kali` (started SSH via `sudo`); targeted invalid usernames `fake_ssh_user`, `admin`, `root_test`, `guest`, `oracle`
- **What:** Privileged service start (`sudo systemctl start ssh`), 4x targeted SSH failures, multi-user spraying/enumeration
- **When:** `2026-12-25 18:43:44.088 IST` – `18:44:57 IST`
- **Where:** `kali` (`192.168.64.11`), source IP `127.0.0.1` (loopback lab test), OpenSSH process `sshd-session`
- **Why:** Authorized Phase 8 lab test validating `rsyslog` -> Universal Forwarder -> Splunk detection pipeline

---

## 3. Forensic Event Timeline (Verified Splunk Evidence)

| Timestamp (IST) | Event Type | Process / PID | Target User | Source IP : Port | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2026-12-25 18:43:44.088` | Sudo Activity | `sudo` | `root` (by `kali`) | local (`pts/0`) | `COMMAND=/usr/bin/systemctl start ssh` |
| `2026-12-25 18:43:44.253` | SSH Invalid User | `sshd-session[5476]` | `fake_ssh_user` | `127.0.0.1:48942` | Invalid user attempt #1 |
| `2026-12-25 18:43:54.677` | SSH Failed | `sshd-session[5476]` | `fake_ssh_user` | `127.0.0.1:48942` | `Failed password` #1 |
| `2026-12-25 18:43:56.402` | SSH Invalid User | `sshd-session[5575]` | `fake_ssh_user` | `127.0.0.1:38998` | Invalid user attempt #2 |
| `2026-12-25 18:44:12.549` | SSH Failed | `sshd-session[5575]` | `fake_ssh_user` | `127.0.0.1:38998` | `Failed password` #2 |
| `2026-12-25 18:44:14.021` | SSH Invalid User | `sshd-session[5714]` | `fake_ssh_user` | `127.0.0.1:42810` | Invalid user attempt #3 |
| `2026-12-25 18:44:24.350` | SSH Failed | `sshd-session[5714]` | `fake_ssh_user` | `127.0.0.1:42810` | `Failed password` #3 |
| `2026-12-25 18:44:26.225` | SSH Invalid User | `sshd-session[5822]` | `fake_ssh_user` | `127.0.0.1:44444` | Invalid user attempt #4 |
| `2026-12-25 18:44:37.755` | SSH Failed | `sshd-session[5822]` | `fake_ssh_user` | `127.0.0.1:44444` | `Failed password` #4 |
| `2026-12-25 18:44:38.066` | SSH Invalid User | `sshd-session[5913]` | `admin` | `127.0.0.1:41944` | Spraying wave (`admin`, `root_test`, `guest`, `oracle`) |

---

## 4. Investigation Query Used (SPL)
```spl
index=linux_logs host="kali" sourcetype="linux_secure" ("Failed password" OR "Invalid user" OR "Accepted password" OR "sudo:")
| rex field=_raw "(?:for (?:invalid user )?|Invalid user )(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex field=_raw "COMMAND=(?<command>.+)$"
| eval EventType=case(like(_raw,"%Failed password%"),"SSH Failed",like(_raw,"%Invalid user%"),"SSH Invalid User",like(_raw,"%Accepted password%"),"SSH Accepted",like(_raw,"%sudo:%"),"Sudo Activity",true(),"Other")
| table _time, EventType, target_user, src_ip, command, _raw
| sort _time
```

*(Note: Updated regex from Phase 9 tuning lesson to extract `target_user` and `src_ip` cleanly on both `Failed password` and `Invalid user` log formats!)*

---

## 5. MITRE ATT&CK Mapping
- **`TA0006` / `T1110.001`** — Credential Access: Brute Force — Password Guessing
- **`TA0006` / `T1110.003`** — Credential Access: Brute Force — Password Spraying
- **`TA0004` / `T1548.003`** — Privilege Escalation: Abuse Elevation Control — Sudo

---

## 6. Containment, Remediation & Detection Lessons
- **Lab Action Taken:** Stopped SSH service (`sudo systemctl stop ssh`). Closed as **BTP**.
- **Production Remediation:**
  1. Block offending external `src_ip` at perimeter firewall / security group.
  2. Disable password-based SSH login (`PasswordAuthentication no`); enforce key-based authentication + `PermitRootLogin no`.
  3. Deploy `fail2ban` or rate-limiting rules and restrict SSH access to VPN/jump hosts.
- **Detection Engineering Lesson Discovered:**
  1. Modern Kali OpenSSH logs use process name **`sshd-session[PID]`** rather than legacy `sshd[PID]` — avoid hardcoding process names inside SPL rules.
  2. Initial `LNX-01` regex missed `target_user` on `Invalid user <user> from <ip>` lines without the word `for` — tuned in Section 4 above.
