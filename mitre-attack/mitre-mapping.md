# Phase 10: MITRE ATT&CK Mapping Matrix

## 1. Quick Primer: Why SOC Teams Use MITRE ATT&CK
**MITRE ATT&CK** is a globally recognized knowledge base of adversary tactics and techniques based on real-world attacks.
- **Tactic (`TAxxxx`):** The attacker's **goal** (*WHY* — e.g., Credential Access, Persistence, Privilege Escalation).
- **Technique (`Txxxx`):** **HOW** the attacker achieves it (e.g., Brute Force `T1110`).
- **Sub-Technique (`Txxxx.xxx`):** A more specific variant (e.g., Password Guessing `T1110.001` vs Password Spraying `T1110.003`).

---

## 2. Attack Coverage Flow (Home Lab)

```mermaid
flowchart LR
    IA["Initial Access / Valid Accounts (T1078)"]
    CA["Credential Access: Brute Force and Spraying (T1110)"]
    PE["Persistence: Create Local Account (T1136.001)"]
    PRIV["Privilege Escalation: Group Mod and Sudo (T1098 / T1548.003)"]

    CA --> IA
    IA --> PE
    PE --> PRIV
```

---

## 3. Verified MITRE ATT&CK Mapping Table

| Tactic (ID) | Technique / Sub-Technique | Platform | Log Source & Signal | Splunk Rule ID | Observed Lab Evidence | Coverage Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Credential Access** (`TA0006`) | **`T1110.001`** — Brute Force: Password Guessing | Windows | `WinEventLog:Security` `EventCode=4625` | `WIN-01` *(Alert Active)* | 4x failed logons vs `fake_attacker` (`2026-12-25 18:16:39–18:16:47`, `Logon_Type=3`) | **Verified Live** |
| **Credential Access** (`TA0006`) | **`T1110.001`** — Brute Force: Password Guessing | Linux | `linux_secure` (`/var/log/auth.log`) `Failed password` | `LNX-01` *(Alert Active)* | 4x failed SSH vs `fake_ssh_user` (`2026-12-25 18:43:44–18:44:37`, `sshd-session`) | **Verified Live** |
| **Credential Access** (`TA0006`) | **`T1110.003`** — Brute Force: Password Spraying | Linux | `linux_secure` `Invalid user` (multiple accounts, 1 IP) | `LNX-01` / Spraying SPL | Distinct invalid users (`admin`, `root_test`, `guest`, `oracle`) from `127.0.0.1` (`2026-12-25 18:44:38+`) | **Verified Live** |
| **Initial Access / Persistence** (`TA0001` / `TA0003`) | **`T1078.003`** — Valid Accounts: Local Accounts | Windows | `WinEventLog:Security` `EventCode=4624` (correlated w/ `4625` & off-hours) | `WIN-04` | Baseline `4624` verified; correlation & off-hours SPL built | **Rule Ready** |
| **Initial Access / Persistence** (`TA0001` / `TA0003`) | **`T1078.003`** — Valid Accounts: Local Accounts | Linux | `linux_secure` `Accepted password` (correlated w/ `Failed password`) | `LNX-03B` | Zero unauthorized `Accepted password` observed (confirming brute force failed) | **Rule Ready** |
| **Persistence** (`TA0003`) | **`T1136.001`** — Create Account: Local Account | Windows | `WinEventLog:Security` `EventCode=4720` | `WIN-02` *(Alert Active)* | `victur` created `soc_test_user` (`2026-12-25 18:17:39.235`) | **Verified Live** |
| **Persistence** (`TA0003`) | **`T1136.001`** — Create Account: Local Account | Linux | `linux_secure` `useradd` / `new user:` | `LNX-03A` | `sudo useradd -m soc_lnx_test` + cleanup simulated (`UID=0` check included) | **Rule Ready** |
| **Privilege Escalation / Persistence** (`TA0004` / `TA0003`) | **`T1098`** — Account Manipulation (Group Membership) | Windows | `WinEventLog:Security` `EventCode=4732` / `4728` | `WIN-03` | `victur` added `soc_test_user` to `Administrators` (`2026-12-25 18:17:43.644`) | **Verified Live** |
| **Privilege Escalation** (`TA0004`) | **`T1548.003`** — Abuse Elevation Control: Sudo | Linux | `linux_secure` `sudo:` (`COMMAND=`, `NOT in sudoers`) | `LNX-02` | `sudo: kali ... COMMAND=/usr/bin/systemctl start ssh` (`2026-12-25 18:43:44.088`) | **Verified Live** |
| **Privilege Escalation** (`TA0004`) | **`T1548`** — Special Privileges Assigned Logon | Windows | `WinEventLog:Security` `EventCode=4672` | `WIN-03` | 4x `4672` events verified in `windows_logs` (`2026-12-24`) | **Verified Live** |
| **Impact / Cleanup** (`TA0040`) | **`T1531`** — Account Access Removal *(Lab Cleanup)* | Windows | `WinEventLog:Security` `EventCode=4733` & `4726` | Phase 8 Triage SPL | `soc_test_user` removed from group (2x `4733`) and deleted (1x `4726`) | **Verified Live** |

### Live Splunk MITRE ATT&CK Coverage Snapshot (`All time` — 90 Mapped Signals)

| MITRE Tactic / Technique | Live Event Count |
| :--- | :--- |
| `TA0004 / T1548` — Privilege Escalation | `38` |
| `TA0001 / T1078.003` — Valid Accounts | `28` |
| `TA0006 / T1110.001` — Password Guessing | `10` |
| `TA0006 / T1110.003` — Spraying/Enum | `8` |
| `TA0040 / T1531` — Account Removal | `3` |
| `TA0004 / T1098` — Account Manipulation | `2` |
| `TA0003 / T1136.001` — Create Account | `1` |

---

## 4. Detection Gaps & Future Improvements (Real SOC Maturity Mindset!)

To keep RAM usage low on a MacBook Air M1 (8 GB), the following enterprise layers are noted as **future roadmap items**:
1. **Execution (`T1059`):** Add **Sysmon** (Windows `Event ID 1`) + PowerShell Script Block Logging (`4104`) to detect malicious commands/scripts.
2. **Lateral Movement (`T1021`):** Monitor cross-host RDP (`4624 Type 10`), SMB (`5140`/`5145`), and SSH between VMs.
3. **Defense Evasion (`T1070.001`):** Alert on Windows Security Log clearing (`EventCode=1102`) and Linux log tampering.
4. **Network Telemetry:** Integrate **Zeek** or firewall logs for DNS/C2 visibility (on higher-RAM hardware).
5. **Regex Tuning:** Update `LNX-01` regex to capture `target_user` on `Invalid user <user> from <ip>` lines without requiring the word `for`.
