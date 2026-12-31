# Incident Investigation Report — INC-2026-001

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-2026-001` |
| **Title** | Windows Failed Logon Burst Followed by Local Admin Account Creation |
| **Date / Time Investigated** | `2026-12-31 13:15 IST` |
| **Incident Window** | `2026-12-25 18:16:39 IST` – `18:17:43 IST` *(+ cleanup `4733`/`4726`)* |
| **Alerts Triggered** | `SOC-WIN-01` (Multiple Failed Logons), `SOC-WIN-02` (New Local User Created) |
| **Affected Host** | `WIN-OS2H1UVM44M` (`192.168.64.10` — Windows 11 Pro, ARM64) |
| **Data Source** | `index=windows_logs`, `sourcetype="WinEventLog:Security"` |
| **Severity** | **Lab:** Low *(Authorized Simulation)* / **Production Equivalent:** **P2 — High** *(P1 Critical if unauthorized)* |
| **Verdict** | **Benign True Positive (BTP)** — Controlled Home Lab Attack Simulation |
| **Analyst** | SOC L1 Analyst (Home Lab) |

---

## 1. Executive Summary
Splunk detected **4 failed network logon attempts (`EventCode=4625`)** against the non-existent username `fake_attacker` within **8.5 seconds** on `WIN-OS2H1UVM44M`. Approximately **51 seconds later**, local user `victur` created a new local account (`soc_test_user`, `EventCode=4720`) and added it to security-enabled local groups including `Administrators` (`EventCode=4732`). Subsequent cleanup removed the group membership (`EventCode=4733`) and deleted the account (`EventCode=4726`). Correlation confirmed this was an **authorized SOC lab simulation** with no unauthorized compromise.

---

## 2. Five Ws (Initial Triage Summary)
- **Who:** Actor `victur` (creation/group changes); targeted username `fake_attacker` (failed logons) and `soc_test_user` (new account)
- **What:** 4x failed logons (`4625`), 1x local account creation (`4720`), 2x local group additions (`4732`), 2x removals (`4733`), 1x deletion (`4726`)
- **When:** `2026-12-25 18:16:39.477 IST` – `18:17:43.644 IST`
- **Where:** `WIN-OS2H1UVM44M` (`192.168.64.10`), source IP `127.0.0.1` (`Logon_Type=3` Network)
- **Why:** Authorized Phase 8 home lab simulation to validate Splunk detection rules and triage workflow

---

## 3. Forensic Event Timeline (Verified Splunk Evidence)

| Timestamp (IST) | Event ID | Action | Actor | Target | Logon Type | Source IP |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `2026-12-25 18:16:39.477` | `4625` | Failed Logon | `-` | `fake_attacker` | `3` (Network) | `127.0.0.1` |
| `2026-12-25 18:16:43.767` | `4625` | Failed Logon | `-` | `fake_attacker` | `3` (Network) | `127.0.0.1` |
| `2026-12-25 18:16:45.833` | `4625` | Failed Logon | `-` | `fake_attacker` | `3` (Network) | `127.0.0.1` |
| `2026-12-25 18:16:47.931` | `4625` | Failed Logon | `-` | `fake_attacker` | `3` (Network) | `127.0.0.1` |
| `2026-12-25 18:17:39.235` | `4720` | User Created | `victur` | `soc_test_user` | — | — |
| `2026-12-25 18:17:39.282` | `4732` | Added to Local Group | `victur` | Default group *(47 ms post-create)* | — | — |
| `2026-12-25 18:17:43.644` | `4732` | Added to Local Group | `victur` | `Administrators` | — | — |
| `2026-12-25` *(cleanup)* | `4733` (2x) / `4726` (1x) | Removed & Deleted | `victur` | `soc_test_user` | — | — |

---

## 4. Investigation Query Used (SPL)
```spl
index=windows_logs host="WIN-OS2H1UVM44M" sourcetype="WinEventLog:Security" EventCode IN (4625,4624,4720,4732,4733,4726)
| eval Actor=mvindex(Account_Name, 0), Target=coalesce(mvindex(Account_Name, 1), Account_Name)
| eval Action=case(EventCode="4625","Failed Logon",EventCode="4624","Successful Logon",EventCode="4720","User Created",EventCode="4732","Added to Local Group",EventCode="4733","Removed from Local Group",EventCode="4726","User Deleted")
| table _time, EventCode, Action, Actor, Target, Logon_Type, Source_Network_Address
| sort _time
```

*(Baseline noise observed prior to the burst: `4624` `Logon_Type=5` `WIN-OS2H1UVM44M$ -> SYSTEM` service logons — excluded as expected OS behavior.)*

---

## 5. MITRE ATT&CK Mapping
- **`TA0006` / `T1110.001`** — Credential Access: Brute Force — Password Guessing (`EventCode=4625`)
- **`TA0003` / `T1136.001`** — Persistence: Create Account — Local Account (`EventCode=4720`)
- **`TA0004` / `T1098`** — Privilege Escalation: Account Manipulation (`EventCode=4732`)
- **`TA0040` / `T1531`** — Impact: Account Access Removal (`EventCode=4733`, `4726` — lab cleanup)

---

## 6. Containment, Remediation & Recommendations
- **Lab Action Taken:** `soc_test_user` removed from `Administrators` and deleted immediately after simulation. Alert closed as **BTP**.
- **If Observed in Production (Unauthorized):**
  1. Immediately disable the newly created account and revoke active sessions.
  2. Reset credentials for the actor account (`victur` equivalent) and verify MFA.
  3. Block unauthorized source IP at host/network firewall; isolate host if lateral movement is suspected.
  4. Audit all scheduled tasks, services, and persistence mechanisms; escalate to **SOC L2/IR**.
- **Detection Improvement:** Add Sysmon (`Event ID 1`) and PowerShell Script Block Logging (`4104`) to capture full command-line context behind `net user` / `net localgroup`.
