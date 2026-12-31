# Phase 9: SOC L1 Alert Investigation & Triage Playbook

This playbook implements a real-world **9-step SOC L1 Investigation Workflow** built directly on live events ingested from **Windows 11 Pro (`WIN-OS2H1UVM44M`)** and **Kali Linux (`kali`)** in Splunk Enterprise `10.9.0.3`.

---

## 1. The 9-Step SOC L1 Investigation Workflow

```mermaid
flowchart LR
    A["1. Alert Received"] --> B["2. Initial Triage"]
    B --> C["3. Log Analysis"]
    C --> D["4. Event Correlation"]
    D --> E["5. Threat ID"]
    E --> F["6. MITRE Mapping"]
    F --> G["7. Severity Assessment"]
    G --> H["8. Escalation Decision"]
    H --> I["9. Incident Documentation"]
```

| Step | Analyst Action | Key Questions to Answer |
| :--- | :--- | :--- |
| **1. Alert Received** | Open `Activity -> Triggered Alerts` (or SIEM queue) and claim the alert. | Which rule fired? When did it trigger? Which host/index? |
| **2. Initial Triage** | Validate it is not a duplicate, broken sensor, or known maintenance window. | Is the asset critical? Is the time range accurate? First occurrence or repeat? |
| **3. Log Analysis** | Pivot into raw events (`index=...`) and extract Who, What, When, Where, How. | Source IP? Actor vs Target user? Logon Type? EventCode / Error code? |
| **4. Event Correlation** | Search +/- 15–30 minutes around the alert across related Event IDs and hosts. | Were failures followed by `4624` / `Accepted password`? Was a user created (`4720`) or elevated (`4732`)? |
| **5. Threat Identification** | Classify behavior (brute force, password spraying, persistence, priv esc, benign). | Single account vs many accounts? Known IT admin or unknown actor? |
| **6. MITRE ATT&CK Mapping** | Assign Tactic & Technique ID(s) to standardize reporting. | `T1110`? `T1136.001`? `T1098`? `T1548`? `T1078`? |
| **7. Severity Assessment** | Score risk using Impact x Likelihood (see matrix below). | Was access successful? Was admin privilege gained? Is it active now? |
| **8. Escalation** | Decide verdict: Close (FP/BTP) or Escalate to **SOC L2 / Incident Response**. | Should the account be disabled, IP blocked, or host isolated? |
| **9. Incident Documentation** | Write a concise, evidence-backed report (5 Ws + timeline + verdict + actions). | Could another analyst reproduce your findings in 2 minutes? |

---

## 2. Severity Assessment & Escalation Matrix

| Severity | Criteria | Typical Action | Escalation |
| :--- | :--- | :--- | :--- |
| **P1 — Critical** | Confirmed compromise, backdoor root/Admin account active, active lateral movement | Contain immediately (disable account / isolate host) | Immediate SOC L2/L3 + Incident Commander |
| **P2 — High** | Repeated brute force/spraying, unauthorized `4720`/`4732` or `UID=0` user, suspicious `sudo` | Block source IP, validate change ticket, prepare containment | Escalate to SOC L2 within SLA |
| **P3 — Medium** | Single failed `sudo`, unusual off-hours login by known user, noisy `4672` pattern | Verify with user/manager, monitor 24h | Hold at L1 or ticket to IT/user |
| **P4 — Low / Info** | Confirmed authorized admin task, single typo password, scheduled scanner | Close as FP / Benign True Positive (BTP); tune rule if noisy | No escalation |

### Standard SOC Verdicts
- **True Positive — Malicious (TP):** Real unauthorized/malicious activity confirmed.
- **Benign True Positive (BTP):** Alert fired accurately on **authorized activity** (e.g., IT onboarding, approved red-team/lab simulation!).
- **False Positive (FP):** Alert fired erroneously due to misconfigured rule or benign noise.

---

## 3. Hands-On L1 Investigation Scenarios (Your Live Lab Data!)

*(Note: Use time range **`Last 30 days`** or **`All time`** in Splunk Search & Reporting.)*

### Scenario A — Windows Brute Force + Account Creation & Admin Escalation (`WIN-OS2H1UVM44M`)
- **Alert Trigger:** `SOC-WIN-01` (4x `4625`) & `SOC-WIN-02` (`4720`)
- **Step 3 & 4 — Full Timeline Correlation Query:**
  ```spl
  index=windows_logs host="WIN-OS2H1UVM44M" sourcetype="WinEventLog:Security" EventCode IN (4625,4624,4720,4732,4733,4726)
  | eval Actor=mvindex(Account_Name, 0), Target=coalesce(mvindex(Account_Name, 1), Account_Name)
  | eval Action=case(EventCode="4625","Failed Logon",EventCode="4624","Successful Logon",EventCode="4720","User Created",EventCode="4732","Added to Local Group",EventCode="4733","Removed from Local Group",EventCode="4726","User Deleted")
  | table _time, EventCode, Action, Actor, Target, Logon_Type, Source_Network_Address
  | sort _time
  ```
- **What a Real L1 Finds:**
  1. Burst of `4` failed logons (`4625`) targeting non-existent user `fake_attacker` (`Sub_Status=0xC0000064`).
  2. Minutes later, `victur` creates `soc_test_user` (`4720`) and adds it to security-enabled groups (`4732`).
  3. Cleanup shortly afterward removes membership (`4733`) and deletes `soc_test_user` (`4726`).
- **MITRE ATT&CK:** `T1110.001` (Password Guessing), `T1136.001` (Create Local Account), `T1098` (Account Manipulation)
- **Lab Verdict:** **Benign True Positive (BTP)** *(authorized simulation)*.
- **Real-World Verdict if Unauthorized:** **P1/P2 True Positive — Escalate to L2 immediately!**

### Scenario B — Linux SSH Brute Force & Password Spraying (`kali`)
- **Alert Trigger:** `SOC-LNX-01`
- **Step 3 & 4 — Attacker IP & Targeted User Correlation Query:**
  ```spl
  index=linux_logs host="kali" sourcetype="linux_secure" ("Failed password" OR "Invalid user" OR "Accepted password" OR "sudo:")
  | rex field=_raw "for (invalid user )?(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
  | rex field=_raw "COMMAND=(?<command>.+)$"
  | eval EventType=case(like(_raw,"%Failed password%"),"SSH Failed",like(_raw,"%Invalid user%"),"SSH Invalid User",like(_raw,"%Accepted password%"),"SSH Accepted",like(_raw,"%sudo:%"),"Sudo Activity",true(),"Other")
  | table _time, EventType, target_user, src_ip, command, _raw
  | sort _time
  ```
- **What a Real L1 Finds:**
  1. Multiple `Invalid user` and `Failed password` events for `fake_ssh_user`, `admin`, `root_test`, `guest`, and `oracle` from `127.0.0.1` (`sshd-session`).
  2. **Zero** `Accepted password` events from the same pattern (compromise NOT achieved).
  3. `sudo` entries showing `systemctl start ssh` (service activation correlated right before SSH test!).
- **MITRE ATT&CK:** `T1110.001` (Brute Force) & `T1110.003` (Password Spraying) & `T1548.003` (Sudo)
- **Lab Verdict:** **Benign True Positive (BTP)** *(authorized simulation)*.
- **Real-World Verdict if External IP:** **P2 High — Block `src_ip`, enforce SSH key auth + Fail2ban, escalate to L2.**

### Scenario C — SOC L1 Interview Drill (TP vs FP Decision!)
Suppose at **02:15 AM**, you receive **`SOC-WIN-01`** showing **3 failed logons (`4625`)** for user `john.doe` from internal IP `10.10.20.45`.
- **When is it a False Positive / Low Risk?** `john.doe` is on shift, `4624` succeeds 10 seconds later from the exact same corporate laptop, no `4720`/`4732` events, no abnormal commands.
- **When is it a True Positive / Escalate?** `john.doe` is on leave, attempts come from an unknown IP / `Logon_Type=10` (RDP) or `3` (SMB), followed by `4624` → `4672` → `4720` (`svc_backup2`) → `4732` (`Administrators`).
