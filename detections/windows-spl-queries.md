# Windows SPL Detection Rules (`index=windows_logs`)

All queries are tuned for **Windows 11 Pro (`WIN-OS2H1UVM44M`)** collecting `WinEventLog:Security` logs in Splunk Enterprise `10.9.0.3`.

> **Pro SIEM Note (Multi-Value Fields):** In raw Windows Security logs, `Account_Name` often appears twice (`mvindex(Account_Name, 0)` = Subject/Actor who triggered the event, `mvindex(Account_Name, 1)` = Target account affected). Using `coalesce(mvindex(Account_Name, 1), Account_Name)` avoids mixing actor and target!

---

## WIN-01 (Beginner): Multiple Failed Windows Login Attempts
- **MITRE ATT&CK:** `T1110` — Brute Force (Credential Access)
- **Event ID:** `4625` (An account failed to log on)
- **Severity:** **HIGH**

### SPL Query
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode=4625
| eval Target_User=coalesce(mvindex(Account_Name, 1), Account_Name)
| bucket _time span=5m
| stats count as Failed_Attempts, values(Logon_Type) as Logon_Types, values(Workstation_Name) as Source_Workstations, values(Source_Network_Address) as Source_IPs by _time, host, Target_User
| where Failed_Attempts >= 3
| sort - Failed_Attempts
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `index=windows_logs sourcetype="WinEventLog:Security" EventCode=4625` | Filters only Windows Security failed logon events. |
| `eval Target_User=coalesce(mvindex(Account_Name, 1), Account_Name)` | Extracts the targeted username cleanly (handles multi-value `Account_Name`). |
| `bucket _time span=5m` | Groups events into 5-minute sliding buckets (detects bursts). |
| `stats count ... by _time, host, Target_User` | Counts failed logins and aggregates Logon Type, workstation, and source IP. |
| `where Failed_Attempts >= 3` | Triggers only when 3+ failures occur inside 5 minutes (lab threshold; production often uses 5–10). |

### Expected Output
Table with columns: `_time`, `host`, `Target_User`, `Failed_Attempts`, `Logon_Types`, `Source_Workstations`, `Source_IPs`.

### Interpretation
- **Logon Type `2`:** Interactive (keyboard/VM console)
- **Logon Type `3`:** Network (SMB/WinRM/lateral movement)
- **Logon Type `10`:** RemoteInteractive (RDP)
- High `Failed_Attempts` against `Administrator` or unknown usernames from a single `Source_IP` strongly indicates brute-force or password spraying.

### False Positives & Tuning
- **Common FPs:** User mistyped password 2–3 times, expired cached credentials, misconfigured service accounts.
- **How to Improve:** Exclude known benign service accounts, raise threshold for noisy workstations, compare `Source_IPs` against internal asset inventory, and correlate with `EventCode=4624` (successful login right after failures).

---

## WIN-02 (Beginner → Intermediate): New Local User Account Creation
- **MITRE ATT&CK:** `T1136.001` — Create Account: Local Account (Persistence)
- **Event ID:** `4720` (A user account was created)
- **Severity:** **HIGH**

### SPL Query
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode=4720
| eval Created_By=mvindex(Account_Name, 0), New_Account=mvindex(Account_Name, 1)
| table _time, host, Created_By, New_Account, EventCode
| sort - _time
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `EventCode=4720` | Matches local user creation events. |
| `eval Created_By=mvindex(Account_Name, 0), New_Account=mvindex(Account_Name, 1)` | Separates **who created** the account vs **which account** was created. |
| `table ...` | Displays crisp triage columns. |

### Expected Output
One row per newly created user showing exact timestamp, host, creator (`victur`), and new username (e.g., `backdoor_test`).

### False Positives & Tuning
- **Common FPs:** Authorized IT onboarding, approved software installers creating local service accounts.
- **How to Improve:** Cross-check against change-management tickets / approved admin list; escalate immediately if followed by `4732` (added to `Administrators` group).

---

## WIN-03 (Intermediate): Privilege Escalation — Privileged Group Change & Special Logon
- **MITRE ATT&CK:** `T1098` (Account Manipulation) & `T1548` (Abuse Elevation Control Mechanism)
- **Event IDs:** `4732` (Member added to security-enabled local group), `4728` (Global group), `4672` (Special privileges assigned)
- **Severity:** **HIGH** (`4732`/`4728`) / **MEDIUM** (`4672`)

### SPL Query
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode IN (4732, 4728, 4672)
| eval Action=case(EventCode="4732", "Added to Local Group", EventCode="4728", "Added to Global Group", EventCode="4672", "Special Privileges Assigned")
| eval Actor=coalesce(mvindex(Account_Name, 0), Account_Name)
| eval Target_Or_Group=coalesce(Group_Name, mvindex(Account_Name, 1), "N/A")
| eval Severity=if(EventCode IN (4732, 4728), "HIGH", "MEDIUM")
| table _time, Severity, host, EventCode, Action, Actor, Target_Or_Group
| sort - _time
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `EventCode IN (4732, 4728, 4672)` | Captures both group membership escalation and privileged logon tokens. |
| `case(...)` | Converts numeric Event IDs into analyst-friendly action names. |
| `if(EventCode IN (...), "HIGH", "MEDIUM")` | Assigns triage priority automatically. |

### False Positives & Tuning
- **Common FPs:** `4672` fires normally for every admin login and background `SYSTEM` logon — very noisy!
- **How to Improve:** In scheduled alerts, trigger **HIGH** alerts on `EventCode IN (4732, 4728)` filtered to privileged groups (`Administrators`, `Remote Desktop Users`). Filter out `Account_Name="SYSTEM"` when investigating `4672`.

---

## WIN-04 (Advanced): Brute Force Followed by Successful Login + Off-Hours Logon
- **MITRE ATT&CK:** `T1110` (Brute Force) + `T1078` (Valid Accounts)
- **Event IDs:** `4625` correlated with `4624`
- **Severity:** **CRITICAL**

### Query 4A — Failed Logons Followed by Success (Same Host & User)
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode IN (4625, 4624)
| eval User=coalesce(mvindex(Account_Name, 1), Account_Name)
| where isnotnull(User) AND User!="SYSTEM" AND User!="-" AND NOT match(User, "\$$")
| stats count(eval(EventCode="4625")) as Failed, count(eval(EventCode="4624")) as Success, earliest(_time) as First_Event, latest(_time) as Last_Event by host, User
| where Failed >= 3 AND Success >= 1
| convert ctime(First_Event) ctime(Last_Event)
```

### Query 4B — Unusual Off-Hours Successful Login (Before 08:00 or After 20:00)
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode=4624
| eval User=coalesce(mvindex(Account_Name, 1), Account_Name)
| eval Hour=tonumber(strftime(_time, "%H"))
| where (Hour < 8 OR Hour >= 20) AND User!="SYSTEM" AND NOT match(User, "\$$")
| table _time, host, User, Logon_Type, Source_Network_Address, Hour
| sort - _time
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `count(eval(EventCode="4625"))` | Conditional counting inside `stats` — counts failures and successes side-by-side without slow `transaction`! |
| `NOT match(User, "\$$")` | Removes Windows machine accounts (ending in `$`, e.g., `WIN-OS2H1UVM44M$`). |
| `where Failed >= 3 AND Success >= 1` | Highlights **potential account compromise** (failures followed by access!). |
| `tonumber(strftime(_time, "%H"))` | Extracts 24-hour clock hour for off-hours baseline detection. |

### False Positives & Tuning
- **Common FPs:** Genuine user mistypes password 3 times then logs in; lab/developer working late at night.
- **How to Improve:** Add `latest(eval(if(EventCode="4624", _time, null()))) > latest(eval(if(EventCode="4625", _time, null())))` to confirm success happened *after* the failure burst, and pair with `Source_Network_Address` correlation.
