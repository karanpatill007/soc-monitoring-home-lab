# Phase 8: Safe Lab Attack Simulations Runbook

> **Authorization & Safety:** Perform these simulations **ONLY** inside your isolated UTM Home Lab (`WIN-OS2H1UVM44M` / `192.168.64.10` and `kali` / `192.168.64.11`). Never run authentication tests against external systems without written authorization.

All simulations follow a **low-RAM sequential workflow** for MacBook Air M1 (8 GB): run **Batch A (Windows only)** first, then **Batch B (Kali only)**.

---

## Scenario 1: Multiple Failed Windows Login Attempts
1. **What is it?** Repeated failed authentication attempts indicating possible brute-force or password guessing.
2. **How to simulate safely (Windows PowerShell — avoids locking your real `victur` account!):**
   ```powershell
   1..4 | ForEach-Object { net use \\127.0.0.1\C$ "WrongPass$_" /user:fake_attacker 2>$null }
   ```
   *(Alternative: Lock screen `Win + L` and enter a wrong password 2 times — avoid exceeding lockout threshold.)*
3. **Log Source:** Windows Security Event Log (`index=windows_logs`, `sourcetype="WinEventLog:Security"`)
4. **Relevant Event ID:** **`4625`** (An account failed to log on)
5. **SPL Query:**
   ```spl
   index=windows_logs sourcetype="WinEventLog:Security" EventCode=4625
   | eval Target_User=coalesce(mvindex(Account_Name, 1), Account_Name)
   | bucket _time span=5m
   | stats count as Failed_Attempts, values(Logon_Type) as Logon_Types, values(Source_Network_Address) as Source_IPs by _time, host, Target_User
   | where Failed_Attempts >= 3
   ```
6. **What to look for:** High `Failed_Attempts`, unknown `Target_User` (`fake_attacker`), `Logon_Type` (`2` interactive, `3` network, `10` RDP), `Source_Network_Address`, and Failure Reason/Sub Status (`0xC0000064` = user doesn't exist, `0xC000006A` = bad password).
7. **SOC Investigation:** Check if failures target real or non-existent accounts → check source IP ownership → correlate with `4624` (did it succeed?) → determine True Positive / Benign → check lockout status → escalate if unauthorized.
8. **MITRE ATT&CK:** `T1110` — Brute Force (Credential Access); sub-technique `T1110.001` (Password Guessing)
9. **Documentation:** Record alert ID, host, target username(s), count, time window, source IP, Sub Status code, verdict, containment action, and recommendations.

---

## Scenario 2: Successful Windows Authentication
1. **What is it?** Valid login event (normal baseline, or critical when correlated after failed attempts / off-hours / privileged user).
2. **How to simulate safely (Windows):**
   - Press `Win + L` → sign back in with your valid password.
   - *(Or open PowerShell Admin — triggers `4624` / `4672`.)*
3. **Log Source:** `index=windows_logs`, `sourcetype="WinEventLog:Security"`
4. **Relevant Event ID:** **`4624`** (Successful Logon) & **`4672`** (Special Privileges Assigned)
5. **SPL Query:**
   ```spl
   index=windows_logs sourcetype="WinEventLog:Security" EventCode IN (4624, 4672)
   | eval User=coalesce(mvindex(Account_Name, 1), Account_Name)
   | where User!="SYSTEM" AND NOT match(User, "\$$")
   | table _time, host, EventCode, User, Logon_Type, Source_Network_Address
   | sort - _time | head 15
   ```
6. **What to look for:** Unexpected `Logon_Type` (`10` RDP / `3` Network on a workstation), unusual hour, unknown `Source_Network_Address`, or login immediately after `4625` bursts.
7. **SOC Investigation:** Verify user identity, check asset/schedule baseline, correlate with preceding `4625` and subsequent `4672`/`4688` activity.
8. **MITRE ATT&CK:** `T1078` — Valid Accounts (Initial Access / Persistence / Privilege Escalation)
9. **Documentation:** Log whether auth matches authorized user/session or escalates as suspicious valid-account use.

---

## Scenario 3: New Local User Account Creation (Windows)
1. **What is it?** Creation of a local account — attackers often create hidden/backdoor accounts for persistence.
2. **How to simulate safely (Windows Admin PowerShell):**
   ```powershell
   net user soc_test_user "LabPass!234" /add
   ```
3. **Log Source:** `index=windows_logs`, `sourcetype="WinEventLog:Security"`
4. **Relevant Event ID:** **`4720`** (A user account was created)
5. **SPL Query:**
   ```spl
   index=windows_logs sourcetype="WinEventLog:Security" EventCode=4720
   | eval Created_By=mvindex(Account_Name, 0), New_Account=mvindex(Account_Name, 1)
   | table _time, host, Created_By, New_Account, EventCode
   | sort - _time
   ```
6. **What to look for:** `Created_By` (actor account), `New_Account` naming convention (mimicking system names or random strings), and immediate follow-on `4732` group additions.
7. **SOC Investigation:** Verify change ticket / IT approval → inspect who created it and from which host → review new account permissions and logins → disable/delete if unauthorized.
8. **MITRE ATT&CK:** `T1136.001` — Create Account: Local Account (Persistence)
9. **Documentation:** Record creator account, new username, host, timestamp, change-ticket check result, and cleanup confirmation.

---

## Scenario 4: Privilege Escalation Indicators (Windows)
1. **What is it?** Adding a user to a privileged local group such as `Administrators` or receiving elevated logon rights.
2. **How to simulate safely (Windows Admin PowerShell — after Scenario 3, then clean up!):**
   ```powershell
   net localgroup Administrators soc_test_user /add
   ```
   **Cleanup immediately after verification (good SOC lab hygiene!):**
   ```powershell
   net localgroup Administrators soc_test_user /delete
   net user soc_test_user /delete
   ```
   *(Deleting generates `4733` and `4726` — great bonus telemetry!)*
3. **Log Source:** `index=windows_logs`, `sourcetype="WinEventLog:Security"`
4. **Relevant Event ID:** **`4732`** (Member added to security-enabled local group), **`4728`** (Global group), **`4672`** (Special logon)
5. **SPL Query:**
   ```spl
   index=windows_logs sourcetype="WinEventLog:Security" EventCode IN (4732, 4728, 4672)
   | eval Actor=coalesce(mvindex(Account_Name, 0), Account_Name)
   | eval Target_Or_Group=coalesce(Group_Name, mvindex(Account_Name, 1), "N/A")
   | table _time, host, EventCode, Actor, Target_Or_Group
   | sort - _time | head 20
   ```
6. **What to look for:** Non-standard account added to `Administrators`, `Remote Desktop Users`, or unexpected actor performing the change.
7. **SOC Investigation:** Correlate `4720` → `4732` timeline (classic persistence + priv-esc chain!) → verify authorization → check subsequent privileged commands/logons.
8. **MITRE ATT&CK:** `T1098` (Account Manipulation) & `T1548` (Abuse Elevation Control Mechanism)
9. **Documentation:** Document full event chain (`4720` → `4732` → `4733` → `4726`), severity (`HIGH`), actor, target, and containment status.

---

## Scenario 5: Linux SSH Failed Login Attempts (Kali)
1. **What is it?** Repeated failed SSH logins indicating brute-force, password guessing, or user enumeration.
2. **How to simulate safely (Kali Terminal):**
   ```bash
   sudo systemctl start ssh
   for i in 1 2 3 4; do ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no fake_ssh_user@127.0.0.1 true 2>/dev/null; done
   ```
   *(Enter any dummy password when prompted — 4 quick failed entries appear in `/var/log/auth.log`!)*
3. **Log Source:** `index=linux_logs`, `sourcetype="linux_secure"` (`/var/log/auth.log`)
4. **Relevant Log Entry:** `Failed password for invalid user ... from ... ssh2` / `Invalid user ...`
5. **SPL Query:**
   ```spl
   index=linux_logs sourcetype="linux_secure" ("Failed password" OR "Invalid user" OR "authentication failure")
   | rex field=_raw "for (invalid user )?(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
   | eval target_user=coalesce(target_user, "unknown"), src_ip=coalesce(src_ip, "local")
   | bucket _time span=5m
   | stats count as Failed_Attempts, values(target_user) as Targeted_Users by _time, host, src_ip
   | where Failed_Attempts >= 3
   ```
6. **What to look for:** Repeated `src_ip`, multiple usernames (spraying) vs single username (brute force), and `Accepted password` afterward.
7. **SOC Investigation:** Identify source IP (internal vs external), check if SSH key auth is enforced, correlate with `Accepted password`, check Fail2ban/firewall status.
8. **MITRE ATT&CK:** `T1110` — Brute Force (Credential Access)
9. **Documentation:** Record `src_ip`, targeted usernames, total count, time range, alert trigger status, and remediation (e.g., disable password SSH / enforce key auth / Fail2ban).

---

## Scenario 6: Suspicious Authentication Patterns & Unusual Login Activity
1. **What is it?** Multi-account **password spraying** (`root`, `admin`, `guest`, `oracle`), or logins during off-hours / failures immediately followed by success.
2. **How to simulate safely (Kali Terminal — user enumeration / spraying pattern):**
   ```bash
   for u in admin root_test guest oracle; do ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no ${u}@127.0.0.1 true 2>/dev/null; done
   ```
3. **Log Source:** `index=linux_logs` (`linux_secure`) & `index=windows_logs` (`WinEventLog:Security`)
4. **Relevant Entries:** Multiple distinct usernames from one `src_ip` (`Invalid user` / `4625`) OR `4625` → `4624` correlation / off-hours `4624`.
5. **SPL Query (Spraying Detection):**
   ```spl
   index=linux_logs sourcetype="linux_secure" ("Failed password" OR "Invalid user")
   | rex field=_raw "for (invalid user )?(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
   | stats dc(target_user) as Distinct_Users, values(target_user) as Users, count as Total_Attempts by host, src_ip
   | where Distinct_Users >= 3
   ```
6. **What to look for:** High `Distinct_Users` count from a single IP within a short window, or off-hours successful logons (`Hour < 8 OR Hour >= 20`).
7. **SOC Investigation:** Distinguish password spraying (`Distinct_Users >= 3`) from typo/single-user brute force → inspect source host → check if any targeted user logged in successfully afterward.
8. **MITRE ATT&CK:** `T1110.003` — Password Spraying; `T1078` — Valid Accounts
9. **Documentation:** Include distinct user list, attempt count, source IP, timeline, and recommended controls (MFA, lockout tuning, rate limiting).

---

## Scenario 7: Linux Privilege Escalation & Local User Creation
1. **What is it?** Unauthorized/suspicious `sudo` usage or creation of a new Linux account.
2. **How to simulate safely (Kali Terminal):**
   ```bash
   sudo useradd -m soc_lnx_test && sudo id soc_lnx_test && sudo userdel -r soc_lnx_test
   ```
   *(Optional: run `sudo -k && sudo whoami` and intentionally mistype password once to trigger a failed `sudo` auth entry.)*
3. **Log Source:** `index=linux_logs`, `sourcetype="linux_secure"` (`/var/log/auth.log`)
4. **Relevant Log Entries:** `useradd[...]: new user: name=soc_lnx_test`, `sudo: ... COMMAND=...`, `incorrect password attempt`
5. **SPL Query:**
   ```spl
   index=linux_logs sourcetype="linux_secure" ("new user:" OR "useradd" OR "sudo:")
   | rex field=_raw "name=(?<new_user>[^,]+)"
   | rex field=_raw "COMMAND=(?<command>.+)$"
   | table _time, host, new_user, command, _raw
   | sort - _time | head 20
   ```
6. **What to look for:** Unexpected `new_user`, `UID=0` (root clone!), unauthorized `sudo` attempts, or sensitive commands (`/etc/shadow`, `visudo`, `chmod 777`).
7. **SOC Investigation:** Check change approval → verify calling user and TTY → check if user was added to `sudo` group → inspect shell history/process activity.
8. **MITRE ATT&CK:** `T1136.001` (Create Account: Local Account) & `T1548.003` (Sudo and Sudo Caching)
9. **Documentation:** Document full command trail, user creation + deletion timestamps, and risk assessment.
