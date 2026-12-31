# Linux SPL Detection Rules (`index=linux_logs`)

All queries are tuned for **Kali Linux (`kali`, ARM64)** forwarding `/var/log/auth.log` (`sourcetype=linux_secure`) and `/var/log/syslog` (`sourcetype=syslog`) into Splunk Enterprise `10.9.0.3`.

---

## LNX-01 (Beginner): Multiple Linux SSH Failed Login Attempts
- **MITRE ATT&CK:** `T1110` — Brute Force (Credential Access)
- **Log Source:** `/var/log/auth.log` (`sourcetype=linux_secure`)
- **Severity:** **HIGH**

### SPL Query
```spl
index=linux_logs sourcetype="linux_secure" ("Failed password" OR "Invalid user" OR "authentication failure")
| rex field=_raw "(?:for (?:invalid user )?|Invalid user )(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval target_user=coalesce(target_user, "unknown"), src_ip=coalesce(src_ip, "local")
| bucket _time span=5m
| stats count as Failed_Attempts, values(target_user) as Targeted_Users by _time, host, src_ip
| where Failed_Attempts >= 3
| sort - Failed_Attempts
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `("Failed password" OR "Invalid user" OR "authentication failure")` | Matches SSH password failures, invalid usernames, and PAM auth failures. |
| `rex field=_raw "... (?<target_user>\S+) from (?<src_ip>...)"` | Extracts username and attacker IP directly from unstructured Linux syslog text using regex. |
| `bucket _time span=5m` | Groups bursts into 5-minute windows. |
| `stats count ... by _time, host, src_ip` | Aggregates attempts per attacker IP and lists all targeted usernames (detects **password spraying** vs **brute force**!). |
| `where Failed_Attempts >= 3` | Alert threshold for home lab (use higher threshold like 10–20 on internet-facing servers). |

### Expected Output
Table showing `_time`, `host`, `src_ip`, `Failed_Attempts`, and `Targeted_Users`.

### Interpretation
- **1 username, many failures** → Targeted brute force.
- **Many usernames (`root`, `admin`, `test`), few failures each** → Password spraying / user enumeration.

### False Positives & Tuning
- **Common FPs:** Admin mistyping SSH password or wrong SSH key.
- **How to Improve:** Check if `src_ip` is an approved jump host; correlate with `"Accepted password"` from the same `src_ip`.

---

## LNX-02 (Intermediate): Suspicious `sudo` & Privilege Escalation Indicators
- **MITRE ATT&CK:** `T1548.003` — Abuse Elevation Control Mechanism: Sudo and Sudo Caching
- **Log Source:** `/var/log/auth.log` (`sourcetype=linux_secure`)
- **Severity:** **MEDIUM** (or **HIGH** for `NOT in sudoers` / `3 incorrect password attempts` / sensitive commands)

### SPL Query
```spl
index=linux_logs sourcetype="linux_secure" "sudo:"
| rex field=_raw "sudo:\s+(?<user>\S+)"
| rex field=_raw "COMMAND=(?<command>.+)$"
| eval Risk=case(like(_raw, "%NOT in sudoers%"), "HIGH - Unauthorized Sudo Attempt", like(_raw, "%incorrect password%"), "HIGH - Failed Sudo Auth", match(command, "(?i)(/etc/shadow|useradd|usermod|visudo|chmod 777|nc |curl |wget )"), "HIGH - Sensitive Sudo Command", true(), "MEDIUM - Standard Sudo Execution")
| table _time, Risk, host, user, command
| sort - _time
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `"sudo:"` | Filters all sudo authorization and execution entries. |
| `rex ... COMMAND=(?<command>.+)$` | Extracts the exact privileged command executed. |
| `eval Risk=case(...)` | Auto-prioritizes unauthorized attempts, failed sudo passwords, and high-risk commands (`/etc/shadow`, `useradd`, `visudo`, etc.). |

### Expected Output
Table listing timestamp, risk classification, host, user executing `sudo`, and exact command run.

### False Positives & Tuning
- **Common FPs:** Legitimate sysadmin maintenance (`apt update`, `systemctl restart`).
- **How to Improve:** Maintain a baseline of approved admin commands/users; alert immediately on `NOT in sudoers` or `incorrect password`.

---

## LNX-03 (Advanced): New Linux User Creation & Brute Force → Compromise Correlation
- **MITRE ATT&CK:** `T1136.001` (Create Account: Local Account) + `T1110` / `T1078` (Valid Accounts)
- **Log Source:** `/var/log/auth.log` (`sourcetype=linux_secure`)
- **Severity:** **CRITICAL**

### Query 3A — New Linux User Created (`useradd` / `adduser`)
```spl
index=linux_logs sourcetype="linux_secure" ("new user:" OR "useradd")
| rex field=_raw "name=(?<new_user>[^,]+)"
| rex field=_raw "UID=(?<uid>\d+)"
| eval Notes=if(uid="0", "CRITICAL - UID 0 Root Clone!", "Review Authorization")
| table _time, host, new_user, uid, Notes, _raw
| sort - _time
```

### Query 3B — SSH Brute Force Followed by Successful Login (Correlation Rule)
```spl
index=linux_logs sourcetype="linux_secure" ("Failed password" OR "Accepted password")
| rex field=_raw "for (invalid user )?(?<user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| where isnotnull(src_ip)
| stats count(eval(like(_raw, "%Failed password%"))) as Failed, count(eval(like(_raw, "%Accepted password%"))) as Accepted, values(user) as Users, earliest(_time) as First_Seen, latest(_time) as Last_Seen by host, src_ip
| where Failed >= 3 AND Accepted >= 1
| convert ctime(First_Seen) ctime(Last_Seen)
```

### Command Breakdown
| Command | Purpose |
| :--- | :--- |
| `if(uid="0", "CRITICAL - UID 0 Root Clone!", ...)` | Flags backdoor root-equivalent accounts immediately. |
| `count(eval(like(_raw, "%Failed password%")))` | Correlates failures and successful SSH login from the exact same `src_ip` in a single fast `stats` pass. |

### False Positives & Tuning
- **Common FPs:** Approved lab user creation or user retrying SSH password multiple times from their own IP.
- **How to Improve:** Check if `Accepted` timestamp occurred *after* `Failed` burst and whether the account was added to `sudo` group shortly after (`usermod -aG sudo`).
