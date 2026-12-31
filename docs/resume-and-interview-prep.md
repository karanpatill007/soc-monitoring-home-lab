# Resume Description, LinkedIn Summary & SOC L1 Interview Prep

---

## 1. Resume-Ready Project Description (Copy-Paste Ready!)

### Version A — Detailed (Recommended for Freshers / SOC L1 Resumes)
**SOC Monitoring Home Lab | Splunk Enterprise, Windows 11, Kali Linux, MITRE ATT&CK** *(GitHub Link)*
- Architected a lightweight, zero-budget SOC home lab on Apple Silicon (M1, 8 GB RAM) using **Splunk Enterprise (`10.9.0.3`)** and **UTM**, ingesting **2,800+ live Windows & Linux events** via **Splunk Universal Forwarder** into segregated custom indexes (`windows_logs`, `linux_logs`).
- Engineered **7 SPL detection rules** and **3 scheduled alerts** targeting brute force (`4625` / SSH), password spraying, local account creation (`4720`), and privilege escalation (`4732` / `sudo`), using `rex`, `bucket`, `mvindex`, and `stats`-based correlation to reduce false positives.
- Built an interactive dark-theme **Splunk Security Monitoring Dashboard (SimpleXML)** featuring KPI counters, threat gauge, endpoint health monitoring, auto-classified severity badges, and live **MITRE ATT&CK mapping** (**90+ mapped signals** across 7 techniques).
- Executed controlled attack simulations, performed **9-step SOC L1 triage**, and authored **2 forensic incident investigation reports** (`INC-2026-001`, `INC-2026-002`) with exact timelines, verdicts (BTP/TP/FP), containment steps, and detection tuning recommendations.

### Version B — Compact (2-Line Resume Slot)
**SOC Monitoring Home Lab (Splunk Enterprise | GitHub):** Built a Windows 11 + Kali Linux SIEM lab ingesting 2,800+ live events into custom Splunk indexes; authored 7 SPL detections, 3 scheduled alerts, a dark-theme SimpleXML dashboard, MITRE ATT&CK mapping (90 signals), and 2 forensic incident reports.

---

## 2. LinkedIn Post Template (Optional)
> Just built a complete **SOC Monitoring Home Lab** from scratch on a **MacBook Air M1 (8 GB RAM, ₹0 budget, no Docker)** using **Splunk Enterprise 10.9.0.3**, **Windows 11 Pro**, and **Kali Linux**!
>
> What I implemented:
> - Multi-OS log ingestion via Splunk Universal Forwarders (`windows_logs` & `linux_logs`)
> - Least-privilege Linux forwarding (`splunkfwd` + `adm` group) & Windows Audit Policy
> - Dark-theme SimpleXML SOC Command Center Dashboard (**2,821 events** | live Threat Gauge)
> - 7 SPL detection rules & 3 scheduled alerts (Brute Force, Spraying, User Creation, Priv Esc)
> - Safe attack simulations, 9-step SOC L1 triage, MITRE ATT&CK mapping (**90 signals**) & 2 incident reports
>
> Full configs, SPL queries, dashboard XML & incident reports on GitHub: `<YOUR_REPO_URL>`
> #Cybersecurity #SOC #SIEM #Splunk #MITREATTACK #BlueTeam #SOCAnalyst

---

## 3. Top 15 SOC L1 Interview Questions Based Directly on This Lab

**Q1. Walk me through your SOC home lab architecture.**  
*Answer:* I run Splunk Enterprise `10.9.0.3` on my macOS M1 host (`192.168.64.1`, listening on `8000` Web UI and `9997` receiving) with two UTM endpoints on an isolated Shared Network (`192.168.64.0/24`): Windows 11 Pro ARM64 (`192.168.64.10`) and Kali Linux ARM64 (`192.168.64.11`). Both endpoints send logs over TCP `9997` using Splunk Universal Forwarders into segregated custom indexes (`windows_logs` and `linux_logs`, capped at `512 MB` each).

**Q2. Why did you create separate indexes instead of using `main`?**  
*Answer:* Faster SPL search performance (scanning only relevant OS logs), independent disk/retention caps (`512 MB` to protect SSD), and clean RBAC separation in enterprise environments.

**Q3. What Windows Event IDs are most critical for SOC L1 authentication monitoring?**  
*Answer:* `4624` (Successful logon), `4625` (Failed logon), `4634` (Logoff), `4672` (Special privileges assigned), `4720` (Local user created), `4726` (User deleted), `4728`/`4732` (Added to global/local security group), and `4733` (Removed from local group).

**Q4. Explain Windows `Account_Name` multi-value quirk in `4720`/`4732`.**  
*Answer:* Raw Windows Security events often have two `Account_Name` fields: index `0` is the **actor/subject** (`victur`) and index `1` is the **target** (`soc_test_user`). I used `mvindex(Account_Name, 0)` and `coalesce(mvindex(Account_Name, 1), Account_Name)` in SPL to avoid mixing actor and target during triage.

**Q5. What is the difference between Windows `Logon_Type` 2, 3, 5, and 10?**  
*Answer:* `2` = Interactive (console), `3` = Network (SMB/WinRM — seen in my `4625` simulation), `5` = Service (background `SYSTEM` logons — common baseline noise), `10` = RemoteInteractive (RDP).

**Q6. What challenge did you face collecting Kali Linux logs?**  
*Answer:* Modern Kali Linux does not include `/var/log/auth.log` or `/var/log/syslog` by default because it uses `systemd-journald`. I installed and enabled `rsyslog`, and granted least-privilege read access by adding the forwarder user (`splunkfwd`) to the `adm` group instead of running it as `root`.

**Q7. How did you handle Apple Silicon M1 (8 GB RAM) constraints?**  
*Answer:* No Docker and no third SIEM VM; disabled `boot-start` so Splunk runs only during lab sessions (~770 MB idle), used a "one-VM-at-a-time" workflow, capped indexes at `512 MB`, and scheduled alerts every 15 minutes instead of heavy real-time alerts.

**Q8. Ping from Kali to the Mac host failed with 100% packet loss, yet the lab worked — why?**  
*Answer:* macOS Application Firewall had **Stealth Mode ON**, which silently drops inbound ICMP replies while allowing TCP (`curl` returned `HTTP/2 200`). I kept the firewall enabled and explicitly allowed `/Applications/Splunk/bin/splunkd` for least-exposure security.

**Q9. What is the difference between Brute Force and Password Spraying?**  
*Answer:* Brute force (`T1110.001`) sends many password guesses against **one account** (e.g., 4x `fake_ssh_user`). Password spraying (`T1110.003`) tries a few guesses across **many accounts** from one IP (e.g., `admin`, `root_test`, `guest`, `oracle`) to evade lockout thresholds.

**Q10. How did you detect and fix a regex issue during Linux triage?**  
*Answer:* Modern Kali OpenSSH logs use `sshd-session[PID]` instead of `sshd[PID]`, and `Invalid user` lines omit the word `for`. I avoided hardcoding `sshd[` and tuned my `rex` pattern to `(?:for (?:invalid user )?|Invalid user )(?<target_user>\S+) from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})`.

**Q11. Why did your Splunk Single Value KPI cards initially show `0` even though events existed?**  
*Answer:* Using `| timechart` in a `<single>` panel displays only the **most recent time bucket** (idle period after VM shutdown), not the total across the selected range. Switching to `| stats count` fixed all 4 KPIs (`2,821` total, `36` high-risk).

**Q12. Explain True Positive (TP) vs Benign True Positive (BTP) vs False Positive (FP).**  
*Answer:* **TP** = real unauthorized/malicious activity; **BTP** = rule fired accurately on authorized activity (like IT onboarding or my lab simulation); **FP** = rule fired erroneously on harmless noise.

**Q13. Walk through your 9-step SOC L1 investigation workflow.**  
*Answer:* Alert received → Initial triage → Log analysis (5 Ws) → Event correlation (±15–30 min) → Threat identification → MITRE ATT&CK mapping → Severity assessment (`P1–P4`) → Escalation decision → Incident documentation.

**Q14. What does Splunk's `allowedDomainList` warning mean?**  
*Answer:* An empty `allowedDomainList` allows email alerts to send search results to any external domain (data exfiltration risk). In my lab I don't use email alerts; in production I'd restrict it to approved corporate domains under `Server Settings > Email Settings > Email Domains`.

**Q15. What detection gaps remain in your lab, and how would you improve it next?**  
*Answer:* Add **Sysmon** (`Event ID 1` process creation) and **PowerShell Script Block Logging (`4104`)**, monitor Windows Security log clearing (`1102`), collect network telemetry (Zeek/firewall logs), and test cross-VM lateral movement (`4624 Type 10`, SMB).
