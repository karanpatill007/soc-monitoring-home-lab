# SOC Monitoring Home Lab (Splunk Enterprise on Apple Silicon M1)

A lightweight, industry-oriented **SOC Monitoring Home Lab** built on a **MacBook Air M1 (8 GB RAM)** without Docker. Demonstrates end-to-end **SIEM log ingestion, custom indexing, dark-theme SOC dashboards, SPL detection engineering, live scheduled alerting, controlled attack simulations, SOC L1 triage, MITRE ATT&CK mapping, and forensic incident reporting**.

---

## Key Results & Verified Lab Metrics

| Metric | Verified Result |
| :--- | :--- |
| **Tooling** | Splunk Enterprise (60-day trial), Splunk Universal Forwarders, UTM |
| **Hardware** | MacBook Air M1 (`arm64`), **8 GB RAM**, no Docker |
| **Total Ingested Events** | **`2,821`** (`windows_logs`: `294` · `linux_logs`: `2,527`) |
| **High-Risk Signals Detected** | **`36`** (Dashboard KPI) · **`31`** Failed Logons (Radial Threat Meter) |
| **MITRE ATT&CK Mapped Signals** | **`90`** across **7 techniques** (`T1110.001`, `T1110.003`, `T1078.003`, `T1136.001`, `T1098`, `T1548`, `T1531`) |
| **Detection Rules & Alerts** | **7 SPL Rules** (`WIN-01`–`04`, `LNX-01`–`03`) · **3 Live Scheduled Alerts** |
| **Incident Reports** | **2 Full Forensic Reports** (`INC-2026-001`, `INC-2026-002`) + Reusable Template |

![SOC Monitoring Home Lab - Security Overview Dashboard](screenshots/phase6-soc-dashboard.jpg)

---

## Architecture Diagram

```mermaid
flowchart LR
    WIN["Windows 11 Pro ARM64 VM (192.168.64.10)"]
    KALI["Kali Linux ARM64 VM (192.168.64.11)"]
    MAC["MacBook Air M1 Host - Splunk Enterprise 10.9.0.3 (192.168.64.1)"]
    WEB["SOC Command Center Dashboard (localhost:8000)"]

    WIN -- "WinEventLog: Security/System/App (UF TCP 9997)" --> MAC
    KALI -- "auth.log & syslog via rsyslog (UF TCP 9997)" --> MAC
    MAC -- "SPL Rules, Scheduled Alerts, Triage Queue" --> WEB
```

### Verified Lab Inventory
| Machine | Hostname | OS & Specs | Architecture | Lab IP | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Mac Host** | `KARANs-MacBook-Air` | macOS (8 GB RAM, `46 Gi` free) | `arm64` | `192.168.64.1` (`bridge100`) | Splunk Enterprise `10.9.0.3` |
| **Windows VM** | `WIN-OS2H1UVM44M` | Microsoft Windows 11 Pro | `ARM64` | `192.168.64.10` | Monitored Windows Endpoint |
| **Kali VM** | `kali` | Kali Linux (`1.4 Gi` RAM) | `aarch64` (`ARM64`) | `192.168.64.11` | Monitored Linux Endpoint + Lab Simulations |

---

## Project Completion Status (12 / 12 Phases Complete!)

- [x] **Phase 1:** Lab architecture, UTM networking & environment verification
- [x] **Phase 2:** Splunk Enterprise `10.9.0.3` installation, port `9997` & macOS Firewall hardening
- [x] **Phase 3:** Windows 11 Pro (`ARM64`) log collection via Splunk Universal Forwarder (`WinEventLog`)
- [x] **Phase 4:** Kali Linux (`ARM64`) log collection via `rsyslog` + native Universal Forwarder (`splunkfwd` least privilege)
- [x] **Phase 5:** Dedicated custom indexes (`windows_logs`, `linux_logs`, `512 MB` cap each) & routing
- [x] **Phase 6:** Enterprise dark-theme Splunk Security Monitoring Dashboard (`SimpleXML v2.1`)
- [x] **Phase 7:** 7 SPL detection rules (`WIN-01`–`04`, `LNX-01`–`03`) & 3 live scheduled alerts
- [x] **Phase 8:** Safe isolated attack simulations (Windows `4625/4720/4732/4733/4726` + Linux SSH/spraying/`sudo`)
- [x] **Phase 9:** Live alert investigation & 9-step SOC L1 triage playbook
- [x] **Phase 10:** MITRE ATT&CK mapping matrix (`90` verified live signals)
- [x] **Phase 11:** 2 forensic incident investigation reports (`INC-2026-001`, `INC-2026-002`) + template
- [x] **Phase 12:** Final GitHub portfolio documentation, screenshots checklist, resume bullets & interview prep

---

## Repository Guide

| Folder / File | Contents |
| :--- | :--- |
| [architecture/lab-architecture.md](architecture/lab-architecture.md) | Detailed design, RAM allocation, ports & M1 troubleshooting notes |
| [configs/splunk/indexes.conf](configs/splunk/indexes.conf) | Custom `windows_logs` & `linux_logs` index config (`512 MB` caps) |
| [configs/splunk/savedsearches.conf](configs/splunk/savedsearches.conf) | **Detection-as-Code:** 3 active scheduled alerts + 2 template rules |
| [configs/windows/](configs/windows/) | Verified Windows `inputs.conf`, `outputs.conf.template` & v2 Sysmon/PowerShell blueprint |
| [configs/linux/](configs/linux/) | Verified Kali `inputs.conf` & sanitized `outputs.conf.template` |
| [dashboards/soc-monitoring-dashboard.xml](dashboards/soc-monitoring-dashboard.xml) | Importable Splunk Classic SimpleXML v2.1 Dark SOC Dashboard |
| [detections/windows-spl-queries.md](detections/windows-spl-queries.md) | Windows SPL detection rules (`WIN-01`–`04`) with tuning & FP notes |
| [detections/linux-spl-queries.md](detections/linux-spl-queries.md) | Linux SPL detection rules (`LNX-01`–`03`) with tuned regex |
| [simulations/lab-attack-simulations.md](simulations/lab-attack-simulations.md) | Safe 7-scenario attack simulation runbook |
| [mitre-attack/mitre-mapping.md](mitre-attack/mitre-mapping.md) | MITRE ATT&CK mapping table, coverage flow & gap analysis |
| [incident-reports/](incident-reports/) | L1 triage playbook, `INC-2026-001`, `INC-2026-002` & blank template |
| [screenshots/README.md](screenshots/README.md) | Portfolio screenshot checklist & naming guide |
| [docs/resume-and-interview-prep.md](docs/resume-and-interview-prep.md) | Resume-ready bullets, LinkedIn summary & 15 SOC L1 interview Q&As |

---

## Key Real-World Engineering Lessons Learned

1. **Firewall Stealth Mode != Down Network:** macOS Firewall Stealth Mode silently dropped ICMP ping replies from VMs, while TCP (`curl` / port `9997`) worked. Keeping the firewall **ON** and explicitly allowing `/Applications/Splunk/bin/splunkd` maintained least-exposure security.
2. **Modern Kali Logging:** Kali no longer ships `/var/log/auth.log` by default — installing `rsyslog` enabled real-time SSH and `sudo` log collection.
3. **Least-Privilege Forwarding:** Running the Linux Universal Forwarder as `splunkfwd` added to the `adm` group avoided running Splunk as `root`.
4. **OpenSSH Process Name & Regex Tuning:** Modern Kali logs use `sshd-session[PID]` instead of `sshd[PID]`, and `Invalid user` lines omit the word `for` — reinforcing why detection rules should never hardcode brittle process names or unvalidated regexes.
5. **Windows Multi-Value Fields:** Using `mvindex(Account_Name, 0)` vs `mvindex(Account_Name, 1)` cleanly separated **Actor** (`victur`) from **Target** (`soc_test_user`).
6. **Splunk `<single>` Visualization Bug Fix:** Switched dashboard KPI cards from `| timechart` (displays only the final idle bucket) to `| stats count` (displays true range totals).

---

## Lab Screenshots (Live Proof)

### 1. Multi-OS Custom Index Health (`windows_logs` + `linux_logs`)
![Master Data Health Check](screenshots/phase5-data-health.png)

### 2. Baseline Windows Security Event IDs (`4624`, `4672`, `4634`)
![Top Windows Security Event IDs](screenshots/phase5-windows-eventcodes.jpg)

### 3. Live Scheduled Splunk Alerts (`SOC-WIN-01`, `SOC-LNX-01`, `SOC-WIN-02`)
![Active Splunk Scheduled Alerts](screenshots/phase7-splunk-alerts.jpg)

### 4. Windows Attack Simulation (`4625` Brute Force, `4720` User Create, `4732` Admin Add & Cleanup)
![Windows Attack Simulation](screenshots/phase8-windows-attacks.jpg)

### 5. Kali Linux SSH Brute Force, Password Spraying & `sudo` Telemetry (`sshd-session`)
![Linux SSH Attack Simulation](screenshots/phase8-linux-attacks.jpg)

### 6. MITRE ATT&CK Live Coverage (`90` Mapped Security Signals Across 7 Techniques)
![MITRE ATT&CK Coverage Table](screenshots/phase10-mitre-coverage.jpg)

---

## Security & Legal Notice

- All simulations were conducted exclusively on **authorized, isolated local virtual machines** (`192.168.64.0/24`).
- No passwords, HEC tokens, installers, VM disks, or raw `.evtx`/`.log` dumps are committed. See [.gitignore](.gitignore).
