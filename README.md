# SOC Monitoring Home Lab (Splunk Enterprise on Apple Silicon M1)

A lightweight, **zero-budget (₹0)**, industry-oriented **SOC Monitoring Home Lab** designed for a **MacBook Air M1 (8 GB RAM)** without Docker. Built to demonstrate end-to-end **SIEM log ingestion, SPL detection engineering, alert triage, MITRE ATT&CK mapping, and SOC L1 incident reporting**.

---

## Lab Environment (Verified)

| Machine | Hostname | OS & Specs | Architecture | Lab IP | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Mac Host** | `KARANs-MacBook-Air` | macOS (8 GB RAM, 46 Gi free) | `arm64` + Rosetta 2 | `192.168.64.1` (`bridge100`) | Splunk Enterprise SIEM |
| **Windows VM** | `WIN-OS2H1UVM44M` | Microsoft Windows 11 Pro | `ARM64` | `192.168.64.10` | Monitored Windows Endpoint |
| **Kali VM** | `kali` | Kali Linux (1.4 Gi RAM) | `aarch64` (`ARM64`) | `192.168.64.11` | Monitored Linux Endpoint + Lab Attacker |

> **Cost:** ₹0 (Splunk Enterprise 60-day free trial, Splunk Universal Forwarder free, UTM free)  
> **Safety:** All attack simulations are performed strictly inside the isolated UTM `Shared Network` (`192.168.64.0/24`).

---

## Project Roadmap & Progress

- [x] **Phase 1:** Lab architecture and environment preparation
- [x] **Phase 2:** Splunk Enterprise installation and initial configuration (`Splunk 10.9.0.3`, port `9997` listening, macOS Firewall rule configured)
- [x] **Phase 3:** Windows 11 Pro (`ARM64`) log collection using Splunk Universal Forwarder (`WinEventLog:Security`, `System`, `Application` verified live!)
- [ ] **Phase 4:** Kali Linux log collection using Universal Forwarder *(Next)*
- [ ] **Phase 5:** Splunk indexes, inputs, and data sources
- [ ] **Phase 6:** Windows and Linux security monitoring dashboards
- [ ] **Phase 7:** SPL detection rules and alerts
- [ ] **Phase 8:** Safe lab security event simulations
- [ ] **Phase 9:** Alert investigation and SOC L1 triage
- [ ] **Phase 10:** MITRE ATT&CK mapping
- [ ] **Phase 11:** Incident investigation reports
- [ ] **Phase 12:** Final documentation, screenshots, resume bullets & interview prep

---

## Repository Structure

```text
.
├── README.md
├── .gitignore
├── architecture/
│   └── lab-architecture.md
├── configs/
│   ├── splunk/          # Sanitized indexes.conf / inputs.conf templates
│   ├── windows/         # Windows log collection configs / scripts
│   └── linux/           # Kali Universal Forwarder configs
├── detections/          # Windows & Linux SPL detection queries
├── dashboards/          # Exported Splunk dashboard XML / JSON
├── simulations/         # Authorized lab attack simulation runbooks
├── mitre-attack/        # MITRE ATT&CK mapping matrix
├── incident-reports/    # SOC L1 incident investigation reports
└── screenshots/         # Lab dashboards, alerts & investigation proof
```

---

## Security Hygiene

- No installers (`.dmg`, `.msi`, `.deb`), VM disk images (`.utm`), raw `.evtx`/`.log` dumps, passwords, or HEC tokens are stored in this repository. See [.gitignore](.gitignore).
- Every Splunk configuration committed here uses sanitized placeholders (e.g., `<HEC_TOKEN>`, `<SPLUNK_HOST_IP>`).
