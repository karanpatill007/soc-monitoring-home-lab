# Lab Architecture & Environment Verification

## 1. Design Goals & Hardware Constraints

- **Hardware:** MacBook Air M1 (Apple Silicon, **8 GB Unified Memory**)
- **Virtualization:** UTM (`Shared Network` NAT subnet `192.168.64.0/24`)
- **Constraints:** No Docker, lightweight footprint, **₹0 budget**

Because running a dedicated SIEM VM or Docker emulation alongside Windows and Kali exceeds 8 GB RAM comfortably, **Splunk Enterprise runs directly on the macOS host via Rosetta 2**.

---

## 2. Data Flow Architecture

```mermaid
flowchart LR
    WIN["Windows 11 Pro ARM64 VM (192.168.64.10)"]
    KALI["Kali Linux ARM64 VM (192.168.64.11)"]
    MAC["MacBook Air M1 Host (Splunk Enterprise - 192.168.64.1)"]
    WEB["SOC Analyst UI (localhost:8000)"]

    WIN -- "Windows Security Logs (TCP 9997 or HEC 8088)" --> MAC
    KALI -- "Linux Auth and Syslogs (UF TCP 9997)" --> MAC
    KALI -. "Controlled Lab Simulations (SSH and Auth Tests)" .-> WIN
    MAC -- "SPL Queries, Dashboards, Alerts" --> WEB
```

---

## 3. Verified Connectivity & Key Findings (Phase 1)

| Check | Result | Notes |
| :--- | :--- | :--- |
| Mac Host (`arm64`) | 8 GB RAM, `46 Gi` free disk | Rosetta 2: `INSTALLED` |
| UTM Bridge (`bridge100`) | `192.168.64.1/24` (`active`) | Member: `vmenet0` |
| Mac → Windows 11 Pro (`192.168.64.10`) | `0.0% packet loss`, `2.547 ms` avg | `ttl=128` (Windows default) |
| Mac → Kali Linux (`192.168.64.11`) | `0.0% packet loss`, `0.789 ms` avg | `ttl=64` (Linux default) |
| Windows → Internet (`curl.exe`) | `HTTP/1.1 200 OK` | TCP/HTTPS works normally |
| Kali → Internet (`curl`) | `HTTP/2 200` | TCP/HTTPS works normally |
| macOS Application Firewall | **Enabled** (`State = 1`), **Stealth mode ON** | Silently drops inbound ICMP replies from VMs; `/Applications/Splunk/bin/splunkd` explicitly set to **Allow incoming connections** (Phase 2) |
| Splunk Enterprise (`10.9.0.3`) | Running (`~770 MB` idle RAM) | Ports `TCP *:8000` (Web UI) and `TCP *:9997` (Receiving) verified `LISTEN` |

### Key Architecture Notes for Apple Silicon (M1)
1. **Splunk Enterprise on macOS M1:** Splunk `10.9.0.3` runs directly on the macOS host (manifest reports `darwin-arm64`; Rosetta 2 is also installed). Avoid enabling `boot-start` on 8 GB RAM; start/stop manually (`splunk start` / `splunk stop`).
2. **Windows 11 Pro ARM64:** Although Splunk does not ship a native Windows ARM64 Universal Forwarder, testing **Splunk Universal Forwarder `10.9.0.3` (x64 MSI)** under Windows 11 ARM64 emulation succeeded in this lab (`splunk-winevtlog.exe` running and actively forwarding `WinEventLog:Security`, `WinEventLog:System`, and `WinEventLog:Application` to `192.168.64.1:9997`). *(Verified Phase 3 initial counts: Security=24, System=192, Application=67.)*
3. **Kali Linux ARM64 (`aarch64`):** Native Linux ARM64 Universal Forwarder (`.deb`, 98.2 MB) verified working. `rsyslog` installed to generate `/var/log/auth.log` and `/var/log/syslog`; least-privilege access granted via `usermod -aG adm splunkfwd`. *(Verified Phase 4 initial counts: `linux_secure`=66, `syslog`=632.)*

---

## 4. Network Ports Reference

| Port | Protocol | Service | Purpose |
| :--- | :--- | :--- | :--- |
| `8000` | TCP | Splunk Web UI | Analyst search, dashboards & alerts |
| `9997` | TCP | Splunk Receiving (S2S) | Universal Forwarder log ingestion |
| `8088` | TCP | Splunk HEC | HTTP Event Collector (JSON / fallback) |
| `8089` | TCP | Splunk Management | CLI / REST API |
| `22` | TCP | SSH | Kali Linux remote login simulation |

---

## 5. RAM Allocation Strategy ("Run Only What You Need")

| Machine | Allocated RAM | CPU Cores | Usage Rule |
| :--- | :--- | :--- | :--- |
| macOS Host + Splunk | ~3.0–3.5 GB | Remaining | Close unused apps/browser tabs |
| Windows 11 Pro VM | 3072 MB (3 GB) | 2 Cores | Run only during Windows setup/tests |
| Kali Linux VM | 1536 MB (1.5 GB) | 2 Cores | Reduce to 1024 MB when both VMs run simultaneously in Phase 8 |
