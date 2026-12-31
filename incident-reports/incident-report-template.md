# Incident Investigation Report Template (SOC L1/L2)

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-YYYY-NNN` |
| **Title** | `<Short Descriptive Title>` |
| **Date / Time Investigated** | `<YYYY-MM-DD HH:MM TZ>` |
| **Incident Window** | `<Start Time>` – `<End Time>` |
| **Alert(s) Triggered** | `<Rule ID & Name>` |
| **Affected Host(s) / IP(s)** | `<Hostname (IP)>` |
| **Log Source / Index** | `<index=... sourcetype=...>` |
| **Severity** | `<P1 Critical / P2 High / P3 Medium / P4 Low>` |
| **Verdict** | `<TP - Malicious / BTP - Authorized / FP>` |
| **Analyst** | `<Name>` |

---

## 1. Executive Summary
*(2–4 concise sentences: what happened, impact, whether access succeeded, and verdict.)*

## 2. Five Ws
- **Who:** `<Actor / Victim / Account>`
- **What:** `<Observed activity / Event IDs>`
- **When:** `<Exact start & end timestamps>`
- **Where:** `<Host, IP, port, Logon Type>`
- **Why / Assessment:** `<Malicious / Authorized / Benign noise>`

## 3. Chronological Evidence Timeline
| Timestamp | Event ID / Type | Source | Target | Details |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

## 4. SPL Investigation Queries
```spl
<Paste exact SPL queries used during investigation>
```

## 5. MITRE ATT&CK Mapping
- **`TAxxxx / Txxxx`** — `<Tactic: Technique Name>`

## 6. Containment, Remediation & Lessons Learned
- **Immediate Containment:** `<Disable account / Block IP / Isolate host / N/A>`
- **Escalation Status:** `<Closed at L1 / Escalated to L2/IR>`
- **Recommendations & Rule Tuning:** `<Preventive controls + false-positive tuning>`
