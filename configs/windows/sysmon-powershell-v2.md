# V2 Upgrade Blueprint: Sysmon & PowerShell Script Block Logging

This document provides the **ready-to-deploy v2 expansion** for deeper endpoint visibility on Windows 11 Pro (`WIN-OS2H1UVM44M`) when expanding beyond baseline authentication monitoring.

---

## 1. Sysmon Input Stanza (`inputs.conf`)
After installing **Sysmon** (using SwiftOnSecurity or Olaf Hartong's modular config) on Windows, append to `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = windows_logs
start_from = oldest
current_only = 1
renderXml = true
checkpointInterval = 5
```

### Sample Sysmon Detection SPL (`T1059` / `T1003`)
```spl
index=windows_logs source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\net.exe" OR Image="*\\whoami.exe"
| table _time, host, User, ParentImage, Image, CommandLine
| sort - _time
```

---

## 2. PowerShell Script Block Logging (`EventCode=4104`)
Enable via Local Group Policy (`gpedit.msc`):
`Computer Configuration -> Administrative Templates -> Windows Components -> Windows PowerShell -> Turn on PowerShell Script Block Logging -> Enabled`

Add to `inputs.conf`:
```ini
[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = windows_logs
start_from = oldest
current_only = 1
checkpointInterval = 5
```

### Sample Encoded PowerShell Detection SPL (`T1059.001`)
```spl
index=windows_logs source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104
| search ScriptBlockText="*-enc*" OR ScriptBlockText="*FromBase64String*" OR ScriptBlockText="*DownloadString*" OR ScriptBlockText="*Invoke-Expression*"
| table _time, host, UserID, ScriptBlockText
| sort - _time
```

---

## 3. Windows Security Log Clearing (`EventCode=1102` — `T1070.001`)
Already collected by `[WinEventLog://Security]` — add this alert to detect anti-forensic tampering:
```spl
index=windows_logs sourcetype="WinEventLog:Security" EventCode=1102
| table _time, host, SubjectUserName, _raw
```
