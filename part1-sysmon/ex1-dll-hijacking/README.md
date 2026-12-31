[← Back to all exercises](../../README.md)

# Exercise 1: DLL Hijacking

### Idea
Windows programs often load DLLs by name. If a program looks in its own folder first, an attacker can copy it to a writable folder and put a fake DLL next to it.

### Setup
Sysmon **Event ID 7** (Image Loaded) records DLL loads. I used [SwiftOnSecurity's config](https://github.com/SwiftOnSecurity/sysmon-config) and changed the `ImageLoad` rule so that every load is logged:

```xml
<ImageLoad onmatch="exclude">
  <!-- empty exclude list = log everything -->
</ImageLoad>
```

```cmd
sysmon.exe -c sysmonconfig-export.xml
```

This is very noisy, so it suits a lab rather than production.

![Sysmon configuration updated](screenshots/01-config-updated.png)

### Test (isolated lab VM)
I ran a copy of `calc.exe` from a writable folder next to a harmless test DLL named `WININET.dll`. A test message box appeared, which showed that my DLL had been loaded.

![Test message box from the DLL](screenshots/02-test-result.png)

### Finding it in the logs
Logs are under `Applications and Services Logs > Microsoft > Windows > Sysmon > Operational`.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=7} |
  Where-Object { $_.Message -match 'calc\.exe' } |
  Format-List TimeCreated, Message
```

![Event ID 7 for the hijacked load](screenshots/03-hijacked-event.png)

### Normal vs. hijacked

| Field | Normal | Hijacked |
|---|---|---|
| Image | `C:\Windows\System32\calc.exe` | `...\Desktop\calc.exe` |
| ImageLoaded | `C:\Windows\System32\wininet.dll` | `...\Desktop\WININET.dll` |
| Signed | true | false |
| SignatureStatus | Valid | Unavailable |

![Event ID 7 for the normal load](screenshots/04-normal-event.png)

### Indicators
- `calc.exe` running outside `System32` or `SysWOW64`.
- A system DLL name loaded from a user-writable folder.
- An unsigned DLL using the name of a Microsoft DLL.

### Example Sigma rule

```yaml
title: WININET.dll Loaded From Unusual Folder
status: experimental
logsource:
  product: windows
  category: image_load
detection:
  selection:
    ImageLoaded|endswith: '\wininet.dll'
  filter_system:
    ImageLoaded|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
      - 'C:\Windows\WinSxS\'
  condition: selection and not filter_system
level: high
```

## References
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wietze Beukema: Hijacking DLLs in Windows](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)
