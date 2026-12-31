<div align="center">

# 🛡️ Windows Threat Detection Labs

**Finding malicious activity with Sysmon, ETW and PowerShell**

![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows)
![Sysmon](https://img.shields.io/badge/Tool-Sysmon-2E7D32?style=for-the-badge)
![PowerShell](https://img.shields.io/badge/PowerShell-Hunting-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Blue Team](https://img.shields.io/badge/Focus-Blue%20Team-1565C0?style=for-the-badge)

</div>

## 🎯 Overview
Hands-on detection notes: what each technique is, what it leaves in the logs, and how to spot it.

```mermaid
flowchart LR
    A[Simulate in lab] --> B[Collect with Sysmon and ETW] --> C[Analyze events] --> D[Write detection]
```

## 🗺️ Lab Map

| # | Lab | Data source | MITRE ATT&CK |
|---|---|---|---|
| 1 | [🧩 DLL Hijacking](#-dll-hijacking) | Sysmon 7 | T1574.001 |
| 2 | [💉 Unmanaged PowerShell Injection](#-unmanaged-powershell-injection) | Sysmon 7 | T1055, T1059.001 |
| 3 | [🔑 Credential Dumping from LSASS](#-credential-dumping-from-lsass) | Sysmon 10 | T1003.001 |
| 4 | [🎭 Parent PID Spoofing](#-parent-pid-spoofing) | Sysmon 1, ETW | T1134.004 |
| 5 | [📦 .NET Assembly Loading](#-net-assembly-loading) | Sysmon 7, ETW | T1620 |
| 6 | [🔎 Hunting with Get-WinEvent](#-hunting-with-get-winevent) | Event logs | Hunting |

## 🧰 Tools
`Sysmon` · `Event Viewer` · `PowerShell` · `SilkETW` · `Process Hacker` · `Sigma`

---

# Part 1: Sysmon and Event Logs

## 🧩 DLL Hijacking

##### Idea
Windows programs often load DLLs by name. If a program looks in its own folder first, an attacker can copy it to a writable folder and put a fake DLL next to it.

##### Setup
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

![Sysmon configuration updated](part1-sysmon/ex1-dll-hijacking/screenshots/01-config-updated.png)

##### Test (isolated lab VM)
I ran a copy of `calc.exe` from a writable folder next to a harmless test DLL named `WININET.dll`. A test message box appeared, which showed that my DLL had been loaded.

![Test message box from the DLL](part1-sysmon/ex1-dll-hijacking/screenshots/02-test-result.png)

##### Finding it in the logs
Logs are under `Applications and Services Logs > Microsoft > Windows > Sysmon > Operational`.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=7} |
  Where-Object { $_.Message -match 'calc\.exe' } |
  Format-List TimeCreated, Message
```

![Event ID 7 for the hijacked load](part1-sysmon/ex1-dll-hijacking/screenshots/03-hijacked-event.png)

##### Normal vs. hijacked

| Field | Normal | Hijacked |
|---|---|---|
| Image | `C:\Windows\System32\calc.exe` | `...\Desktop\calc.exe` |
| ImageLoaded | `C:\Windows\System32\wininet.dll` | `...\Desktop\WININET.dll` |
| Signed | true | false |
| SignatureStatus | Valid | Unavailable |

![Event ID 7 for the normal load](part1-sysmon/ex1-dll-hijacking/screenshots/04-normal-event.png)

##### Indicators
- `calc.exe` running outside `System32` or `SysWOW64`.
- A system DLL name loaded from a user-writable folder.
- An unsigned DLL using the name of a Microsoft DLL.

##### Example Sigma rule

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

#### References
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wietze Beukema: Hijacking DLLs in Windows](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

## 💉 Unmanaged PowerShell Injection

#### Idea
C# and PowerShell are *managed* code: they need the .NET Common Language Runtime (CLR) to run. If a normally native process suddenly loads the CLR, someone may have injected .NET code into it.

The two DLLs to watch are `clr.dll` (runtime) and `clrjit.dll` (just-in-time compiler).

#### Baseline
In Process Hacker, .NET processes are highlighted in green. Hovering over `powershell.exe` shows **Process is managed (.NET)**, which is expected.

![Managed PowerShell process](part1-sysmon/ex2-unmanaged-powershell/screenshots/01-managed-powershell.png)

`spoolsv.exe` (Print Spooler) is not marked as managed before the test.

![spoolsv before injection](part1-sysmon/ex2-unmanaged-powershell/screenshots/02-spoolsv-before.png)

#### Test (isolated lab VM)
I used the [PSInject](https://github.com/EmpireProject/PSInject) project to inject a script that only prints a greeting into `spoolsv.exe`.

#### What changed
`spoolsv.exe` is now reported as managed.

![spoolsv after injection](part1-sysmon/ex2-unmanaged-powershell/screenshots/03-spoolsv-after.png)

Its **Modules** tab lists `clr.dll` and `clrjit.dll`.

![CLR modules in spoolsv](part1-sysmon/ex2-unmanaged-powershell/screenshots/04-spoolsv-modules.png)

Sysmon **Event ID 7** records the load.

![Event ID 7 for clr.dll](part1-sysmon/ex2-unmanaged-powershell/screenshots/05-event7-clr.png)

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\spoolsv.exe` |
| ImageLoaded | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll` |
| Signed | true |
| User | `NT AUTHORITY\SYSTEM` |

#### Takeaway
The DLL is a genuine, validly signed Microsoft file, so a signature check will not catch this. The clue is *which process* loaded it.

#### Example Sigma rule

```yaml
title: CLR Loaded By Print Spooler
status: experimental
logsource:
  product: windows
  category: image_load
detection:
  selection:
    Image|endswith: '\spoolsv.exe'
    ImageLoaded|endswith:
      - '\clr.dll'
      - '\clrjit.dll'
  condition: selection
level: high
```

To cover other processes, first record which ones load the CLR normally on your systems.

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

## 🔑 Credential Dumping from LSASS

#### Idea
The Local Security Authority Subsystem Service (`lsass.exe`) handles sign-ins and holds credential material in memory. That makes it a target for tools such as Mimikatz.

Sysmon **Event ID 10** (ProcessAccess) records when one process opens another.

#### Sysmon config
Log access to LSASS only, to limit noise:

```xml
<ProcessAccess onmatch="include">
  <TargetImage condition="image">lsass.exe</TargetImage>
</ProcessAccess>
```

#### Test (isolated lab VM)
I ran Mimikatz (`sekurlsa::logonpasswords`), which needs debug privilege, and then checked the Sysmon log. Its output is left out on purpose, since it contains credential data.

#### Evidence

![Event ID 10 for LSASS access](part1-sysmon/ex3-credential-dumping/screenshots/01-event10-lsass.png)

| Field | Value | Why it matters |
|---|---|---|
| SourceImage | `...\Downloads\AgentEXE.exe` | Unknown program in a user folder |
| TargetImage | `C:\Windows\system32\lsass.exe` | Sensitive process |
| GrantedAccess | `0x1010` | Includes permission to read memory |
| CallTrace | contains `UNKNOWN` | Code running from memory not tied to a known module |
| SourceUser / TargetUser | `waldo` / `SYSTEM` | A user's process reaching into a system process |

#### Indicators
- An unexpected program opening `lsass.exe` with memory read access.
- A program requesting `SeDebugPrivilege` without a clear reason.

Antivirus, EDR and some Windows processes also access LSASS, so build an allow list from your own baseline.

#### Example Sigma rule

```yaml
title: LSASS Memory Access From User Folder
status: experimental
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    SourceImage|startswith: 'C:\Users\'
    GrantedAccess: '0x1010'
  condition: selection
level: high
```

This rule is narrow: other tools may use other access values or folders.

#### Hardening
Consider enabling LSA protection (RunAsPPL) and Credential Guard.

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

---

# Part 2: Tapping into ETW

## 🎭 Parent PID Spoofing

#### Idea
Some processes normally never start certain others. `spoolsv.exe` starting `cmd.exe` with no arguments is worth investigating.

An attacker can also fake the parent (**Parent PID Spoofing**), so the parent shown may not be the real creator.

#### Test (isolated lab VM)
I used the [psgetsystem](https://github.com/decoder-it/psgetsystem) project from PowerShell to start `cmd.exe` with `spoolsv.exe` set as its parent.

#### What Sysmon shows
Event ID 1 reports the spoofed parent PID, the one belonging to `spoolsv.exe`.

![Sysmon Event ID 1](part2-etw/ex1-parent-pid-spoofing/screenshots/01-sysmon-event1.png)

#### What ETW shows
I collected the `Microsoft-Windows-Kernel-Process` provider with [SilkETW](https://github.com/mandiant/SilkETW), then repeated the test.

```cmd
SilkETW.exe -t user -pn Microsoft-Windows-Kernel-Process -ot file -p C:\windows\temp\etw.json
```

![ETW record of the process start](part2-etw/ex1-parent-pid-spoofing/screenshots/02-etw-json.png)

| Part of the ETW record | Points to |
|---|---|
| `ProcessID` / `ProcessName` of the event | `powershell.exe`, the real creator |
| "by parent" value in the message | `spoolsv.exe`, the spoofed parent |

**Search tip:** the message text writes PIDs with a thousands separator, such as `2,508`.

#### Takeaway
A mismatch between the process that raised the ETW event and the stated parent is a sign of spoofing. Some legitimate Windows features also reassign parents, so check the context.

#### Detection note
A rule such as "`ParentImage` is `spoolsv.exe` and `Image` is `cmd.exe`" is a useful start. It can miss spoofed processes if Sysmon leaves `ParentImage` empty, so check that field in your own event.

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

## 📦 .NET Assembly Loading

#### Idea
Attackers can bring their own .NET tools and run them in memory, often called *Bring Your Own Land*. Cobalt Strike's `execute-assembly` is a well-known example. It leaves fewer files on disk, but the .NET runtime still has to load.

#### Test (isolated lab VM)
I ran [Seatbelt](https://github.com/GhostPack/Seatbelt), a host survey tool, with its `TokenPrivileges` check. It ran from disk here, to stand in for an in-memory load.

#### What Sysmon shows
Event ID 7 records the .NET DLLs loading into the process.

![mscoree.dll load](part2-etw/ex2-dotnet-assembly-loading/screenshots/01-event7-mscoree.png)
![clr.dll load](part2-etw/ex2-dotnet-assembly-loading/screenshots/02-event7-clr.png)

| DLL | Role |
|---|---|
| `mscoree.dll` | .NET execution engine entry point |
| `clr.dll` | Common Language Runtime |

Every normal .NET program loads these too, so the clue is an unexpected process. Sysmon also does not show what the assembly does.

#### What ETW shows
I collected the `Microsoft-Windows-DotNETRuntime` provider with [SilkETW](https://github.com/mandiant/SilkETW), then ran the test again.

```cmd
SilkETW.exe -t user -pn Microsoft-Windows-DotNETRuntime -uk 0x2038 -ot file -p C:\windows\temp\etw.json
```

The keyword mask `0x2038` selects these event groups:

| Keyword | Value | Shows |
|---|---|---|
| Loader | `0x8` | Assemblies being loaded |
| JIT | `0x10` | Methods compiled at run time |
| NGen | `0x20` | Precompiled native images |
| Interop | `0x2000` | Calls from managed to native code |

![Seatbelt method names in etw.json](part2-etw/ex2-dotnet-assembly-loading/screenshots/03-etw-dotnet.png)

The output names the assembly's namespaces and methods, for example `Seatbelt.Interop.Advapi32` and `LookupPrivilegeName`. This reveals what the code was doing, here looking up privileges.

#### Takeaway
Use Sysmon to spot *that* .NET loaded somewhere unusual, and ETW to see *what* ran.

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

---

# Part 3: Log Hunting

## 🔎 Hunting with Get-WinEvent

`Get-WinEvent` is a PowerShell cmdlet for searching many events at once, from live logs or saved `.evtx` files. Some logs, such as Security and Sysmon, need an elevated prompt.

#### Discover logs and providers

```powershell
Get-WinEvent -ListLog * | Select-Object LogName, RecordCount, IsEnabled, LogMode, LogType
Get-WinEvent -ListProvider * | Format-Table -AutoSize
```

#### Read events

```powershell
# Latest 50 System events
Get-WinEvent -LogName System -MaxEvents 50

# Oldest 30 WinRM events
Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -Oldest -MaxEvents 30

# A saved log file
Get-WinEvent -Path 'C:\path\to\file.evtx' -MaxEvents 5
```

#### Filter by ID and date
`FilterHashtable` filters at the source, which is faster than filtering afterwards. For saved files, use `Path` instead of `LogName`.

```powershell
$start = Get-Date -Year 2023 -Month 5 -Day 28 -Hour 0 -Minute 0 -Second 0
$end   = Get-Date -Year 2023 -Month 6 -Day 3  -Hour 0 -Minute 0 -Second 0
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,3; StartTime=$start; EndTime=$end}
```

#### Field names
In Event Viewer, **Details > XML View** shows the field names used in queries.

![Sysmon event XML view](part3-get-winevent/screenshots/01-xml-view.png)

#### Hunts

##### Connections to a suspicious IP (ID 3)

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=3] and EventData[Data[@Name='DestinationIp']='52.113.194.132']]"
```

The IP is a lab example. Use the `ProcessGuid` in a result to find the matching process creation event (ID 1).

##### .NET runtime DLL loads (ID 7)

```powershell
$query = @"
<QueryList>
  <Query Id="0">
    <Select Path="Microsoft-Windows-Sysmon/Operational">
      *[System[EventID=7]] and
      *[EventData[Data[@Name='OriginalFileName']='clr.dll' or Data[@Name='OriginalFileName']='mscoree.dll']]
    </Select>
  </Query>
</QueryList>
"@
Get-WinEvent -FilterXml $query | Format-List TimeCreated, Message
```

Keep both DLL names inside the same condition. Writing `A and B or C` lets the `or` part match without the event ID filter.

##### Sysinternals EULA accepted through reg.exe (ID 1)

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\reg.exe']]" |
  Where-Object { $_.Message -like '*Sysinternals*EulaAccepted*' }
```

This finds only acceptance done with `reg.exe`.

##### Encoded PowerShell in the parent command line (ID 1)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} |
  Where-Object { $_.Properties[21].Value -like '*-enc*' } |
  Format-List TimeCreated, Message
```

`Properties[21]` is `ParentCommandLine` in the Sysmon version used in this lab; check the position on yours. Shorter forms such as `-e` are missed, and some management tools use encoded commands legitimately.

<p align="right"><a href="#-lab-map">⬆ Back to Lab Map</a></p>

---

## ⚠️ Disclaimer
For learning and defensive use in isolated lab machines only. Based on topics studied in Hack The Box Academy. Some screenshots may come from Academy material and belong to their owners. Not affiliated with Hack The Box.
