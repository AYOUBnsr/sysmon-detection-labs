[← Back to all exercises](../../README.md)

# Exercise 2: Unmanaged PowerShell / C# Injection

## Idea
C# and PowerShell are *managed* code: they need the .NET Common Language Runtime (CLR) to run. If a normally native process suddenly loads the CLR, someone may have injected .NET code into it.

The two DLLs to watch are `clr.dll` (runtime) and `clrjit.dll` (just-in-time compiler).

## Baseline
In Process Hacker, .NET processes are highlighted in green. Hovering over `powershell.exe` shows **Process is managed (.NET)**, which is expected.

![Managed PowerShell process](screenshots/01-managed-powershell.png)

`spoolsv.exe` (Print Spooler) is not marked as managed before the test.

![spoolsv before injection](screenshots/02-spoolsv-before.png)

## Test (isolated lab VM)
I used the [PSInject](https://github.com/EmpireProject/PSInject) project to inject a script that only prints a greeting into `spoolsv.exe`.

## What changed
`spoolsv.exe` is now reported as managed.

![spoolsv after injection](screenshots/03-spoolsv-after.png)

Its **Modules** tab lists `clr.dll` and `clrjit.dll`.

![CLR modules in spoolsv](screenshots/04-spoolsv-modules.png)

Sysmon **Event ID 7** records the load.

![Event ID 7 for clr.dll](screenshots/05-event7-clr.png)

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\spoolsv.exe` |
| ImageLoaded | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll` |
| Signed | true |
| User | `NT AUTHORITY\SYSTEM` |

## Takeaway
The DLL is a genuine, validly signed Microsoft file, so a signature check will not catch this. The clue is *which process* loaded it.

## Example Sigma rule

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
