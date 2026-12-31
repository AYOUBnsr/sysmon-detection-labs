# Windows Detection Labs: Sysmon, ETW and Get-WinEvent

![Platform](https://img.shields.io/badge/platform-Windows-blue)
![Tool](https://img.shields.io/badge/tool-Sysmon-green)
![Focus](https://img.shields.io/badge/focus-Blue%20Team-informational)

Hands-on notes on detecting malicious activity with Sysmon, Windows Event Logs and ETW.

## Part 1: Sysmon and Event Logs

| # | Topic | Key source |
|---|---|---|
| 1 | [DLL Hijacking](part1-sysmon/ex1-dll-hijacking/README.md) | Sysmon ID 7 |
| 2 | [Unmanaged PowerShell Injection](part1-sysmon/ex2-unmanaged-powershell/README.md) | Sysmon ID 7 |
| 3 | [Credential Dumping](part1-sysmon/ex3-credential-dumping/README.md) | Sysmon ID 10 |

## Part 2: Tapping into ETW

| # | Topic | Key source |
|---|---|---|
| 1 | [Parent PID Spoofing](part2-etw/ex1-parent-pid-spoofing/README.md) | Kernel-Process provider |
| 2 | [.NET Assembly Loading](part2-etw/ex2-dotnet-assembly-loading/README.md) | Sysmon ID 7, DotNETRuntime provider |

## Part 3: Log Hunting

| # | Topic | Key source |
|---|---|---|
| 1 | [Hunting with Get-WinEvent](part3-get-winevent/README.md) | Event logs and .evtx files |

## Tools
Sysmon, Event Viewer, PowerShell, Sigma, SilkETW, Process Hacker

## Disclaimer
For learning and defensive use, in isolated lab machines only. Based on topics studied in Hack The Box Academy, written in my own words. Some screenshots may come from Hack The Box Academy material and belong to their owners. Not affiliated with Hack The Box.
