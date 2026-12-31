[← Back to all exercises](../../README.md)

# ETW Exercise 1: Strange Parent-Child Relationships

## Idea
Some processes normally never start certain others. `spoolsv.exe` starting `cmd.exe` with no arguments is worth investigating.

An attacker can also fake the parent (**Parent PID Spoofing**), so the parent shown may not be the real creator.

## Test (isolated lab VM)
I used the [psgetsystem](https://github.com/decoder-it/psgetsystem) project from PowerShell to start `cmd.exe` with `spoolsv.exe` set as its parent.

## What Sysmon shows
Event ID 1 reports the spoofed parent PID, the one belonging to `spoolsv.exe`.

![Sysmon Event ID 1](screenshots/01-sysmon-event1.png)

## What ETW shows
I collected the `Microsoft-Windows-Kernel-Process` provider with [SilkETW](https://github.com/mandiant/SilkETW), then repeated the test.

```cmd
SilkETW.exe -t user -pn Microsoft-Windows-Kernel-Process -ot file -p C:\windows\temp\etw.json
```

![ETW record of the process start](screenshots/02-etw-json.png)

| Part of the ETW record | Points to |
|---|---|
| `ProcessID` / `ProcessName` of the event | `powershell.exe`, the real creator |
| "by parent" value in the message | `spoolsv.exe`, the spoofed parent |

**Search tip:** the message text writes PIDs with a thousands separator, such as `2,508`.

## Takeaway
A mismatch between the process that raised the ETW event and the stated parent is a sign of spoofing. Some legitimate Windows features also reassign parents, so check the context.

## Detection note
A rule such as "`ParentImage` is `spoolsv.exe` and `Image` is `cmd.exe`" is a useful start. It can miss spoofed processes if Sysmon leaves `ParentImage` empty, so check that field in your own event.
