[← Back to all exercises](../../README.md)

# ETW Exercise 2: Malicious .NET Assembly Loading

## Idea
Attackers can bring their own .NET tools and run them in memory, often called *Bring Your Own Land*. Cobalt Strike's `execute-assembly` is a well-known example. It leaves fewer files on disk, but the .NET runtime still has to load.

## Test (isolated lab VM)
I ran [Seatbelt](https://github.com/GhostPack/Seatbelt), a host survey tool, with its `TokenPrivileges` check. It ran from disk here, to stand in for an in-memory load.

## What Sysmon shows
Event ID 7 records the .NET DLLs loading into the process.

![mscoree.dll load](screenshots/01-event7-mscoree.png)
![clr.dll load](screenshots/02-event7-clr.png)

| DLL | Role |
|---|---|
| `mscoree.dll` | .NET execution engine entry point |
| `clr.dll` | Common Language Runtime |

Every normal .NET program loads these too, so the clue is an unexpected process. Sysmon also does not show what the assembly does.

## What ETW shows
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

![Seatbelt method names in etw.json](screenshots/03-etw-dotnet.png)

The output names the assembly's namespaces and methods, for example `Seatbelt.Interop.Advapi32` and `LookupPrivilegeName`. This reveals what the code was doing, here looking up privileges.

## Takeaway
Use Sysmon to spot *that* .NET loaded somewhere unusual, and ETW to see *what* ran.
