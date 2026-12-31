[← Back to all exercises](../../README.md)

# Exercise 3: Credential Dumping from LSASS

## Idea
The Local Security Authority Subsystem Service (`lsass.exe`) handles sign-ins and holds credential material in memory. That makes it a target for tools such as Mimikatz.

Sysmon **Event ID 10** (ProcessAccess) records when one process opens another.

## Sysmon config
Log access to LSASS only, to limit noise:

```xml
<ProcessAccess onmatch="include">
  <TargetImage condition="image">lsass.exe</TargetImage>
</ProcessAccess>
```

## Test (isolated lab VM)
I ran Mimikatz (`sekurlsa::logonpasswords`), which needs debug privilege, and then checked the Sysmon log. Its output is left out on purpose, since it contains credential data.

## Evidence

![Event ID 10 for LSASS access](screenshots/01-event10-lsass.png)

| Field | Value | Why it matters |
|---|---|---|
| SourceImage | `...\Downloads\AgentEXE.exe` | Unknown program in a user folder |
| TargetImage | `C:\Windows\system32\lsass.exe` | Sensitive process |
| GrantedAccess | `0x1010` | Includes permission to read memory |
| CallTrace | contains `UNKNOWN` | Code running from memory not tied to a known module |
| SourceUser / TargetUser | `waldo` / `SYSTEM` | A user's process reaching into a system process |

## Indicators
- An unexpected program opening `lsass.exe` with memory read access.
- A program requesting `SeDebugPrivilege` without a clear reason.

Antivirus, EDR and some Windows processes also access LSASS, so build an allow list from your own baseline.

## Example Sigma rule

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

## Hardening
Consider enabling LSA protection (RunAsPPL) and Credential Guard.
