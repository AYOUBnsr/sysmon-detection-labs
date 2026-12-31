[← Back to all exercises](../README.md)

# Part 3: Hunting with Get-WinEvent

`Get-WinEvent` is a PowerShell cmdlet for searching many events at once, from live logs or saved `.evtx` files. Some logs, such as Security and Sysmon, need an elevated prompt.

## Discover logs and providers

```powershell
Get-WinEvent -ListLog * | Select-Object LogName, RecordCount, IsEnabled, LogMode, LogType
Get-WinEvent -ListProvider * | Format-Table -AutoSize
```

## Read events

```powershell
# Latest 50 System events
Get-WinEvent -LogName System -MaxEvents 50

# Oldest 30 WinRM events
Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -Oldest -MaxEvents 30

# A saved log file
Get-WinEvent -Path 'C:\path\to\file.evtx' -MaxEvents 5
```

## Filter by ID and date
`FilterHashtable` filters at the source, which is faster than filtering afterwards. For saved files, use `Path` instead of `LogName`.

```powershell
$start = Get-Date -Year 2023 -Month 5 -Day 28 -Hour 0 -Minute 0 -Second 0
$end   = Get-Date -Year 2023 -Month 6 -Day 3  -Hour 0 -Minute 0 -Second 0
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,3; StartTime=$start; EndTime=$end}
```

## Field names
In Event Viewer, **Details > XML View** shows the field names used in queries.

![Sysmon event XML view](screenshots/01-xml-view.png)

## Hunts

### Connections to a suspicious IP (ID 3)

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=3] and EventData[Data[@Name='DestinationIp']='52.113.194.132']]"
```

The IP is a lab example. Use the `ProcessGuid` in a result to find the matching process creation event (ID 1).

### .NET runtime DLL loads (ID 7)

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

### Sysinternals EULA accepted through reg.exe (ID 1)

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\reg.exe']]" |
  Where-Object { $_.Message -like '*Sysinternals*EulaAccepted*' }
```

This finds only acceptance done with `reg.exe`.

### Encoded PowerShell in the parent command line (ID 1)

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} |
  Where-Object { $_.Properties[21].Value -like '*-enc*' } |
  Format-List TimeCreated, Message
```

`Properties[21]` is `ParentCommandLine` in the Sysmon version used in this lab; check the position on yours. Shorter forms such as `-e` are missed, and some management tools use encoded commands legitimately.
