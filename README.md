# Hunting an Internal Port Scan Behind Network Slowdowns

A hands-on threat hunt run through Microsoft Defender for Endpoint. The server team reported network performance degradation on older devices in the internal network. After ruling out an external DDoS, the hunt looks inward for a host generating abnormal connection activity, traces it back to its root process, and follows that to the source of the tool.

> Note: hostnames and account names in this writeup have been sanitized. Internal addresses shown are RFC1918 private (10.0.0.0/16) lab addresses.

| | |
|---|---|
| **Platform** | Microsoft Defender for Endpoint (Advanced Hunting) |
| **Query Language** | KQL |
| **Tactic** | Discovery |
| **MITRE Technique** | T1046 Network Service Discovery |
| **Outcome** | Internal port scan confirmed and traced to a downloaded PowerShell script. Host isolated and scheduled for reimaging |

## Contents

- [Background](#background)
- [Hypothesis](#hypothesis)
- [The Hunt](#the-hunt)
- [Findings](#findings)
- [Timeline](#timeline)
- [Indicators](#indicators)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Response](#response)
- [Lessons and Improvements](#lessons-and-improvements)
- [Files](#files)

## Background

The server team noticed significant network performance degradation on some older devices attached to the 10.0.0.0/16 network. External DDoS was ruled out, so the security team suspects something internal.

Two conditions make this environment easy to abuse. All traffic originating from inside the local network is allowed by default across hosts, and there is unrestricted use of PowerShell and other applications. That combination means a single internal host could quietly scan or flood the rest of the network without hitting any barrier.

## Hypothesis

An internal host is generating excessive connections against other hosts on the 10.0.0.0/16 network, either through large file transfers or a port scan. The activity is loud enough to degrade network performance for older devices.

## The Hunt

The hunt follows a structured lifecycle: build the hypothesis, collect the data, analyze it, investigate what turns up, respond, and document. The pivot here goes from network activity to the process that caused it, then to where that tool came from.

### Step 1: Find hosts with excessive failed connections

```kql
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| summarize ConnectionCount = count() by DeviceName, ActionType, LocalIP, RemoteIP
| order by ConnectionCount
```

A port scan throws connection attempts at many hosts and ports, and most of those fail. So a host with an outsized failure count is the prime suspect.

**Result:** `WIN-TARGET-01` stood out with 50+ failed connection attempts aimed at two other hosts on the same network.

### Step 2: Look at the pattern over time

```kql
let IPInQuestion = "10.0.0.155";
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| where LocalIP == IPInQuestion
| order by Timestamp desc
```

**Result:** Viewing the failed connections in chronological order made the behavior obvious. The connection attempts walked through ports in sequential order, which is the signature of a port scan. Several scans had been run.

### Step 3: Pivot to the process that caused it

```kql
let VMName = "WIN-TARGET-01";
let specificTime = datetime(2026-06-13T12:37:01.3839442Z);
DeviceProcessEvents
| where Timestamp between ((specificTime - 10m) .. (specificTime + 10m))
| where DeviceName == VMName
| order by Timestamp desc
| project Timestamp, FileName, InitiatingProcessCommandLine
```

Taking the timestamp of the connection activity and pivoting into `DeviceProcessEvents` for a window around it shows what was actually running on the box.

**Result:** A PowerShell script named `portscan.ps1` was launched at `2026-06-13T12:39:43Z`. That lines up with the scan activity and confirms the cause.

### Step 4: Trace where the tool came from

```kql
DeviceFileEvents
| where DeviceName == "WIN-TARGET-01"
| order by Timestamp desc
| take 10
```

**Result:** File events show `portscan.ps1` tied to a download through Internet Explorer at `2026-06-13T13:14:51Z`. The scanning tool was pulled onto the host from the internet rather than already being present.

## Findings

`WIN-TARGET-01` was the host degrading the network. It ran a PowerShell script, `portscan.ps1`, that performed a sequential port scan against two other hosts on the 10.0.0.0/16 network, and it had done so more than once. The script was downloaded onto the box through Internet Explorer.

Logging into the host confirmed the script was present. The logged-in user was identified but was unaware that anything had run on their machine, which pointed toward possible malware rather than deliberate insider activity. The device was isolated and a malware scan was run. The scan came back clean, but out of caution the host was kept isolated and a ticket was opened to have it reimaged.

## Timeline

| Time (UTC) | Event |
|------------|-------|
| 2026-06-13 12:37:01 | Suspicious connection activity begins on `WIN-TARGET-01` |
| 2026-06-13 12:39:43 | `portscan.ps1` launched via PowerShell |
| 2026-06-13 13:14:51 | File events tie `portscan.ps1` to an Internet Explorer download |
| 2026-06-13 | Host isolated, malware scan run (clean), reimage ticket opened |

## Indicators

| Type | Value |
|------|-------|
| Internal host (scanner) | WIN-TARGET-01 |
| Script | portscan.ps1 |
| Launched via | powershell.exe |
| Origin | Downloaded through Internet Explorer |

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|--------|-----------|----|----|
| Discovery | Network Service Discovery | T1046 | Sequential port scanning against internal hosts |
| Discovery | Remote System Discovery | T1018 | Scan targeted two separate hosts on 10.0.0.0/16 |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | `portscan.ps1` launched via PowerShell |
| Command and Control | Ingress Tool Transfer | T1105 | Scanning script downloaded onto the host through Internet Explorer |

## Response

- Isolated the affected host once the scan was confirmed.
- Identified the logged-in user, who was unaware of the activity, which raised the possibility of malware rather than intentional use.
- Ran a malware scan. It came back clean.
- Kept the host isolated as a precaution and opened a ticket to reimage it, since a clean scan does not fully rule out compromise when the origin of an unknown script is uncertain.

## Lessons and Improvements

**What allowed this:**

- Default-allow internal traffic let one host reach every other host with no friction. Network segmentation would contain a scan to a single zone.
- Unrestricted PowerShell let an arbitrary downloaded script run. Constrained language mode or application control would block that path.
- Unrestricted web downloads let the tool reach the host in the first place. Restricting where executables and scripts can be pulled from reduces that exposure.

**What would sharpen the next hunt:**

- Build a scheduled detection for any single host generating a high count of failed connections to many distinct hosts in a short window. That is the scan signature and it can be caught automatically.
- Correlate network bursts with process and file events by default, so the pivot from activity on the wire to the process behind it to the tool's origin is faster.

## Files

- `README.md` - this writeup
- `queries.kql` - every KQL query used in the hunt

---

Part of an ongoing series of threat hunting and SOC investigations by Mohamed Yagoub.
