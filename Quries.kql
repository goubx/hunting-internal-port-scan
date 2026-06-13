// ============================================================
// Hunting an Internal Port Scan Behind Network Slowdowns
// Platform: Microsoft Defender for Endpoint (Advanced Hunting)
// Note: hostname sanitized. Internal IPs are private (10.0.0.0/16).
// ============================================================


// 1. Count failed connections by host. Top talkers are suspects.
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| summarize ConnectionCount = count() by DeviceName, ActionType, LocalIP, RemoteIP
| order by ConnectionCount


// 2. All failed connections for the suspect host, ordered by time.
//    Sequential ports = port scan signature.
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| where DeviceName == "WIN-TARGET-01"
| order by Timestamp desc


// 3. Pivot to process events around the time of the activity
let VMName = "WIN-TARGET-01";
let specificTime = datetime(2026-06-13T12:37:01.3839442Z);
DeviceProcessEvents
| where Timestamp between ((specificTime - 10m) .. (specificTime + 10m))
| where DeviceName == VMName
| order by Timestamp desc
| project Timestamp, FileName, InitiatingProcessCommandLine


// 4. Trace where the tool came from
DeviceFileEvents
| where DeviceName == "WIN-TARGET-01"
| order by Timestamp desc
| take 10
