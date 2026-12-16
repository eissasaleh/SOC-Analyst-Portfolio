# Firewall RDP Connection Attempts – Investigation

## Lab Overview

This lab reviews repeated connection attempts to RDP port 3389 found in FortiGate traffic logs in Splunk. The initial search returned 10 events in a 15-minute window. I then widened the search to 30 minutes and reviewed the firewall actions. All 11 events shown in that search were blocked.

I also checked FortiGate VPN authentication logs for activity from the same source IP. No matching events were returned. This investigation focuses on network connection attempts; the firewall and VPN logs alone cannot confirm whether Windows RDP authentication was attempted.

## Environment

| Component | Details |
|---|---|
| SIEM Platform | Splunk Enterprise Security |
| Data Source | FortiGate Firewall Logs |
| Index | main |
| Sourcetype | fortigate_traffic |

## Detection Logic

The following Splunk search identifies traffic targeting RDP port 3389 and counts the events by source and destination:

```spl
index=main sourcetype=fortigate_traffic dstport=3389
| stats count by srcip dstip dstport
| sort -count
```

### Detection Query Result

![Firewall RDP Detection Query](screenshots/1.firewall-rdp-detection-query.png)

The search returned 10 events in the 15-minute time range shown in the screenshot.

## Investigation

### Firewall Investigation Timeline

I widened the time range to 30 minutes and reviewed the timestamp and firewall action for each matching event:

```spl
index=main sourcetype=fortigate_traffic dstport=3389
| table _time srcip dstip dstport action
| sort -_time
```

![Firewall RDP Investigation Timeline](screenshots/2.firewall-rdp-investigation-timeline.png)

The search returned 11 events. All events displayed in the results had the action `blocked`.

### FortiGate VPN Authentication Cross-Check

I checked whether the same source IP appeared in FortiGate VPN authentication events during the 30-minute investigation window:

```spl
index=main sourcetype=fortigate_event srcip=103.160.26.93
("failed to logged in" OR "added to auth logon")
```

![Firewall RDP Authentication Cross-Check](screenshots/3.firewall-rdp-authentication-crosscheck.png)

The search returned no matching events. This check covers FortiGate VPN authentication logs only; it does not check Windows Security events for RDP logon attempts.

## Findings and Outcome

- The initial 15-minute search returned 10 RDP connection events.
- The 30-minute investigation search returned 11 events from the same source IP.
- All 11 events shown in the firewall timeline were blocked.
- The FortiGate VPN authentication search returned no matching events from that source IP in the selected time range.

The Splunk search correctly identified repeated connections to RDP port 3389. The reviewed firewall and VPN logs did not confirm a brute-force attempt or successful unauthorized access. However, the absence of matching VPN events does not prove that the source was benign or rule out Windows RDP logon attempts. Windows Security logs would be needed to investigate those logons.

The outcome is therefore **no confirmed unauthorized access in the evidence reviewed**. The connection attempts were real and detected; the available evidence does not establish that they were a confirmed RDP brute-force attack.
