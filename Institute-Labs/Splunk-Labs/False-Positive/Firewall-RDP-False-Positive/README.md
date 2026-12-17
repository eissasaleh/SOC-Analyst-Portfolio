# Firewall RDP Connection Attempts – Investigation

## Lab Overview

This lab reviews repeated connection attempts to RDP port 3389 found in FortiGate traffic logs in Splunk. The initial search returned 10 events in a 15-minute window. I then widened the search to 30 minutes and reviewed the firewall actions. All 11 events shown in that search were blocked.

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

## Findings and Outcome

- The initial 15-minute search returned 10 RDP connection events.
- The 30-minute investigation search returned 11 events from the same source IP.
- All 11 events shown in the firewall timeline were blocked.

The Splunk search identified repeated connections targeting RDP port 3389. The firewall logs show that the events in the investigation timeline were blocked. The evidence reviewed does not show an established RDP session or confirm unauthorized access.

The connection attempts were real and detected. Their presence alone does not establish that they were a confirmed RDP brute-force attack.
