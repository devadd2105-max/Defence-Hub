# Tested on public attack data

Source: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), recordings made while real attack tools ran in small lab networks. Run once on 24 December 2026. The recordings are not copied into this repository.

**The short version: good at movement between machines, weak at most other things that happen on a Windows machine.**

## Windows event logs (Hop-Watch and Access-Audit)

A recording counts here if either tool raised at least one medium or high alert. That does not check the alert was about the right thing, so read these as upper limits.

117 single-technique recordings:

| Kind of attack | Recordings with an alert |
|---|---|
| Lateral movement | 26 of 29 |
| Persistence | 4 of 7 |
| Credential access | 7 of 23 |
| Discovery | 1 of 9 |
| Defense evasion | 1 of 39 |
| Execution, collection, privilege escalation | 0 of 7 |
| Other | 1 of 3 |

Split another way: 25 of 28 recordings that share a name with ones Hop-Watch was already scored on, and **15 of 89 that were new**.

14 multi-step recordings: all 7 credential dumping campaigns and both APT29 days raised alerts. None of the 5 Log4Shell log sets did.

## Packet captures (Packet-Trail)

| Captures | Result |
|---|---|
| 7 credential dumping campaigns | Saw the attacker's program being downloaded in 6 |
| APT29 day 2 (6 captures) | Saw the download in one and a burst of LDAP sessions in another; nothing in 4 |
| APT29 day 1 (2 captures) | Nothing |
| Log4Shell (2 captures) | Nothing |
| NTDS file copy (1 capture) | Nothing |

## Joining the alerts (APT29)

Alerts from Hop-Watch, grouped by the graph engine:

| | Incidents without an asset list | With the list built by `defencehub assets` |
|---|---|---|
| Day 1 | 2 | 1 |
| Day 2 | 5 | 3 (the main chain is one; two single weak alerts stay apart) |

The older simple engine did as well or better here (1 and 3 without a list, 1 and 2 with it). These are two recordings of one campaign each, with no unrelated alerts to keep apart, which favours an engine that joins more readily.

Adding the two Packet-Trail alerts to day 2 did not join them to the Windows alerts: their timestamps are about 25 hours earlier, past the 24-hour window.

## What the data changed

- Hop-Watch read the long spelling of the loopback address (`0:0:0:0:0:0:0:1`) as another machine. Fixed, with a test.
- `defencehub assets` was added so the machine list no longer has to be typed.

## Not covered by this test

The web, email, DNS, code, dependency, cloud and recovery tools: this collection has little or nothing they read. Linux recordings in the collection were not run.

## Added later: Host-Watch

The gap on Windows machines led to [Host-Watch](../modules/host-watch). Its rules were written from half of the atomic recordings and scored on the other half: an alert on 45 of 58 (Hop-Watch and Access-Audit: 16; all three: 51). The method is in [its own report](../modules/host-watch/reports/public-data.md).
