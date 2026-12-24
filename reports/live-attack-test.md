# Live test: a practice shop under attack

A deliberately weak shop with 500 invented customers ran inside a private network on one machine, with real firewall rules. Each attack came from its own address. The number is how many customers' records the attacker received.

| Attack | No protection | Front-Gate, Login-Shield, Reflex | Same, plus Data-Guard |
|---|---|---|---|
| Scan for hidden files | 0 | 0, cut off | 0, cut off |
| Download a forgotten backup | 500 | 0 | 0 |
| SQL injection | 500 | 0 | 0 |
| SQL injection, disguised | 500 | 0 | 0 |
| SQL injection inside the shop's own encoding | 500 | **500** | 0 |
| Walk through customer numbers, fast | 500 | **120** | 20 |
| Walk through customer numbers from 5 addresses | 500 | **500** | 100 |
| Guess the admin password fast | 500 | 0, cut off | 0, cut off |
| Guess the admin password, stop early | 500 | **500** | 0 |
| Use a stolen admin password | 500 | **500** | 0 |

An honest visitor was served in all three runs.

## What this does not show
- Data-Guard was written after seeing what got through, then tested on the same attacks. This shows it closes those holes, not how it does against new ones.
- The shop, the attacks and the defences were all written for this test. Nothing was tried on a real organisation's system.
- 100 records still got out in one case, and an attacker who goes slower than the limits' one-hour window would get more.

## Every tool in the scenario
All 30 tools, Drill-Range, Data-Guard and the hub ran and found what was planted. Some used real traffic from the test; others used practice or sample data, because there was no phone, Windows machine or cloud account in the lab. Leak-Watch could not reach the live breach service from the lab and used a stand-in there; its own repository tests against the real one.

Fixed along the way: Packet-Trail reported nothing while 500 records were walked out (it now flags that), and Mail-Trace ignored `--format` when scanning a folder.
