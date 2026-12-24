<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Defence-Hub: one picture from every layer" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Defence-Hub/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Defence-Hub/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Defence-Hub

The centre of thirty-one defensive tools: it takes their alerts, joins them into incidents on a [MITRE ATT&CK](https://attack.mitre.org) timeline, ranks them, and shows them on one dashboard along with weaknesses, tool activity and **what is not covered**. Eighteen of them live only in their own repositories and thirteen live in [`modules/`](modules), where they also run on their own (Scam-Check, Leak-Watch, Lock-Check and Phone-Check have their own repositories too). A fourteenth module, Drill-Range, tests the others.

The idea is **defence in depth**. No single tool is enough and no set of tools makes a system impenetrable. What the set gives you is more than one chance to notice an attacker, and a way to see that the failed sign-ins, the new SSH key and the port scan were one person.

Python 3.10+ with no other packages.

## Dashboard

```
python3 -m defencehub dashboard alerts --assets assets.csv      # prints a link with a viewer token
```

Any tool that writes its report into the `alerts` folder appears within a few seconds. A fixed demo with made-up data: [`reports/dashboard-demo.html`](reports/dashboard-demo.html) ([view online](https://devadd2105-max.github.io/Defence-Hub/reports/dashboard-demo.html)).

Three of the eighteen tools act while an attack happens: **Front-Gate** refuses web attacks, **Login-Shield** blocks password guessing, and **Reflex** turns a high alert into a firewall block or a locked account.

## Modules in this repository

| Module | What it does | Try it (from inside its folder) |
|---|---|---|
| [live-watch](modules/live-watch) | Collects signed alerts from agents as they happen | `python3 -m livewatch serve` |
| [proc-sentry](modules/proc-sentry) | Watches programs start and connect on Linux | `sudo python3 -m procsentry watch` |
| [host-watch](modules/host-watch) | Attacks on a Windows machine, from its event logs | `python3 -m hostwatch check LOGS` |
| [backup-check](modules/backup-check) | Tests that a backup actually restores | `python3 -m backupcheck SOURCE BACKUPS` |
| [cloud-lint](modules/cloud-lint) | Risky settings in AWS exports | `python3 -m cloudlint samples/*` |
| [vendor-watch](modules/vendor-watch) | Supplier risks and leftover accounts | `python3 -m vendorwatch --accounts samples/accounts.csv` |
| [data-sweep](modules/data-sweep) | NRIC and card numbers lying in files | `python3 -m datasweep samples/` |
| [flood-watch](modules/flood-watch) | Request floods in web logs | `python3 -m floodwatch samples/access.log` |
| [drill-range](modules/drill-range) | Harmless attack drills with a scoreboard | `sudo python3 drill.py` |
| [data-guard](modules/data-guard) | Stops personal records leaving a site in bulk | `python3 -m dataguard serve --backend URL` |
| [scam-check](modules/scam-check) | Scam signs in a message | `python3 -m scamcheck samples/parcel.txt` |
| [leak-watch](modules/leak-watch) | Breached and reused passwords | `python3 -m leakwatch` |
| [lock-check](modules/lock-check) | What a thief would get from a lost computer | `python3 -m lockcheck` |
| [phone-check](modules/phone-check) | Spying and takeover risks on an Android phone | `python3 -m phonecheck` |

Most modules take `--out ../../alerts/NAME.jsonl`. For the four newest, redirect their output there instead (`scam-check` needs `--json`).

A practice attack on a weak shop, with and without the live tools: [reports/live-attack-test.md](reports/live-attack-test.md).

## The tools it reads

| Layer | Tool | Reads |
|---|---|---|
| network | [Wire-Watch](https://github.com/devadd2105-max/Wire-Watch), [Packet-Trail](https://github.com/devadd2105-max/Packet-Trail), [Firewall-Lint](https://github.com/devadd2105-max/Firewall-Lint) | flow records, packet captures, firewall rules |
| dns | [Domain-Sift](https://github.com/devadd2105-max/Domain-Sift) | DNS logs |
| email | [Mail-Trace](https://github.com/devadd2105-max/Mail-Trace) | saved emails |
| endpoint | [Safe-Triage](https://github.com/devadd2105-max/Safe-Triage), [File-Sentry](https://github.com/devadd2105-max/File-Sentry) | Windows programs (never run), file changes |
| host-config | [Harden-Check](https://github.com/devadd2105-max/Harden-Check) | a Linux machine's settings |
| identity | [Access-Audit](https://github.com/devadd2105-max/Access-Audit), [Log-Lens](https://github.com/devadd2105-max/Log-Lens), [Hop-Watch](https://github.com/devadd2105-max/Hop-Watch), [Login-Shield](https://github.com/devadd2105-max/Login-Shield) | sign-in logs, SSH and web logs, movement between machines, sign-ins as they happen |
| web | [Web-Guard](https://github.com/devadd2105-max/Web-Guard), [Front-Gate](https://github.com/devadd2105-max/Front-Gate) | saved web responses and certificates, live web requests |
| code | [Secret-Sweep](https://github.com/devadd2105-max/Secret-Sweep) | code and config files |
| dependencies | [Dep-Audit](https://github.com/devadd2105-max/Dep-Audit) | lock files and requirements |
| intel | [ATTACK-Assistant](https://github.com/devadd2105-max/ATTACK-Assistant) | its ATT&CK data names every technique on the timeline |
| response | [Reflex](https://github.com/devadd2105-max/Reflex) | the other tools' alerts, which it turns into firewall blocks or locked accounts |

Tools that write `defence-alert/1` lines are read directly. For the older tools, small readers turn their own JSON or text reports into alerts (see `defencehub/adapters.py`). A reader can only pass on what the report holds: Log-Lens reports name no machine, and name the account only for a sign-in that followed failures; Safe-Triage reports carry no time or machine. A Wire-Watch time with no zone is read as Singapore time, unless the report says `Times are UTC.`

## Run it

```
python3 -m defencehub run samples/from-the-tools --year 2026
python3 -m defencehub run samples/practice-week --assets samples/practice-week/assets.csv --format html > report.html
python3 -m defencehub coverage --format md
python3 -m defencehub threats                        # what the set does against each kind of incident
python3 -m defencehub evaluate fresh                 # score the joining; add --engine simple to compare
python3 -m defencehub hard [--unseen]                # the hard cases
python3 -m unittest discover -s tests
```

`run` takes any mix of files and folders. Useful options: `--assets` (a CSV of host, IP addresses and users), `--org` (your email domain), `--engine graph|simple`, `--window`, `--spread`, `--ignore` and `--format text|md|json|html`.

How the graph engine decides:

- **Identities.** `ACME\jpatel` and `Jun.Patel@acme.example` are one staff account. An outside sender `lee@partner.example` is not the staff account `lee`.
- **Weighted links.** A file hash or attacker address is strong evidence; sharing only a machine is weak.
- **Weak alerts need more.** A medium or low alert joins through strong evidence, or soon after and in attack order. Two serious alerts can bridge seven days.
- **Different attackers stay apart**, even on the same server.
- **Shared values are left out**, such as a DNS server or proxy.
- **Weaknesses** with no time, and any other finding with no time, are attached to incidents on the same machine or listed apart. They never go on the timeline.

## Results

Practice weeks have 30 to 60 machines, a week of noise and one to five planted attack chains. Seeds 1 to 10 were used to tune both engines. The 2001 to 2100 set was scored only after the graph engine was finished.

| 100 unseen weeks (6,447 alerts, 345 chains) | Simple engine | Graph engine |
|---|---|---|
| Chains joined whole | 321 | **328** |
| Chain ranked in the top k | 304 | **333** |
| Pair precision | 0.57 | **0.74** |
| Pair recall | 0.96 | **0.99** |
| Ordinary incidents labelled "likely attack" | 31 | **6** |

**Without an asset list** the engine joins only 136 of 350 chains whole (seeds 101 to 200). Keep one.

**Hard cases** ([reports/hard-cases.md](reports/hard-cases.md)): the graph engine gets **9 of 10** (simple engine: 5). The one it misses is a laptop known by name in one tool and by address in another with no asset list, where no evidence links them. It gets 6 of 6 further cases written before it was built (simple engine: 2). One author wrote the cases, the simulator and the engine, so treat these as upper bounds.

**Drills** ([modules/drill-range/scoreboard.md](modules/drill-range/scoreboard.md)): 9 of 9 expected catches on real processes, files and a local server, and 2 known blind spots missed.

**On the older tools' own outputs** ([reports/from-the-tools.md](reports/from-the-tools.md)): 282 alerts from 14 tools became 46 incidents, none labelled "likely attack", which is right because the samples come from unrelated made-up networks.

**Public attack data.** On [OTRF's recordings](reports/public-data.md) the earlier Windows-log tools alerted on 16 of 58 recordings held back for testing; with Host-Watch added, 51 of 58. Moving between machines is Hop-Watch's job, and Host-Watch covers what happens on the machine itself.

**Asset list.** `python3 -m defencehub assets LOGS... --out assets.csv` builds it from Sysmon, sign-in and DHCP logs. How the joining works: [docs/correlation-engine.md](docs/correlation-engine.md).

## Coverage

[reports/threats.md](reports/threats.md) goes through 17 kinds of incident. **All 17 now have at least one tool, but none is fully solved.** Four of them rest on narrow tools added last: Scam-Check reads only a message you paste in, Phone-Check covers Android only, Lock-Check cannot stop a theft, and Leak-Watch checks passwords, not personal details. Most kinds are detected or made less likely, not stopped. The ATT&CK map is in [reports/coverage.md](reports/coverage.md).

## Limits

- **Not impenetrable.** It gives more than one chance to notice an attacker, and nothing more than that.
- **Joining names to addresses needs an asset list.** `assets` builds one only from what Sysmon, sign-in and DHCP logs record; read it before relying on it.
- **The scores above come from simulated data.** On public lab recordings the results are much weaker ([reports/public-data.md](reports/public-data.md)). Nothing has been tested on a live network.
- **The eBPF script in proc-sentry has been run once**, in a virtual machine. It only prints; it does not feed the hub.
- **The dashboard is for one machine.** It listens on 127.0.0.1 and re-joins the latest 5,000 alerts when something changes.
- **Scores are rules of thumb**, not probabilities.

## Safety

The hub reads reports and serves the dashboard on your own machine. Proc-Sentry reads process details and Backup-Check restores into memory only. The drills work in a temporary folder and on 127.0.0.1, except one that briefly makes and deletes a folder beside `modules/` or in your home folder. The hub and its modules do not kill programs or delete your files. Reflex, in its own repository, can stop a process or move a file into quarantine when run with `--apply`. All samples are made-up practice data. Use it only on systems you own or are allowed to monitor.
