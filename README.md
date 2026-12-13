<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Defence-Hub: one picture from every layer" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Defence-Hub/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Defence-Hub/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Defence-Hub

Joins the alerts from eighteen separate defensive tools into incidents. Each tool watches one layer (network, DNS, email, endpoint, host settings, identity, web, code, dependencies, threat intel) and writes the shared `defence-alert/1` format, or its own report. Defence-Hub reads them all, ties alerts together when they share a machine, address, account, domain or file hash within a time window, puts each incident's steps in order on an [MITRE ATT&CK](https://attack.mitre.org) timeline, and ranks the incidents so that an attack seen on several layers comes first. It also draws a **coverage map**: which tool covers which layer and ATT&CK stage, what each tool says it cannot do, and what no tool covers.

The idea is **defence in depth**. No single tool is enough and no set of tools makes a system impenetrable. What the set gives you is more than one chance to notice an attacker, and a way to see that the failed sign-ins, the new SSH key and the port scan were one person.

Python 3.10+ with no other packages. Defence-Hub itself only reads files.

Three of the tools stop attacks while they happen instead of reporting them afterwards: **Front-Gate** refuses web attacks before they reach the site, **Login-Shield** blocks password-guessing addresses at the firewall, and **Reflex** turns any tool's high alert into a firewall block or a locked account within seconds.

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

Tools that write `defence-alert/1` lines are read directly. For the older tools, small readers turn their own JSON or text reports into alerts (see `defencehub/adapters.py`).

## Run it

```
python3 -m defencehub run samples/from-the-tools --year 2026
python3 -m defencehub run samples/practice-week --assets samples/practice-week/assets.csv --format html > report.html
python3 -m defencehub coverage --format md
python3 -m defencehub simulate my-week --seed 7      # make a practice week with planted attack chains
python3 -m defencehub evaluate heldout               # score the joining on 100 unseen practice weeks
python3 -m defencehub hard                           # the ten hard cases
python3 -m unittest discover -s tests
```

`run` takes any mix of files and folders. Useful options: `--assets` (a CSV of host, IP addresses and users, which ties a laptop's name to its address and its owner), `--window` (hours, default 24), `--spread` (how many machines or people can share a value before it stops counting as a link, default 6), `--ignore` (values never to join on) and `--format text|md|json|html`.

How it decides:

- **Folding.** The same alert repeated within an hour becomes one event with a count.
- **Joining.** Two events join when they share a machine, address, account, domain or file hash and are within the window. Chains are followed step by step, so a slow attack can join as long as each step is close to the one before.
- **Shared values are left out.** A value seen with many different machines or people, like the DNS server, the proxy or a CDN domain, would join everything to everything, so it is not used. Public addresses always count.
- **Weaknesses.** Findings with no time (a weak SSH setting, a leaked key, a flawed package, a missing header) are attached to an incident when they are on the same machine, and listed as fixes otherwise.
- **Ranking.** Highest severity first, then extra points for each extra layer, each extra ATT&CK stage and the number of alerts. An incident is labelled "likely attack" only when it is high severity, on two or more layers and two or more stages.

## Results

Practice weeks are made by `simulate`: 30 to 60 machines with owners, a week of ordinary noise from every layer (failed passwords, odd lookups, scans from the internet, CDN traffic), posture findings, and one to five planted attack chains of six kinds: phishing to data theft, SSH takeover, password spray to mailbox, web shell, ransomware and a leaver whose account is still used. Seeds 1 to 10 were used while building; seeds 101 to 200 were kept back and run once at the end.

| Run | Chains joined whole | Chain in the top k incidents | Pair precision | Pair recall | Ordinary incidents labelled "likely attack" |
|---|---|---|---|---|---|
| Building weeks (10 weeks, 618 alerts, 33 chains) | 32/33 | 29/33 | 0.63 | 0.99 | 2 |
| **Held-out weeks** (100 weeks, 6,306 alerts, 350 chains) | **329/350** | **307/350** | **0.57** | **0.97** | **26** |
| Held-out weeks with no asset list | 142/350 | 284/350 | 0.60 | 0.57 | 5 |

"Joined whole" means every alert in the chain ended up in one incident. "Top k" means that, in a week with k planted chains, the chain's incident is among the k highest-ranked. Pair precision is the share of alert pairs put together that really belong together; it is low mostly because ordinary noise on the victim's own machine, inside the same day, gets pulled into the incident. So an incident usually holds the whole attack plus a few unrelated alerts, which the analyst has to read past.

Held-out chains joined whole, by kind:

| Chain | Joined whole |
|---|---|
| SSH takeover | 58/58 |
| Web shell | 60/60 |
| Ransomware | 59/60 |
| Spray to mailbox | 57/59 |
| Phishing to data theft | 54/57 |
| Leaver's account still used | 41/56 |

The leaver chain is the weakest: a person is tied to the first machine listed for them, and the leaver's account is often used on a machine they do not own.

**On the real tools' own outputs** ([reports/from-the-tools.md](reports/from-the-tools.md)): 273 alerts from 14 tools, from each tool's own practice data, became 42 incidents. None is labelled "likely attack", which is right: each tool's sample comes from a different made-up network, so there is nothing real to join across layers. The one cross-tool join it made is a fair one: File-Sentry's and Secret-Sweep's samples both name a machine called demo-laptop, so the leaked keys were attached to that machine's incident as weaknesses.

**A practice week** ([reports/practice-week.md](reports/practice-week.md), seed 7): 55 alerts from 11 tools became 36 incidents. The top one is the planted SSH takeover, in order: 283 failed sign-ins (Log-Lens), the account `backup` signing in from the same address, a new SSH key for `backup` and a new cron job (File-Sentry), then a port scan from that server (Wire-Watch). The planted password spray is third, labelled "check: one strong signal" because it was seen on one layer only.

**Hard cases** ([reports/hard-cases.md](reports/hard-cases.md)): **5/10 right.** It gets wrong:

- the same laptop named by its address in one tool and its name in another, with no asset list;
- a slow attack with three days between steps;
- two different attackers on the same web server on the same day (joined into one);
- one person written as `Jun.Patel@acme.example` and `ACME\jpatel` (kept apart);
- two different people both called `lee` (joined into one).

Damage test: 600 runs on damaged and shuffled inputs, 0 crashes. Tests: 13 pass.

## Coverage

The full map is in [reports/coverage.md](reports/coverage.md). In short:

- Every ATT&CK stage has at least one tool that detects it. Lateral Movement, the last gap, is now watched by Hop-Watch (PsExec, WMI, remoting, DCOM, remote tasks, admin-share copies, new paths between machines), and Harden-Check finds the weak settings it relies on.
- **Stops attacks while they happen:** Front-Gate (web attacks, refused before they reach the site), Login-Shield (password guessing, blocked at the firewall) and Reflex (any tool's high alert, turned into a block or a locked account). Before these three, every tool read saved files after the fact.
- **Not covered by any tool:** recovery (nothing checks that backups exist, are offline and can be restored), cloud accounts and their settings, phones and tablets, and people (training, phishing drills, reporting).
- Each tool's own limits, from its README, are listed beside it in the map.

## Limits

- **It joins on names, not on understanding.** Two events are linked only by a shared value. An attacker who changes address, machine and account between steps is split into several incidents.
- **It needs an asset list to do well.** Without one, a laptop's name and its address look like two machines, and chains joined whole fall from 329 to 142 of 350.
- **The practice weeks are simulated.** The noise and the attacks come from the same simulator that the joining was tuned on (with different seeds). Real networks are messier, so the held-out score is an upper bound.
- **The score is a rule of thumb, not a probability.** The weights were set by hand on the building weeks.
- **It only reads what the tools wrote.** If no tool saw a step, the hub cannot add it.

## Safety

Defence-Hub reads report files and writes reports. It runs no tool, connects to nothing and changes nothing. All samples are made-up practice data or the tools' own outputs on their practice data; every address is from the ranges kept for documentation or private networks. It is for looking at systems you own or are allowed to monitor.
