# How the correlation engine works

Code: `defencehub/graph.py` (about 200 lines). This page is enough to explain it without opening the file.

## The problem

Each tool sees one thing. A suspicious email, a sign-in from a new country and a new scheduled job look like three small problems. If they are the same person within a few hours, they are one break-in. The engine decides which alerts belong together.

## In five steps

1. **Fold repeats.** The same tool saying the same thing about the same things within an hour becomes one alert with a count.
2. **Work out who is who.** `SHOP\mtan` and `Mei.Tan@shop.example` are one account. An address outside your domain is an outside sender, even if the name matches a staff account.
3. **Turn each alert into keys**: machine, account, addresses, web domain, file hash. An asset list says which names and addresses are one machine.
4. **Score every pair of alerts that share a key.** Each pair either gets a score or is refused.
5. **Join from the strongest pair down** (union-find), refusing a join that would mix two different outside attackers. Each group left over is an incident.

A key that appears alongside six or more different machines or accounts (a proxy, a DNS server, an admin account) is ignored, or it would glue everything together. Outside addresses and file hashes are exempt.

## Worked example

`docs/example/alerts.jsonl` holds four alerts.

| # | Time | Tool | Severity | What | Keys |
|---|---|---|---|---|---|
| 1 | 01:00 | mail-trace | medium | Lookalike sign-in link sent to Mei.Tan | mtan, 203.0.113.5 |
| 2 | 01:40 | access-audit | high | mtan signed in from a new country | mtan, 203.0.113.5 |
| 3 | 05:00 | file-sentry | high | New scheduled job on files-01 | mtan, files-01 |
| 4 | 02:00 | log-lens | medium | 40 failed sign-ins | files-01, 198.51.100.9 |

```bash
python3 -m defencehub run docs/example/alerts.jsonl
```

Alerts 1, 2 and 3 become one incident ("likely attack", score 49). Alert 4 stays on its own.

**Why 1 and 2 join.** They share an outside address (strong) and an account.

**Why 2 and 3 join.** They share the account, both are high, and they are 3 hours 20 minutes apart.

**Why 4 stays out.** It shares only the machine with alert 3, which is weak evidence, and alert 4 itself is only medium. Such a pair is let in if the other alert is high (it is), the gap is under 12 hours (it is, 3 hours) *and* the attack moves forward. It does not: in time order it reads password guessing (Credential Access) then a new job (Execution), and Execution comes earlier in ATT&CK's order. So the pair is refused.

## The edge score

`score = strongest shared key + 0.5 for each extra key + 0.5 if the attack moves forward + 0.3 × the weaker severity − time gap ÷ 7 windows`

| Key | Weight |
|---|---|
| File hash | 5 |
| Outside address | 4 |
| Web domain, account | 3 |
| Machine, inside address | 2.5 |

Severity is high 3, medium 2, low 1. The window is 24 hours. Alerts 1 and 2 score 4 + 0.5 + 0.5 + 0.6 − 0.004 = **5.6**. Alerts 2 and 3 score 3 + 0 + 0.5 + 0.9 − 0.02 = **4.38**.

## When a pair is refused

- **More than a day apart**, unless both are high, the attack moves forward and the gap is under seven days.
- **Weak evidence and a weak alert** (no hash, outside address or domain, and one side not high): the other side must be high, the attack must move forward, and the gap must be under 12 hours (medium) or 2 hours (low).

## The incident score

`10 × top severity + 6 × extra layers + 4 × extra attack stages + distinct alerts (at most 8)`

The example: 30 + 12 (three layers) + 4 (two stages) + 3 = **49**. "Likely attack" needs a high alert, two layers and two stages.

## Questions you may be asked

**Why not just join everything that shares a machine?** A busy server collects unrelated alerts. On 100 simulated weeks the simple engine raised 31 false "likely attack" incidents and this one raised 6.

**Why rules and weights, not machine learning?** There is no large set of real labelled incidents to train on, and each join can be explained to the person reading it.

**Where did the numbers come from?** The weights and limits were chosen by hand while testing on practice weeks. They are judgement, not measurement.

**Where does it fail?** Without an asset list, a machine known by name in one tool and by address in another does not join. `python3 -m defencehub assets LOGS` builds one from Sysmon, sign-in and DHCP logs. It can only join what the tools raised: see [public-data.md](../reports/public-data.md). An attacker who waits weeks between steps will look like separate incidents.

**Is it better than the simple engine?** On the simulated weeks, yes. On the two public APT29 recordings, the simple one grouped as well or better.
