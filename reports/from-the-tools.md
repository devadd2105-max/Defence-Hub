# Defence-Hub report

282 alerts from 14 tools (60 events after folding repeats) became **46 incidents**; 0 look like an attack across several layers.

Left out of the joining because many machines share them: `host:practice-org`

## INC-001: check: one strong signal (high, score 48)

2026-12-11 10:29:23Z to 2026-12-11 10:29:23Z. Layers: endpoint. Stages: Execution → Persistence → Stealth → Impact.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-12-11 10:29:23Z | endpoint | file-sentry | T1053.003 Execution | Cron: new file etc/cron.d/apt-compat | demo-laptop |
| 2026-12-11 10:29:23Z | endpoint | file-sentry | T1098.004 Persistence | SSH Authorized Keys: changed home/alice/.ssh/authorized_keys | demo-laptop |
| 2026-12-11 10:29:23Z | endpoint | file-sentry | T1505.003 Persistence | Web Shell: new file var/www/html/uploads/x.php | demo-laptop |
| 2026-12-11 10:29:23Z | endpoint | file-sentry | T1486 Impact | 114 files turned into random-looking data | demo-laptop |
| 2026-12-11 10:29:23Z | endpoint | file-sentry | T1070.002 Stealth | Log emptied or deleted without being rotated: var/log/auth.log | demo-laptop |
| 2026-12-11 10:29:23Z | endpoint | file-sentry | - | 14 system program(s) changed with a package update | demo-laptop |

Weaknesses on the same machines that may have helped:

- secret-sweep: GitLab token in src/mod03.ts:64 (demo-laptop)
- secret-sweep: AWS secret access key in src/mod06.md:43 (demo-laptop)
- secret-sweep: AWS access key ID in src/mod08.py:34 (demo-laptop)
- secret-sweep: GitHub token in src/mod10.json:17 (demo-laptop)
- secret-sweep: AWS access key ID in src/mod15.ts:18 (demo-laptop)
- secret-sweep: GitHub token in src/mod16.py:10 (demo-laptop)
- secret-sweep: Private key in src/mod18.md:25 (demo-laptop)
- secret-sweep: Slack webhook in src/mod19.yml:55 (demo-laptop)
- secret-sweep: GitHub token in src/mod20.md:15 (demo-laptop)
- secret-sweep: Google API key in src/mod22.md:27 (demo-laptop)
- secret-sweep: GitHub token in src/mod25.json:28 (demo-laptop)
- secret-sweep: AWS access key ID in src/mod26.md:5 (demo-laptop)
- secret-sweep: AWS secret access key in src/mod31.yml:7 (demo-laptop)
- secret-sweep: Slack token in src/mod33.sh:34 (demo-laptop)
- secret-sweep: Private key in src/mod36.js:15 (demo-laptop)
- secret-sweep: Hard-coded password or key in src/mod11.ts:58 (demo-laptop)
- secret-sweep: JSON Web Token in src/mod24.yml:34 (demo-laptop)
- secret-sweep: AWS access key ID in src/mod33.sh:17 (demo-laptop)

First step: Check who made this change and when. If nobody on your side did, treat the machine as compromised.

## INC-002: check: one strong signal (high, score 36)

2026-11-05 07:35:48Z to 2026-11-05 08:15:36Z. Layers: identity. Stages: Initial Access → Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-05 07:35:48Z | identity | access-audit | T1110.003 Credential Access | Password spraying from 192.0.2.254 | practice-org -> 192.0.2.254 |
| 2026-11-05 08:15:36Z | identity | access-audit | T1078 Initial Access | jun.patel signed in from Lagos, NG too soon after SG (x3) | practice-org user jun.patel -> 192.0.2.254 |

First step: Block 192.0.2.254 if it is not yours, and check the targeted accounts have MFA.

## INC-003: check: one strong signal (high, score 36)

2026-11-06 18:45:39Z to 2026-11-06 18:45:41Z. Layers: identity. Stages: Execution → Lateral Movement.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-06 18:45:39Z | identity | hop-watch | T1570 Lateral Movement | user009 copied a.bat to WS025's C$ share from WS009 (10.20.1.28) (x2) | WS025 user user009 -> 10.20.1.28 |
| 2026-11-06 18:45:41Z | identity | hop-watch | T1053.005 Execution | A scheduled task was created on WS025 from WS009 (10.20.1.28) | WS025 user user009 -> 10.20.1.28 |

First step: Find what ran a.bat on WS025 next (a service, task or WMI), and check WS009 for how the attacker got there.

## INC-004: check: one strong signal (high, score 36)

2026-11-08 22:41:37Z to 2026-11-08 22:41:39Z. Layers: identity. Stages: Execution → Lateral Movement.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 22:41:37Z | identity | hop-watch | T1570 Lateral Movement | user021 copied update.exe to APP02's C$ share from WS021 (10.20.1.40) (x2) | APP02 user user021 -> 10.20.1.40 |
| 2026-11-08 22:41:39Z | identity | hop-watch | T1053.005 Execution | A scheduled task was created on APP02 from WS021 (10.20.1.40) | APP02 user user021 -> 10.20.1.40 |

First step: Find what ran update.exe on APP02 next (a service, task or WMI), and check WS021 for how the attacker got there.

## INC-005: check: one strong signal (high, score 36)

2026-11-11 14:03:03Z to 2026-11-11 14:03:03Z. Layers: identity. Stages: Initial Access → Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-11 14:03:03Z | identity | access-audit | T1078 Initial Access | uma.jones signed in from UA for the first time in this log (x2) | practice-org user uma.jones -> 192.0.2.90 |
| 2026-11-11 14:03:03Z | identity | access-audit | T1621 Credential Access | uma.jones approved an MFA prompt after 11 refused ones | practice-org user uma.jones -> 192.0.2.90 |

First step: Usually travel. Worth a look if it lines up with other warnings on the account.

## INC-006: check: one strong signal (high, score 36)

2026-11-30 01:16:09Z to 2026-11-30 01:55:30Z. Layers: network. Stages: Credential Access → Discovery.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-30 01:16:09Z | network | packet-trail | T1110 Credential Access | 203.0.113.70 opened 54 SSH sessions to 10.20.0.5 | 203.0.113.70 -> 10.20.0.5 |
| 2026-11-30 01:55:30Z | network | packet-trail | T1046 Discovery | 203.0.113.67 tried 183 ports on 10.20.0.5; 3 answered | 203.0.113.67 -> 10.20.0.5 |

First step: Check the server's own sign-in log for a success from this address; block it if not expected.

## INC-007: check: one strong signal (high, score 36)

2027-03-03 16:00:46Z to 2027-03-03 16:00:46Z. Layers: identity. Stages: Initial Access → Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2027-03-03 16:00:46Z | identity | log-lens | T1078 Initial Access | deploy signed in after 52 failures from the same address | user deploy -> 198.51.100.234 |
| 2027-03-03 16:00:46Z | identity | log-lens | T1110.001 Credential Access | 52 failed sign-ins | -> 198.51.100.234 |

First step: Treat the account as compromised: end its sessions, reset its password and review what it did after signing in.

## INC-008: check: one strong signal (high, score 36)

2027-03-04 03:13:09Z to 2027-03-04 03:13:09Z. Layers: web. Stages: Reconnaissance → Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2027-03-04 03:13:09Z | web | log-lens | T1190 Initial Access | 130 requests with SQL injection payloads; 62 got a 2xx response | -> 198.51.100.237 |
| 2027-03-04 03:13:09Z | web | log-lens | T1595.002 Reconnaissance | 130 requests from a scanner tool (sqlmap) | -> 198.51.100.237 |

First step: Check whether any of these requests got a 200 response, review the application's input handling and its logs for the same address.

## INC-009: check: one strong signal (high, score 32)

2026-01-20 02:15:00Z to 2026-01-20 05:20:00Z. Layers: network. Stages: Command And Control.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 02:15:00Z | network | wire-watch | T1071.001 Command And Control | Application Layer Protocol: Web Protocols (Command and Control) (x10) | 10.0.0.29 |
| 2026-01-20 05:20:00Z | network | wire-watch | T1071.004 Command And Control | Application Layer Protocol: DNS (Command and Control) | 10.0.0.29 |

First step: Look up the address, and compare it with software that is meant to check in, like updaters.

## INC-010: check: one strong signal (high, score 32)

2026-11-06 07:13:00Z to 2026-11-08 21:24:00Z. Layers: email. Stages: Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-06 07:13:00Z | email | mail-trace | T1566 Initial Access | Suspicious email: Update from Harbourbank <service@harbourbank.example> | -> 203.0.113.83 |
| 2026-11-08 21:24:00Z | email | mail-trace | T1656 | Suspicious email: Your account from Chloe Ng <chloe.ng@acme-school.example> | -> 203.0.113.83 |

First step: Do not click or open anything. Report it to IT or forward it to your organisation's phishing address.

## INC-011: check: one strong signal (high, score 31)

2026-01-20 00:25:00Z to 2026-01-20 00:25:00Z. Layers: network. Stages: Command And Control.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 00:25:00Z | network | wire-watch | T1071.004 Command And Control | Application Layer Protocol: DNS (Command and Control) | 10.0.0.22 |

First step: List the domain's lookups from that host; normal sites do not need 50-character names.

## INC-012: check: one strong signal (high, score 31)

2026-01-20 01:10:00Z to 2026-01-20 01:15:00Z. Layers: network. Stages: Exfiltration.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 01:10:00Z | network | wire-watch | T1048 Exfiltration | Exfiltration Over Alternative Protocol (Exfiltration) (x2) | 10.0.0.16 |

First step: Find which process sent it, and what files it touched just before.

## INC-013: check: one strong signal (high, score 31)

2026-01-20 01:50:00Z to 2026-01-20 01:50:00Z. Layers: network. Stages: Exfiltration.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 01:50:00Z | network | wire-watch | T1048 Exfiltration | Exfiltration Over Alternative Protocol (Exfiltration) | 10.0.0.38 |

First step: Find which process sent it, and what files it touched just before.

## INC-014: check: one strong signal (high, score 31)

2026-01-20 02:10:00Z to 2026-01-20 02:15:00Z. Layers: network. Stages: Exfiltration.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 02:10:00Z | network | wire-watch | T1048 Exfiltration | Exfiltration Over Alternative Protocol (Exfiltration) (x2) | 10.0.0.18 |

First step: Find which process sent it, and what files it touched just before.

## INC-015: check: one strong signal (high, score 31)

2026-01-20 02:40:00Z to 2026-01-20 02:40:00Z. Layers: network. Stages: Discovery.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-01-20 02:40:00Z | network | wire-watch | T1046 Discovery | Network Service Discovery (Discovery) | 10.0.0.12 |

First step: Find out what ran the scan on that host, and whether anyone there asked for it.

## Fix list

| Severity | Tool | Weakness | Where |
|---|---|---|---|
| high | dep-audit | fsevents 1.2.9 is a known malicious package | vm |
| high | dep-audit | babel-traverse 6.11.4 has 1 known flaw (critical) | vm |
| high | dep-audit | bson 1.0.9 has 2 known flaws (critical) | vm |
| high | dep-audit | cross-spawn 4.0.0 has 3 known flaws (critical) | vm |
| high | dep-audit | cross-spawn 4.0.2 has 3 known flaws (critical) | vm |
| high | dep-audit | cross-spawn 5.1.0 has 3 known flaws (critical) | vm |
| high | dep-audit | cross-spawn 6.0.5 has 3 known flaws (critical) | vm |
| high | dep-audit | cross-spawn 7.0.3 has 3 known flaws (critical) | vm |
| high | dep-audit | form-data 0.1.4 has 2 known flaws (critical) | vm |
| high | dep-audit | form-data 1.0.1 has 2 known flaws (critical) | vm |
| high | dep-audit | form-data 2.0.0 has 2 known flaws (critical) | vm |
| high | dep-audit | form-data 2.1.4 has 2 known flaws (critical) | vm |
| high | dep-audit | form-data 2.3.3 has 2 known flaws (critical) | vm |
| high | dep-audit | getobject 0.1.0 has 1 known flaw (critical) | vm |
| high | dep-audit | growl 1.9.2 has 1 known flaw (critical) | vm |
| high | dep-audit | handlebars 4.0.5 has 20 known flaws (critical) | vm |
| high | dep-audit | json-schema 0.2.3 has 1 known flaw (critical) | vm |
| high | dep-audit | lodash 2.4.2 has 4 known flaws (critical) | vm |
| high | dep-audit | lodash 4.13.1 has 9 known flaws (critical) | vm |
| high | dep-audit | lodash 4.17.11 has 6 known flaws (critical) | vm |
| high | dep-audit | minimist 0.0.10 has 2 known flaws (critical) | vm |
| high | dep-audit | minimist 0.0.8 has 2 known flaws (critical) | vm |
| high | dep-audit | minimist 1.2.0 has 2 known flaws (critical) | vm |
| high | dep-audit | minimist 1.2.5 has 1 known flaw (critical) | vm |
| high | dep-audit | mixin-deep 1.3.1 has 1 known flaw (critical) | vm |
| high | dep-audit | proxy-addr 2.0.4 has 1 known flaw (critical) | vm |
| high | dep-audit | set-value 0.4.3 has 2 known flaws (critical) | vm |
| high | dep-audit | set-value 2.0.0 has 2 known flaws (critical) | vm |
| high | dep-audit | tar 2.2.1 has 29 known flaws (critical) | vm |
| high | dep-audit | tar 4.4.8 has 31 known flaws (critical) | vm |
| high | dep-audit | underscore 1.8.3 has 2 known flaws (critical) | vm |
| high | dep-audit | underscore 1.9.1 has 2 known flaws (critical) | vm |
| high | dep-audit | websocket-driver 0.7.0 has 10 known flaws (critical) | vm |
| high | dep-audit | adm-zip 0.4.4 has 8 known flaws (high) | vm |
| high | dep-audit | ansi-regex 3.0.0 has 1 known flaw (high) | vm |
| high | dep-audit | async 2.6.1 has 1 known flaw (high) | vm |
| high | dep-audit | body-parser 1.18.3 has 3 known flaws (high) | vm |
| high | dep-audit | brace-expansion 1.1.11 has 8 known flaws (high) | vm |
| high | dep-audit | brace-expansion 1.1.6 has 9 known flaws (high) | vm |
| high | dep-audit | braces 1.8.5 has 1 known flaw (high) | vm |

## Coverage

| Layer | Tools | Alerts in this input |
|---|---|---|
| network | Wire-Watch, Packet-Trail, Firewall-Lint | 72 |
| dns | Domain-Sift | 1 |
| email | Mail-Trace | 3 |
| endpoint | Safe-Triage, File-Sentry, Proc-Sentry, Host-Watch | 9 |
| host-config | Harden-Check | 3 |
| identity | Access-Audit, Log-Lens, Hop-Watch, Login-Shield, Vendor-Watch, Leak-Watch | 27 |
| web | Web-Guard, Front-Gate, Flood-Watch | 11 |
| code | Secret-Sweep, Data-Sweep | 18 |
| dependencies | Dep-Audit | 138 |
| cloud | Cloud-Lint | 0 |
| recovery | Backup-Check | 0 |
| intel | ATTACK-Assistant | 0 |
| response | Reflex, Live-Watch, Data-Guard | 0 |
| message | Scam-Check | 0 |
| device | Lock-Check, Phone-Check | 0 |

| ATT&CK stage | Tools that detect it | Tools that find weaknesses it uses |
|---|---|---|
| Reconnaissance | Front-Gate, Log-Lens | - |
| Resource Development | Mail-Trace | - |
| Initial Access | Access-Audit, Front-Gate, Hop-Watch, Log-Lens, Login-Shield, Mail-Trace, Scam-Check | Cloud-Lint, Dep-Audit, Harden-Check, Vendor-Watch |
| Execution | File-Sentry, Front-Gate, Hop-Watch, Host-Watch, Proc-Sentry | Harden-Check |
| Persistence | Access-Audit, File-Sentry, Hop-Watch, Host-Watch, Log-Lens, Login-Shield, Proc-Sentry | Cloud-Lint, Harden-Check, Vendor-Watch |
| Privilege Escalation | Access-Audit, File-Sentry, Hop-Watch, Host-Watch, Log-Lens, Login-Shield, Safe-Triage | Cloud-Lint, Harden-Check, Vendor-Watch |
| Stealth | Access-Audit, File-Sentry, Hop-Watch, Host-Watch, Log-Lens, Login-Shield, Mail-Trace, Proc-Sentry, Safe-Triage | Cloud-Lint, Harden-Check, Vendor-Watch |
| Defense Impairment | File-Sentry, Host-Watch, Proc-Sentry | Harden-Check, Web-Guard |
| Credential Access | Access-Audit, File-Sentry, Hop-Watch, Host-Watch, Log-Lens, Login-Shield, Packet-Trail, Wire-Watch | Harden-Check, Leak-Watch, Phone-Check, Secret-Sweep, Web-Guard |
| Discovery | Front-Gate, Host-Watch, Packet-Trail, Wire-Watch | Harden-Check |
| Lateral Movement | Hop-Watch | Harden-Check |
| Collection | Data-Guard, Host-Watch, Packet-Trail | Cloud-Lint, Data-Sweep, Harden-Check, Phone-Check, Web-Guard |
| Command And Control | Domain-Sift, File-Sentry, Host-Watch, Packet-Trail, Proc-Sentry, Wire-Watch | Harden-Check |
| Exfiltration | Packet-Trail, Wire-Watch | - |
| Impact | Backup-Check, File-Sentry, Flood-Watch | Harden-Check |

Stops attacks while they happen:

- **Front-Gate**: web attacks, refused before they reach the site
- **Login-Shield**: password guessing, blocked at the server's firewall after the line is crossed
- **Reflex**: any tool's high alert, turned into a firewall block or a locked account within seconds

Gaps that remain (some are partly covered):

- **recovery**: Backup-Check tests that a backup restores. Nothing rebuilds a machine or recovers files without a good backup.
- **cloud**: Cloud-Lint reads AWS exports when you run it. There is no live cloud monitoring.
- **mobile**: Phone-Check reads an Android phone's settings when you plug it in. iPhones and tablets are not covered.
- **people**: Scam-Check reads a message you paste in. Calls, training and reporting habits are outside what software here can check.

| Tool | Layer | Reads | Best result | Says it cannot |
|---|---|---|---|---|
| [Wire-Watch](https://github.com/devadd2105-max/Wire-Watch) | network | flow records (CSV) | 0.98 F1 for the classifier (2 unseen test days) | The data is simulated; Beacons need history; Window-level, not packet-level |
| [Packet-Trail](https://github.com/devadd2105-max/Packet-Trail) | network | packet captures (pcap, pcapng) | 108/109 attacks found (on 40 held-out practice days) | Encrypted traffic (HTTPS, SSH) shows only sizes, timing and the TLS server name; TCP streams are rebuilt in order and stop at the first missing piece rather than guessing.; MPLS, pseudowire and most tunnels are not decoded. |
| [Firewall-Lint](https://github.com/devadd2105-max/Firewall-Lint) | network | firewall rules (iptables-save) | 0 claims disproved (of 1,993 on 100 held-out rulesets) | The verifier tests many packets, not every packet, so "0 disproved" is strong evidence, not proof.; Only the filter table is checked for mistakes; Interfaces are compared by name and + prefix only, so a rule hidden by an eth0 rule plus an eth1 rule is missed. |
| [Domain-Sift](https://github.com/devadd2105-max/Domain-Sift) | dns | DNS logs | 77% malware names caught (17 families, public test split) | Malware that builds names from a dictionary is mostly invisible to it; The normal names come from sites that chose to be on Chrome's HTTPS list, which leans towards government, company and personal sites; A 1% false-alarm rate per name is why it judges machines rather than single names |
| [Mail-Trace](https://github.com/devadd2105-max/Mail-Trace) | email | saved emails (.eml) | 623/623 phishing flagged (held-out practice emails) | The registrable part of a domain comes from a short built-in list, not the full public suffix list, so some country domains are grouped wrongly.; Only the top Authentication-Results line is read; A sender who knows your server's domain can still write that line with your name on it |
| [Safe-Triage](https://github.com/devadd2105-max/Safe-Triage) | endpoint | Windows programs (PE files), never run | 24/24 real Windows files where the parser matches pefile (sections, imports, entry point) | One rule alone does not change the verdict; DebuggerCheck is noisy; Imports can be hidden |
| [File-Sentry](https://github.com/devadd2105-max/File-Sentry) | endpoint | file system snapshots and changes | 181/190 held-out attacks caught (19 ATT&CK techniques) | Keep the baseline where the machine cannot change it; It only sees files; The watch list covers the common Linux places, not every one: other shells, Git hooks, Python start-up files and browser extensions are not on it. |
| [Harden-Check](https://github.com/devadd2105-max/Harden-Check) | host-config | a Linux machine's settings | 19,000/19,000 SSH settings match sshd -T (1,000 held-out random configs) | It reads settings; it does not test them; PAM @include lines are not followed, and only common-auth, system-auth and password-auth are read.; Kernel defaults differ between distributions and kernel builds |
| [Access-Audit](https://github.com/devadd2105-max/Access-Audit) | identity | sign-in logs and account lists | 204/204 planted attacks caught (held-out practice organisations) | Misses: slow spray: one guess every 50 minutes for a day; Misses: spray from 30 addresses, one guess each; Misses: stolen password used through a proxy in the same city |
| [Log-Lens](https://github.com/devadd2105-max/Log-Lens) | identity | SSH and web server logs | 0 false alarms across all five techniques (10 days not used to write the rules) | The simulator and the rules share a blind spot; Signatures also flag harmless text; One change was made after testing |
| [Hop-Watch](https://github.com/devadd2105-max/Hop-Watch) | identity | Windows events, SSH and network logs between machines | 359/367 planted attacks caught (100 held-out practice weeks) | An earlier version could name the machine itself as the source; It reads saved logs after the fact; What it sees depends on logging |
| [Secret-Sweep](https://github.com/devadd2105-max/Secret-Sweep) | code | code and config files | 1,434/1,434 planted secrets found (100 held-out practice projects) | It reads text only; An unquoted password is only looked for in config files, and only if it has both letters and digits.; It cannot tell whether a key still works |
| [Dep-Audit](https://github.com/devadd2105-max/Dep-Audit) | dependencies | lock files and requirements | 221/221 npm audit advisories matched (OWASP NodeGoat) | It knows only what OSV knows, as of the day the copy was built; No lock file, no answer; Only what the files declare |
| [Web-Guard](https://github.com/devadd2105-max/Web-Guard) | web | saved responses and certificates | 388/390 planted weaknesses found (held-out practice sites) | Only what you saved; No revocation or Certificate Transparency; No signature check |
| [ATTACK-Assistant](https://github.com/devadd2105-max/ATTACK-Assistant) | intel | questions about attacker behaviour | 706 Enterprise techniques searched (MITRE data dated 4 Nov 2026) | The hybrid method did not beat plain BM25 on the test set; The exact sub-technique is hard; Keywords miss meaning |
| [Front-Gate](https://github.com/devadd2105-max/Front-Gate) | web | live web requests, as a reverse proxy | 0 of 36,000 normal shop requests blocked (held-out, signatures) | It is a signature and anomaly filter, not proof that a site is safe; The everyday-text set was written by me, not collected from real users; The learned profile is only as good as the traffic it learned from |
| [Login-Shield](https://github.com/devadd2105-max/Login-Shield) | identity | sign-in logs as they are written | 13/13 live checks with a real firewall (in a throwaway network namespace) | Attacks spread thinly over many addresses cannot be stopped by blocking addresses; Distributed guessing and credential stuffing are only partly refused; Blocking happens after the log line is written |
| [Reflex](https://github.com/devadd2105-max/Reflex) | response | other tools' alerts, as they arrive | 300/311 attacks stopped before the damage (100 held-out practice weeks) | It is only as fast and as right as the alerts; Practice weeks are made by the same person who wrote the playbook; Cutting a machine off is checked only as loading |
| [Proc-Sentry](https://github.com/devadd2105-max/Defence-Hub) | endpoint | programs starting and connecting on Linux |  | A program that exits within a few milliseconds can be gone before its details are read; Code run inside an already trusted program (`python3 -c ...`, injected code) is not seen; The rules read command lines, so renaming and splitting commands gets past some of them |
| [Backup-Check](https://github.com/devadd2105-max/Defence-Hub) | recovery | backup archives against the originals |  | It reads `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2` and `.zip`, not disk images or cloud backup services; It compares a sample, so a few bad files can be missed; It cannot tell whether a copy is kept offline |
| [Cloud-Lint](https://github.com/devadd2105-max/Defence-Hub) | cloud | AWS settings exports |  | AWS only; It sees one export at a time, so it does not work out what a combination of policies allows |
| [Vendor-Watch](https://github.com/devadd2105-max/Defence-Hub) | identity | supplier and account registers |  | It is only as true as the registers; It cannot stop a supplier being breached |
| [Data-Sweep](https://github.com/devadd2105-max/Defence-Hub) | code | personal data in text files |  | Text files under 5 MB only: not inside PDFs, Office files, images, archives or databases; Names, addresses, emails and phone numbers are not looked for; Some random numbers will pass the check digit |
| [Flood-Watch](https://github.com/devadd2105-max/Defence-Hub) | web | web server access logs |  | It reports after reading the log; A flood large enough to fill your connection has to be absorbed by your provider, not by your server |
| [Live-Watch](https://github.com/devadd2105-max/Defence-Hub) | response | alerts as they arrive |  | One process and one SQLite file; It re-joins the latest 5,000 alerts each time something new arrives; A stolen agent key lets an attacker send false alerts until you replace the key |
| [Host-Watch](https://github.com/devadd2105-max/Defence-Hub) | endpoint | Windows event and Sysmon logs from one machine | 45/58 unseen public attack recordings alerted (41 ignoring log clearing) | Moving between machines is mostly missed; A single command that lists users or groups is not alerted; Easy disguises get past it |
| [Scam-Check](https://github.com/devadd2105-max/Scam-Check) | message | an SMS or chat message you paste in | 15/15 invented test messages (not real ones) | It has not been measured on real scam messages; A polite message with no link and no request yet, the usual start of a long con, passes; English only, and it knows only the brands listed in the code |
| [Leak-Watch](https://github.com/devadd2105-max/Leak-Watch) | identity | a password, or a password manager's export | Checked against the live breach service | It cannot see whether your email address or personal details are being sold; A password that is not listed can still be stolen or guessed; A password manager's export holds everything in plain text |
| [Lock-Check](https://github.com/devadd2105-max/Lock-Check) | device | a computer's own settings | 4 settings read on Windows, macOS and Linux | It cannot stop a theft, find the device or wipe it; Screen lock on macOS, and automatic sign-in and firewall on Linux, are not read yet; Encryption does not protect a computer that is stolen while unlocked |
| [Phone-Check](https://github.com/devadd2105-max/Phone-Check) | device | an Android phone over adb | Tested on an emulator, not a physical phone | Android only; It does not scan for malware; Tested on an emulator and sample readings, not on a physical phone |
| [Data-Guard](https://github.com/devadd2105-max/Defence-Hub) | response | the replies a site sends out | Cut the records taken in a practice attack run (see reports/live-attack-test.md) | An attacker under the limits still gets records; Encoded records pass unseen; A real bulk export is held too |
