# Defence-Hub report

55 alerts from 11 tools (47 events after folding repeats) became **41 incidents**; 1 looks like an attack across several layers.

Left out of the joining because many machines share them: `addr:10.0.0.3`, `addr:10.0.0.53`, `dom:d3k9x0m2.cloudfront.net`

## INC-001: likely attack: several layers and stages (high, score 63)

2026-11-09 17:10:02Z to 2026-11-10 01:11:19Z. Layers: endpoint, identity, network. Stages: Initial Access → Execution → Persistence → Credential Access → Discovery.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-09 17:10:02Z | identity | log-lens | T1110.001 Credential Access | 283 failed sign-ins | srv-24 -> 203.0.113.35 |
| 2026-11-09 18:26:30Z | identity | log-lens | T1078 Initial Access | backup signed in after many failures from the same address | srv-24 user backup -> 203.0.113.35 |
| 2026-11-09 19:19:03Z | endpoint | file-sentry | T1098.004 Persistence | SSH: new key in /home/backup/.ssh/authorized_keys | srv-24 user backup |
| 2026-11-09 19:28:08Z | endpoint | file-sentry | T1053.003 Execution | Cron: new file etc/cron.d/sysupdate | srv-24 |
| 2026-11-10 01:11:19Z | network | wire-watch | T1046 Discovery | Network Service Discovery (Discovery) | 10.10.0.34 |

## INC-002: check: one strong signal (high, score 37)

2026-11-11 20:36:23Z to 2026-11-12 02:58:42Z. Layers: identity. Stages: Initial Access → Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-11 20:36:23Z | identity | access-audit | T1110.003 Credential Access | Password spray from 192.0.2.211: 23 accounts in 40 minutes | -> 192.0.2.211 |
| 2026-11-11 22:02:38Z | identity | access-audit | T1078 Initial Access | priya signed in from 192.0.2.211 during a spray | user priya -> 192.0.2.211 |
| 2026-11-12 02:58:42Z | identity | access-audit | T1621 Credential Access | priya approved an MFA prompt after 9 refusals | user priya -> 192.0.2.176 |

## INC-003: check: one strong signal (high, score 31)

2026-11-13 08:35:14Z to 2026-11-13 08:35:14Z. Layers: identity. Stages: Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-13 08:35:14Z | identity | access-audit | T1078 Initial Access | kofi signed in from two countries in 3 hours | user kofi -> 192.0.2.164 |

## INC-004: check: one strong signal (high, score 31)

2026-11-13 21:44:25Z to 2026-11-13 21:44:25Z. Layers: identity. Stages: Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-13 21:44:25Z | identity | access-audit | T1078 Initial Access | eli signed in from two countries in 3 hours | user eli -> 192.0.2.56 |

Weaknesses on the same machines that may have helped:

- web-guard: No Content-Security-Policy (lt-00)

## INC-005: low: weak signals only (medium, score 21)

2026-11-07 11:48:46Z to 2026-11-07 11:48:46Z. Layers: network. Stages: Exfiltration.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-07 11:48:46Z | network | packet-trail | T1048 Exfiltration | 10.20.0.23 sent 40 MB to a cloud backup service | 10.20.0.23 -> 10.0.0.3 |

## INC-006: low: weak signals only (medium, score 21)

2026-11-07 17:11:59Z to 2026-11-07 17:11:59Z. Layers: endpoint. Stages: Persistence.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-07 17:11:59Z | endpoint | file-sentry | T1543.002 Persistence | Systemd: changed file etc/systemd/system/snapd.service | web-36 |

## INC-007: low: weak signals only (medium, score 21)

2026-11-08 00:12:42Z to 2026-11-08 00:12:42Z. Layers: email. Stages: Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 00:12:42Z | email | mail-trace | T1566 Initial Access | Suspicious email: newsletter whose link text lies | user nora@acme.example -> 203.0.113.214 |

## INC-008: low: weak signals only (medium, score 21)

2026-11-08 00:57:23Z to 2026-11-08 00:57:23Z. Layers: identity. Stages: Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 00:57:23Z | identity | log-lens | T1110.001 Credential Access | 66 failed sign-ins | web-30 -> 198.51.100.31 |

## INC-009: low: weak signals only (medium, score 21)

2026-11-08 01:21:16Z to 2026-11-08 01:21:16Z. Layers: endpoint. Stages: Persistence.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 01:21:16Z | endpoint | file-sentry | T1543.002 Persistence | Systemd: changed file etc/systemd/system/snapd.service | lt-11 |

Weaknesses on the same machines that may have helped:

- dep-audit: django 3.2.0 has 31 known flaws (lt-11)

## INC-010: low: weak signals only (medium, score 21)

2026-11-08 01:23:35Z to 2026-11-08 01:23:35Z. Layers: endpoint. Stages: Persistence.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 01:23:35Z | endpoint | file-sentry | T1543.002 Persistence | Systemd: changed file etc/systemd/system/snapd.service | srv-29 |

## INC-011: low: weak signals only (medium, score 21)

2026-11-08 03:16:00Z to 2026-11-08 03:16:00Z. Layers: dns. Stages: Command And Control.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 03:16:00Z | dns | domain-sift | T1568.002 Command And Control | 10.20.0.31 looked up 11 machine-made-looking names | 10.20.0.31 -> 10.0.0.53 |

## INC-012: low: weak signals only (medium, score 21)

2026-11-08 04:33:38Z to 2026-11-08 04:33:38Z. Layers: dns. Stages: Command And Control.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 04:33:38Z | dns | domain-sift | T1568.002 Command And Control | 10.20.0.18 looked up 11 machine-made-looking names | 10.20.0.18 -> 10.0.0.53 |

## INC-013: low: weak signals only (medium, score 21)

2026-11-08 10:28:34Z to 2026-11-08 10:28:34Z. Layers: identity. Stages: Credential Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 10:28:34Z | identity | log-lens | T1110.001 Credential Access | 38 failed sign-ins | lt-34 -> 198.51.100.196 |

Weaknesses on the same machines that may have helped:

- secret-sweep: AWS key in deploy/config.yml (lt-34)

## INC-014: low: weak signals only (medium, score 21)

2026-11-08 13:28:15Z to 2026-11-08 13:28:15Z. Layers: identity. Stages: Initial Access.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 13:28:15Z | identity | access-audit | T1078 Initial Access | xin signed in from two countries in 3 hours | user xin -> 192.0.2.53 |

## INC-015: low: weak signals only (medium, score 21)

2026-11-08 14:58:07Z to 2026-11-08 14:58:07Z. Layers: dns. Stages: Command And Control.

| Time | Layer | Tool | ATT&CK | What | Who |
|---|---|---|---|---|---|
| 2026-11-08 14:58:07Z | dns | domain-sift | T1568.002 Command And Control | 10.30.0.24 looked up 11 machine-made-looking names | 10.30.0.24 -> 10.0.0.53 |

## Fix list

| Severity | Tool | Weakness | Where |
|---|---|---|---|
| high | secret-sweep | AWS key in deploy/config.yml | lt-09 |
| medium | harden-check | SSH allows password sign-in | srv-28 |

## Coverage

| Layer | Tools | Alerts in this input |
|---|---|---|
| network | Wire-Watch, Packet-Trail, Firewall-Lint | 7 |
| dns | Domain-Sift | 8 |
| email | Mail-Trace | 2 |
| endpoint | Safe-Triage, File-Sentry, Proc-Sentry, Host-Watch | 10 |
| host-config | Harden-Check | 2 |
| identity | Access-Audit, Log-Lens, Hop-Watch, Login-Shield, Vendor-Watch, Leak-Watch | 13 |
| web | Web-Guard, Front-Gate, Flood-Watch | 9 |
| code | Secret-Sweep, Data-Sweep | 3 |
| dependencies | Dep-Audit | 1 |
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
| [Wire-Watch](https://github.com/devadd2105-max/Wire-Watch) | network | flow records (CSV) | 0.90 F1 for the classifier (2 unseen test days) | The data is simulated; Beacons need history; Window-level, not packet-level |
| [Packet-Trail](https://github.com/devadd2105-max/Packet-Trail) | network | packet captures (pcap, pcapng) | 108/109 attacks found (on 40 held-out practice days) | Encrypted traffic (HTTPS, SSH) shows only sizes, timing and the TLS server name; TCP streams are rebuilt in order and stop at the first missing piece rather than guessing.; MPLS, pseudowire and most tunnels are not decoded. |
| [Firewall-Lint](https://github.com/devadd2105-max/Firewall-Lint) | network | firewall rules (iptables-save) | 0 claims disproved (of 1,993 on 100 held-out rulesets) | The verifier tests many packets, not every packet, so "0 disproved" is strong evidence, not proof.; Only the filter table is checked for mistakes; Interfaces are compared by name and + prefix only, so a rule hidden by an eth0 rule plus an eth1 rule is missed. |
| [Domain-Sift](https://github.com/devadd2105-max/Domain-Sift) | dns | DNS logs | 77% malware names caught (17 families, public test split) | Malware that builds names from a dictionary is mostly invisible to it; The normal names come from sites that chose to be on Chrome's HTTPS list, which leans towards government, company and personal sites; A 1% false-alarm rate per name is why it judges machines rather than single names |
| [Mail-Trace](https://github.com/devadd2105-max/Mail-Trace) | email | saved emails (.eml) | 623/623 phishing flagged (held-out practice emails) | The registrable part of a domain comes from a short built-in list, not the full public suffix list, so some country domains are grouped wrongly.; Only the top Authentication-Results line is trusted; ZIPs are listed but not opened, and other archives (RAR, 7z) are not looked into at all. |
| [Safe-Triage](https://github.com/devadd2105-max/Safe-Triage) | endpoint | Windows programs (PE files), never run | 24/24 real Windows files where the parser matches pefile (sections, imports, entry point) | DebuggerCheck is noisy; Imports can be hidden; No real malware was used |
| [File-Sentry](https://github.com/devadd2105-max/File-Sentry) | endpoint | file system snapshots and changes | 181/190 held-out attacks caught (19 ATT&CK techniques) | Keep the baseline where the machine cannot change it; It only sees files; The watch list covers the common Linux places, not every one: other shells, Git hooks, Python start-up files and browser extensions are not on it. |
| [Harden-Check](https://github.com/devadd2105-max/Harden-Check) | host-config | a Linux machine's settings | 19,000/19,000 SSH settings match sshd -T (1,000 held-out random configs) | It reads settings; it does not test them; PAM @include lines are not followed, and only common-auth, system-auth and password-auth are read.; Kernel defaults differ between distributions and kernel builds |
| [Access-Audit](https://github.com/devadd2105-max/Access-Audit) | identity | sign-in logs and account lists | 204/204 planted attacks caught (held-out practice organisations) | Misses: slow spray: one guess every 50 minutes for a day; Misses: spray from 30 addresses, one guess each; Misses: stolen password used through a proxy in the same city |
| [Log-Lens](https://github.com/devadd2105-max/Log-Lens) | identity | SSH and web server logs | 0 false alarms across all five techniques (10 days not used to write the rules) | The simulator and the rules share a blind spot; Signatures also flag harmless text; One change was made after testing |
| [Hop-Watch](https://github.com/devadd2105-max/Hop-Watch) | identity | Windows events, SSH and network logs between machines | 359/367 planted attacks caught (100 held-out practice weeks) | It reads saved logs after the fact; What it sees depends on logging; Learning assumes the first days are clean |
| [Secret-Sweep](https://github.com/devadd2105-max/Secret-Sweep) | code | code and config files | 1,434/1,434 planted secrets found (100 held-out practice projects) | It reads text only; It cannot tell whether a key still works; It finds secrets someone left by mistake |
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
