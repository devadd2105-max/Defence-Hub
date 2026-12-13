## Coverage

| Layer | Tools | Alerts in this input |
|---|---|---|
| network | Wire-Watch, Packet-Trail, Firewall-Lint |  |
| dns | Domain-Sift |  |
| email | Mail-Trace |  |
| endpoint | Safe-Triage, File-Sentry |  |
| host-config | Harden-Check |  |
| identity | Access-Audit, Log-Lens, Hop-Watch, Login-Shield |  |
| web | Web-Guard, Front-Gate |  |
| code | Secret-Sweep |  |
| dependencies | Dep-Audit |  |
| intel | ATTACK-Assistant |  |
| response | Reflex |  |

| ATT&CK stage | Tools that detect it | Tools that find weaknesses it uses |
|---|---|---|
| Reconnaissance | Front-Gate, Log-Lens | - |
| Resource Development | Mail-Trace | - |
| Initial Access | Access-Audit, Front-Gate, Hop-Watch, Log-Lens, Login-Shield, Mail-Trace | Dep-Audit, Harden-Check |
| Execution | File-Sentry, Front-Gate, Hop-Watch | Harden-Check |
| Persistence | Access-Audit, File-Sentry, Hop-Watch, Log-Lens, Login-Shield | Harden-Check |
| Privilege Escalation | Access-Audit, File-Sentry, Hop-Watch, Log-Lens, Login-Shield, Safe-Triage | Harden-Check |
| Stealth | Access-Audit, File-Sentry, Hop-Watch, Log-Lens, Login-Shield, Mail-Trace, Safe-Triage | Harden-Check |
| Defense Impairment | File-Sentry | Harden-Check, Web-Guard |
| Credential Access | Access-Audit, File-Sentry, Hop-Watch, Log-Lens, Login-Shield, Packet-Trail, Wire-Watch | Harden-Check, Secret-Sweep, Web-Guard |
| Discovery | Front-Gate, Packet-Trail, Wire-Watch | Harden-Check |
| Lateral Movement | Hop-Watch | Harden-Check |
| Collection | Packet-Trail | Harden-Check, Web-Guard |
| Command And Control | Domain-Sift, File-Sentry, Packet-Trail, Wire-Watch | Harden-Check |
| Exfiltration | Packet-Trail, Wire-Watch | - |
| Impact | File-Sentry | Harden-Check |

Stops attacks while they happen:

- **Front-Gate**: web attacks, refused before they reach the site
- **Login-Shield**: password guessing, blocked at the server's firewall after the line is crossed
- **Reflex**: any tool's high alert, turned into a firewall block or a locked account within seconds

Not covered by any tool:

- **recovery**: Nothing checks that backups exist, are kept offline or can be restored. Ransomware is detected (File-Sentry) but not recovered from.
- **cloud**: Cloud accounts and their settings (storage buckets, security groups, IAM roles) are not read.
- **mobile**: Phones and tablets are not covered.
- **people**: Training, phishing drills and reporting habits are outside what software can check.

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
