# Drill scoreboard

Written by `drill.py`. These drills were written by the same author as the tools, so they show that the tools work as designed, not that they would stop a real attacker.

| Tool | Drill | Expected | Result |
|---|---|---|---|
| proc-sentry | A downloaded program is run from a temporary folder | caught | caught |
| proc-sentry | A script dropped in a temporary folder is run | caught | caught |
| proc-sentry | A web server starts a shell | caught | caught |
| proc-sentry | A download is piped into a shell | caught | caught |
| proc-sentry | A temporary program wires a shell to the network | caught | caught |
| proc-sentry | A new listening port opens | caught | caught |
| proc-sentry | Attacker code runs inside a trusted interpreter | missed | missed |
| proc-sentry | A renamed program runs from an ordinary folder | missed | missed |
| backup-check | The backup holds encrypted files | caught | caught |
| cloud-lint | A public bucket and an open SSH port in an export | caught | caught |
| live-watch | The alerts from these drills are joined into an incident | caught | caught |

Caught 9 of 9 drills the tools should catch. Known blind spots: 2; 2 missed, 0 caught.
