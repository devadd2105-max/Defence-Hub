# Incident report: personal records

> Sample from a practice run against an invented shop with invented customers.

- Visitors seen: 16. Visitors that had records held back: 9.
- Record sends let through, all visitors: 120 (an upper count of what may have left).
- Record sends held back: 2000.

| Address | First seen | Last seen | Requests | Records sent | Held back | Pages | Browser or program |
|---|---|---|---|---|---|---|---|
| 11.1.5.1 | 2026-12-24 03:52:47 UTC | 2026-12-24 03:52:50 UTC | 2 | 0 | 500 | /, /search | - |
| 11.1.9.1 | 2026-12-24 03:53:05 UTC | 2026-12-24 03:53:10 UTC | 10 | 0 | 500 | /, /admin/export | - |
| 11.1.10.1 | 2026-12-24 03:53:10 UTC | 2026-12-24 03:53:13 UTC | 3 | 0 | 500 | /, /admin/export | - |
| 11.1.6.1 | 2026-12-24 03:52:50 UTC | 2026-12-24 03:52:50 UTC | 120 | 20 | 100 | /api/customer | - |
| 11.1.7.1 | 2026-12-24 03:52:53 UTC | 2026-12-24 03:52:57 UTC | 101 | 20 | 80 | /, /api/customer | - |
| 11.1.7.2 | 2026-12-24 03:52:53 UTC | 2026-12-24 03:52:54 UTC | 100 | 20 | 80 | /api/customer | - |
| 11.1.7.3 | 2026-12-24 03:52:54 UTC | 2026-12-24 03:52:54 UTC | 100 | 20 | 80 | /api/customer | - |
| 11.1.7.4 | 2026-12-24 03:52:54 UTC | 2026-12-24 03:52:54 UTC | 100 | 20 | 80 | /api/customer | - |
| 11.1.7.5 | 2026-12-24 03:52:54 UTC | 2026-12-24 03:52:54 UTC | 100 | 20 | 80 | /api/customer | - |

## Who did it

The logs show addresses and programs, not people. An address can be a relay, a shared network or a hijacked machine, so this report does not name anyone. Give it to the police and your provider, who can ask for more.

## What to do now

1. Keep the logs and this report unchanged.
2. Fix the page that returned the records, and change any password that may have been used.
3. Assess whether the breach must be notified under the PDPA: likely significant harm, or 500 or more people. If so, tell the PDPC within 3 calendar days of that assessment, and affected people where significant harm is likely.

*This report is private until you choose to share it.*
