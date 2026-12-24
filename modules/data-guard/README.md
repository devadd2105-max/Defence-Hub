# Data-Guard

The other tools judge what comes in. This one watches what goes out. It sits in front of a site, counts the personal records (email addresses, NRIC numbers, card numbers) in every reply, and when too many would leave it takes the smallest step that stops it:

1. hold back that one reply and block that visitor, or
2. pause record-bearing replies for everyone, while pages without records keep working.

Python 3.10+, no other packages.

```
python3 -m dataguard serve --backend http://127.0.0.1:8000 --listen 127.0.0.1:8001
python3 -m dataguard learn ledger.jsonl > limits.json
python3 -m dataguard report ledger.jsonl > incident.md
```

Run it between Front-Gate and the site. The defaults allow 20 people's records per visitor and 100 across all visitors in an hour. `learn` sets both from your own normal traffic; learn only from days you trust, then restart with `--config limits.json`.

## Limits
- One email and one ID number are counted as one person, because a reply does not say whose is whose. Pages holding only emails and pages holding only ID numbers can together pass more people than the limit.
- Reply bodies and reply headers are checked. Replies over 10 MB are held back, records or not.
- `learn` counts a record each time it is shown, so it can set limits higher than needed. Read them before using them.
- An attacker who stays under the limits still gets those records. In the lab, 100 got out before the pause.
- Records that are encoded, encrypted or in a format it does not recognise (names and addresses alone, for example) pass unseen.
- A real bulk export by a member of staff is held too. Serve that page another way or raise the limit.
- Blocks are kept in memory and clear on restart.
- It works on plain HTTP behind your TLS endpoint, and was tested only against a practice site on one machine.
