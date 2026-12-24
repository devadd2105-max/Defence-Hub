# Leak-Watch

Finds passwords that are already in breach data, reused across sites, or too short. The password never leaves your machine: only the first five characters of its SHA-1 hash go to the free [Pwned Passwords](https://haveibeenpwned.com/Passwords) service, which sends back every match for them. Python 3.10+, no other packages.

```
python3 -m leakwatch
python3 -m leakwatch --export logins.csv
```

This copy lives in Defence-Hub. The tool also has [its own repository](https://github.com/devadd2105-max/Leak-Watch).

## Limits
- It cannot see whether your email address or personal details are being sold. It only checks passwords.
- A password that is not listed can still be stolen or guessed.
- A password manager's export holds everything in plain text. Delete it straight after, and never commit it.
