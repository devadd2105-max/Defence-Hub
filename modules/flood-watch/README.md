# Flood-Watch

Spots request floods in Nginx or Apache access logs: one address sending too much, or a surge from many. Python 3.10+, no other packages.

```
python3 -m floodwatch samples/access.log
```

## Limits
- It reports after reading the log. It blocks nothing.
- A flood large enough to fill your connection has to be absorbed by your provider, not by your server.
