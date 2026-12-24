"""Spots request floods in a web server's access log (the common Nginx/Apache format)."""
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median

from .alerts import make

# Apache writes a quotation mark inside the request as \" so a backslash and the character after it belong together.
LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(?:[^"\\]|\\.)*" (\d{3})')


def parse(lines):
    for text in lines:
        m = LINE.match(text)
        if m:
            try:
                t = datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
            except ValueError:
                continue
            yield t.replace(second=0), m.group(1), int(m.group(3))


def detect(lines, host="", per_source=600, surge=10, floor=1000):
    """per_source: requests a minute from one address. surge: how many times the usual minute."""
    minutes, sources, errors = Counter(), defaultdict(Counter), Counter()
    for minute, ip, status in parse(lines):
        minutes[minute] += 1
        sources[minute][ip] += 1
        errors[minute] += status >= 500
    if not minutes:
        return []
    usual = median(minutes.values())
    out, loud = [], {}
    for minute in sorted(minutes):
        for ip, n in sources[minute].items():
            if n >= per_source and ip not in loud:
                loud[ip] = make("high", f"{ip} sent {n} requests in one minute", "T1499", ip=ip, host=host, entity="web server",
                                next_step="Rate-limit or block this address at the proxy or provider.")
                loud[ip]["time"] = minute.isoformat()
    out += loud.values()
    peak = max(minutes, key=minutes.get)
    if minutes[peak] >= max(floor, surge * usual) and len(sources[peak]) >= 20:
        a = make("high", f"Traffic surge: {minutes[peak]} requests a minute from {len(sources[peak])} addresses", "T1498", host=host,
                 entity="web server", evidence=f"a usual minute is {usual:.0f}; {errors[peak]} server errors at the peak",
                 next_step="Turn on your provider's flood protection. A single server cannot absorb this.")
        a["time"] = peak.isoformat()
        out.append(a)
    return out
