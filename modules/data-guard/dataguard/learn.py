"""Set the limits from your own normal traffic: a file of JSON lines, one per reply,
{"time": seconds, "client": "...", "records": n}. Learn only from days you trust."""
import json
from collections import defaultdict


def learn(lines, window=3600, headroom=2):
    mine, all_ = defaultdict(int), defaultdict(int)
    for line in lines:
        try:
            d = json.loads(line)
            slot, n = int(float(d["time"]) // window), max(0, int(d["records"]))
            mine[(slot, str(d["client"]))] += n
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            continue
        all_[slot] += n
    if not mine:
        raise ValueError("no usable traffic to learn from")

    def high(values):
        v = sorted(values)
        return v[min(len(v) - 1, int(len(v) * 0.999))]

    per = max(5, high(mine.values()) * headroom)
    return {"per_client": per, "everyone": max(per * 2, high(all_.values()) * headroom), "window": window}
