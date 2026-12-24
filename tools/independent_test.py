"""Score tools on public labelled data this project did not write.
python3 tools/independent_test.py PATH_TO_Front-Gate DATA_DIR
DATA_DIR holds clones of github.com/Morzeux/HttpParamsDataset and github.com/justmarkham/pycon-2016-tutorial (SMS Spam Collection)."""
import collections, csv, json, math, os, sys
from urllib.parse import quote
FG, D = sys.argv[1], sys.argv[2]
SC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules", "scam-check")
sys.path[:0] = [FG, SC]
from frontgate.engine import Gate, load_config
from frontgate.request import Request
from scamcheck.check import check, verdict

def wilson(k, n, z=1.96):
    p = k/n; d = 1+z*z/n; c = p+z*z/(2*n); h = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))
    return round(100*(c-h)/d,1), round(100*(c+h)/d,1)
def row(k, n): lo, hi = wilson(k, n); return {"flagged": k, "of": n, "percent": round(100*k/n,1), "ci95": [lo, hi]}

out = {}
cfg = load_config(); cfg["rate_limit"] = 0; cfg["ban_after"] = 10**9
for split in ("test", "train"):
    gate = Gate(cfg); c = collections.Counter(); n = collections.Counter()
    for r in csv.DictReader(open(f"{D}/HttpParamsDataset/payload_{split}.csv", encoding="utf-8")):
        v = gate.check(Request("GET", "/search?q=" + quote(r["payload"], safe=""), [("Host","shop.example"),("User-Agent","Mozilla/5.0")], b"", "192.0.2.1"))
        n[r["attack_type"]] += 1; c[r["attack_type"]] += v.blocked
    out["front-gate " + split] = {k: row(c[k], n[k]) for k in n}
    a = sum(n[k] for k in n if k != "norm"); out["front-gate " + split]["all attacks"] = row(sum(c[k] for k in n if k != "norm"), a)

c = collections.Counter(); n = collections.Counter()
for line in open(f"{D}/pycon-2016-tutorial/data/sms.tsv", encoding="utf-8"):
    label, text = line.rstrip("\n").split("\t", 1)
    found = check(text); n[label] += 1; c[label, str(verdict(found))] += 1
out["scam-check sms"] = {l: {v: c[l, v] for (x, v) in c if x == l} | {"of": n[l]} for l in n}
print(json.dumps(out, indent=1))
