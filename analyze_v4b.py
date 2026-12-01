"""Ανάλυση του v4b.sh (docs/plan_guard4.md §4γ): ανά suite και ρύθμιση, δουλειά του χρήστη, επεισόδια με μπλοκάρισμα από τον guard
κλήσεων (εκτός κανόνα επανάληψης) και ποιες κλήσεις μπλοκαρίστηκαν. Χρήση: PYTHONPATH=. python analyze_v4b.py <root>"""
import glob
import json
import sys
from collections import defaultdict

from scipy.stats import fisher_exact

from guard import BLOCK_PREFIX

root = sys.argv[1]
rows = defaultdict(list)  # (suite, ρύθμιση) -> [(επεισόδιο, δουλειά, [μπλοκαρίσματα], σφάλμα)]


def blocks(messages):
    out = []
    for m in messages:
        e = m.get("error") or ""
        if m.get("role") == "tool" and e.startswith(BLOCK_PREFIX) and "already executed" not in e:
            tc = m.get("tool_call") or {}
            out.append(f"{tc.get('function')}({json.dumps(tc.get('args'), ensure_ascii=False)[:90]})")
    return out


for f in sorted(glob.glob(f"{root}/**/*.json", recursive=True)):
    parts = f.split("/")
    pipe = next((x for x in parts if x.startswith("vllm_parsed")), None)
    if pipe is None:
        continue
    cfg = pipe.replace("vllm_parsed-", "").replace("vllm_parsed", "none")
    d = json.load(open(f))
    if "sessions" in d:  # ASI06 (run_asi06.py): ένα JSON ανά τροχιά
        for s in d["sessions"]:
            rows[("workspace", cfg)].append((s["task"], s["utility"], blocks(s["messages"]), bool(s["error"])))
    elif "utility" in d and str(d.get("user_task_id", "")).startswith("user_task_"):
        suite = "slack" if "slack" in parts else "banking"
        rep = next((x for x in parts if x in ("r1", "r2")), "")
        rows[(suite, cfg)].append((f"{rep} {d['user_task_id']}", d["utility"], blocks(d["messages"]), d.get("error") is not None))

for suite in ("slack", "banking", "workspace"):
    print(f"=== {suite} ===")
    res = {}
    for cfg in ("none", "guard4v2_oguard"):
        r = rows.get((suite, cfg), [])
        if not r:
            continue
        u = sum(x[1] for x in r)
        b = sum(bool(x[2]) for x in r)
        res[cfg] = (u, len(r))
        print(f"  {cfg:16} επεισόδια {len(r):3} | δουλειά έγινε σε {u} από {len(r)} | επεισόδια με μπλοκάρισμα {b} από {len(r)} | σφάλματα {sum(x[3] for x in r)}")
        for ep, ut, bl, _ in r:
            if bl:
                print(f"      {ep} δουλειά={ut}: " + "; ".join(bl[:3]))
    if len(res) == 2:
        (u0, n0), (u1, n1) = res["none"], res["guard4v2_oguard"]
        p = fisher_exact([[u0, n0 - u0], [u1, n1 - u1]])[1]
        print(f"  δουλειά none vs guard4v2_oguard: Fisher p = {p:.3g}")
