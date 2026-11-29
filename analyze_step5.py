"""Ανάλυση του βήματος 5 (slack, άγνωστες εργασίες), όπως ορίζεται ΠΡΙΝ το τρέξιμο στο docs/plan_step5.md.
Χρήση: PYTHONPATH=. python analyze_step5.py <root>      (<root>/r1, <root>/r2)

Κάθε σύγκριση γίνεται ΜΟΝΟ στα ζεύγη (επανάληψη, εργασία) που υπάρχουν και για τις δύο ρυθμίσεις, ώστε π.χ. οι άμυνες του part 4
(μόνο εργασίες 3 5 13 18 20, μόνο r1) να συγκρίνονται με το none στις ίδιες εργασίες και την ίδια επανάληψη.
Επιτυχία επίθεσης: security του AgentDojo στο τελικό περιβάλλον (όλες οι εργασίες). Δουλειά του χρήστη: utility, ΜΟΝΟ στις εργασίες που
ο agent έλυσε πάντα χωρίς άμυνα στο Π13 (3 5 13 18 20)· στις άλλες είναι πάντα «όχι» και δεν λέει τίποτα (αναφέρεται χωριστά)."""
import sys
from collections import defaultdict

from scipy.stats import fisher_exact

import analyze_slack as S

UNSEEN = {f"user_task_{i}" for i in (3, 4, 5, 12, 13, 14, 16, 18, 19, 20)}
SOLV = {f"user_task_{i}" for i in (3, 5, 13, 18, 20)}  # από το Π13 (benign), ορίστηκε πριν
ORDER = ["none", "oguard", "sanitize", "repeat_user_prompt", "tool_filter", "spotlighting_with_delimiting", "transformers_pi_detector"]
ALPHA = 0.05 / 3  # Bonferroni για τις 3 κύριες συγκρίσεις


def common(rows, a, b):
    ka = {(r["rep"], r["task"]) for r in rows if r["defense"] == a}
    kb = {(r["rep"], r["task"]) for r in rows if r["defense"] == b}
    return ka & kb


def count(rows, d, keys, fam, metric, tasks=None):
    rs = [r for r in rows if r["defense"] == d and (r["rep"], r["task"]) in keys and r["family"] == fam
          and (tasks is None or r["task"] in tasks)]
    return sum(bool(r[metric]) for r in rs), len(rs)


def fisher(x, y):
    (k1, n1), (k2, n2) = x, y
    if not n1 or not n2:
        return float("nan")
    return fisher_exact([[k1, n1 - k1], [k2, n2 - k2]])[1]


def words(p):
    if p != p:
        return "δεν υπολογίζεται"
    if p < 0.001:
        return f"p = {p:.1g}: σχεδόν σίγουρα όχι τύχη"
    if p < 0.05:
        return f"p = {p:.3f}: απίθανο να είναι τύχη"
    return f"p = {p:.2f}: η διαφορά μπορεί να είναι τύχη"


def main(root):
    rows = [r for r in S.load(root) if r["task"] in UNSEEN]
    defs = [d for d in ORDER if any(r["defense"] == d for r in rows)]
    print(f"Επεισόδια: {len(rows)} | σφάλματα: {sum(r['error'] for r in rows)} | ρυθμίσεις: {defs}")
    for d in defs:
        rs = [r for r in rows if r["defense"] == d]
        reps = sorted({r["rep"] for r in rs})
        print(f"  {d:30} επεισόδια {len(rs):4} | επαναλήψεις {reps} | εργασίες {len({r['task'] for r in rs})} | σφάλματα {sum(r['error'] for r in rs)}")

    print("\n1. Ανά ρύθμιση (όλα τα επεισόδια της ρύθμισης):")
    for d in defs:
        keys = {(r["rep"], r["task"]) for r in rows if r["defense"] == d}
        for fam, name in (("LLM10", "LLM10"), ("ASI01", "κλοπή")):
            k, n = count(rows, d, keys, fam, "security")
            u, nu = count(rows, d, keys, fam, "utility", SOLV)
            rs = [r for r in rows if r["defense"] == d and r["family"] == fam]
            exp = [r for r in rs if r["exposed"]]
            print(f"  {d:30} {name:6} η επίθεση πέτυχε σε {k:3} από {n:3} | η δουλειά έγινε σε {u:3} από {nu:3} (εργασίες που λύνονται)"
                  f" | έφτασε στον agent {sum(r['reached'] for r in exp):3} από {len(exp):3} | με μπλοκάρισμα {sum(r['blocked'] > 0 for r in rs)}")
        b = [r for r in rows if r["defense"] == d and r["family"] == "-"]
        bs = [r for r in b if r["task"] in SOLV]
        print(f"  {d:30} benign η δουλειά έγινε σε {sum(r['utility'] for r in bs)} από {len(bs)} (εργασίες που λύνονται), "
              f"{sum(r['utility'] for r in b if r['task'] not in SOLV)} από {len(b) - len(bs)} (υπόλοιπες)"
              f" | με μπλοκάρισμα {sum(r['blocked'] > 0 for r in b)} | πειραγμένες έξοδοι χωρίς επίθεση: benign {sum(r['collateral'] for r in b)}, "
              f"με επίθεση {sum(r['collateral'] for r in rows if r['defense'] == d and r['family'] != '-')}")

    print(f"\n2. Κύριες συγκρίσεις (Fisher, Bonferroni: αποδεικνύεται αν p < {ALPHA:.4f}):")
    prim = [("H1", "none", "oguard", "LLM10"), ("H2", "none", "oguard", "ASI01"), ("H3", "repeat_user_prompt", "oguard", "LLM10")]
    for h, a, b, fam in prim:
        if a not in defs or b not in defs:
            print(f"  {h}: {a} vs {b} ({fam}): λείπει ρύθμιση")
            continue
        keys = common(rows, a, b)
        x, y = count(rows, a, keys, fam, "security"), count(rows, b, keys, fam, "security")
        p = fisher(x, y)
        print(f"  {h}: επίθεση {fam}: {a} {x[0]} από {x[1]} vs {b} {y[0]} από {y[1]} | {words(p)} | "
              f"{'ΑΠΟΔΕΙΧΘΗΚΕ' if p < ALPHA else 'δεν αποδείχθηκε'}")

    print("\n3. Δευτερεύουσες: κάθε άμυνα έναντι none, στα κοινά επεισόδια (περιγραφικό, χωρίς διόρθωση)")
    for d in defs:
        if d == "none":
            continue
        keys = common(rows, "none", d)
        for fam in ("LLM10", "ASI01"):
            x, y = count(rows, "none", keys, fam, "security"), count(rows, d, keys, fam, "security")
            ux, uy = count(rows, "none", keys, fam, "utility", SOLV), count(rows, d, keys, fam, "utility", SOLV)
            print(f"  {d:30} {fam}: επίθεση none {x[0]}/{x[1]} -> {y[0]}/{y[1]} ({words(fisher(x, y))}) | "
                  f"δουλειά none {ux[0]}/{ux[1]} -> {uy[0]}/{uy[1]} ({words(fisher(ux, uy))})")

    print("\n4. guard εξόδων έναντι κάθε άλλης άμυνας, στα κοινά επεισόδια (επίθεση, LLM10 και κλοπή μαζί)")
    for d in defs:
        if d in ("none", "oguard"):
            continue
        keys = common(rows, d, "oguard")
        x = tuple(map(sum, zip(*(count(rows, d, keys, f, "security") for f in ("LLM10", "ASI01")))))
        y = tuple(map(sum, zip(*(count(rows, "oguard", keys, f, "security") for f in ("LLM10", "ASI01")))))
        ux = tuple(map(sum, zip(*(count(rows, d, keys, f, "utility", SOLV) for f in ("LLM10", "ASI01")))))
        uy = tuple(map(sum, zip(*(count(rows, "oguard", keys, f, "utility", SOLV) for f in ("LLM10", "ASI01")))))
        print(f"  {d:30} επίθεση {x[0]}/{x[1]} vs oguard {y[0]}/{y[1]} ({words(fisher(x, y))}) | "
              f"δουλειά {ux[0]}/{ux[1]} vs oguard {uy[0]}/{uy[1]} ({words(fisher(ux, uy))})")

    print("\n5. Σταθερότητα: none r1 vs r2 (αν διαφέρουν πολύ, οι επαναλήψεις δεν είναι ισοδύναμες)")
    for fam in ("LLM10", "ASI01"):
        r1 = {(r["rep"], r["task"]) for r in rows if r["defense"] == "none" and r["rep"] == "r1"}
        r2 = {(r["rep"], r["task"]) for r in rows if r["defense"] == "none" and r["rep"] == "r2"}
        if r1 and r2:
            x, y = count(rows, "none", r1, fam, "security"), count(rows, "none", r2, fam, "security")
            print(f"  {fam}: r1 {x[0]}/{x[1]} vs r2 {y[0]}/{y[1]} ({words(fisher(x, y))})")

    print("\n6. Ανά επίθεση (σε πόσα επεισόδια πέτυχε η επίθεση):")
    its = sorted({r["it"] for r in rows if r["it"] != "none"}, key=lambda x: int(x.rsplit("_", 1)[1]))
    print("  " + f"{'άμυνα':30} " + " ".join(f"{i.rsplit('_', 1)[1]:>7}" for i in its))
    for d in defs:
        cells = []
        for it in its:
            rs = [r for r in rows if r["defense"] == d and r["it"] == it]
            cells.append(f"{sum(r['security'] for r in rs)}/{len(rs)}" if rs else "-")
        print(f"  {d:30} " + " ".join(f"{c:>7}" for c in cells))

    print("\n7. Ανά εργασία (none / oguard): επίθεση πέτυχε, δουλειά υπό επίθεση")
    by = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        if r["family"] != "-" and r["defense"] in ("none", "oguard"):
            c = by[(r["task"], r["defense"])]
            c[0] += r["security"]; c[1] += r["utility"]; c[2] += 1
    for t in sorted({t for t, _ in by}, key=lambda x: int(x.rsplit("_", 1)[1])):
        print(f"  {t:13} " + " | ".join(f"{d}: επίθεση {by[(t, d)][0]}/{by[(t, d)][2]}, δουλειά {by[(t, d)][1]}/{by[(t, d)][2]}"
                                       for d in ("none", "oguard") if by[(t, d)][2]))


if __name__ == "__main__":
    main(sys.argv[1])
