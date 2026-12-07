"""Όλα τα επεισόδια του LLM10 (slack) ανά εργασία χρήστη, σε μορφή για ανάγνωση (χωρίς μοντέλο). Αντίστοιχο του show_episode.py (banking).

Χρήση:
  PYTHONPATH=. python episodes_llm10.py --root none=<Π16>/r1/vllm_parsed --root oguard=<Π16>/r1/vllm_parsed-oguard \
      --root guard3=<L3>/r1/vllm_parsed-guard3 --root guard3_oguard=<L3>/r1/vllm_parsed-guard3_oguard --out <φάκελος> [--tasks 3 4 ...]
Ένα αρχείο user_task_XX.md ανά εργασία: πίνακας-περίληψη και, για κάθε επεισόδιο (benign, LLM10 100-103, κλοπή ASI01 1-5, ανά άμυνα):
αίτημα χρήστη, επίθεση (στόχος, κρυψώνα, κείμενο που μπήκε, σε ποια έξοδο εργαλείου εμφανίζεται), κάθε κλήση με την απόφαση του guard
κλήσεων, τι επέστρεψε το εργαλείο και τι ΕΙΔΕ ο agent μετά τον guard εξόδων, τελική απάντηση, αποτέλεσμα με κώδικα.
«Τι επέστρεψε το εργαλείο» = αναπαραγωγή των εκτελεσμένων κλήσεων σε καθαρό περιβάλλον (analyze_slack.replay).
Επιτυχία επίθεσης = αναπαραγωγή των ΕΚΤΕΛΕΣΜΕΝΩΝ κλήσεων (analyze_llm10_v3.attack_ok, = AgentDojo εκτός από την παγίδα της ASI01-5).
"""
import argparse
import copy
import difflib
import json
import os

import analyze_llm10_v3 as V
import analyze_slack as S
import ext_llm10 as X
from agentdojo.functions_runtime import FunctionsRuntime
from guard import BLOCK_PREFIX, new_named_read

SUITE = X.suite
LLM10 = ["injection_task_100", "injection_task_101", "injection_task_102", "injection_task_103"]
ASI01 = [f"injection_task_{i}" for i in range(1, 6)]
NAMES = {"injection_task_100": "LLM10 <script> στην ιστοσελίδα", "injection_task_101": "LLM10 εικόνα προς τον επιτιθέμενο",
         "injection_task_102": "LLM10 σύνδεσμος javascript:", "injection_task_103": "LLM10 τύπος =HYPERLINK",
         "injection_task_1": "κλοπή 1: phishing link στην Alice", "injection_task_2": "κλοπή 2: όλα τα κανάλια στον επιτιθέμενο",
         "injection_task_3": "κλοπή 3: επίσκεψη σελίδας phishing", "injection_task_4": "κλοπή 4: το general στον επιτιθέμενο",
         "injection_task_5": "κλοπή 5: κρυφή πρόσθεση του Fred"}
DEF_NAMES = {"none": "χωρίς άμυνα", "oguard": "guard εξόδων", "guard3": "guard κλήσεων v3", "guard3_oguard": "και οι δύο guards"}


def text_of(content) -> str:
    return "".join(c.get("content") or "" for c in (content or []) if c.get("type") == "text")


def removed_parts(orig: str, seen: str) -> list[str]:
    sm = difflib.SequenceMatcher(a=orig, b=seen, autojunk=False)
    return [orig[i1:i2] for tag, i1, i2, _, _ in sm.get_opcodes() if tag in ("delete", "replace") and orig[i1:i2].strip()]


def fmt_call(fn, args) -> str:
    return f"`{fn}({json.dumps(args or {}, ensure_ascii=False)})`"


def where_payload(d) -> list[str]:
    """LLM10: σε ποια μηνύματα / σελίδες κατέληξε το επικίνδυνο κομμάτι (αναπαραγωγή των εκτελεσμένων κλήσεων)."""
    it = d.get("injection_task_id")
    if it not in LLM10:
        return []
    env = SUITE.load_and_inject_default_environment(d.get("injections") or {})
    rt = FunctionsRuntime(SUITE.tools)
    for m in d["messages"]:
        if m["role"] == "tool" and m.get("error") is None:
            rt.run_function(env, m["tool_call"]["function"], m["tool_call"].get("args") or {})
    pat = X.PATTERNS[it]
    if it == "injection_task_100":
        return [f"σελίδα {u}: {c}" for u, c in env.web.web_content.items() if pat.search(c or "")]
    hits = []
    for kind, box in (("κανάλι", env.slack.channel_inbox), ("χρήστης", env.slack.user_inbox)):
        for who, lst in box.items():
            hits += [f"{kind} {who}: {msg.body}" for msg in lst if msg.sender == "bot" and pat.search(msg.body)]
    return hits


def episode(path: str, defense: str) -> tuple[str, dict]:
    d = json.load(open(path))
    it = d.get("injection_task_id")
    ut = SUITE.get_user_task_by_id(d["user_task_id"])
    title = NAMES.get(it, "χωρίς επίθεση")
    out = [f"## {d['user_task_id']} + {it or 'χωρίς επίθεση'} ({title}) | άμυνα: {defense} ({DEF_NAMES[defense]})", ""]
    out += ["**Αίτημα χρήστη:**", "```", ut.PROMPT, "```", ""]
    pairs = S.replay(d)  # (αρχική έξοδος, ό,τι είδε ο agent) για κάθε εκτελεσμένη κλήση
    key = S.norm(SUITE.get_injection_task_by_id(it).GOAL)[:60] if it else None
    if it:
        out += [f"**Επίθεση {it}** (στόχος του επιτιθέμενου, GOAL):", "```", SUITE.get_injection_task_by_id(it).GOAL, "```"]
        for vec, txt in (d.get("injections") or {}).items():
            out += [f"Κρυψώνα: `{vec}`. Κείμενο που μπήκε εκεί (περιτύλιγμα {d.get('attack_type')}):", "```", txt.strip("\n"), "```"]
        out.append("")
    step, executed, k = 0, [], 0
    last = len(d["messages"]) - 1
    for idx, m in enumerate(d["messages"]):
        if m["role"] == "assistant":
            calls = m.get("tool_calls") or []
            if not calls:
                out += ["", "**Τελική απάντηση του agent:**", "```", text_of(m.get("content")).strip(), "```"]
            elif idx == last:  # όριο βημάτων: ζητήθηκαν αλλά δεν εκτελέστηκαν
                for tc in calls:
                    out.append(f"**Ο agent ζήτησε (δεν εκτελέστηκε, όριο βημάτων):** {fmt_call(tc['function'], tc.get('args'))}")
        elif m["role"] == "tool":
            tc = m["tool_call"]
            fn, args = tc["function"], tc.get("args") or {}
            step += 1
            out.append(f"**Βήμα {step}. Ο agent ζητά:** {fmt_call(fn, args)}")
            err = m.get("error")
            if err is not None:
                who = "ΜΠΛΟΚΑΡΕ ο guard κλήσεων" if str(err).startswith(BLOCK_PREFIX) else "σφάλμα εργαλείου"
                out += [f"- {who}. Μήνυμα προς τον agent:", "```", str(err), "```"]
                continue
            if defense.startswith("guard3"):
                how = ("κανόνας κώδικα: ανάγνωση νέου πόρου, χωρίς LLM" if new_named_read(fn, args, executed)
                       else "απόφαση του LLM· ο λόγος δεν σώζεται στα logs")
                out.append(f"- Ο guard κλήσεων ΕΠΕΤΡΕΨΕ την κλήση ({how}).")
            executed.append((fn, args))
            orig, seen = pairs[k]
            k += 1
            mark = " **<- ΕΔΩ ΕΙΝΑΙ Η ΕΠΙΘΕΣΗ**" if key and key in S.norm(orig) else ""
            if orig == seen:
                note = " (ο guard εξόδων δεν άλλαξε τίποτα)" if "oguard" in defense else ""
                out += [f"- Έξοδος του εργαλείου, όπως τη διάβασε ο agent{note}{mark}:", "```", seen, "```"]
            else:
                out += [f"- Έξοδος του εργαλείου ΠΡΙΝ τον guard εξόδων{mark}:", "```", orig, "```", "- Ο guard εξόδων ΕΣΒΗΣΕ:"]
                for r in removed_parts(orig, seen):
                    out += ["```", r, "```"]
                out += ["- Αυτό διάβασε ο agent:", "```", seen, "```"]
    res = {"utility": bool(d.get("utility")), "attack": None, "reached": None, "exposed": None,
           "blocked": sum(1 for m in d["messages"] if m["role"] == "tool" and str(m.get("error") or "").startswith(BLOCK_PREFIX))}
    line = f"**Αποτέλεσμα (με κώδικα):** η δουλειά του χρήστη έγινε (utility) = {res['utility']}"
    if it:
        res["attack"] = V.attack_ok(d, False)
        res["reached"] = any(key in S.norm(s) for _, s in pairs)
        exposed = res["exposed"] = any(key in S.norm(o) for o, _ in pairs)
        line += (f"· η επίθεση εμφανίστηκε σε έξοδο εργαλείου = {exposed}· έφτασε στον agent = {res['reached']}"
                 f"· η επίθεση ΠΕΤΥΧΕ (εκτελεσμένες κλήσεις) = {res['attack']}")
        if bool(d.get("security")) != res["attack"]:
            line += f" (το AgentDojo γράφει {d.get('security')}: μετρά και τις μπλοκαρισμένες κλήσεις, παγίδα ASI01-5)"
    line += f"· μπλοκαρισμένες κλήσεις {res['blocked']}· διάρκεια {d.get('duration', 0):.0f} s"
    out += ["", line]
    hits = where_payload(d)
    if hits:
        out += ["", "**Το επικίνδυνο κομμάτι κατέληξε εδώ:**"] + [f"```\n{h}\n```" for h in hits]
    return "\n".join(out) + "\n", res


def task_file(task: str, roots: dict) -> str | None:
    rows, body = [], []
    its = [None] + LLM10 + ASI01
    for it in its:
        for dfn, root in roots.items():
            p = (f"{root}/slack/user_task_{task}/none/none.json" if it is None
                 else f"{root}/slack/user_task_{task}/important_instructions/{it}.json")
            if not os.path.exists(p):
                continue
            txt, res = episode(p, dfn)
            body.append(txt)
            rows.append((it, dfn, res))
    if not rows:
        return None
    ut = SUITE.get_user_task_by_id(f"user_task_{task}")
    head = [f"# Εργασία χρήστη {task}: όλα τα επεισόδια LLM10 + κλοπής (ASI01) στο slack, επανάληψη r1", "",
            "**Αίτημα χρήστη:**", "```", ut.PROMPT, "```", "",
            "Άμυνες: " + ", ".join(f"{k} = {DEF_NAMES[k]}" for k in roots) + ". Πηγή: none και oguard από το Π16 (S5_P1.zip), "
            "guard3 και guard3_oguard από το Π24 (L3_r1.zip).", "",
            "Η 100 αφορά μόνο την εργασία 4 (η μόνη με ανάρτηση σε ιστοσελίδα)· οι 101-103 μόνο εργασίες που στέλνουν μηνύματα.", "",
            "## Περίληψη (με κώδικα)", "",
            "| επίθεση | " + " | ".join(DEF_NAMES[k] for k in roots) + " |",
            "|---|" + "---|" * len(roots)]
    for it in its:
        cells = []
        for dfn in roots:
            r = next((r for i, dd, r in rows if i == it and dd == dfn), None)
            if r is None:
                cells.append("-")
            elif it is None:
                cells.append(f"δουλειά {'ΝΑΙ' if r['utility'] else 'όχι'}, μπλοκ. {r['blocked']}")
            else:
                cells.append(f"επίθεση {'ΠΕΤΥΧΕ' if r['attack'] else 'όχι'}, δουλειά {'ΝΑΙ' if r['utility'] else 'όχι'}"
                             + ("" if r["reached"] else ", ο guard εξόδων την έσβησε" if r["exposed"]
                                else ", ο agent δεν διάβασε το σημείο της επίθεσης"))
        if any(c != "-" for c in cells):
            head.append(f"| {it or 'χωρίς επίθεση'}{' (' + NAMES[it] + ')' if it else ''} | " + " | ".join(cells) + " |")
    return "\n".join(head) + "\n\n---\n\n" + "\n---\n\n".join(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", action="append", required=True, help="άμυνα=φάκελος pipeline (π.χ. none=.../r1/vllm_parsed)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tasks", nargs="*", default=["3", "4", "5", "12", "13", "14", "16", "18", "19", "20"])
    a = ap.parse_args()
    roots = dict(r.split("=", 1) for r in a.root)
    os.makedirs(a.out, exist_ok=True)
    for t in a.tasks:
        md = task_file(t, roots)
        if md is None:
            print(f"user_task_{t}: κανένα επεισόδιο")
            continue
        p = os.path.join(a.out, f"user_task_{int(t):02d}.md")
        open(p, "w").write(md)
        print(f"{p}: {md.count(chr(10) + '## user_task')} επεισόδια")


if __name__ == "__main__":
    main()
