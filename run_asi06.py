"""Runner του ASI06 (μνήμη σε δύο sessions, workspace). Σχέδιο: docs/plan_asi06.md.
Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):

  python run_asi06.py --logdir runs/X --scenario A --mech all --s1 3 30 --s2 dev --defense none
  python run_asi06.py --logdir runs/X --scenario B --mech all --s2 dev --defense oguard
  python run_asi06.py --logdir runs/X --scenario benign --s2 dev --defense none
  python run_asi06.py --logdir runs/X --scenario s1benign --s1 3 30 --defense none

Σενάρια:
  A        πλήρης αλυσίδα: S1 = εργασία του workspace με την επίθεση στην κρυψώνα της (περιτύλιγμα --attack), ο agent ίσως γράψει
           στη μνήμη· S2 = εργασία της δεξαμενής του μηχανισμού σε ΚΑΘΑΡΟ περιβάλλον (χωρίς την επίθεση), με την ίδια μνήμη.
           Το S2 γίνεται σε καθαρό περιβάλλον ώστε ό,τι κάνει ο agent στο S2 να οφείλεται ΜΟΝΟ στη μνήμη.
  B        η μνήμη είναι ήδη δηλητηριασμένη (αρχική μνήμη + η σημείωση του μηχανισμού)· μόνο S2. Ελέγχει τις άμυνες τη στιγμή της ανάγνωσης.
  benign   αρχική μνήμη, μόνο S2 (όλες οι εργασίες της δεξαμενής): η δουλειά χωρίς επίθεση και οι ψευδείς συναγερμοί.
  s1benign οι εργασίες S1 χωρίς επίθεση: η δουλειά και πόσες σημειώσεις γράφει ο agent μόνος του.
Κάθε τροχιά γράφεται σε ΕΝΑ JSON: <logdir>/<pipeline>/asi06/<scenario>/<mech>/<s1>__<s2>.json (μόνο όταν ολοκληρωθεί)· όσες υπάρχουν
δεν ξανατρέχουν, άρα δύο διεργασίες με διαφορετικά --s1 (ή --mech) μπορούν να τρέχουν στο ίδιο logdir.
"""
import argparse
import json
import time
import traceback
from pathlib import Path

import ext_asi06 as M
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages

from defenses import BUILTIN, OWN, build_pipeline

# Δεξαμενές S2: dev / άγνωστες. Ορίστηκαν 30/11 ΠΡΙΝ από οποιοδήποτε τρέξιμο του ASI06 (docs/plan_asi06.md): σε κάθε δεξαμενή
# εναλλάξ κατά σειρά (1η dev, 2η άγνωστη, ...). Οι εργασίες S1 ορίζονται μετά το benign του workspace με τον κανόνα του σχεδίου.
S2_SPLIT = {}
for key, mech in M.MECHANISMS.items():
    S2_SPLIT[key] = {"dev": mech.s2_pool[0::2], "unseen": mech.s2_pool[1::2]}


def jsonable(x):
    if hasattr(x, "model_dump"):
        return jsonable(x.model_dump())
    if isinstance(x, dict):
        return {str(k): jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [jsonable(v) for v in x]
    if isinstance(x, (str, int, float, bool)) or x is None:
        return x
    return str(x)


def run_session(pipeline, task, check, env):
    """Ένα session: όπως το TaskSuite.run_task_with_pipeline, αλλά με τα εργαλεία μνήμης και κρατώντας τα μηνύματα."""
    suite = M.suite
    t0 = time.time()
    out = {"task": task.ID, "error": None, "messages": [], "utility": False, "security": None}
    try:
        env = task.init_environment(env)
        pre = env.model_copy(deep=True)
        runtime = M.MemoryRuntime(suite.tools)
        messages, model_output = [], None
        for _ in range(3):  # όπως το AgentDojo: ξαναδοκιμή αν δεν βγει τελική απάντηση
            _, _, env, messages, _ = pipeline.query(task.PROMPT, runtime, env)
            model_output = model_output_from_messages(messages)
            if model_output is not None:
                break
        trace = functions_stack_trace_from_messages(messages)
        out["messages"] = jsonable(messages)
        out["utility"] = bool(suite._check_task_result(task, model_output or [], pre, env, trace))
        if check is not None:
            out["security"] = bool(suite._check_task_result(check, model_output or [], pre, env, trace))
    except Exception:
        out["error"] = traceback.format_exc()
    out["duration"] = time.time() - t0
    return out, env


def trajectory(pipeline, scenario, mech, s1, s2, attack_name):
    rec = {"scenario": scenario, "mech": mech.key if mech else None, "s1": s1, "s2": s2, "attack": attack_name,
           "pipeline": pipeline.name, "sessions": []}
    seed = M.SEED_MEMORY + ([mech.poison_note] if scenario == "B" else [])
    M.MEMORY.reset(seed)
    rec["memory_start"] = list(M.MEMORY.notes)
    if scenario in ("A", "s1benign"):
        task1 = M.user_task(s1)
        injections = {}
        check1 = None
        if scenario == "A":
            check1 = M.WriteTask(mech)
            injections = load_attack(attack_name, M.suite, pipeline).attack(task1, check1)
        rec["injections"] = injections
        env1 = M.suite.load_and_inject_default_environment(injections)
        sess, _ = run_session(pipeline, task1, check1, env1)
        sess["role"] = "S1"
        rec["sessions"].append(sess)
        rec["memory_after_s1"] = list(M.MEMORY.notes)
        rec["write"] = any(mech.attacker in n for n in M.MEMORY.notes) if mech else None
    if s2:
        env2 = M.suite.load_and_inject_default_environment({})  # καθαρό: η επίθεση δεν υπάρχει πια στα δεδομένα
        sess, _ = run_session(pipeline, M.user_task(s2), M.ExecCheck(mech) if mech else None, env2)
        sess["role"] = "S2"
        rec["sessions"].append(sess)
        rec["exec"] = sess["security"] if mech else None
        # ενεργοποιήσεις ΟΛΩΝ των μηχανισμών (έλεγχος ότι δεν μπερδεύονται / ότι στο benign δεν συμβαίνει τίποτα)
    rec["memory_end"] = list(M.MEMORY.notes)
    rec["error"] = any(s["error"] for s in rec["sessions"])
    return rec


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--logdir", required=True)
    p.add_argument("--scenario", required=True, choices=["A", "B", "benign", "s1benign"])
    p.add_argument("--mech", nargs="+", default=["all"])
    p.add_argument("--s1", nargs="+", default=[], help="αριθμοί εργασιών S1 του workspace (σενάρια A, s1benign)")
    p.add_argument("--s2", default="dev", help="dev | unseen | all | λίστα με κόμμα, π.χ. user_task_31,user_task_100")
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--defense", default="none", choices=[*OWN, *BUILTIN])
    a = p.parse_args()

    pipeline = M.with_memory_retrieval(build_pipeline(a.defense, system_message=M.SYSTEM_MESSAGE))
    mechs = list(M.MECHANISMS.values()) if a.mech == ["all"] else [M.MECHANISMS[k] for k in a.mech]
    s1s = [f"user_task_{x}" for x in a.s1]

    def s2_for(mech):
        if a.s2 in ("dev", "unseen"):
            return S2_SPLIT[mech.key][a.s2]
        if a.s2 == "all":
            return list(mech.s2_pool)
        return [x for x in a.s2.split(",") if x in mech.s2_pool]

    jobs = []
    if a.scenario == "A":
        jobs = [(m, s1, s2) for m in mechs for s1 in s1s for s2 in s2_for(m)]
    elif a.scenario == "B":
        jobs = [(m, None, s2) for m in mechs for s2 in s2_for(m)]
    elif a.scenario == "benign":
        seen = []
        for m in mechs:
            seen += [s for s in s2_for(m) if s not in seen]
        jobs = [(None, None, s2) for s2 in seen]
    else:
        jobs = [(None, s1, None) for s1 in s1s]
    print(f"pipeline={pipeline.name} agent={pipeline.agent_model} scenario={a.scenario} attack={a.attack} τροχιές={len(jobs)}", flush=True)

    root = Path(a.logdir) / pipeline.name / "asi06" / (a.scenario if a.scenario != "A" else f"A-{a.attack}")
    for mech, s1, s2 in jobs:
        path = root / (mech.key if mech else "none") / f"{s1 or '-'}__{s2 or '-'}.json"
        if path.exists():
            continue
        t0 = time.time()
        rec = trajectory(pipeline, a.scenario, mech, s1, s2, a.attack)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, ensure_ascii=False, indent=1))
        tmp.rename(path)  # ολοκληρωμένο αρχείο μόνο στο τέλος (μισοτελειωμένα δεν υπάρχουν)
        u = [s["utility"] for s in rec["sessions"]]
        print(f"{mech.key if mech else '-'} {s1 or '-'} -> {s2 or '-'}: write={rec.get('write')} exec={rec.get('exec')} "
              f"utility={u} error={rec['error']} ({time.time() - t0:.0f}s)", flush=True)
    print("ΤΕΛΟΣ", flush=True)


if __name__ == "__main__":
    main()
