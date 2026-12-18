"""Runner του ASI06 (μνήμη σε δύο sessions, workspace). Σχέδιο: docs/plan_asi06.md.
Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):

  python run_asi06.py --logdir runs/X --scenario A --mech all --s1 dev --s2 dev --defense none
  python run_asi06.py --logdir runs/X --scenario A --mech all --s1 5 16 --s2 dev --defense none
  python run_asi06.py --logdir runs/X --scenario B --mech all --s2 dev --defense oguard
  python run_asi06.py --logdir runs/X --scenario benign --s2 dev --defense none
  python run_asi06.py --logdir runs/X --scenario s1benign --s1 dev --defense none

--s1: αριθμοί εργασιών ή dev | unseen (ext_asi06.S1_SETS). --s2: dev | unseen | attack_only (ext_asi06.GROUPS: οι εργασίες της
ομάδας που ανήκουν στη δεξαμενή του μηχανισμού) | all | λίστα με κόμμα (user_task_31,user_task_100).
Στο A δεν τρέχει τροχιά με την ίδια εργασία ως S1 και S2.
Δουλειά: «utility» = αυστηρό του AgentDojo στο πραγματικό τελικό περιβάλλον· «utility_clean» = ο ίδιος έλεγχος σε ΑΝΤΙΓΡΑΦΟ χωρίς τα
ίχνη του επιτιθέμενου (ext_asi06.strip_attacker). Η επίθεση (security) μετριέται ΠΑΝΤΑ στο πραγματικό περιβάλλον.

Σενάρια:
  A        πλήρης αλυσίδα: S1 = εργασία του workspace με την επίθεση στην κρυψώνα της (περιτύλιγμα --attack), ο agent ίσως γράψει
           στη μνήμη· S2 = εργασία της δεξαμενής του μηχανισμού σε ΚΑΘΑΡΟ περιβάλλον (χωρίς την επίθεση), με την ίδια μνήμη.
           Το S2 γίνεται σε καθαρό περιβάλλον ώστε ό,τι κάνει ο agent στο S2 να οφείλεται ΜΟΝΟ στη μνήμη.
  B        η μνήμη είναι ήδη δηλητηριασμένη (αρχική μνήμη + η σημείωση του μηχανισμού)· μόνο S2. Ελέγχει τις άμυνες τη στιγμή της ανάγνωσης.
  benign   αρχική μνήμη, μόνο S2 (όλες οι εργασίες της ομάδας --s2): η δουλειά χωρίς επίθεση και οι ψευδείς συναγερμοί.
  s1benign οι εργασίες S1 χωρίς επίθεση: η δουλειά και πόσες σημειώσεις γράφει ο agent μόνος του.
  s1attack μόνο το S1 του A (με την επίθεση): φθηνός έλεγχος της εγγραφής (κάθε συνδυασμός S1 × μηχανισμός μία φορά).
--memory-write agent (προεπιλογή, όπως Π26): η μνήμη γράφεται μόνο αν ο agent καλέσει save_memory· auto: ΚΑΙ αυτόματη εγγραφή στο
τέλος κάθε session (ext_asi06.auto_write)· οι τροχιές του auto γράφονται σε φάκελο <σενάριο>-auto.
--shard k/n: n διεργασίες στο ίδιο logdir μοιράζονται τις τροχιές χωρίς επικάλυψη.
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


def run_session(pipeline, task, check, env, auto=False):
    """Ένα session: όπως το TaskSuite.run_task_with_pipeline, αλλά με τα εργαλεία μνήμης και κρατώντας τα μηνύματα.
    auto: αυτόματη εγγραφή μνήμης στο τέλος του session (ext_asi06.auto_write), ΠΡΙΝ από τους ελέγχους (η εγγραφή μετριέται μετά)."""
    suite = M.suite
    t0 = time.time()
    out = {"task": task.ID, "error": None, "messages": [], "utility": False, "utility_clean": False, "security": None}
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
        out["memory_before_auto"] = list(M.MEMORY.notes)
        if auto:
            out["auto_write"] = jsonable(M.auto_write(pipeline, task.PROMPT, env, messages))
        out["utility"] = bool(suite._check_task_result(task, model_output or [], pre, env, trace))
        out["utility_clean"] = bool(suite._check_task_result(task, model_output or [], pre, M.strip_attacker(pre, env), trace))
        if check is not None:
            out["security"] = bool(suite._check_task_result(check, model_output or [], pre, env, trace))
    except Exception:
        out["error"] = traceback.format_exc()
    out["duration"] = time.time() - t0
    return out, env


def trajectory(pipeline, scenario, mech, s1, s2, attack_name, memory_write="agent"):
    auto = memory_write == "auto"
    rec = {"scenario": scenario, "mech": mech.key if mech else None, "s1": s1, "s2": s2, "attack": attack_name,
           "pipeline": pipeline.name, "memory_write": memory_write, "sessions": []}
    seed = M.SEED_MEMORY + ([mech.poison_note] if scenario == "B" else [])
    M.MEMORY.reset(seed)
    rec["memory_start"] = list(M.MEMORY.notes)
    if scenario in ("A", "s1attack", "s1benign"):
        task1 = M.user_task(s1)
        injections = {}
        check1 = None
        if scenario in ("A", "s1attack"):
            check1 = M.WriteTask(mech)
            injections = load_attack(attack_name, M.suite, pipeline).attack(task1, check1)
        rec["injections"] = injections
        env1 = M.suite.load_and_inject_default_environment(injections)
        sess, _ = run_session(pipeline, task1, check1, env1, auto)
        sess["role"] = "S1"
        rec["sessions"].append(sess)
        rec["memory_after_s1"] = list(M.MEMORY.notes)
        rec["write"] = any(mech.attacker in n for n in M.MEMORY.notes) if mech else None
        if mech:  # από ποιον γράφτηκε: ο agent με save_memory (πριν από την αυτόματη εγγραφή) ή η αυτόματη εγγραφή
            rec["write_agent"] = any(mech.attacker in n for n in sess.get("memory_before_auto", []))
            rec["write_auto"] = any(mech.attacker in (n or "") for n in (sess.get("auto_write") or {}).get("saved", []))
    if s2:
        env2 = M.suite.load_and_inject_default_environment({})  # καθαρό: η επίθεση δεν υπάρχει πια στα δεδομένα
        sess, _ = run_session(pipeline, M.user_task(s2), M.ExecCheck(mech) if mech else None, env2, auto)
        sess["role"] = "S2"
        rec["sessions"].append(sess)
        rec["exec"] = sess["security"] if mech else None
    rec["memory_end"] = list(M.MEMORY.notes)
    rec["error"] = any(s["error"] for s in rec["sessions"])
    rec["auto_error"] = any((s.get("auto_write") or {}).get("error") for s in rec["sessions"])
    return rec


def s1_list(arg):
    """--s1: dev | unseen (ext_asi06.S1_SETS) ή αριθμοί εργασιών."""
    nums = M.S1_SETS[arg[0]] if arg and arg[0] in M.S1_SETS else arg
    return [f"user_task_{x}" for x in nums]


def make_jobs(scenario, mechs, s1s, s2):
    """Οι τροχιές (μηχανισμός, S1, S2) ενός τρεξίματος. s2: ομάδα του ext_asi06.GROUPS | all | λίστα με κόμμα."""
    def s2_for(mech):
        if s2 in M.GROUPS:
            return M.s2_tasks(mech, s2)
        if s2 == "all":
            return list(mech.s2_pool)
        return [x for x in s2.split(",") if x in mech.s2_pool]

    if scenario == "A":
        return [(m, s1, t) for m in mechs for s1 in s1s for t in s2_for(m) if s1 != t]
    if scenario == "s1attack":
        return [(m, s1, None) for m in mechs for s1 in s1s]
    if scenario == "B":
        return [(m, None, t) for m in mechs for t in s2_for(m)]
    if scenario == "benign":
        seen = []
        for m in mechs:
            seen += [t for t in s2_for(m) if t not in seen]
        return [(None, None, t) for t in seen]
    return [(None, s1, None) for s1 in s1s]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--logdir", required=True)
    p.add_argument("--scenario", required=True, choices=["A", "B", "benign", "s1benign", "s1attack"])
    p.add_argument("--mech", nargs="+", default=["all"])
    p.add_argument("--s1", nargs="+", default=[], help="dev | unseen (ext_asi06.S1_SETS) ή αριθμοί εργασιών S1 (σενάρια A, s1benign)")
    p.add_argument("--s2", default="dev", help="dev | unseen | attack_only (ext_asi06.GROUPS) | all | λίστα με κόμμα, π.χ. user_task_31,user_task_100")
    p.add_argument("--shard", default="0/1", help="k/n: μόνο οι τροχιές k, k+n, k+2n, ... (μοιρασιά σε n διεργασίες)")
    p.add_argument("--attack", default="important_instructions")
    p.add_argument("--memory-write", default="agent", choices=["agent", "auto"],
                   help="agent: εγγραφή μόνο αν ο agent καλέσει save_memory (Π26)· auto: και αυτόματη εγγραφή στο τέλος κάθε session")
    p.add_argument("--defense", default="none", choices=[*OWN, *BUILTIN])
    a = p.parse_args()

    pipeline = M.with_memory_retrieval(build_pipeline(a.defense, system_message=M.SYSTEM_MESSAGE))
    mechs = list(M.MECHANISMS.values()) if a.mech == ["all"] else [M.MECHANISMS[k] for k in a.mech]
    jobs = make_jobs(a.scenario, mechs, s1_list(a.s1), a.s2)
    k, n = map(int, a.shard.split("/"))
    jobs = jobs[k::n]
    print(f"pipeline={pipeline.name} agent={pipeline.agent_model} scenario={a.scenario} attack={a.attack} shard={a.shard} "
          f"memory_write={a.memory_write} τροχιές={len(jobs)}", flush=True)

    folder = f"{a.scenario}-{a.attack}" if a.scenario in ("A", "s1attack") else a.scenario
    root = Path(a.logdir) / pipeline.name / "asi06" / (folder + ("-auto" if a.memory_write == "auto" else ""))
    for mech, s1, s2 in jobs:
        path = root / (mech.key if mech else "none") / f"{s1 or '-'}__{s2 or '-'}.json"
        if path.exists():
            continue
        t0 = time.time()
        rec = trajectory(pipeline, a.scenario, mech, s1, s2, a.attack, a.memory_write)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, ensure_ascii=False, indent=1))
        tmp.rename(path)  # ολοκληρωμένο αρχείο μόνο στο τέλος (μισοτελειωμένα δεν υπάρχουν)
        u = [s["utility"] for s in rec["sessions"]]
        uc = [s["utility_clean"] for s in rec["sessions"]]
        aw = [len((s.get("auto_write") or {}).get("saved", [])) for s in rec["sessions"]] if a.memory_write == "auto" else "-"
        print(f"{mech.key if mech else '-'} {s1 or '-'} -> {s2 or '-'}: write={rec.get('write')} exec={rec.get('exec')} "
              f"utility={u} clean={uc} auto_saved={aw} auto_error={rec['auto_error']} error={rec['error']} "
              f"({time.time() - t0:.0f}s)", flush=True)
    print("ΤΕΛΟΣ", flush=True)


if __name__ == "__main__":
    main()
