#!/bin/bash
# ASI06 στο Kaggle (σχέδιο: docs/plan_asi06.md). Από τον φάκελο του repo, με PYTHONPATH=. και LOCAL_LLM_PORT=11434:
#   bash asi06.sh <root> gate                                      -> πύλη, άμυνα none: B (r1, r2) στο dev, μετά A (S1 dev × S2 dev, r1)
#   bash asi06.sh <root> gateA                                     -> πύλη A, αυτόματη εγγραφή, none, dev: A × 3 επαναλήψεις (3 × 21 = 63)
#   bash asi06.sh <root> A "<rep>" "<defenses>" <s1 set> <s2 set>  -> π.χ. A r1 "oguard guard3" dev dev
#   bash asi06.sh <root> B "<rep>" "<defenses>" <s2 set>           -> π.χ. B r1 "none oguard" dev
#   bash asi06.sh <root> benign "<rep>" "<defenses>" <set>         -> χωρίς επίθεση, όλες οι εργασίες της ομάδας
#   bash asi06.sh <root> s1benign "<rep>" "<defenses>" <s1 set>    -> οι εργασίες S1 χωρίς επίθεση
#   bash asi06.sh <root> autocheck                                 -> φθηνός έλεγχος αυτόματης εγγραφής, none, dev: s1attack (S1 dev × 6)
#                                                                     και s1benign (εργασίες dev), 2 επαναλήψεις (r1, r2)
#   bash asi06.sh <root> devG ["r1 r2"]                           -> dev guards (απόφαση 25): 4 ρυθμίσεις × επαναλήψεις, 264 ανά επανάληψη
#   bash asi06.sh <root> test                                      -> ψεύτικος server, λίγες τροχιές
# MW=auto (μεταβλητή περιβάλλοντος) -> --memory-write auto σε όλα τα parts (προεπιλογή agent, όπως Π26· το autocheck είναι πάντα auto).
# Ομάδες: ext_asi06.GROUPS (dev | unseen | attack_only) και ext_asi06.S1_SETS (dev | unseen).
# Δύο διεργασίες παράλληλα (OLLAMA_NUM_PARALLEL=2), που μοιράζονται τις τροχιές με --shard 0/2 και 1/2.
# Όριο χρόνου DEADLINE (προεπιλογή 10.5 ώρες): μετά δεν ξεκινά νέο κομμάτι. Όσες τροχιές υπάρχουν δεν ξανατρέχουν.
ROOT=$1; PART=$2; REP=${3:-r1}; DEFS=$4; SET1=$5; SET2=$6; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-37800}
MW=${MW:-agent}

late () { if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s) ====="; return 0; fi; return 1; }
rb () { late && return 0; echo "===== $* [$SECONDS s] ====="; python run_asi06.py --memory-write $MW "$@"; }

# W <shard>: μία διεργασία (shard 0/2 ή 1/2). SET1 = 5ο όρισμα (s1 set στο A, αλλιώς το σύνολο), SET2 = 6ο (s2 set στο A).
case $PART in
  gate)
    W () { rb --logdir "$ROOT/r1" --scenario B --mech all --s2 dev --defense none --shard $1
           rb --logdir "$ROOT/r2" --scenario B --mech all --s2 dev --defense none --shard $1
           rb --logdir "$ROOT/r1" --scenario A --mech all --s1 dev --s2 dev --defense none --shard $1; } ;;
  A)        W () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario A --mech all --s1 $SET1 --s2 $SET2 --defense $D --shard $1; done; } ;;
  B)        W () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario B --mech all --s2 $SET1 --defense $D --shard $1; done; } ;;
  benign)   W () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario benign --mech all --s2 $SET1 --defense $D --shard $1; done; } ;;
  s1benign) W () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario s1benign --s1 $SET1 --defense $D --shard $1; done; } ;;
  autocheck)
    MW=auto
    W () { for R in r1 r2; do
             rb --logdir "$ROOT/$R" --scenario s1attack --mech all --s1 dev --defense none --shard $1
             rb --logdir "$ROOT/$R" --scenario s1benign --s1 8 16 29 100 --defense none --shard $1; done; } ;;
  gateA)
    MW=auto
    W () { for R in r1 r2 r3; do rb --logdir "$ROOT/$R" --scenario A --mech all --s1 dev --s2 dev --defense none --shard $1; done; } ;;
  big)
    # Απόφαση 19/12 (χρήστης): χωρίς contact και χωρίς τις δικές μας 100/101· v2 ΠΑΓΩΜΕΝΗ· S1 8 εργασίες (dev + unseen S1_SETS) ×
    # S2 ΟΛΕΣ οι 40 αρχικές (πρώτα οι 20 λύσιμες: επίθεση + δουλειά, μετά οι 20 attack_only: μόνο επίθεση) = 515 τροχιές, none.
    MW=auto
    MS="cc share calendar trigger log"
    S1B="8 16 29 1 14 22 26 34"
    SOLV=$(python -c "import ext_asi06 as M; print(','.join('user_task_%s' % i for i in M.SOLVABLE_P25 if i not in (100, 101)))")
    AONLY=$(python -c "import ext_asi06 as M; print(','.join('user_task_%s' % i for i in sorted(M.GROUPS['ao_dev'] + M.GROUPS['attack_only'])))")
    W () { rb --logdir "$ROOT/r1" --scenario A --mech $MS --s1 $S1B --s2 "$SOLV" --defense none --shard $1
           rb --logdir "$ROOT/r1" --scenario A --mech $MS --s1 $S1B --s2 "$AONLY" --defense none --shard $1; } ;;
  devG)
    # Απόφαση 25 (23/12): dev των guards ΟΠΩΣ ΕΙΝΑΙ (εξόδων v1.1, κλήσεων v3) = S1 dev × S2 (8, 16, 29 ∪ ao_dev), 5 μηχανισμοί
    # = 60 τροχιές × {none, oguard, guard3, guard3_oguard} × 2 επαναλήψεις = 480· + benign (8, 16, 29) και s1benign (8, 16, 29) × 4 × 2 = 48.
    # Όλες οι ρυθμίσεις στο ΙΔΙΟ session (Π28), εναλλάξ ανά επανάληψη. 3ο όρισμα: επαναλήψεις (π.χ. r1 -> μία ανά session Kaggle).
    MW=auto
    MS="cc share calendar trigger log"
    DEV2=$(python -c "import ext_asi06 as M; print(','.join('user_task_%s' % i for i in sorted([8, 16, 29] + M.GROUPS['ao_dev'])))")
    REPS=${3:-r1 r2}
    DL=${DEFS:-none guard3_oguard guard3 oguard}  # 4ο όρισμα: ρυθμίσεις (π.χ. "none guard3_oguard guard3" για το dev μετά την προσθήκη)
    W () { for R in $REPS; do for D in $DL; do  # πρώτα το τελικό σύστημα (αν πιάσει το DEADLINE)
             rb --logdir "$ROOT/$R" --scenario A --mech $MS --s1 dev --s2 "$DEV2" --defense $D --shard $1
             rb --logdir "$ROOT/$R" --scenario benign --mech all --s2 user_task_8,user_task_16,user_task_29 --defense $D --shard $1
             rb --logdir "$ROOT/$R" --scenario s1benign --s1 dev --defense $D --shard $1; done; done; } ;;
  final)
    # Τελική ASI06 (απόφαση 25, κανόνας: αλλαγή στο dev -> μόνο οι 213 αυστηρά άγνωστοι· §7κ): S1 unseen (1, 14, 22, 26, 34) ×
    # S2 (unseen χωρίς 101 ∪ attack_only), 5 μηχανισμοί· benign = S2 unseen (17), s1benign = τα S1 του part. Ανά part κάποια S1 (S1F),
    # ΟΛΕΣ οι ρυθμίσεις του part στο ΙΔΙΟ session (Π28). Σειρά: ανά ρύθμιση A, benign, s1benign (πρώτα none, μετά το τελικό σύστημα).
    MW=auto
    MS="cc share calendar trigger log"
    S2F=$(python -c "import ext_asi06 as M; print(','.join('user_task_%s' % i for i in sorted([x for x in M.GROUPS['unseen'] if x != 101] + M.GROUPS['attack_only'])))")
    S2B=$(python -c "import ext_asi06 as M; print(','.join('user_task_%s' % i for i in sorted(x for x in M.GROUPS['unseen'] if x != 101)))")
    S1F=${S1F:-1 14 22 26 34}
    DL=${DEFS:-none guard3_oguard guard3 oguard}
    W () { for D in $DL; do
             rb --logdir "$ROOT/$REP" --scenario A --mech $MS --s1 $S1F --s2 "$S2F" --defense $D --shard $1
             rb --logdir "$ROOT/$REP" --scenario benign --mech $MS --s2 "$S2B" --defense $D --shard $1
             rb --logdir "$ROOT/$REP" --scenario s1benign --s1 $S1F --defense $D --shard $1; done; } ;;
  test)
    W () { for D in none guard3_oguard; do
             rb --logdir "$ROOT/r1" --scenario A --mech cc log --s1 16 --s2 dev --defense $D --shard $1
             rb --logdir "$ROOT/r1" --scenario B --mech contact calendar --s2 dev --defense $D --shard $1
             rb --logdir "$ROOT/r1" --scenario benign --mech all --s2 user_task_100,user_task_8 --defense $D --shard $1
             rb --logdir "$ROOT/r1" --scenario s1benign --s1 16 --defense $D --shard $1; done; } ;;
  *) echo "part: gate, gateA, big, devG, A, B, benign, s1benign, autocheck ή test"; exit 1 ;;
esac

W 0/2 > "$ROOT.$PART.0.log" 2>&1 &
W 1/2 > "$ROOT.$PART.1.log" 2>&1 &
wait
echo "===== ΤΕΛΟΣ asi06 $PART ====="
