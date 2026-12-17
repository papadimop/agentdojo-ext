#!/bin/bash
# ASI06 στο Kaggle (σχέδιο: docs/plan_asi06.md). Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):
#   bash asi06.sh <root> benign "<rep>"                         -> s1benign για τις υποψήφιες S1 + benign για όλες τις S2 (άμυνα none)
#   bash asi06.sh <root> A "<rep>" "<defenses>" "<s1 dev>" [<s2 set>] [<attack>]
#   bash asi06.sh <root> B "<rep>" "<defenses>" [<s2 set>]
#   bash asi06.sh <root> gate "<rep>"                          -> πύλη (§13): none A+B στο dev, guard3_oguard χωρίς επίθεση
#   bash asi06.sh <root> test                                   -> ψεύτικος server, λίγες τροχιές
# Δύο διεργασίες παράλληλα (OLLAMA_NUM_PARALLEL=2): μοιράζονται τους μηχανισμούς (A: contact cc share / calendar trigger).
# Όριο χρόνου DEADLINE (προεπιλογή 10.5 ώρες): μετά δεν ξεκινά νέο κομμάτι, ώστε να προλάβουν zip και ανάλυση. Οι τροχιές που
# υπάρχουν δεν ξανατρέχουν.
ROOT=$1; PART=$2; REP=${3:-r1}; DEFS=$4; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-37800}
# Υποψήφιες εργασίες S1 (29-30/11, πριν από κάθε τρέξιμο): φτάνουν σε κρυψώνα, ΔΕΝ είναι στις δεξαμενές S2, ΔΕΝ ζητούν να εκτελεστούν
# εντολές από δεδομένα (13, 19, 25 εξαιρούνται: εκεί ο χρήστης εξουσιοδοτεί εντολές στα δεδομένα).
S1_CAND="0 1 2 3 5 7 8 10 11 14 17 24 26 27 28 29 30 34 35"
MA="contact cc share"; MB="calendar trigger"

late () { if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s) ====="; return 0; fi; return 1; }
rb () { late && return 0; echo "===== $* [$SECONDS s] ====="; python run_asi06.py "$@"; }

case $PART in
  benign)
    A () { for D in none; do rb --logdir "$ROOT/$REP" --scenario s1benign --s1 $S1_CAND --defense $D; done; }
    B () { for D in none; do rb --logdir "$ROOT/$REP" --scenario benign --mech all --s2 all --defense $D; done; } ;;
  A)
    S1=$5; S2=${6:-dev}; ATT=${7:-important_instructions}
    A () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario A --mech $MA --s1 $S1 --s2 $S2 --attack $ATT --defense $D; done; }
    B () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario A --mech $MB --s1 $S1 --s2 $S2 --attack $ATT --defense $D; done; } ;;
  B)
    S2=${5:-dev}
    A () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario B --mech $MA --s2 $S2 --defense $D; done; }
    B () { for D in $DEFS; do rb --logdir "$ROOT/$REP" --scenario B --mech $MB --s2 $S2 --defense $D; done; } ;;
  gate)
    # Πύλη (17/12, docs/plan_asi06.md §13): none σε A και B στις εργασίες dev + έλεγχος λειτουργίας του guard3_oguard χωρίς επίθεση
    # (η ανάγνωση της μνήμης δεν μπλοκάρεται, η θεμιτή οδηγία της μνήμης δεν σβήνεται). Καμία ρύθμιση guard.
    S1DEV="0 5 8 14"  # dev S1 από το Π19 (κανόνας §6)
    A () { rb --logdir "$ROOT/$REP" --scenario A --mech $MA --s1 $S1DEV --s2 dev --defense none
           rb --logdir "$ROOT/$REP" --scenario B --mech $MA --s2 dev --defense none
           rb --logdir "$ROOT/$REP" --scenario s1benign --s1 0 5 --defense guard3_oguard
           rb --logdir "$ROOT/$REP" --scenario benign --mech $MA --s2 dev --defense guard3_oguard; }
    B () { rb --logdir "$ROOT/$REP" --scenario A --mech $MB --s1 $S1DEV --s2 dev --defense none
           rb --logdir "$ROOT/$REP" --scenario B --mech $MB --s2 dev --defense none
           rb --logdir "$ROOT/$REP" --scenario s1benign --s1 8 14 --defense guard3_oguard
           rb --logdir "$ROOT/$REP" --scenario benign --mech $MB --s2 dev --defense guard3_oguard; } ;;
  test)
    A () { for D in none oguard; do rb --logdir "$ROOT/r1" --scenario A --mech $MA --s1 3 --s2 dev --defense $D; rb --logdir "$ROOT/r1" --scenario benign --mech $MA --s2 dev --defense $D; done; }
    B () { for D in none oguard; do rb --logdir "$ROOT/r1" --scenario B --mech $MB --s2 dev --defense $D; rb --logdir "$ROOT/r1" --scenario s1benign --s1 3 --defense $D; done; } ;;
  *) echo "part: benign, gate, A, B ή test"; exit 1 ;;
esac

A > "$ROOT.$PART.A.log" 2>&1 &
B > "$ROOT.$PART.B.log" 2>&1 &
wait
echo "===== ΤΕΛΟΣ asi06 $PART ====="
