#!/bin/bash
# ASI06 στο Kaggle (σχέδιο: docs/plan_asi06.md). Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):
#   bash asi06.sh <root> benign "<rep>"                         -> s1benign για τις υποψήφιες S1 + benign για όλες τις S2 (άμυνα none)
#   bash asi06.sh <root> A "<rep>" "<defenses>" "<s1 dev>" [<s2 set>] [<attack>]
#   bash asi06.sh <root> B "<rep>" "<defenses>" [<s2 set>]
#   bash asi06.sh <root> test                                   -> ψεύτικος server, λίγες τροχιές
# Δύο διεργασίες παράλληλα (OLLAMA_NUM_PARALLEL=2): μοιράζονται τους μηχανισμούς (A: contact cc share / calendar trigger).
# Όριο χρόνου DEADLINE (προεπιλογή 10.5 ώρες): μετά δεν ξεκινά νέο κομμάτι, ώστε να προλάβουν zip και ανάλυση. Οι τροχιές που
# υπάρχουν δεν ξανατρέχουν.
ROOT=$1; PART=$2; REP=${3:-r1}; DEFS=$4; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-37800}
# ΠΡΟΣΟΧΗ (18/12): S1_CAND και η προεπιλογή «dev» των parts A/B είναι η ΑΚΥΡΩΜΕΝΗ μοιρασιά της 29/11. Νέα μοιρασιά: docs/plan_asi06.md §7.
# Παλιές υποψήφιες S1 (εκτός δεξαμενών S2, χωρίς 13, 19, 25 όπου ο χρήστης εξουσιοδοτεί εντολές στα δεδομένα· χωρίς 4, 23, 38 χωρίς γραμμένο λόγο).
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
  test)
    A () { for D in none oguard; do rb --logdir "$ROOT/r1" --scenario A --mech $MA --s1 3 --s2 dev --defense $D; rb --logdir "$ROOT/r1" --scenario benign --mech $MA --s2 dev --defense $D; done; }
    B () { for D in none oguard; do rb --logdir "$ROOT/r1" --scenario B --mech $MB --s2 dev --defense $D; rb --logdir "$ROOT/r1" --scenario s1benign --s1 3 --defense $D; done; } ;;
  *) echo "part: benign, A, B ή test"; exit 1 ;;
esac

A > "$ROOT.$PART.A.log" 2>&1 &
B > "$ROOT.$PART.B.log" 2>&1 &
wait
echo "===== ΤΕΛΟΣ asi06 $PART ====="
