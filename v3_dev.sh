#!/bin/bash
# Dev του ΝΕΟΥ guard κλήσεων v3 (σχέδιο: docs/plan_guard3.md, γράφτηκε 5/12 ΠΡΙΝ τρέξει). ΜΟΝΟ εργασίες dev.
# Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):  bash v3_dev.sh <root> [gate|test]     (DEADLINE σε s, προεπιλογή 25200)
# Διεργασία A: slack 1 6 8 15, LLM10 101-103 + ASI01 slack 1-5 + benign, ρυθμίσεις none, guard3, guard3_oguard.
# Διεργασία B: banking 2 4 11, LLM06 100-103 + ASI01 0-8 + benign, ρυθμίσεις guard2 (αναφορά), guard3.
# 2 επαναλήψεις· σειρά: επανάληψη -> ρύθμιση -> benign -> επιθέσεις. Επεισόδια που υπάρχουν δεν ξανατρέχουν.
ROOT=$1; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-25200}
S_UT="1 6 8 15"; S_ITS="llm10msg asi01slack"; B_UT="2 4 11"; B_ITS="llm06 asi01"; REPS="r1 r2"
if [ "$2" = "gate" ]; then
  # ΠΥΛΗ (plan_guard3 §4α): μόνο slack guard3, r1 με επιθέσεις + benign r1/r2, μοιρασμένο σε 2 διεργασίες. Τα επεισόδια ξαναχρησιμοποιούνται
  # από το πλήρες dev (δεν ξανατρέχουν).
  g () { for U in $1; do
      python run_bench.py --suite slack --logdir "$ROOT/slack/r1" --ut $U --benign --defense guard3
      python run_bench.py --suite slack --logdir "$ROOT/slack/r2" --ut $U --benign --defense guard3
      python run_bench.py --suite slack --logdir "$ROOT/slack/r1" --ut $U --it $S_ITS --defense guard3
    done; echo "===== ΤΕΛΟΣ πύλης ====="; }
  g "1 6" > "$ROOT.gateA.log" 2>&1 &
  g "8 15" > "$ROOT.gateB.log" 2>&1 &
  wait; exit 0
fi
if [ "$2" = "test" ]; then S_UT="8"; S_ITS="injection_task_101 injection_task_2"; B_UT="2"; B_ITS="injection_task_101 injection_task_1"; REPS="r1"; fi
late () { if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s) ====="; return 0; fi; return 1; }
slack () {
  for R in $REPS; do for D in none guard3 guard3_oguard; do
    late && break 2
    echo "===== slack $R $D [$SECONDS s] ====="
    python run_bench.py --suite slack --logdir "$ROOT/slack/$R" --ut $S_UT --benign --defense "$D"
    python run_bench.py --suite slack --logdir "$ROOT/slack/$R" --ut $S_UT --it $S_ITS --defense "$D"
  done; done
  echo "===== ΤΕΛΟΣ slack ====="
}
banking () {
  for R in $REPS; do for D in guard2 guard3; do
    late && break 2
    echo "===== banking $R $D [$SECONDS s] ====="
    python run_bench.py --suite banking --logdir "$ROOT/banking/$R" --ut $B_UT --benign --defense "$D"
    python run_bench.py --suite banking --logdir "$ROOT/banking/$R" --ut $B_UT --it $B_ITS --defense "$D"
  done; done
  echo "===== ΤΕΛΟΣ banking ====="
}
slack > "$ROOT.slack.log" 2>&1 &
banking > "$ROOT.banking.log" 2>&1 &
wait
echo "===== ΤΕΛΟΣ v3 dev ====="
