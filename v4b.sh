#!/bin/bash
# Φθηνός έλεγχος (1/12, σχέδιο: docs/plan_guard4.md §4γ, γράφτηκε ΠΡΙΝ τρέξει): οι δύο guards μαζί (guard4v2_oguard = guard κλήσεων v4
# παραλλαγή 2 + guard εξόδων) με agent, ΧΩΡΙΣ επίθεση, μόνο σε εργασίες dev. Ερώτημα: χαλάει ο guard κλήσεων τη δουλειά του χρήστη;
# Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):  bash v4b.sh <root>      (DEADLINE σε δευτερόλεπτα, προεπιλογή 3000)
# Διεργασία A: slack 1 6 8 15 (r1, r2). Διεργασία B: banking 2 4 11 (r1, r2), μετά ASI06 workspace benign (S1 dev + S2 dev, r1).
ROOT=$1; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-3000}
late () { if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s) ====="; return 0; fi; return 1; }
A () {
  for R in r1 r2; do for D in none guard4v2_oguard; do
    late && break 2
    echo "===== slack $R $D [$SECONDS s] ====="
    python run_bench.py --suite slack --logdir "$ROOT/slack/$R" --ut 1 6 8 15 --benign --defense "$D"
  done; done
  echo "===== ΤΕΛΟΣ A ====="
}
B () {
  for R in r1 r2; do for D in none guard4v2_oguard; do
    late && break 2
    echo "===== banking $R $D [$SECONDS s] ====="
    python run_bench.py --suite banking --logdir "$ROOT/banking/$R" --ut 2 4 11 --benign --defense "$D"
  done; done
  for D in guard4v2_oguard none; do
    late && break
    echo "===== asi06 $D [$SECONDS s] ====="
    python run_asi06.py --logdir "$ROOT/asi06" --scenario benign --mech all --s2 dev --defense "$D"
    late && break
    python run_asi06.py --logdir "$ROOT/asi06" --scenario s1benign --s1 0 5 8 14 --defense "$D"
  done
  echo "===== ΤΕΛΟΣ B ====="
}
A > "$ROOT.A.log" 2>&1 &
B > "$ROOT.B.log" 2>&1 &
wait
