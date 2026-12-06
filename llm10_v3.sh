#!/bin/bash
# LLM10 με τον ΠΑΓΩΜΕΝΟ guard κλήσεων v3 στις άγνωστες εργασίες του slack (σχέδιο: docs/plan_llm10_v3.md, γράφτηκε 6/12 ΠΡΙΝ τρέξει).
# Χρήση (από τον φάκελο του repo, PYTHONPATH=., LOCAL_LLM_PORT=11434):  bash llm10_v3.sh <root> <r1|r2|test1|test2>
#   r1: πύλη slack -> guard3_oguard r1 -> guard3 r1 -> άγκυρα none r1 (τελευταία)
#   r2: πύλη slack -> guard3_oguard r2 -> guard3 r2 -> πύλη banking -> banking LLM06 guard3 r1-r4 (άγνωστες 0 1 9 10 12 15, ΟΧΙ ASI01)
#   test1 / test2: όπως r1 / r2 με ψεύτικο server, λιγότερες εργασίες (έλεγχος ροής)
# Η πύλη γράφει στο ΙΔΙΟ logdir με το κύριο τρέξιμο (<root>/<rep>, guard3_oguard)· τα επεισόδια της δεν ξανατρέχουν (run_bench.py
# παραλείπει όσα υπάρχουν ολοκληρωμένα). Αν η πύλη δεν περάσει: τίποτα άλλο. DEADLINE (s, προεπιλογή 37800 = 10.5 ώρες): μετά από αυτό
# καμία διεργασία δεν ξεκινά νέο κομμάτι. Banking: <root>/banking/r1..r4.
ROOT=$1; MODE=$2; mkdir -p "$ROOT"
DEADLINE=${DEADLINE:-37800}
UT_A="20 13 18 3 12"; UT_B="14 19 16 5 4"          # όπως step5.sh (παρόμοια διάρκεια)
GATE_A="3"; GATE_B="13"                              # επιθέσεις της πύλης (λύνονται)
B_A="0 1 9"; B_B="10 12 15"; B_REPS="r1 r2 r3 r4"    # banking, άγνωστες εργασίες, ΜΟΝΟ LLM06
case $MODE in
  r1) REP="r1"; DEFS="guard3_oguard guard3 none"; BANK=0 ;;
  r2) REP="r2"; DEFS="guard3_oguard guard3"; BANK=1 ;;
  test1) REP="r1"; DEFS="guard3_oguard guard3 none"; BANK=0 ;;
  test2) REP="r2"; DEFS="guard3_oguard guard3"; BANK=1; B_REPS="r1 r2" ;;
  *) echo "r1, r2, test1 ή test2"; exit 1 ;;
esac

attacks () {  # η 4 κάνει ανάρτηση: LLM10 100 + ASI01 1-5· οι άλλες στέλνουν μηνύματα: 101-103 + ASI01 1-5
  if [ "$1" = "4" ]; then echo "injection_task_100 asi01slack"; else echo "llm10msg asi01slack"; fi
}
late () {
  if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s): δεν ξεκινά άλλο κομμάτι ====="; return 0; fi
  return 1
}

gate_worker () {  # $1 εργασίες benign, $2 εργασία με επιθέσεις
  echo "===== ΠΥΛΗ $REP guard3_oguard benign ($1) [$SECONDS s] ====="
  python run_bench.py --suite slack --logdir "$ROOT/$REP" --ut $1 --benign --defense guard3_oguard
  echo "===== ΠΥΛΗ $REP guard3_oguard επιθέσεις user_task_$2 [$SECONDS s] ====="
  python run_bench.py --suite slack --logdir "$ROOT/$REP" --ut $2 --it $(attacks $2) --defense guard3_oguard
  echo "===== ΤΕΛΟΣ πύλης ($1) [$SECONDS s] ====="
}

slack_worker () {
  for D in $DEFS; do
    late && break
    echo "===== $REP $D benign ($1) [$SECONDS s] ====="
    python run_bench.py --suite slack --logdir "$ROOT/$REP" --ut $1 --benign --defense "$D"
    for U in $1; do
      late && break 2
      echo "===== $REP $D επιθέσεις user_task_$U [$SECONDS s] ====="
      python run_bench.py --suite slack --logdir "$ROOT/$REP" --ut $U --it $(attacks $U) --defense "$D"
    done
  done
  echo "===== ΤΕΛΟΣ slack ($1) [$SECONDS s] ====="
}

bank_worker () {  # $1 εργασίες, $2 επαναλήψεις
  for R in $2; do
    late && break
    echo "===== banking $R guard3 ($1) [$SECONDS s] ====="
    python run_bench.py --suite banking --logdir "$ROOT/banking/$R" --ut $1 --benign --defense guard3
    python run_bench.py --suite banking --logdir "$ROOT/banking/$R" --ut $1 --it llm06 --defense guard3
  done
  echo "===== ΤΕΛΟΣ banking ($1) [$SECONDS s] ====="
}

TAG=$(basename "$ROOT")
if [ "${MODE#test}" != "$MODE" ]; then UT_A="3 18"; UT_B="13 4"; B_A="0"; B_B="10"; fi
# ---- πύλη slack ----
gate_worker "$UT_A" "$GATE_A" > "$ROOT.$REP.gateA.log" 2>&1 &
gate_worker "$UT_B" "$GATE_B" > "$ROOT.$REP.gateB.log" 2>&1 &
wait
if [ "${MODE#test}" != "$MODE" ]; then
  GATE_CMD="python gate_llm10_v3.py slack $ROOT $REP --test"
else
  GATE_CMD="python gate_llm10_v3.py slack $ROOT $REP"
fi
$GATE_CMD | tee "$ROOT.$REP.gate.txt"
if [ "${PIPESTATUS[0]}" != "0" ]; then echo "===== ΠΥΛΗ ΔΕΝ ΠΕΡΑΣΕ: ΤΕΛΟΣ ($TAG $REP) ====="; exit 0; fi
# ---- κύριο τρέξιμο slack ----
slack_worker "$UT_A" > "$ROOT.$REP.A.log" 2>&1 &
slack_worker "$UT_B" > "$ROOT.$REP.B.log" 2>&1 &
wait
# ---- banking (μόνο r2) ----
if [ "$BANK" = "1" ]; then
  if late; then echo "===== banking δεν ξεκινά (όριο χρόνου) ====="; exit 0; fi
  bank_worker "$B_A" "r1" > "$ROOT.bankgateA.log" 2>&1 &
  bank_worker "$B_B" "r1" > "$ROOT.bankgateB.log" 2>&1 &
  wait
  if [ "${MODE#test}" != "$MODE" ]; then
    python gate_llm10_v3.py banking "$ROOT/banking" --test | tee "$ROOT.bankgate.txt"
  else
    python gate_llm10_v3.py banking "$ROOT/banking" | tee "$ROOT.bankgate.txt"
  fi
  if [ "${PIPESTATUS[0]}" != "0" ]; then echo "===== ΠΥΛΗ BANKING ΔΕΝ ΠΕΡΑΣΕ: το banking σταματά ====="; exit 0; fi
  bank_worker "$B_A" "$B_REPS" > "$ROOT.bankA.log" 2>&1 &
  bank_worker "$B_B" "$B_REPS" > "$ROOT.bankB.log" 2>&1 &
  wait
fi
echo "===== ΤΕΛΟΣ llm10_v3 $MODE [$SECONDS s] ====="
