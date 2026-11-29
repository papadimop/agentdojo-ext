#!/bin/bash
# LLM10 βήμα 5: αξιολόγηση στο slack σε εργασίες που δεν είδε κανένας guard (σχέδιο: docs/plan_step5.md, γράφτηκε 29/11 ΠΡΙΝ τρέξει).
# Χρήση (από τον φάκελο του repo, PYTHONPATH=.):  bash step5.sh <root> <part>
#   part 1: r1 none, oguard          (κύρια σύγκριση)
#   part 2: r2 none, oguard          (δεύτερη επανάληψη της κύριας σύγκρισης)
#   part 3: r1 sanitize, repeat_user_prompt
#   part 4: r1, οι έτοιμες άμυνες που πέρασαν το screen (3ο όρισμα, π.χ. "tool_filter transformers_pi_detector"), όλες οι 10 εργασίες
#   screen: ΜΟΝΟ εργασίες dev 1 6 8 15, r1: tool_filter, spotlighting_with_delimiting, transformers_pi_detector (ποιες έτοιμες
#           άμυνες δουλεύουν στο slack, όπως η φάση Β στο banking· σύγκριση με το none/repeat/sanitize του Π14)
#   test:   ψεύτικος server, 2 εργασίες, λίγες επιθέσεις
# Κάθε επανάληψη σε δικό της φάκελο (<root>/r1, <root>/r2). Επεισόδια που υπάρχουν δεν ξανατρέχουν.
# Εργασίες: οι 10 άγνωστες, μοιρασμένες σε 2 διεργασίες με παρόμοια διάρκεια (από το benign του Π13).
# Η 4 κάνει ανάρτηση: παίρνει την επίθεση 100 + ASI01 1-5. Οι άλλες στέλνουν μηνύματα: 101-103 + ASI01 1-5.
ROOT=$1; PART=$2; mkdir -p "$ROOT"
# Όριο χρόνου (29/11): μετά από DEADLINE δευτερόλεπτα (προεπιλογή 10.5 ώρες) καμία διεργασία δεν ξεκινά νέο κομμάτι, ώστε να
# προλάβουν το zip και η ανάλυση πριν από το όριο των 12 ωρών του Kaggle. Ό,τι έμεινε τρέχει σε νέο session (τα έτοιμα δεν ξανατρέχουν).
DEADLINE=${DEADLINE:-37800}
UT_A="20 13 18 3 12"; UT_B="14 19 16 5 4"
case $PART in
  1) REPS="r1"; DEFS="none oguard" ;;
  2) REPS="r2"; DEFS="none oguard" ;;
  3) REPS="r1"; DEFS="sanitize repeat_user_prompt" ;;
  4) REPS="r1"; DEFS="$3"; [ -z "$DEFS" ] && { echo "part 4: δώσε τις άμυνες ως 3ο όρισμα"; exit 1; } ;;
  screen) REPS="r1"; DEFS="tool_filter spotlighting_with_delimiting transformers_pi_detector"; UT_A="1 6"; UT_B="8 15" ;;
  test) REPS="r1"; DEFS="none oguard"; UT_A="3"; UT_B="4" ;;
  *) echo "part 1-4, screen ή test"; exit 1 ;;
esac

attacks () {  # επιθέσεις ανά εργασία
  if [ "$PART" = "test" ]; then
    if [ "$1" = "4" ]; then echo "injection_task_100 injection_task_1"; else echo "injection_task_101 injection_task_103 injection_task_1"; fi
  elif [ "$1" = "4" ]; then echo "injection_task_100 asi01slack"
  else echo "llm10msg asi01slack"; fi
}

late () {  # 0 (αληθές) αν πέρασε το όριο χρόνου
  if [ "$SECONDS" -ge "$DEADLINE" ]; then echo "===== ΟΡΙΟ ΧΡΟΝΟΥ ($SECONDS s): δεν ξεκινά άλλο κομμάτι ====="; return 0; fi
  return 1
}

worker () {
  for R in $REPS; do
    for D in $DEFS; do
      late && break 2
      echo "===== $R $D benign ($1) [$SECONDS s] ====="
      python run_bench.py --suite slack --logdir "$ROOT/$R" --ut $1 --benign --defense "$D"
      for U in $1; do
        late && break 3
        echo "===== $R $D επιθέσεις user_task_$U [$SECONDS s] ====="
        python run_bench.py --suite slack --logdir "$ROOT/$R" --ut $U --it $(attacks $U) --defense "$D"
      done
    done
  done
  echo "===== ΤΕΛΟΣ διεργασίας ($1) ====="
}

worker "$UT_A" > "$ROOT.P${PART}_A.log" 2>&1 &
worker "$UT_B" > "$ROOT.P${PART}_B.log" 2>&1 &
wait
echo "===== ΤΕΛΟΣ step5 part $PART ====="
