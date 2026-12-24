S=/teamspace/studios/this_studio; [ -d "$S" ] || S=$HOME
N=${1:-DG}  # bash st_dev.sh (Π31) ή bash st_dev.sh DM (dev μετά την προσθήκη read_memory)
for R in r1 r2; do [ -d $S/runs/$N/$R ] && for P in vllm_parsed vllm_parsed-guard3_oguard vllm_parsed-guard3 vllm_parsed-oguard; do
  [ "$N" = DM ] && [ $P = vllm_parsed-oguard ] && continue
  echo "$R $P: $(find $S/runs/$N/$R/$P -name '*.json' 2> /dev/null | wc -l) από 66"; done; done
grep -c Traceback $S/runs/$N.devG.*.log; tail -1 $S/runs/$N.main.log; pgrep -f run_asi06.py > /dev/null && echo "τρέχει" || echo "ΔΕΝ τρέχει"
