S=/teamspace/studios/this_studio; [ -d "$S" ] || S=$HOME
for R in r1 r2; do [ -d $S/runs/DG/$R ] && for P in vllm_parsed vllm_parsed-guard3_oguard vllm_parsed-guard3 vllm_parsed-oguard; do
  echo "$R $P: $(find $S/runs/DG/$R/$P -name '*.json' 2> /dev/null | wc -l) από 66"; done; done
grep -c Traceback $S/runs/DG.devG.*.log; tail -1 $S/runs/DG.main.log; pgrep -f run_asi06.py > /dev/null && echo "τρέχει" || echo "ΔΕΝ τρέχει"
