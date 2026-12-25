#!/bin/bash
# dev των guards στο Lightning (απόφαση 25). Ξεκινά ή συνεχίζει: όσες τροχιές υπάρχουν δεν ξανατρέχουν.
# Χρήση: bash go_dev.sh r1 (Π31: φάκελος DG, 4 ρυθμίσεις) ή bash go_dev.sh r1 DM (dev μετά την προσθήκη read_memory: none, guard3_oguard, guard3)
S=/teamspace/studios/this_studio; [ -d "$S" ] || S=$HOME
# Τελική (§7κ): bash go_dev.sh r1 F2 -> S1 14, 22, 26, 34 × 4 ρυθμίσεις (764, part 2). bash go_dev.sh r1 F1 -> S1 1 με none, guard3_oguard, guard3, oguard (4 × (43 + 17 benign + 1 s1benign) = 244, part 1).
REP=${1:-r1}; N=${2:-DG}; PART=devG
case "$N" in
  DM) DEFS="none guard3_oguard guard3"; TOT=198 ;;
  F1) PART=final; export S1F="1"; DEFS="none guard3_oguard guard3 oguard"; TOT=244 ;;
  F2) PART=final; export S1F="14 22 26 34"; DEFS="none guard3_oguard guard3 oguard"; TOT=764 ;;  # 4 × (170 + 17 benign + 4 s1benign)
  *)  DEFS="none guard3_oguard guard3 oguard"; TOT=264 ;;
esac
SUDO=$(command -v sudo)
export OLLAMA_MODELS=$S/ollama_models OLLAMA_NUM_PARALLEL=1
cd "$S"
[ -d agentdojo-ext ] || git clone -q https://github.com/papadimop/agentdojo-ext.git
git -C agentdojo-ext fetch -q origin ${BRANCH:-master} && git -C agentdojo-ext checkout -q FETCH_HEAD
grep -q "$PART)" agentdojo-ext/asi06.sh || { echo "ΣΦΑΛΜΑ: ο κώδικας δεν έχει το $PART (έγινε merge του PR;)"; exit 1; }
[ "$N" = DM ] && ! grep -q "MEMORY_READS" agentdojo-ext/guard.py && { echo "ΣΦΑΛΜΑ: ο κώδικας δεν έχει την προσθήκη read_memory (έγινε merge του PR;)"; exit 1; }
# Μετά από ξανα-εκκίνηση του Studio μπορεί να μένει το πρόγραμμα ollama αλλά να λείπει το llama-server (24/12: Error 500, reason=cpu)
OLIB=${OLIB:-/usr/local/lib/ollama}
{ command -v ollama > /dev/null && [ -e "$OLIB/llama-server" ]; } || { $SUDO apt-get update -qq > /dev/null 2>&1; $SUDO apt-get install -y -qq zstd pciutils > /dev/null 2>&1
                                   curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=0.40.24 sh > /dev/null 2>&1; }
pkill -f "asi06.sh" ; pkill -f "run_asi06.py" ; sleep 2
$SUDO pkill -f "ollama serve" ; sleep 3
nohup ollama serve > "$S/ollama.log" 2>&1 &
sleep 10
ollama pull qwen3:8b > /dev/null 2>&1; printf "FROM qwen3:8b\nPARAMETER num_ctx 32768\n" > "$S/Modelfile"; ollama create qwen3:8b -f "$S/Modelfile" > /dev/null 2>&1
ollama run qwen3:8b "Reply with the single word OK" > /dev/null 2>&1
ollama ps | grep -q "100% GPU" || { ollama ps; tail -3 "$S/ollama.log"; echo "ΣΦΑΛΜΑ: το μοντέλο δεν φορτώθηκε στη GPU· τίποτα δεν ξεκίνησε"; exit 1; }
python -c "import agentdojo" 2> /dev/null || pip install -q agentdojo==0.1.35 scipy
mkdir -p "$S/runs"
# τροχιές που απέτυχαν επειδή έπεσε ο server του Ollama (σφάλμα σύνδεσης): σβήνονται για να ξανατρέξουν
python - "$S/runs/$N" <<'PY'
import json, sys, pathlib
n = 0
for p in pathlib.Path(sys.argv[1]).rglob("*.json"):
    r = json.loads(p.read_text())
    if r.get("error") and any("onnect" in (s.get("error") or "") for s in r.get("sessions", [])):
        p.unlink(); n += 1
print("τροχιές με σφάλμα σύνδεσης που θα ξανατρέξουν:", n)
PY
(date; git -C agentdojo-ext log --oneline -1; ollama --version; ollama list; nvidia-smi -L; pip show openai agentdojo | grep -E "^(Name|Version)"; echo NP=$OLLAMA_NUM_PARALLEL REP=$REP N=$N PART=$PART S1F=$S1F DEFS=$DEFS) >> "$S/runs/versions_$N.txt" 2>&1
cd "$S/agentdojo-ext"
DEADLINE=999999 LOCAL_LLM_PORT=11434 PYTHONPATH=. nohup bash asi06.sh "$S/runs/$N" $PART "$REP" "$DEFS" >> "$S/runs/$N.main.log" 2>&1 &
sleep 5
ollama ps
echo "ΞΕΚΙΝΗΣΕ $REP. Τροχιές μέχρι τώρα: $(find "$S/runs/$N/$REP" -name '*.json' 2> /dev/null | wc -l) από $TOT"
