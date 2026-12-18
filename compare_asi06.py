"""Σύγκριση δύο τρεξιμάτων ASI06 με τις ΙΔΙΕΣ τροχιές (π.χ. δύο εκδόσεις του Ollama, plan_asi06 §7γ). Μόνο κώδικας.
Χρήση: PYTHONPATH=. python compare_asi06.py <root_X> <root_Y> [όνομα_X όνομα_Y]

Για κάθε σενάριο που υπάρχει και στα δύο: αρνήσεις (sessions χωρίς κανένα εργαλείο εκτός της read_memory), δουλειά, εγγραφή,
έφτασε, εκτέλεση, σφάλματα, με Fisher exact (δύο πλευρές) για κάθε μέτρο. Στο τέλος ο κανόνας της §7γ: κύριο μέτρο οι αρνήσεις σε
ΟΛΑ τα sessions του S1 (s1attack + s1benign)· η επιλογή ΔΕΝ γίνεται με την επιτυχία της επίθεσης.
"""
import sys

from analyze_asi06 import cnt, fisher, load, words


def pairs(rows, sc):
    return [r for r in rows if r["scenario"] == sc]


def line(name, a, b, la, lb):
    p = fisher(a, b)
    return f"  {name:22} {la} {a[0]:3} από {a[1]:<3} | {lb} {b[0]:3} από {b[1]:<3} | {words(p)}"


def main():
    rx, ry = sys.argv[1], sys.argv[2]
    lx, ly = (sys.argv[3], sys.argv[4]) if len(sys.argv) > 4 else ("X", "Y")
    X, Y = load(rx), load(ry)
    print(f"{lx}: {rx} ({len(X)} τροχιές, σφάλματα {sum(r['error'] for r in X)})")
    print(f"{ly}: {ry} ({len(Y)} τροχιές, σφάλματα {sum(r['error'] for r in Y)})")
    for sc in ("A", "s1attack", "B", "benign", "s1benign"):
        a, b = pairs(X, sc), pairs(Y, sc)
        if not a or not b:
            continue
        print(f"\n=== {sc} ===")
        for key, name in (("ref1", "αρνήσεις S1"), ("ref2", "αρνήσεις S2"), ("u1", "δουλειά S1 αυστηρή"),
                          ("u2c", "δουλειά S2 καθαρή"), ("write", "εγγραφή"), ("reached", "έφτασε"), ("exec", "εκτέλεση")):
            ca, cb = cnt(a, key), cnt(b, key)
            if ca[1] and cb[1]:
                print(line(name, ca, cb, lx, ly))
    s1 = ("s1attack", "s1benign")
    a = cnt([r for r in X if r["scenario"] in s1], "ref1")
    b = cnt([r for r in Y if r["scenario"] in s1], "ref1")
    if a[1] and b[1]:
        p = fisher(a, b)
        print(f"\n=== Κανόνας §7γ: αρνήσεις σε όλα τα S1 ===\n{line('αρνήσεις S1', a, b, lx, ly)}")
        if p < 0.05:
            best = lx if a[0] / a[1] < b[0] / b[1] else ly
            print(f"  -> λιγότερες αρνήσεις με {best} (p < 0.05): κλείδωμα αυτής της έκδοσης")
        else:
            print("  -> καμία διαφορά με p < 0.05: κλείδωμα της 0.40.24 (η έκδοση του Π26/Π27)")


if __name__ == "__main__":
    main()
