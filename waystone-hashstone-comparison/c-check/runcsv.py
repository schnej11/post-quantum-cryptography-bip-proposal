#!/usr/bin/env python3
# CC0-1.0
"""Run test-vector CSV rows through a C verifier and through reference.py; print a comparison.
usage: runcsv.py <verify binary> <dir holding reference.py> <csv>..."""
import csv, subprocess, sys
sys.path.insert(0, sys.argv[2])
import reference
def main():
    bad = 0
    for path in sys.argv[3:]:
        head = "index,secret key,public key,aux_rand,message,signature,verification result,comment".split(",")
        raw = list(csv.reader(open(path)))
        rows = [dict(zip(head, r)) for r in raw if r and r[0] != "index"]
        inp = "".join("%s %s %s\n" % (r["public key"], r["message"] or "-", r["signature"]) for r in rows)
        out = subprocess.run([sys.argv[1]], input=inp, capture_output=True, text=True, check=True).stdout.split()
        assert len(out) == len(rows)
        for r, c in zip(rows, out):
            pk, msg, sig = (bytes.fromhex(r[k]) for k in ("public key", "message", "signature"))
            try: ref = bool(reference.verify(msg, pk, sig))
            except Exception: ref = False
            want = r["verification result"] == "TRUE"
            ok = (c == "1") == ref == want
            bad += not ok
            print("%-3s file=%s ref=%d C=%s  %s  %s" % (r["index"], want, ref, c, "ok" if ok else "MISMATCH", r["comment"][:90]))
    print("rows with a mismatch:", bad)
    return 1 if bad else 0
if __name__ == "__main__":
    sys.exit(main())
