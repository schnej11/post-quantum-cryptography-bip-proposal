# SPDX-License-Identifier: CC0-1.0
"""Runs vector files through the two c2harness builds (see build.sh) and
compares with the files' expectations.

Usage: python3 core-harness/run.py [FILE.json ...]
Default files: upstream/bip-tapscript-c2/test-vectors.json and new-vectors.json.
Writes results/core-results.tsv (one row per vector) and prints a summary.
Exit status 0 always; read the summary.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VARIANTS = ("pinned", "patched")


def run(variant, path):
    exe = os.path.join(ROOT, "build", variant, "bin", "c2harness")
    out = subprocess.run([exe, path], check=True, capture_output=True, text=True).stdout
    return [line.split("\t") for line in out.splitlines()]


def main(argv):
    files = argv or [os.path.join(ROOT, "upstream/bip-tapscript-c2/test-vectors.json"), os.path.join(ROOT, "new-vectors.json")]
    rows = ["file\tindex\texpected\texpected error\t" + "\t".join("%s\t%s error\t%s agrees" % (v, v, v) for v in VARIANTS) + "\tcomment"]
    for path in files:
        with open(path) as f:
            vectors = json.load(f)
        results = {v: run(v, path) for v in VARIANTS}
        name = os.path.relpath(path, ROOT)
        counts = {v: [0, 0] for v in VARIANTS}
        for n, vec in enumerate(vectors):
            want = "OK" if "success" in vec else "FAIL"
            want_err = "No error" if want == "OK" else vec.get("error", "")
            row = [name, str(n), want, want_err]
            for v in VARIANTS:
                _, got, err = results[v][n][:3]
                if got != want:
                    agrees = "VALIDITY DIFFERS"
                    counts[v][0] += 1
                elif err != want_err:
                    agrees = "error differs"
                    counts[v][1] += 1
                else:
                    agrees = "yes"
                row += [got, err, agrees]
                if agrees != "yes":
                    print("%s #%d [%s] %s: expected %s (%s), got %s (%s): %s" % (name, n, v, agrees, want, want_err, got, err, vec.get("comment", "")))
            rows.append("\t".join(row + [vec.get("comment", "")]))
        for v in VARIANTS:
            print("%s, %s build: %d vectors, %d differ in validity, %d in the error string only" % (
                name, v, len(vectors), counts[v][0], counts[v][1]))
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    with open(os.path.join(ROOT, "results", "core-results.tsv"), "w") as f:
        f.write("\n".join(rows) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
