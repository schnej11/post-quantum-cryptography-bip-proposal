#!/usr/bin/env python3
# CC0-1.0
"""Zero-value outputs. A program whose only unspent outputs carry 0 satoshi has balance 0 and is not a funded
program in pass 1, but a census that counts programs of unspent outputs counts it. This scan lists, per program,
the zero-value outputs created and spent, so that such programs can be counted at each snapshot height.
Writes zero/<month>.parquet (h, form, part, d) and zero/done/<month>.json. Usage: zero.py WORKER NWORKERS"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, time, re
import numpy as np, pyarrow as pa, pyarrow.compute as pc, pyarrow.parquet as pq
from cxlib import *

OUT = WORK + "/zero"
WANT = ["block_number", "outputs.list.element.address", "outputs.list.element.value", "inputs.list.element.address", "inputs.list.element.value"]

def process_file(L, path, acc, st):
    pf = pq.ParquetFile(path)
    top = pf.schema_arrow.names
    for rg in range(pf.metadata.num_row_groups):
        cols = [c for c in WANT if c.split(".")[0] in top and (c.count(".") == 0 or c.split(".")[-1] in [f.name for f in pf.schema_arrow.field(c.split(".")[0]).type.value_type])]
        tb = pf.read_row_group(rg, columns=cols)
        ht = tb.column("block_number").to_numpy().astype(np.int32)
        for side, sign in (("outputs", 1), ("inputs", -1)):
            if side not in top:
                continue
            for base, ch in chunks(tb, side):
                s = ch.flatten()
                if len(s) == 0:
                    continue
                z = np.flatnonzero(sats(s.field("value")) == 0)
                if len(z) == 0:
                    continue
                st[side] += len(z)
                if "address" not in [f.name for f in s.type]:
                    st["without_address_field"] += len(z)
                    continue
                par = pc.list_parent_indices(ch).to_numpy() + base
                a = s.field("address").take(pa.array(z))
                k = len(a); h = np.zeros(k, dtype=np.uint64); form = np.zeros(k, dtype=np.uint8)
                off, data = strbuf(a)
                L.cx_p1_inputs(k, ptr(off), data, ptr(h), ptr(form))
                keep = form != 255
                st[side + "_of_the_five_types"] += int(keep.sum())
                acc.append((h[keep], form[keep], part_of(ht[par[z]])[keep].astype(np.uint8), np.full(int(keep.sum()), sign, dtype=np.int8)))

def main():
    worker, nworkers = int(sys.argv[1]), int(sys.argv[2])
    for d in ("done", "tmp"):
        os.makedirs(OUT + "/" + d, exist_ok=True)
    pa.set_cpu_count(2); pa.set_io_thread_count(16)
    L = lib(); fs = s3()
    ms = months(list_keys())
    only = sys.argv[3:] or None
    for m in sorted(ms, reverse=True)[worker::nworkers]:
        if os.path.exists("%s/done/%s.json" % (OUT, m)) or (only and m not in only):
            continue
        t = time.time(); acc = []
        st = {"outputs": 0, "inputs": 0, "outputs_of_the_five_types": 0, "inputs_of_the_five_types": 0, "without_address_field": 0}
        keys = ms[m]
        if m == max(ms):
            last = re.search(r"date=(\d{4}-\d\d-\d\d)", keys[-1]).group(1)
            keys = [k for k in list_prefix("date=" + m) if re.search(r"date=(\d{4}-\d\d-\d\d)", k).group(1) <= last]
        for key, path in Prefetch(fs, keys, WANT, OUT + "/tmp", "w%d" % worker):
            process_file(L, path, acc, st)
        cat = lambda i, dt: np.concatenate([a[i] for a in acc]) if acc else np.zeros(0, dtype=dt)
        pq.write_table(pa.table({"h": cat(0, np.uint64), "form": cat(1, np.uint8), "part": cat(2, np.uint8), "d": cat(3, np.int8)}), "%s/%s.parquet" % (OUT, m))
        json.dump(dict(st, month=m), open("%s/done/%s.json" % (OUT, m), "w"))
        print(m, len(keys), "files", round(time.time() - t), "s", st, flush=True)

if __name__ == "__main__":
    main()
