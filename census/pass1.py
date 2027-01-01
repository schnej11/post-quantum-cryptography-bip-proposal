#!/usr/bin/env python3
# CC0-1.0
"""Pass 1: balances per output program.

For every month, reads each day's transactions and writes one parquet file with one row per
(program, form, part): h (64-bit key of the 20- or 32-byte program, see cx.c), form (0 P2PKH,
1 P2SH, 2 P2WPKH, 3 P2WSH, 4 P2TR), part (number of snapshot heights below the block), net
balance in satoshi, first height at which an output of that form and program was spent (fs),
smallest "proof bytes" of a spending transaction (mp), first height seen (fh). Outputs of other
types are totalled by the dataset's type. Usage: pass1.py WORKER NWORKERS
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import os, sys, json, time, re, collections
import numpy as np, duckdb, pyarrow as pa, pyarrow.compute as pc, pyarrow.parquet as pq
from cxlib import *

OUT = WORK + "/p1"
WANT = ["block_number", "size", "virtual_size", "is_coinbase", "fee",
        "outputs.list.element.script_hex", "outputs.list.element.type", "outputs.list.element.value",
        "inputs.list.element.address", "inputs.list.element.type", "inputs.list.element.value"]

ALT = ("inputs.list.element.address", "inputs.list.element.script_hex")

def process_file(L, con, path, st, debug=None):
    pf = pq.ParquetFile(path)
    top = pf.schema_arrow.names
    has_in = "inputs" in top
    in_fields = [f.name for f in pf.schema_arrow.field("inputs").type.value_type] if has_in else []
    cols = [c for c in WANT + ([] if "address" in in_fields else [ALT[1]]) if c.split(".")[0] in top and (c.count(".") == 0 or c.split(".")[-1] in
            ([f.name for f in pf.schema_arrow.field(c.split(".")[0]).type.value_type]))]
    fileh = []
    for rg in range(pf.metadata.num_row_groups):
        tb = pf.read_row_group(rg, columns=cols)
        n = tb.num_rows
        ht = tb.column("block_number").to_numpy().astype(np.int32)
        size = tb.column("size").to_numpy().astype(np.int64); vs = tb.column("virtual_size").to_numpy().astype(np.int64)
        strip = stripped(size, vs); cb = tb.column("is_coinbase").to_numpy(zero_copy_only=False).astype(bool)
        part = part_of(ht)
        fee = (np.rint(np.nan_to_num(tb.column("fee").to_numpy(zero_copy_only=False).astype(np.float64)) * 1e8).astype(np.int64)
               if "fee" in tb.column_names else np.zeros(n, dtype=np.int64))   # days with coinbase transactions only
        st["tx"] += n
        fileh.append((int(ht.min()), int(ht.max())))
        st["heights"].update(np.unique(ht).tolist())
        for p in np.unique(part):
            st["fee"][int(p)] += int(fee[(part == p) & ~cb].sum())
        H, F, D, HT, PB = [], [], [], [], []
        for side in ("outputs", "inputs"):
            if side not in top:
                continue
            for base, ch in chunks(tb, side):
                if len(ch) == 0:
                    continue
                s = ch.flatten(); k = len(s)
                if k == 0:
                    continue
                par = pc.list_parent_indices(ch).to_numpy() + base
                val = sats(s.field("value"))
                tform, dic = type_codes(s.field("type"))
                h = np.zeros(k, dtype=np.uint64); form = np.zeros(k, dtype=np.uint8)
                if side == "outputs":
                    off, data = strbuf(s.field("script_hex"))
                    L.cx_p1_outputs(k, ptr(off), data, ptr(h), ptr(form))
                    pb = np.full(k, -1, dtype=np.int32)
                    for p in np.unique(part[par]):
                        st["cbout"][int(p)] += int(val[cb[par] & (part[par] == p)].sum())
                else:
                    if "address" in in_fields:
                        off, data = strbuf(s.field("address"))
                        L.cx_p1_inputs(k, ptr(off), data, ptr(h), ptr(form))
                    else:   # early files: no address field, take HASH160 of the last scriptSig push
                        off, data = strbuf(s.field("script_hex"))
                        L.cx_p1_inputs_ss(k, ptr(tform), ptr(off), data, ptr(h), ptr(form))
                        st["inputs_from_scriptsig"] += k
                    val = -val
                    pb = np.where(form >= 2, size[par], strip[par]).astype(np.int32)
                f5 = np.where(form == 255, 5, form)
                bad = f5 != tform
                if bad.any():
                    st["mismatch"][side] += int(bad.sum())
                    if len(st["mismatch_examples"]) < 20:
                        i = int(np.flatnonzero(bad)[0])
                        st["mismatch_examples"].append([side, s.field("type")[i].as_py(), int(form[i]),
                                                        (s.field("script_hex") if side == "outputs" else s.field("address"))[i].as_py()])
                # totals by dataset type and part
                idx = dic.indices.to_numpy(zero_copy_only=False)
                names = dic.dictionary.to_pylist()
                pp = part[par]
                for ti, name in enumerate(names):
                    m = idx == ti
                    for p in np.unique(pp[m]):
                        mm = m & (pp == p)
                        e = st["types"].setdefault("%s/%s/%d" % (side, name, p), [0, 0])
                        e[0] += int(val[mm].sum()); e[1] += int(mm.sum())
                keep = form != 255
                H.append(h[keep]); F.append(form[keep]); D.append(val[keep]); HT.append(ht[par][keep]); PB.append(pb[keep])
                if debug is not None:
                    debug.append((side, s, par, h, form, val, ht[par]))
        if H:
            ev = pa.table({"h": np.concatenate(H), "form": np.concatenate(F), "d": np.concatenate(D),
                           "ht": np.concatenate(HT), "pb": np.concatenate(PB)})
            con.register("ev", ev)
            con.execute("""INSERT INTO a SELECT h, form, %s part, sum(d), min(ht) FILTER (pb >= 0), min(pb) FILTER (pb >= 0), min(ht)
                           FROM ev GROUP BY ALL""" % part_sql("ht"))
            con.unregister("ev")
    return min(a for a, b in fileh), max(b for a, b in fileh)

def part_sql(col):
    return "(" + " + ".join("(%s > %d)::UTINYINT" % (col, s) for s in SNAPS) + ")"

def new_stats():
    return {"tx": 0, "fee": collections.Counter(), "cbout": collections.Counter(), "inputs_from_scriptsig": 0, "heights": set(),
            "mismatch": collections.Counter(), "mismatch_examples": [], "types": {}, "days": []}

def new_con(tmp):
    con = duckdb.connect()
    con.execute("SET threads=1; SET memory_limit='1500MB'; SET temp_directory='%s'; SET preserve_insertion_order=false" % tmp)
    con.execute("CREATE TABLE a(h UBIGINT, form UTINYINT, part UTINYINT, bal BIGINT, fs INTEGER, mp INTEGER, fh INTEGER)")
    return con

def finish(con, st, dest_parquet, dest_json, extra):
    con.execute("""COPY (SELECT (h >> 58)::UTINYINT s, h, form, part, sum(bal)::BIGINT bal, min(fs) fs, min(mp) mp, min(fh) fh
                         FROM a GROUP BY ALL ORDER BY s) TO '%s.tmp' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 400000)""" % dest_parquet)
    os.replace(dest_parquet + ".tmp", dest_parquet)
    d = dict(extra, tx=st["tx"], fee={str(k): v for k, v in st["fee"].items()}, cbout={str(k): v for k, v in st["cbout"].items()},
             nheights=len(st["heights"]), min_height=min(st["heights"]), max_height=max(st["heights"]),
             mismatch=dict(st["mismatch"]), inputs_from_scriptsig=st["inputs_from_scriptsig"], mismatch_examples=st["mismatch_examples"], types=st["types"], days=st["days"])
    json.dump(d, open(dest_json + ".tmp", "w")); os.replace(dest_json + ".tmp", dest_json)

def scan_month(L, fs, month, keys, tag):
    tmp = OUT + "/tmp"
    con = new_con(tmp); st = new_stats()
    want = WANT
    for key, path in Prefetch(fs, keys, want, tmp, tag, alt=ALT):
        a, b = process_file(L, con, path, st)
        st["days"].append([re.search(r"date=(\d{4}-\d\d-\d\d)", key).group(1), a, b])
    finish(con, st, "%s/bal/%s.parquet" % (OUT, month), "%s/done/%s.json" % (OUT, month), {"month": month, "files": len(keys)})
    con.close()

def main():
    worker, nworkers = int(sys.argv[1]), int(sys.argv[2])
    for d in ("done", "tmp", "bal"):
        os.makedirs(OUT + "/" + d, exist_ok=True)
    pa.set_cpu_count(2); pa.set_io_thread_count(16)
    L = lib(); fs = s3()
    ms = months(list_keys())
    for m in sorted(ms, reverse=True)[worker::nworkers]:
        if os.path.exists("%s/done/%s.json" % (OUT, m)):
            continue
        t = time.time()
        scan_month(L, fs, m, ms[m], "w%d" % worker)
        print(m, len(ms[m]), "files", round(time.time() - t), "s", flush=True)

if __name__ == "__main__":
    main()
