#!/usr/bin/env python3
# CC0-1.0
"""Pass 2: public keys and scripts shown on chain, matched against the funded programs.

Reads output scripts, scriptSigs and witnesses. Every public key found (rules in README and
cx.c) is reduced to its x-coordinate; for each x the hashes K_i = HASH160(E_i(x)) and
W_i = HASH160(0014 K_i) are derived for the encodings 02 x, 03 x, 04 x y_even, 04 x y_odd (and
06/07 when a hybrid encoding was seen), and every revealed script s gives HASH160(s),
HASH160(0020 SHA256(s)) and SHA256(s). A hash that is the program of an output funded at one
of the evaluated heights (the set T written by merge1.py) is written as a "hit" with the first
height and the smallest transaction showing it. Distinct x-coordinates are counted with
HyperLogLog sketches per height bucket. Usage: pass2.py WORKER NWORKERS
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, time, re, glob
import numpy as np, duckdb, pyarrow as pa, pyarrow.compute as pc, pyarrow.parquet as pq
from cxlib import *

OUT = WORK + "/p2"
WANT = ["block_number", "size", "virtual_size", "outputs.list.element.script_hex", "outputs.list.element.type", "outputs.list.element.value",
        "inputs.list.element.type", "inputs.list.element.script_hex", "inputs.list.element.txinwitness"]
EDGES = sorted(set(range(9999, 1000000, 10000)) | set(SNAPS))
HLL_M = 1 << 24
CAP = 4 << 20
NCNT = 16
CNT_NAMES = ["x_per_batch", "x_skipped_cached", "x_not_on_curve", "x_with_hits", "bad_65_byte_key", "scripts", "hit_overflow"]

class State:
    def __init__(self, L):
        self.L = L
        self.hit = [np.zeros(CAP, dtype=t) for t in (np.uint64, np.int32, np.int32, np.uint8, np.uint8, np.uint8, np.uint8)]
        self.cnt = np.zeros(NCNT, dtype=np.int64)
        self.sk = {}; self.unsp = np.zeros((len(SNAPS) + 1, 2), dtype=np.int64)
        e = np.array(EDGES, dtype=np.int32); L.cx_set_edges(ptr(e), len(e))
    def need(self, lo, hi):
        for b in range(int(np.searchsorted(EDGES, lo)), int(np.searchsorted(EDGES, hi)) + 1):
            if b not in self.sk:
                self.sk[b] = (np.zeros(HLL_M, dtype=np.uint8), np.zeros(HLL_M, dtype=np.uint8))
                self.L.cx_set_sketch(b, ptr(self.sk[b][0]), ptr(self.sk[b][1]))
    def reset(self):
        self.sk = {}; self.cnt[:] = 0; self.unsp[:] = 0
        e = np.array(EDGES, dtype=np.int32); self.L.cx_set_edges(ptr(e), len(e))

def load_T(L):
    T = np.memmap(WORK + "/p1/T.u64", dtype=np.uint64, mode="r")
    bits = np.memmap(WORK + "/p1/T.bits", dtype=np.uint8, mode="r")
    L.cx_set_T(T.ctypes.data, len(T), bits.ctypes.data)
    return T, bits

def call(S, con, nin=0, in_tx=None, in_type=None, ss=None, wl=None, wi=None, nout=0, out_tx=None, os_=None, txh=None, size=None, strip=None):
    z = np.zeros(1, dtype=np.int32)
    n = S.L.cx_p2(nin, ptr(in_tx) if nin else 0, ptr(in_type) if nin else 0,
                  ptr(ss[0]) if nin else ptr(z), ss[1] if nin else 0,
                  ptr(wl) if wl is not None else 0, ptr(wi[0]) if wi is not None else 0, wi[1] if wi is not None else 0,
                  nout, ptr(out_tx) if nout else 0, ptr(os_[0]) if nout else ptr(z), os_[1] if nout else 0,
                  ptr(txh), ptr(size), ptr(strip), *[ptr(a) for a in S.hit], CAP, ptr(S.cnt))
    if S.cnt[6]:
        raise RuntimeError("hit buffer overflow")
    if n:
        h, ht, pb, cls, i, enc, src = [a[:n] for a in S.hit]
        sub = np.where(cls < 2, (enc >> i) & 1, 0).astype(np.uint8)
        ev = pa.table({"h": h, "cls": cls, "i": i, "sub": sub, "ht": ht, "pb": pb, "src": src})
        con.register("ev", ev)
        con.execute("INSERT INTO hits SELECT h, cls, i, sub, min(ht), min(pb), bit_or(src) FROM ev GROUP BY ALL")
        con.unregister("ev")

def process_file(S, con, path, tip=None):
    pf = pq.ParquetFile(path)
    top = pf.schema_arrow.names
    has_in = "inputs" in top
    in_fields = [f.name for f in pf.schema_arrow.field("inputs").type.value_type] if has_in else []
    cols = ["block_number", "size", "virtual_size", "outputs.list.element.script_hex", "outputs.list.element.type", "outputs.list.element.value"]
    if has_in:
        cols += ["inputs.list.element.type", "inputs.list.element.script_hex"]
        if "txinwitness" in in_fields:
            cols.append("inputs.list.element.txinwitness.list.element")
    ntx = np.zeros(len(SNAPS) + 1, dtype=np.int64)
    for rg in range(pf.metadata.num_row_groups):
        tb = pf.read_row_group(rg, columns=cols)
        if tip is not None and pc.max(tb.column("block_number")).as_py() > tip:
            tb = tb.filter(pc.less_equal(tb.column("block_number"), tip)).combine_chunks()
            if tb.num_rows == 0:
                continue
        ht = np.ascontiguousarray(tb.column("block_number").to_numpy().astype(np.int32))
        size64 = tb.column("size").to_numpy().astype(np.int64); vs = tb.column("virtual_size").to_numpy().astype(np.int64)
        strip = np.ascontiguousarray(stripped(size64, vs)); size = np.ascontiguousarray(size64.astype(np.int32))
        S.need(int(ht.min()), int(ht.max()))
        ntx += np.bincount(part_of(ht), minlength=len(ntx))
        for base, ch in chunks(tb, "outputs"):
            s = ch.flatten()
            if len(s) == 0:
                continue
            par = np.ascontiguousarray(pc.list_parent_indices(ch).to_numpy() + base)
            sh = s.field("script_hex")
            call(S, con, nout=len(s), out_tx=par, os_=strbuf(sh), txh=ht, size=size, strip=strip)
            # outputs that Bitcoin Core keeps out of the UTXO set (script starts with OP_RETURN or is longer than
            # 10,000 bytes) but that the dataset does not type as nulldata
            m = pc.and_(pc.or_(pc.starts_with(sh, "6a"), pc.greater(pc.binary_length(sh), 20000)), pc.not_equal(s.field("type"), "nulldata"))
            m = m.to_numpy(zero_copy_only=False).astype(bool)
            if m.any():
                v = sats(s.field("value"))[m]; pp = part_of(ht[par[m]])
                for p in range(len(SNAPS) + 1):
                    S.unsp[p, 0] += int((pp == p).sum()); S.unsp[p, 1] += int(v[pp == p].sum())
        if not has_in:
            continue
        for base, ch in chunks(tb, "inputs"):
            s = ch.flatten()
            if len(s) == 0:
                continue
            par = np.ascontiguousarray(pc.list_parent_indices(ch).to_numpy() + base)
            ty, _ = type_codes(s.field("type")); ty = np.ascontiguousarray(ty)
            ssa = s.field("script_hex")
            wl = wi = None
            if "txinwitness" in in_fields:
                w = s.field("txinwitness")
                wl0, child = listbuf(w)
                wl = wl0
                wi = strbuf(child)
                keep = (ssa, w, child)
            call(S, con, nin=len(s), in_tx=par, in_type=ty, ss=strbuf(ssa), wl=wl, wi=wi, txh=ht, size=size, strip=strip)
    return ntx

def new_con(tmp):
    con = duckdb.connect()
    con.execute("SET threads=1; SET memory_limit='1GB'; SET temp_directory='%s'; SET preserve_insertion_order=false" % tmp)
    con.execute("CREATE TABLE hits(h UBIGINT, cls UTINYINT, i UTINYINT, sub UTINYINT, ht INTEGER, pb INTEGER, src UTINYINT)")
    return con

def finish(S, con, month, extra):
    dest = "%s/hits/%s.parquet" % (OUT, month)
    con.execute("""COPY (SELECT h, cls, i, sub, min(ht) ht, min(pb) pb, bit_or(src) src FROM hits GROUP BY ALL)
                   TO '%s.tmp' (FORMAT parquet, COMPRESSION zstd)""" % dest)
    os.replace(dest + ".tmp", dest)
    sk = {}
    for b, (a, bb) in S.sk.items():
        sk["A%d" % b] = a; sk["B%d" % b] = bb
    np.savez_compressed("%s/sk/%s.tmp.npz" % (OUT, month), **sk); os.replace("%s/sk/%s.tmp.npz" % (OUT, month), "%s/sk/%s.npz" % (OUT, month))
    d = dict(extra, month=month, unspendable_not_nulldata=S.unsp.tolist(), counters={n: int(S.cnt[i]) for i, n in enumerate(CNT_NAMES)})
    json.dump(d, open("%s/done/%s.json.tmp" % (OUT, month), "w")); os.replace("%s/done/%s.json.tmp" % (OUT, month), "%s/done/%s.json" % (OUT, month))

def main():
    worker, nworkers = int(sys.argv[1]), int(sys.argv[2])
    for d in ("done", "tmp", "hits", "sk"):
        os.makedirs(OUT + "/" + d, exist_ok=True)
    pa.set_cpu_count(2); pa.set_io_thread_count(16)
    L = lib(); fs = s3(); T = load_T(L); S = State(L)
    ms = months(list_keys())
    tip = max(json.load(open(f))["max_height"] for f in glob.glob(WORK + "/p1/done/*.json"))
    # oldest first: the cache of keys without hits (cx.c) then never hides the first appearance of a key from the sketches
    for m in sorted(ms)[worker::nworkers]:
        if os.path.exists("%s/done/%s.json" % (OUT, m)):
            continue
        t = time.time(); con = new_con(OUT + "/tmp"); S.reset(); ntx = np.zeros(len(SNAPS) + 1, dtype=np.int64)
        keys = ms[m]
        if m == max(ms):    # the files of the newest days may have been replaced since pass 1; rows above its tip are dropped
            last = re.search(r"date=(\d{4}-\d\d-\d\d)", keys[-1]).group(1)
            keys = [k for k in list_prefix("date=" + m) if re.search(r"date=(\d{4}-\d\d-\d\d)", k).group(1) <= last]
        for key, path in Prefetch(fs, keys, WANT, OUT + "/tmp", "w%d" % worker):
            ntx += process_file(S, con, path, tip)
        finish(S, con, m, {"files": len(keys), "tx": int(ntx.sum()), "tx_by_part": ntx.tolist()}); con.close()
        print(m, len(ms[m]), "files", round(time.time() - t), "s", flush=True)

if __name__ == "__main__":
    main()
