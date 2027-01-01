#!/usr/bin/env python3
# CC0-1.0
"""Merge of pass 1: per shard, balances per (program, form) at each evaluated height.

Writes p1/funded/NN.parquet (programs funded at one of the evaluated heights), p1/agg/NN.json
(totals and histograms), then T.u64 and T.bits (the keys of the funded P2PKH, P2SH, P2WPKH and
P2WSH programs, for pass 2). Usage: merge1.py [WORKER NWORKERS]; run once more without
arguments (or after all shards exist) to write T.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, glob, time
import numpy as np, duckdb
from cxlib import *

P1 = WORK + "/p1"
NS = 64
HS = SNAPS + [10**9]          # evaluated heights; the last is the tip
NP = len(HS)

def year_ends():
    ye = {}
    for f in glob.glob(P1 + "/done/*.json"):
        d = json.load(open(f)); y = int(d["month"][:4]); ye[y] = max(ye.get(y, 0), d["max_height"])
    return ye

def shard(con, s, ye):
    t = time.time()
    src = "read_parquet('%s/bal/*.parquet', filename=true)" % P1
    bcols = ", ".join("coalesce(sum(bal) FILTER (part <= %d), 0)::BIGINT b%d" % (p, p) for p in range(NP))
    con.execute("""CREATE OR REPLACE TEMP TABLE y AS SELECT h, form, regexp_extract(filename, '(\\d{4})-\\d\\d\\.parquet', 1)::INTEGER yr,
                   part, sum(bal)::BIGINT bal, min(fs) fs, min(mp) mp, min(fh) fh FROM %s WHERE s = %d GROUP BY ALL""" % (src, s))
    con.execute("""CREATE OR REPLACE TEMP TABLE g AS SELECT h, form, %s, min(fs) fs, min(mp) mp, min(fh) fh FROM y GROUP BY h, form""" % bcols)
    # first height at which the key hash was spent from as P2PKH or as P2WPKH (same 20-byte hash)
    con.execute("""CREATE OR REPLACE TEMP TABLE g2 AS SELECT *, CASE WHEN form IN (0, 2) THEN min(fs) FILTER (form IN (0, 2)) OVER (PARTITION BY h) ELSE fs END kfs FROM g""")
    out = {"shard": s, "tot": [], "hist_fs": [], "hist_fh": [], "hist_kfs": [], "recent_fs": [], "recent_kfs": [], "years": []}
    for p in range(NP):
        H = HS[p]
        for r in con.execute("""SELECT form, count(*) FILTER (fh <= {H}), count(*) FILTER (fs <= {H}),
                 count(*) FILTER (b{p} > 0), coalesce(sum(b{p}) FILTER (b{p} > 0), 0)::HUGEINT,
                 count(*) FILTER (b{p} > 0 AND fs <= {H}), coalesce(sum(b{p}) FILTER (b{p} > 0 AND fs <= {H}), 0)::HUGEINT,
                 count(*) FILTER (b{p} > 0 AND kfs <= {H}), coalesce(sum(b{p}) FILTER (b{p} > 0 AND kfs <= {H}), 0)::HUGEINT,
                 count(*) FILTER (b{p} < 0), coalesce(sum(b{p}) FILTER (b{p} < 0), 0)::HUGEINT
                 FROM g2 GROUP BY form""".format(H=H, p=p)).fetchall():
            out["tot"].append([p] + [int(x) for x in r])
    # distinct 20-byte hashes over P2PKH and P2WPKH: ever funded, ever spent from, funded and spent from, per evaluated height
    out["keyhash"] = []
    for p in range(NP):
        H = HS[p]
        r = con.execute("""SELECT count(*) FILTER (fh <= {H}), count(*) FILTER (kfs <= {H}), count(*) FILTER (b > 0), count(*) FILTER (b > 0 AND kfs <= {H}),
                 count(*) FILTER (n2 = 2 AND b > 0), coalesce(sum(b) FILTER (n2 = 2), 0)::HUGEINT
                 FROM (SELECT h, min(fh) fh, min(kfs) kfs, sum(greatest(b{p}, 0)) b, count(*) FILTER (b{p} > 0) n2 FROM g2 WHERE form IN (0, 2) GROUP BY h)""".format(H=H, p=p)).fetchall()[0]
        out["keyhash"].append([p] + [int(x) for x in r])
    out["hist_fs"] = con.execute("SELECT form, fs // 10000, count(*) FROM g2 WHERE fs IS NOT NULL GROUP BY ALL").fetchall()
    out["hist_fh"] = con.execute("SELECT form, fh // 10000, count(*) FROM g2 GROUP BY ALL").fetchall()
    out["hist_kfs"] = con.execute("SELECT kfs // 10000, count(*) FROM (SELECT h, min(kfs) kfs FROM g2 WHERE form IN (0, 2) GROUP BY h) WHERE kfs IS NOT NULL GROUP BY ALL").fetchall()
    lo = max(ye.values()) - 60000
    out["recent_fs"] = con.execute("SELECT form, fs, count(*) FROM g2 WHERE fs > %d GROUP BY ALL" % lo).fetchall()
    out["recent_kfs"] = con.execute("SELECT kfs, count(*) FROM (SELECT h, min(kfs) kfs FROM g2 WHERE form IN (0, 2) GROUP BY h) WHERE kfs > %d GROUP BY ALL" % lo).fetchall()
    # state at each year end: funded programs, and those spent from by then (fs) or whose hash was (kfs)
    con.execute("CREATE OR REPLACE TEMP TABLE ye AS SELECT * FROM (VALUES %s) t(j, maxh)" % ", ".join("(%d, %d)" % kv for kv in sorted(ye.items())))
    out["years"] = con.execute("""
        WITH yy AS (SELECT h, form, yr, sum(bal)::BIGINT b FROM y GROUP BY ALL),
             c AS (SELECT h, form, yr, sum(b) OVER w cb, lead(yr) OVER w nyr FROM yy WINDOW w AS (PARTITION BY h, form ORDER BY yr))
        SELECT c.form, ye.j, count(*), sum(cb)::HUGEINT, count(*) FILTER (fs <= ye.maxh), coalesce(sum(cb) FILTER (fs <= ye.maxh), 0)::HUGEINT,
               count(*) FILTER (kfs <= ye.maxh), coalesce(sum(cb) FILTER (kfs <= ye.maxh), 0)::HUGEINT
        FROM c JOIN g2 USING (h, form) JOIN ye ON ye.j >= c.yr AND ye.j < coalesce(c.nyr, 9999)
        WHERE cb > 0 GROUP BY ALL""").fetchall()
    out["years"] = [[int(x) for x in r] for r in out["years"]]
    cond = " OR ".join("b%d > 0" % p for p in range(NP))
    con.execute("COPY (SELECT * FROM g2 WHERE %s) TO '%s/funded/%02d.parquet.tmp' (FORMAT parquet, COMPRESSION zstd)" % (cond, P1, s))
    os.replace("%s/funded/%02d.parquet.tmp" % (P1, s), "%s/funded/%02d.parquet" % (P1, s))
    json.dump(out, open("%s/agg/%02d.json.tmp" % (P1, s), "w")); os.replace("%s/agg/%02d.json.tmp" % (P1, s), "%s/agg/%02d.json" % (P1, s))
    print("shard", s, round(time.time() - t), "s", flush=True)

def write_T():
    con = duckdb.connect()
    con.execute("SET threads=2; SET memory_limit='3GB'; SET temp_directory='%s/tmp'" % P1)
    T = con.execute("SELECT DISTINCT h FROM read_parquet('%s/funded/*.parquet') WHERE form < 4 ORDER BY h" % P1).fetchnumpy()["h"].astype(np.uint64)
    T.tofile(P1 + "/T.u64.tmp"); os.replace(P1 + "/T.u64.tmp", P1 + "/T.u64")
    bits = np.zeros(1 << 29, dtype=np.uint8)
    lib().cx_make_bits(ptr(T), len(T), ptr(bits))
    bits.tofile(P1 + "/T.bits.tmp"); os.replace(P1 + "/T.bits.tmp", P1 + "/T.bits")
    print("T", len(T), "entries; bits set", int(np.unpackbits(bits).sum()))

def main():
    for d in ("funded", "agg", "tmp"):
        os.makedirs(P1 + "/" + d, exist_ok=True)
    ye = year_ends()
    w, nw = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) > 2 else (0, 1)
    con = duckdb.connect()
    con.execute("SET threads=2; SET memory_limit='2500MB'; SET temp_directory='%s/tmp'; SET preserve_insertion_order=false" % P1)
    for s in range(NS)[w::nw]:
        if not os.path.exists("%s/agg/%02d.json" % (P1, s)):
            shard(con, s, ye)
    if all(os.path.exists("%s/agg/%02d.json" % (P1, s)) for s in range(NS)) and not os.path.exists(P1 + "/T.bits"):
        write_T()

if __name__ == "__main__":
    main()
