#!/usr/bin/env python3
# CC0-1.0
"""Transactions listed twice in the newest part of the dataset (after the last snapshot height), and the blocks involved."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, re, glob
import pyarrow as pa, pyarrow.parquet as pq, pyarrow.compute as pc, duckdb
from cxlib import *

def main():
    fs = s3(); os.makedirs(WORK + "/test", exist_ok=True)
    tip = max(json.load(open(f))["max_height"] for f in glob.glob(WORK + "/p1/done/*.json"))
    lo = SNAPS[-1]
    cols = ["txid", "block_number", "is_coinbase", "output_value"]
    tabs = []
    for key in list_prefix("date=2026-12"):
        path = WORK + "/test/tipcheck.parquet"; fetch(fs, key, cols, path)
        t = pq.ParquetFile(path).read(columns=cols); os.remove(path)
        t = t.filter(pc.and_(pc.greater(t.column("block_number"), lo), pc.less_equal(t.column("block_number"), tip)))
        if t.num_rows:
            tabs.append(t)
    t = pa.concat_tables(tabs)
    con = duckdb.connect(); con.execute("SET threads=1")
    out = {"from_height": lo + 1, "to_height": tip}
    out["transactions"], out["distinct_txids"], out["blocks"] = con.execute("SELECT count(*), count(DISTINCT txid), count(DISTINCT block_number) FROM t").fetchall()[0]
    con.execute("CREATE TABLE d AS SELECT txid, min(block_number) a, max(block_number) b, count(*) n, any_value(output_value) v FROM t GROUP BY txid HAVING count(*) > 1")
    out["txids_listed_twice"], out["output_value_of_those_sats"] = con.execute("SELECT count(*), coalesce(round(sum(v) * 1e8), 0)::BIGINT FROM d").fetchall()[0]
    out["first_listing_by_block"] = [list(r) for r in con.execute("SELECT a, count(*) FROM d GROUP BY a ORDER BY a").fetchall()]
    out["second_listing_by_block"] = [list(r) for r in con.execute("SELECT b, count(*) FROM d GROUP BY b ORDER BY b").fetchall()]
    blocks = [r[0] for r in out["first_listing_by_block"]]
    out["blocks_of_first_listing"] = [dict(zip(["height", "transactions", "output_value_sats", "listed_again_later"], r)) for r in con.execute(
        "SELECT block_number, count(*), round(sum(output_value) * 1e8)::BIGINT, count(*) FILTER (txid IN (SELECT txid FROM d)) FROM t WHERE block_number IN (%s) GROUP BY 1 ORDER BY 1"
        % ",".join(map(str, blocks or [-1]))).fetchall()]
    json.dump(out, open(WORK + "/final/tip_check.json", "w"), indent=1)
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
