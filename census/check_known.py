#!/usr/bin/env python3
# CC0-1.0
"""Outputs that the dataset lists but a node's UTXO set does not hold: the genesis coinbase and the two
coinbase transactions that were overwritten by later transactions with the same txid (BIP 30)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, collections
import pyarrow.parquet as pq
from cxlib import *

def main():
    fs = s3(); keys = list_keys(); os.makedirs(WORK + "/test", exist_ok=True)
    rows = []
    for d, hs in (("2009-01-03", [0]), ("2010-11-14", [91722, 91812, 91842]), ("2010-11-15", [91880])):
        key = [k for k in keys if "date=" + d in k][0]; path = WORK + "/test/known_%s.parquet" % d
        fetch(fs, key, ["txid", "block_number", "is_coinbase", "outputs.list.element.type", "outputs.list.element.value"], path)
        tb = pq.ParquetFile(path).read(columns=["txid", "block_number", "is_coinbase", "outputs.list.element.type", "outputs.list.element.value"])
        for r in tb.to_pylist():
            if r["is_coinbase"] and r["block_number"] in hs:
                rows.append({"height": r["block_number"], "txid": r["txid"], "outputs": [[o["type"], round(o["value"] * 1e8)] for o in r["outputs"]]})
        os.remove(path)
    c = collections.Counter(r["txid"] for r in rows)
    out = {"rows": rows, "duplicate_txids": {t: n for t, n in c.items() if n > 1},
           "sats_listed_but_not_in_utxo_set": sum(v for r in rows if r["height"] in (0, 91722, 91812) for t, v in r["outputs"])}
    json.dump(out, open(os.path.join(WORK, "final", "known.json") if os.path.isdir(WORK + "/final") else "/dev/stdout", "w"), indent=1)
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
