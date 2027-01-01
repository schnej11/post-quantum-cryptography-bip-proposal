#!/usr/bin/env python3
# CC0-1.0
"""Months in which (sum of output values - sum of input values) differs from (coinbase outputs - fee column).
Per transaction, compare the input_value and output_value columns with the sums over the nested input and output lists.
The census uses the nested values only; the fee column is used only for the supply check."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, glob, collections
import numpy as np, pyarrow.parquet as pq, pyarrow.compute as pc
from cxlib import *

COLS = ["txid", "block_number", "is_coinbase", "fee", "input_value", "output_value", "inputs.list.element.value", "outputs.list.element.value"]

def nested(t, side):
    s = np.zeros(t.num_rows, dtype=np.int64)
    for base, ch in chunks(t, side):
        fl = ch.flatten()
        if len(fl):
            par = pc.list_parent_indices(ch).to_numpy() + base
            np.add.at(s, par, np.rint(pc.fill_null(fl.field("value"), 0).to_numpy(zero_copy_only=False) * 1e8).astype(np.int64))
    return s

def col(t, name):
    return np.rint(pc.fill_null(t.column(name), 0).to_numpy() * 1e8).astype(np.int64)

def main():
    fs = s3(); ms = months(list_keys()); os.makedirs(WORK + "/test", exist_ok=True)
    out = {"months": {}}
    for f in sorted(glob.glob(WORK + "/p1/done/*.json")):
        d = json.load(open(f))
        diff = sum(v for v, c in d["types"].values()) - (sum(d["cbout"].values()) - sum(d["fee"].values()))
        if diff == 0:
            continue
        r = {"net_minus_coinbase_outputs_less_fees_sats": diff, "transactions_with_input_value_column_off": 0, "transactions_with_output_value_column_off": 0,
             "input_value_column_minus_nested_sats": 0, "fee_column_minus_nested_inputs_less_outputs_sats": 0, "of_which_fee_column_zero": 0, "blocks": {}, "example": None}
        for key in ms[d["month"]]:
            path = WORK + "/test/feecheck.parquet"; fetch(fs, key, COLS, path)
            pf = pq.ParquetFile(path)
            for rg in range(pf.metadata.num_row_groups):
                t = pf.read_row_group(rg, columns=COLS)
                cb = t.column("is_coinbase").to_numpy(zero_copy_only=False)
                si, so, iv, ov, fee = nested(t, "inputs"), nested(t, "outputs"), col(t, "input_value"), col(t, "output_value"), col(t, "fee")
                r["transactions_with_output_value_column_off"] += int((so != ov).sum())
                bad = np.flatnonzero(~cb & (si != iv))
                r["transactions_with_input_value_column_off"] += len(bad)
                r["input_value_column_minus_nested_sats"] += int((iv[bad] - si[bad]).sum())
                nc = np.flatnonzero(~cb)
                r["fee_column_minus_nested_inputs_less_outputs_sats"] += int((fee[nc] - (si[nc] - so[nc])).sum())
                r["of_which_fee_column_zero"] += int((fee[bad] == 0).sum())
                bn = t.column("block_number").to_numpy()
                for h, c in collections.Counter(bn[bad].tolist()).items():
                    r["blocks"][str(h)] = r["blocks"].get(str(h), 0) + c
                if len(bad) and r["example"] is None:
                    i = int(bad[0])
                    r["example"] = {"txid": t.column("txid")[i].as_py(), "height": int(bn[i]), "fee_column_sats": int(fee[i]), "input_value_column_sats": int(iv[i]),
                                    "nested_input_values_sats": int(si[i]), "output_value_column_sats": int(ov[i]), "nested_output_values_sats": int(so[i])}
            os.remove(path)
        out["months"][d["month"]] = r
        print(d["month"], json.dumps(r), flush=True)
    for k in ("net_minus_coinbase_outputs_less_fees_sats", "fee_column_minus_nested_inputs_less_outputs_sats", "transactions_with_input_value_column_off", "transactions_with_output_value_column_off"):
        out["total_" + k] = sum(r[k] for r in out["months"].values())
    json.dump(out, open(WORK + "/final/fee_check.json", "w"), indent=1)

if __name__ == "__main__":
    main()
