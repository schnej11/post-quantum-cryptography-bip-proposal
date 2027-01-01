#!/usr/bin/env python3
# CC0-1.0
"""Known programs looked up in final/funded_programs.parquet, as an end-to-end check of the classes.
1. The genesis address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa: never spent from; its key is in the genesis P2PK output.
2. The P2PKH program of the key of block 1's coinbase: the key is in a P2PK output."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, ctypes, hashlib, duckdb
from cxlib import *

KEYS = {"genesis": "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
        "block_1": "0496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858ee"}

def main():
    L = lib(); con = duckdb.connect(); out = {}
    for name, key in KEYS.items():
        k = bytes.fromhex(key)
        h160 = hashlib.new("ripemd160", hashlib.sha256(k).digest()).digest()
        h = L.cx_h20(ctypes.c_char_p(h160))
        rows = con.execute("SELECT form, b0, b3, fs, kfs, k_same, k_any, k_pb, k_src, shown, proof FROM read_parquet('%s/final/funded_programs.parquet') WHERE h = %d" % (WORK, h)).fetchall()
        out[name] = {"hash160": h160.hex(), "rows": [dict(zip(["form", "sats_at_first_snapshot", "sats_at_tip", "first_spent_from", "hash_first_spent_from", "same_serialization_first_shown",
                                                               "any_encoding_first_shown", "smallest_tx_bytes", "source_mask", "shown", "proof_bytes"], r)) for r in rows]}
    json.dump(out, open(WORK + "/final/examples.json", "w"), indent=1)
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
