#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Statistics on what test-vectors.json exercises: inputs, outputs, output
types, witness shapes, opcodes, key types and hash types.

Usage: coverage.py [test-vectors.json]     (default: ../test-vectors.json)"""
import json, os, sys, collections
import way2
C = collections.Counter; D = collections.defaultdict
DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "test-vectors.json")
with open(sys.argv[1] if len(sys.argv) > 1 else DEFAULT) as _f: doc = json.load(_f)
kt_ht = D(C); idxs = C(); nin = C(); nout = C(); depth = C(); spk = C(); ops = C(); codesep = C()
wcount = C(); maxel = C(); scriptlen = C(); ver = C(); acp_annex = C(); single_idx = C(); results = C()
unknown_kt = C(); branch = C(); annexlen = C(); other = C(); ktres = D(C); lv = C(); pushlen = C()
for v in doc["vectors"]:
    tx = way2.parse_tx(bytes.fromhex(v["tx"])); i = v["input_index"]
    prev = [bytes.fromhex(p["scriptPubKey"]) for p in v["prevouts"]]
    idxs[i] += 1; nin[len(tx.vin)] += 1; nout[len(tx.vout)] += 1; ver[(tx.version, tx.locktime)] += 1
    for j, s in enumerate(prev):
        kind = "p2mr" if way2.is_p2mr(s) else "%02x.. len %d" % (s[0] if s else 0, len(s))
        spk[kind] += 1
        w = tx.vin[j].witness
        if j != i:
            other[(kind, len(w), "last50" if w and w[-1][:1] == b"\x50" else "-", "scriptSig" if tx.vin[j].script_sig else "")] += 1
    w = list(tx.vin[i].witness); wcount[len(w)] += 1
    a = w.pop() if len(w) >= 2 and w[-1][:1] == b"\x50" else None
    if a is not None: annexlen[len(a)] += 1
    if len(w) >= 2:
        cb, sc = w[-1], w[-2]
        if len(cb) % 32 == 1:
            depth[(len(cb) - 1) // 32] += 1; lv["%02x" % cb[0]] += 1
        scriptlen["<253" if len(sc) < 253 else ">=253"] += 1
        for e in w[:-2]:
            maxel["0" if not e else "<=520" if len(e) <= 520 else "<=6000" if len(e) <= 6000 else ">6000"] += 1
            if len(e) in (520, 521, 6000, 6001): maxel["exactly %d" % len(e)] += 1
        try:
            d = way2.decode(sc)
            if d != "SUCCESS":
                for op, data in d:
                    ops["push" if data is not None else "0x%02x" % op] += 1
                    if data is not None and len(data) >= 0x4c: pushlen[("op 0x%02x" % op, len(data))] += 1
        except way2.Fail: pass
    for s in v["intermediate"].get("sig_checks", []):
        results[s["result"]] += 1
        if "key_type" in s:
            ktres[s["key_type"]][s["result"]] += 1
            if not s["key_type_defined"]: unknown_kt[s["key_type"]] += 1
        if "hash_type" in s and "m" in s:
            kt_ht[s["key_type"]][s["hash_type"]] += 1
            f = s["msg_fields"]; codesep[f["codesep_pos"]] += 1
            acp_annex[(s["hash_type"], f["spend_type"], "sha_annex" in f)] += 1
            if "sha_single_output" in f: single_idx[i] += 1
for name in ("idxs nin nout ver spk other wcount annexlen depth lv scriptlen maxel ops pushlen results unknown_kt codesep acp_annex single_idx").split():
    print(name, dict(sorted(locals()[name].items(), key=str)))
for k in sorted(kt_ht): print("key type", k, "hash types with m:", dict(sorted(kt_ht[k].items())), "| results:", dict(ktres[k]))
for k in sorted(ktres):
    if k not in kt_ht: print("key type", k, "| results:", dict(ktres[k]))
