#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Run every vector of test-vectors.json through way2.py and compare validity,
failure reason, the recorded Merkle and budget values, and for every signature
check its cost, message m and per-component m_i, offsets and results.

Usage: crosscheck.py [test-vectors.json]     (default: ../test-vectors.json)
Exit status 0 if nothing differs."""
import json, os, sys, collections
import way2

DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "test-vectors.json")

def hx(b): return b.hex() if isinstance(b, (bytes, bytearray)) else b

def compare(v):
    """Returns (hard, soft): hard = validity/value disagreements, soft = failure-reason only."""
    hard, soft = [], []
    tx = way2.parse_tx(bytes.fromhex(v["tx"]))
    prev = [way2.TxOut(p["amount"], bytes.fromhex(p["scriptPubKey"])) for p in v["prevouts"]]
    try:
        valid, reason, tr = way2.validate(tx, prev, v["input_index"])
    except NotImplementedError as e:
        return ["not implemented: %s" % e], []
    exp, im = v["expected"], v.get("intermediate", {})
    if valid != exp["valid"]:
        hard.append("validity: vector %s (%s), second implementation %s (%s)" % (exp["valid"], exp["reason"], valid, reason))
    elif reason != exp["reason"]:
        soft.append("reason: vector %s, second implementation %s" % (exp["reason"], reason))
    def eq(name, theirs, mine, where=""):
        if theirs != mine:
            hard.append("%s%s: vector %s, second implementation %s" % (where, name, str(theirs)[:80], str(mine)[:80]))
    for k, f in (("annex_present", lambda x: x), ("leaf_version", lambda x: "0x%02x" % x),
                 ("leaf_hash", hx), ("merkle_root", hx), ("budget_start", lambda x: x)):
        if k in im and k in tr: eq(k, im[k], f(tr[k]))
        elif k in im and im[k] is not None and k not in tr: soft.append("vector records %s, second implementation did not reach it" % k)
    theirs, mine = im.get("sig_checks", []), tr["sig_checks"]
    if len(theirs) != len(mine):
        hard.append("sig_checks: vector %d, second implementation %d" % (len(theirs), len(mine)))
    for n, (a, b) in enumerate(zip(theirs, mine)):
        w = "sig_checks[%d]." % n
        eq("opcode", a["opcode"], b["opcode"], w); eq("opcode_pos", a["opcode_pos"], b["opcode_pos"], w)
        eq("pubkey", a["pubkey"], hx(b["pubkey"]), w); eq("sig_size", a["sig_size"], b["sig_size"], w)
        if "key_type" in a and "key_type" in b:
            eq("key_type", a["key_type"], "0x%02x" % b["key_type"], w)
            eq("key_type_defined", a["key_type_defined"], b["defined"], w)
        for k, f in (("cost", lambda x: x), ("budget_after", lambda x: x),
                     ("hash_type", lambda x: "0x%02x" % x), ("msg", hx), ("m", hx)):
            if k in a or k in b:
                eq(k, a.get(k), f(b[k]) if k in b else None, w)
        ca, cb = a.get("components"), b.get("components")
        if (ca is None) != (cb is None):
            hard.append(w + "components: vector %s, second implementation %s" % (ca is not None, cb is not None))
        elif ca is not None:
            if len(ca) != len(cb): hard.append(w + "components count")
            for i, (x, y) in enumerate(zip(ca, cb)):
                for k in ("scheme", "pubkey", "sig_offset", "sig_size", "m_i", "valid"):
                    eq(k, x[k], hx(y[k]), w + "components[%d]." % i)
    return hard, soft

def main(path):
    with open(path) as f: doc = json.load(f)
    stats = collections.Counter()
    for v in doc["vectors"]:
        hard, soft = compare(v)
        stats["vectors"] += 1
        stats["valid" if v["expected"]["valid"] else "invalid"] += 1
        for sc in v.get("intermediate", {}).get("sig_checks", []):
            stats["sig_checks"] += 1; stats["m_compared"] += "m" in sc
            stats["m_i_compared"] += len(sc.get("components", []))
        if hard: stats["DISAGREE"] += 1
        elif soft: stats["agree_reason_differs"] += 1
        else: stats["agree"] += 1
        for line in hard: print("DISAGREE %s: %s" % (v["id"], line))
        for line in soft: print("DISAGREE (reason only) %s: %s" % (v["id"], line))
    print("second implementation: %d vectors (%d valid, %d invalid), %d signature checks, %d messages m and "
          "%d component messages m_i compared: %s" % (
              stats["vectors"], stats["valid"], stats["invalid"], stats["sig_checks"], stats["m_compared"],
              stats["m_i_compared"],
              "all agree" if stats["agree"] == stats["vectors"] else
              "%d DISAGREE, %d differ in the failure reason only" % (stats["DISAGREE"], stats["agree_reason_differs"])))
    return 0 if stats["agree"] == stats["vectors"] else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT))
