#!/usr/bin/env python3
# CC0-1.0
"""Final tables: joins the funded programs (merge1.py) with the hits of pass 2, estimates the
number of distinct x-coordinates from the sketches, compares with the published figures in
reference.json and writes summary.json."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, glob, math, collections
import numpy as np, duckdb
from cxlib import *

P1, P2, FIN = WORK + "/p1", WORK + "/p2", WORK + "/final"
HS = SNAPS + [None]
NP = len(HS)
BTC = lambda s: round(int(s) / 1e8, 8)

def subsidy_sum(tip):
    return sum((50 * 10**8) >> (h // 210000) for h in range(tip + 1))

def hll_estimate(reg, p=24):
    """Ertl's improved estimator ("New cardinality estimation algorithms for HyperLogLog sketches", 2017)."""
    m = 1 << p; q = 64 - p
    C = np.bincount(reg, minlength=q + 2).astype(np.float64)
    def sigma(x):
        if x == 1.0:
            return float("inf")
        y, z = 1.0, x
        while True:
            x *= x; z0 = z; z += x * y; y += y
            if z == z0:
                return z
    def tau(x):
        if x == 0.0 or x == 1.0:
            return 0.0
        y, z = 1.0, 1 - x
        while True:
            x = math.sqrt(x); z0 = z; y *= 0.5; z -= (1 - x) ** 2 * y
            if z == z0:
                return z / 3
    z = m * tau(1 - C[q + 1] / m)
    for k in range(q, 0, -1):
        z = 0.5 * (z + C[k])
    z += m * sigma(C[0] / m)
    return 0.5 / math.log(2) * m * m / z

def filters(n):
    """Sizes in bytes of structures holding n entries."""
    out = {"entries": int(n), "list_20_byte": 20 * n, "list_32_byte": 32 * n}
    for name, p, k in (("1pct", 0.01, 7), ("0.1pct", 0.001, 10), ("0.01pct", 0.0001, 14)):
        out["bloom_" + name] = round(n * math.log2(1 / p) / math.log(2) / 8)
        out["xor_%d_bit" % k] = round(1.23 * k * n / 8)
        out["binary_fuse_%d_bit" % k] = round(1.125 * k * n / 8)
    return out

def in_list(con, query):
    """SQL condition "h IN (...)" with the values of a small query written out, so that the scan of the pass 1 files is a plain filter."""
    hs = [str(r[0]) for r in con.execute(query).fetchall()]
    return "h IN (%s)" % ", ".join(hs or ["0"]) if hs else "false"

def main():
    os.makedirs(FIN, exist_ok=True)
    S = {"snapshot_heights": SNAPS}
    d1 = [json.load(open(f)) for f in sorted(glob.glob(P1 + "/done/*.json"))]
    d2 = [json.load(open(f)) for f in sorted(glob.glob(P2 + "/done/*.json"))]
    if len(d2) != len(d1) and not os.environ.get("CENSUS_PARTIAL"):      # pass 2 not finished: tables from pass 1 only
        d2 = []
    tip = max(d["max_height"] for d in d1)
    heights = [h if h else tip for h in HS]
    S["tip_height"] = tip; S["evaluated_heights"] = heights
    S["months"] = len(d1); S["files"] = sum(d["files"] for d in d1); S["transactions"] = sum(d["tx"] for d in d1)
    S["pass2_months"] = len(d2)
    labels = [str(h) for h in heights]

    # ---- totals by the dataset's output type --------------------------------------------------
    types = collections.defaultdict(lambda: [0] * NP); events = collections.Counter(); utxo = collections.defaultdict(lambda: [0] * NP)
    fee = [0] * NP; cbout = [0] * NP
    for d in d1:
        for k, (v, c) in d["types"].items():
            side, name, p = k.split("/")
            for q in range(int(p), NP):
                types[name][q] += v
                utxo[name][q] += c if side == "outputs" else -c
            events[side + "/" + name] += c
        for p, v in d["fee"].items():
            for q in range(int(p), NP):
                fee[q] += v
        for p, v in d["cbout"].items():
            for q in range(int(p), NP):
                cbout[q] += v
    S["net_by_dataset_type_sats"] = {k: dict(zip(labels, v)) for k, v in sorted(types.items())}
    S["events_by_dataset_type"] = dict(events)
    S["outputs_minus_inputs_by_dataset_type"] = {k: dict(zip(labels, v)) for k, v in sorted(utxo.items())}
    chk = S["checks"] = {}
    chk["blocks_seen"] = sum(d["nheights"] for d in d1); chk["blocks_expected"] = tip + 1
    chk["type_vs_pattern_mismatches"] = {k: sum(d["mismatch"].get(k, 0) for d in d1) for k in ("outputs", "inputs")}
    chk["inputs_keyed_from_scriptsig"] = sum(d.get("inputs_from_scriptsig", 0) for d in d1)
    tot = [sum(v[q] for v in types.values()) for q in range(NP)]
    sub = [subsidy_sum(h) for h in heights]
    chk["supply"] = {labels[q]: {"sum_of_all_net_values_sats": tot[q], "coinbase_outputs_minus_fees_sats": cbout[q] - fee[q],
                                 "subsidy_schedule_sats": sub[q], "fees_sats": fee[q], "coinbase_outputs_sats": cbout[q],
                                 "unclaimed_by_miners_sats": sub[q] + fee[q] - cbout[q],
                                 "subsidy_minus_sum_sats": sub[q] - tot[q]} for q in range(NP)}

    # ---- pass 1 aggregates ---------------------------------------------------------------------
    agg = [json.load(open(f)) for f in sorted(glob.glob(P1 + "/agg/*.json"))]
    assert len(agg) == 64
    cols = ["ever_funded", "ever_spent_from", "funded", "funded_sats", "spent_from", "spent_from_sats",
            "hash_spent_from", "hash_spent_from_sats", "negative", "negative_sats"]
    tt = collections.defaultdict(lambda: [0] * len(cols))
    for a in agg:
        for r in a["tot"]:
            for j, v in enumerate(r[2:]):
                tt[(r[0], r[1])][j] += v
    S["programs"] = {labels[p]: {FORMS[f]: dict(zip(cols, tt[(p, f)])) for f in range(5)} for p in range(NP)}
    chk["negative_balances"] = {labels[p]: {"programs": sum(tt[(p, f)][8] for f in range(5)), "sats": sum(tt[(p, f)][9] for f in range(5))} for p in range(NP)}
    inv = {v: k for k, v in TYPE_FORM.items()}
    TYPE_FORM_NAME = {FORMS[f]: f for f in range(5)}
    chk["funded_sats_minus_dataset_type_net"] = {labels[p]: {FORMS[f]: tt[(p, f)][3] + tt[(p, f)][9] - types[inv[f]][p] for f in range(5)} for p in range(NP)}
    kh = collections.defaultdict(lambda: [0] * 6)
    for a in agg:
        for r in a["keyhash"]:
            for j, v in enumerate(r[1:]):
                kh[r[0]][j] += v
    kcols = ["ever_funded", "ever_spent_from", "funded", "funded_and_spent_from", "funded_as_both_p2pkh_and_p2wpkh", "sats_on_hashes_funded_as_both"]
    S["key_hashes_p2pkh_or_p2wpkh"] = {labels[p]: dict(zip(kcols, kh[p])) for p in range(NP)}

    # ---- growth --------------------------------------------------------------------------------
    nb = tip // 10000 + 1
    hist = {k: np.zeros((5, nb), dtype=np.int64) for k in ("fs", "fh")}; hk = np.zeros(nb, dtype=np.int64)
    for a in agg:
        for f, b, c in a["hist_fs"]:
            hist["fs"][f, b] += c
        for f, b, c in a["hist_fh"]:
            hist["fh"][f, b] += c
        for b, c in a["hist_kfs"]:
            hk[b] += c
    edges50 = list(range(49999, tip, 50000)) + [tip]
    cum = lambda v, e: int(v[: e // 10000 + 1].sum()) if (e + 1) % 10000 == 0 or e == tip else None
    growth = []
    for e in edges50:
        row = {"height": e}
        for f in range(5):
            row[FORMS[f] + "_ever_funded"] = cum(hist["fh"][f], e); row[FORMS[f] + "_ever_spent_from"] = cum(hist["fs"][f], e)
        row["key_hashes_ever_spent_from"] = cum(hk, e)
        growth.append(row)
    # years
    yy = collections.defaultdict(lambda: [0] * 6)
    for a in agg:
        for r in a["years"]:
            for j, v in enumerate(r[2:]):
                yy[(r[1], r[0])][j] += v
    ycols = ["funded", "funded_sats", "spent_from", "spent_from_sats", "hash_spent_from", "hash_spent_from_sats"]
    years = sorted(set(k[0] for k in yy))
    ye = {}
    for d in d1:
        y = int(d["month"][:4]); ye[y] = max(ye.get(y, 0), d["max_height"])
    S["by_year_end"] = [{"year": y, "height": ye[y], **{FORMS[f]: dict(zip(ycols, yy[(y, f)])) for f in range(5)}} for y in years]
    # per day, last 365 days of the dataset
    days = sorted(x for d in d1 for x in d["days"])
    dd = {}
    for date, a, b in days:
        e = dd.setdefault(date, [a, b]); e[0] = min(e[0], a); e[1] = max(e[1], b)
    dates = sorted(dd)[-366:-1]      # the last day of the dataset is incomplete
    lo, hi = dd[dates[0]][0], dd[dates[-1]][1]
    rf = np.zeros((5, tip + 2), dtype=np.int64); rk = np.zeros(tip + 2, dtype=np.int64)
    for a in agg:
        for f, h, c in a["recent_fs"]:
            rf[f, h] += c
        for h, c in a["recent_kfs"]:
            rk[h] += c
    perday = {"p2pkh": [], "p2sh": [], "p2wpkh": [], "p2wsh": [], "p2tr": [], "key_hashes": [], "blocks": []}
    for date in dates:
        a, b = dd[date]
        for f in range(5):
            perday[FORMS[f]].append(int(rf[f, a:b + 1].sum()))
        perday["key_hashes"].append(int(rk[a:b + 1].sum())); perday["blocks"].append(b - a + 1)
    st = lambda v: {"mean": round(float(np.mean(v)), 1), "median": float(np.median(v)), "min": int(min(v)), "max": int(max(v)),
                    "mean_last_30_days": round(float(np.mean(v[-30:])), 1), "total": int(sum(v))}
    S["new_per_day_last_365_days"] = {"days": len(dates), "first_day": dates[0], "last_day": dates[-1], "first_height": lo, "last_height": hi,
                                      "programs_first_spent_from": {k: st(v) for k, v in perday.items() if k != "blocks"}}

    # ---- sketches of x-coordinates -------------------------------------------------------------
    have2 = len(d2) == len(d1)
    if d2:
        import pass2
        EDG = pass2.EDGES
        A = {}; B = {}
        for f in sorted(glob.glob(P2 + "/sk/*.npz")):
            z = np.load(f)
            for k in z.files:
                tgt = A if k[0] == "A" else B; b = int(k[1:])
                tgt[b] = np.maximum(tgt[b], z[k]) if b in tgt else z[k]
        ca = np.zeros(1 << 24, dtype=np.uint8); cb_ = np.zeros(1 << 24, dtype=np.uint8); xs = {}
        for b in sorted(A):
            ca = np.maximum(ca, A[b]); cb_ = np.maximum(cb_, B[b])
            e = min(EDG[b], tip)
            if e in heights or e in edges50 or (e + 1) % 10000 == 0:
                xs[e] = (hll_estimate(ca), hll_estimate(cb_))
        S["x_coordinates"] = {"method": "HyperLogLog, 2^24 registers, Ertl's estimator", "relative_standard_error_pct": round(104 / math.sqrt(1 << 24), 3), "complete": have2,
                              "counted_like_duncan0k": {str(h): round(xs[h][0]) for h in heights if h in xs},
                              "on_curve": {str(h): round(xs[h][1]) for h in heights if h in xs}}
        for row in growth:
            if row["height"] in xs:
                row["x_coordinates_on_curve"] = round(xs[row["height"]][1])
        e0 = max([e for e in xs if e <= tip - 52560] or [min(xs)])
        bpd = float(np.mean(perday["blocks"]))
        S["x_coordinates"]["new_per_day_recent"] = {"from_height": e0, "to_height": tip, "blocks_per_day": round(bpd, 2),
                                                    "new_x_per_day": round((xs[max(xs)][1] - xs[e0][1]) / max(1, max(xs) - e0) * bpd)}
        cn = collections.Counter()
        for d in d2:
            cn.update(d["counters"])
        chk["pass2_counters"] = dict(cn)
        chk["pass2_transactions"] = sum(d["tx"] for d in d2)
        un = np.cumsum(np.sum([d["unspendable_not_nulldata"] for d in d2], axis=0), axis=0)
        chk["unspendable_outputs_not_typed_nulldata"] = {labels[p]: {"outputs": int(un[p][0]), "sats": int(un[p][1])} for p in range(NP)}
        txp = np.cumsum(np.sum([d["tx_by_part"] for d in d2], axis=0))
        chk["transactions_up_to_height"] = {labels[p]: int(txp[p]) for p in range(NP)}
    S["growth_per_50000_blocks"] = growth

    # ---- funded programs joined with hits ------------------------------------------------------
    con = duckdb.connect(FIN + "/work.duckdb")
    con.execute("SET threads=%s; SET memory_limit='%s'; SET temp_directory='%s/tmp'; SET max_temp_directory_size='12GB'; SET preserve_insertion_order=false"
                % (os.environ.get("CENSUS_THREADS", "3"), os.environ.get("CENSUS_MEMORY", "4GB"), FIN))
    hits = "read_parquet('%s/hits/*.parquet')" % P2 if d2 else "(SELECT 0::UBIGINT h, 0 cls, 0 i, 0 sub, 0 ht, 0 pb, 0 src WHERE false)"
    con.execute("""CREATE OR REPLACE TABLE hk AS SELECT h,
        min(ht) FILTER (cls = 0 AND sub = 1) k_same, min(ht) FILTER (cls = 0) k_any, min(pb) FILTER (cls = 0) k_pb,
        min(ht) FILTER (cls = 1 AND sub = 1) w_same, min(ht) FILTER (cls = 1) w_any,
        min(ht) FILTER ((cls = 2 AND i = 0) OR (cls = 3 AND i = 1)) sh_own, min(ht) FILTER ((cls = 2 AND i <> 0) OR (cls = 3 AND i <> 1)) sh_cross,
        min(pb) FILTER (cls IN (1, 2, 3)) sh_pb,
        min(ht) FILTER (cls = 4 AND i = 2) wsh_own, min(ht) FILTER (cls = 4 AND i <> 2) wsh_cross, min(pb) FILTER (cls = 4) wsh_pb,
        bit_or(src) FILTER (cls = 0) k_src
        FROM %s GROUP BY h""" % hits)
    chk["hit_rows_by_class_encoding_same"] = [list(map(int, r)) for r in con.execute(
        "SELECT cls, i, sub, count(*), count(DISTINCT h) FROM %s GROUP BY ALL ORDER BY ALL" % hits).fetchall()] if d2 else []
    con.execute("""CREATE OR REPLACE TABLE F AS SELECT f.*, hk.* EXCLUDE (h),
        CASE form WHEN 4 THEN 0 WHEN 1 THEN least(fs, w_any, sh_own, sh_cross) WHEN 3 THEN least(fs, wsh_own, wsh_cross) ELSE least(fs, kfs, k_any) END shown,
        CASE form WHEN 1 THEN least(mp, sh_pb) WHEN 3 THEN least(mp, wsh_pb) WHEN 4 THEN NULL ELSE least(mp, k_pb) END proof
        FROM read_parquet('%s/funded/*.parquet') f LEFT JOIN hk USING (h)""" % P1)
    con.execute("COPY F TO '%s/funded_programs.parquet' (FORMAT parquet, COMPRESSION zstd)" % FIN)

    def cat(H):
        le = lambda c: "(%s <= %d)" % (c, H)
        return """CASE WHEN form = 4 THEN 'by_form' WHEN %s THEN 'spent_from'
            WHEN form IN (0, 2) AND %s THEN 'same_hash_spent_as_other_type'
            WHEN form IN (0, 2) AND %s THEN 'same_key_shown_elsewhere'
            WHEN form IN (0, 2) AND %s THEN 'other_encoding_of_key_shown'
            WHEN form = 1 AND %s THEN 'nested_key_shown'
            WHEN form = 1 AND %s THEN 'nested_key_shown_other_encoding'
            WHEN form IN (1, 3) AND (%s OR %s) THEN 'own_script_hit_without_spend'
            WHEN form IN (1, 3) AND (%s OR %s) THEN 'script_shown_in_other_wrapping'
            ELSE 'not_exposed' END""" % (le("fs"), le("kfs"), le("k_same"), le("k_any"), le("w_same"), le("w_any"),
                                         le("sh_own"), le("wsh_own"), le("sh_cross"), le("wsh_cross"))
    S["exposure"] = {}; S["M"] = {}
    for p in range(NP):
        H = heights[p]; t = {}
        for form, c, n, s in con.execute("SELECT form, %s c, count(*), sum(b%d)::HUGEINT FROM F WHERE b%d > 0 GROUP BY ALL" % (cat(H), p, p)).fetchall():
            t.setdefault(FORMS[form], {})[c] = {"programs": int(n), "sats": int(s)}
        for f, v in t.items():
            ex = [x for k, x in v.items() if k != "not_exposed"]; cr = [x for k, x in v.items() if k not in ("not_exposed", "spent_from", "by_form")]
            v["funded"] = {"programs": sum(x["programs"] for x in v.values()), "sats": sum(x["sats"] for x in v.values())}
            v["exposed"] = {"programs": sum(x["programs"] for x in ex), "sats": sum(x["sats"] for x in ex)}
            v["exposed_only_via_other_form"] = {"programs": sum(x["programs"] for x in cr), "sats": sum(x["sats"] for x in cr)}
        S["exposure"][labels[p]] = t
        r = con.execute("""SELECT count(DISTINCT h) FILTER (form IN (0, 2)), count(*) FILTER (form = 1), count(*) FILTER (form = 1 AND w_any <= {H}),
                                  count(*) FILTER (form = 3), count(*) FILTER (form = 4),
                                  count(DISTINCT h) FILTER (form IN (0, 2) AND (fs <= {H} OR kfs <= {H}))
                           FROM F WHERE b{p} > 0 AND shown <= {H}""".format(H=H, p=p)).fetchall()[0]
        S["M"][labels[p]] = {"key_hashes_p2pkh_or_p2wpkh": int(r[0]), "p2sh_programs": int(r[1]), "of_which_p2sh_with_nested_key_shown": int(r[2]),
                             "p2wsh_programs": int(r[3]), "p2tr_programs": int(r[4]),
                             "single_key_hashed": int(r[0]) + int(r[2]), "all_hashed_programs": int(r[0]) + int(r[1]) + int(r[3]),
                             "key_hashes_p2pkh_or_p2wpkh_by_spend_only": int(r[5])}
    # consistency of the two passes at the tip: a funded program that was spent from must have its own hit
    if d2:
        H = tip
        chk["spent_from_vs_hits"] = {FORMS[f]: dict(zip(["funded_spent_from", "no_own_hit", "own_hit_later_than_spend", "own_hit_earlier_than_spend"],
            map(int, con.execute("""SELECT count(*), count(*) FILTER ({o} IS NULL), count(*) FILTER ({o} > fs), count(*) FILTER ({o} < fs)
                                    FROM F WHERE form = {f} AND fs IS NOT NULL""".format(f=f, o=o)).fetchall()[0])))
            for f, o in ((0, "k_same"), (1, "sh_own"), (2, "k_same"), (3, "wsh_own"))}
        probes = cn["x_per_batch"] * 8 + cn["scripts"] * 3
        nT = os.path.getsize(P1 + "/T.u64") // 8
        chk["T_entries"] = nT; chk["expected_false_hits_from_64_bit_keys"] = probes * nT / 2.0**64
    # smallest transaction showing the key, funded exposed programs at the tip
    S["proof_bytes"] = {}
    q = "quantile_cont(proof, [0.5, 0.9, 0.99])"
    for name, cond in (("p2pkh", "form = 0"), ("p2wpkh", "form = 2"), ("p2pkh_and_p2wpkh", "form IN (0, 2)"),
                       ("p2pkh_and_p2wpkh_100000_sat_or_more", "form IN (0, 2) AND b3 >= 100000"),
                       ("p2sh_nested_key", "form = 1 AND w_any IS NOT NULL"), ("p2sh_other", "form = 1 AND w_any IS NULL"), ("p2wsh", "form = 3")):
        r = con.execute("""SELECT count(*), sum(b3)::HUGEINT, %s, count(*) FILTER (proof > 10000), coalesce(sum(b3) FILTER (proof > 10000), 0)::HUGEINT,
                           count(*) FILTER (proof > 100000), coalesce(sum(b3) FILTER (proof > 100000), 0)::HUGEINT, min(proof), max(proof), count(*) FILTER (proof IS NULL)
                           FROM F WHERE b3 > 0 AND shown IS NOT NULL AND %s""" % (q, cond)).fetchall()[0]
        S["proof_bytes"][name] = {"programs": int(r[0]), "sats": int(r[1] or 0), "median": r[2][0] if r[2] else None, "p90": r[2][1] if r[2] else None, "p99": r[2][2] if r[2] else None,
                                  "above_10kB": int(r[3]), "above_10kB_sats": int(r[4]), "above_100kB": int(r[5]), "above_100kB_sats": int(r[6]),
                                  "min": r[7], "max": r[8], "without_size": int(r[9])}

    # ---- sizes of a list or filter ---------------------------------------------------------------
    tipl = labels[-1]
    Ns = {"N_key_hashes_spent_from_p2pkh_or_p2wpkh": S["key_hashes_p2pkh_or_p2wpkh"][tipl]["ever_spent_from"],
          "N_hashed_programs_spent_from": S["key_hashes_p2pkh_or_p2wpkh"][tipl]["ever_spent_from"] + S["programs"][tipl]["p2sh"]["ever_spent_from"] + S["programs"][tipl]["p2wsh"]["ever_spent_from"],
          "M_single_key_hashed": S["M"][tipl]["single_key_hashed"], "M_all_hashed_programs": S["M"][tipl]["all_hashed_programs"]}
    if "x_coordinates" in S and str(tip) in S["x_coordinates"]["on_curve"]:
        Ns["N_x_coordinates"] = S["x_coordinates"]["on_curve"][str(tip)]
    S["structure_sizes_bytes"] = {k: filters(v) for k, v in Ns.items()}
    S["structure_formulas"] = {"bloom": "n * log2(1/p) / ln 2 bits, optimal number of hash functions",
                               "xor": "1.23 * k * n bits, k-bit fingerprints, false-positive rate 2^-k (Graf and Lemire 2020)",
                               "binary_fuse": "1.125 * k * n bits, 3-wise binary fuse filter (Graf and Lemire 2022)",
                               "k": {"1pct": 7, "0.1pct": 10, "0.01pct": 14}}

    # ---- comparison with published figures -------------------------------------------------------
    ref = json.load(open(os.path.join(HERE, "reference.json")))
    R = S["reconciliation"] = {}
    d = ref["duncan0k_975019"]; l0 = labels[0]; E = S["exposure"][l0]; rows = []
    for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr"):
        c = d["classes"][f]
        rows.append({"row": f, "unspent_sats": [E[f]["funded"]["sats"], c["amount_sats"]], "programs": [E[f]["funded"]["programs"], c["distinct_keys"]],
                     "exposed_sats": [E[f]["exposed"]["sats"], c["exposed_amount_sats"]], "exposed_programs": [E[f]["exposed"]["programs"], c["exposed_distinct_keys"]]})
    for name, f in (("pubkey", "p2pk"), ("multisig", "bare_multisig")):
        rows.append({"row": f, "unspent_sats": [types[name][0], d["classes"][f]["amount_sats"]], "exposed_sats": [types[name][0], d["classes"][f]["exposed_amount_sats"]]})
    other = sum(types[n][0] for n in types if n not in TYPE_FORM and n not in ("pubkey", "multisig", "nulldata"))
    rows.append({"row": "other", "unspent_sats": [other, d["classes"]["other"]["amount_sats"]], "exposed_sats": [0, 0]})
    rows.append({"row": "nulldata (not in the UTXO set)", "unspent_sats": [types["nulldata"][0], 0], "exposed_sats": [0, 0]})
    rows.append({"row": "total", "unspent_sats": [sum(r["unspent_sats"][0] for r in rows), d["totals"]["amount_sats"]],
                 "exposed_sats": [sum(r["exposed_sats"][0] for r in rows), d["totals"]["exposed_amount_sats"]]})
    for r in rows:
        for k in list(r):
            if isinstance(r[k], list):
                r[k].append(r[k][0] - r[k][1])
    R["duncan0k_975019"] = {"columns": "[this census, duncan0k, difference]", "rows": rows}
    P = S["programs"][l0]; c = d["census"]
    R["duncan0k_975019"]["ever_funded_programs"] = {f: [P[f]["ever_funded"], c[k], P[f]["ever_funded"] - c[k]] for f, k in
        (("p2pkh", "funded_hash20_p2pkh"), ("p2wpkh", "funded_hash20_p2wpkh"), ("p2sh", "funded_hash20_p2sh"), ("p2wsh", "funded_hash32_p2wsh"))}
    kk = S["key_hashes_p2pkh_or_p2wpkh"][l0]
    R["duncan0k_975019"]["hashes_funded_as_both_p2pkh_and_p2wpkh"] = {"hashes": [kk["funded_as_both_p2pkh_and_p2wpkh"], d["cross_program"]["distinct_keys"]],
                                                                    "sats": [kk["sats_on_hashes_funded_as_both"], d["cross_program"]["amount_sats"]]}
    r = con.execute("""SELECT count(*) FILTER (form = 1 AND w_any <= {H} AND coalesce(fs, 2000000000) > {H} AND coalesce(sh_cross, 2000000000) > {H}), coalesce(sum(b0) FILTER (form = 1 AND w_any <= {H} AND coalesce(fs, 2000000000) > {H} AND coalesce(sh_cross, 2000000000) > {H}), 0)::HUGEINT,
                              count(*) FILTER (form = 1 AND (fs <= {H} OR sh_cross <= {H}) AND coalesce(w_any, 2000000000) > {H}), coalesce(sum(b0) FILTER (form = 1 AND (fs <= {H} OR sh_cross <= {H}) AND coalesce(w_any, 2000000000) > {H}), 0)::HUGEINT,
                              count(*) FILTER (form = 1 AND (fs <= {H} OR sh_cross <= {H}) AND w_any <= {H}), coalesce(sum(b0) FILTER (form = 1 AND (fs <= {H} OR sh_cross <= {H}) AND w_any <= {H}), 0)::HUGEINT
                       FROM F WHERE b0 > 0""".format(H=heights[0])).fetchall()[0]
    sp = d["p2sh_exposed_split"]
    R["duncan0k_975019"]["p2sh_split"] = {"key_only": {"programs": [int(r[0]), sp["exposed_pk20_only"]["distinct_keys"]], "sats": [int(r[1]), sp["exposed_pk20_only"]["amount_sats"]]},
                                         "script_only": {"programs": [int(r[2]), sp["exposed_sh20_only"]["distinct_keys"]], "sats": [int(r[3]), sp["exposed_sh20_only"]["amount_sats"]]},
                                         "both": {"programs": [int(r[4]), sp["exposed_both"]["distinct_keys"]], "sats": [int(r[5]), sp["exposed_both"]["amount_sats"]]}}
    # Programs that duncan0k's tables match across types (his Section 5.1): a P2SH program equal to the HASH160 of a shown
    # key, when that hash was also funded as P2PKH or P2WPKH; a P2PKH or P2WPKH program equal to the P2SH-P2WPKH script hash
    # of a shown key, when that hash was also funded as P2SH. No key or script that spends such an output is shown, so
    # they are not exposed here. "Funded as" is looked up in the pass 1 files.
    H0 = heights[0]
    con.execute("""CREATE OR REPLACE TABLE tc AS SELECT h, form, b0, shown FROM F WHERE b0 > 0 AND
                   ((form = 1 AND k_any <= {H}) OR (form IN (0, 2) AND w_any <= {H}))""".format(H=H0))
    con.execute("""CREATE OR REPLACE TABLE tcf AS SELECT h, min(fh) FILTER (form = 1) sh, min(fh) FILTER (form IN (0, 2)) kh
                   FROM read_parquet('%s/bal/*.parquet') WHERE %s GROUP BY h""" % (P1, in_list(con, "SELECT DISTINCT h FROM tc")))
    tcr = {}
    for f, q1, q2, q3, q4 in con.execute("""SELECT form, count(*), sum(b0)::HUGEINT,
                  count(*) FILTER (other AND coalesce(shown, 2000000000) > {H}), coalesce(sum(b0) FILTER (other AND coalesce(shown, 2000000000) > {H}), 0)::HUGEINT
           FROM (SELECT tc.*, CASE WHEN form = 1 THEN coalesce(kh <= {H}, false) ELSE coalesce(sh <= {H}, false) END other FROM tc JOIN tcf USING (h))
           GROUP BY form""".format(H=H0)).fetchall():
        tcr[FORMS[f]] = {"programs_matching_a_derived_hash_of_another_type": int(q1), "sats": int(q2),
                         "of_which_that_hash_also_funded_as_the_other_type_and_not_exposed_here": {"programs": int(q3), "sats": int(q4)}}
    R["duncan0k_975019"]["type_confusion"] = tcr
    srk = ref["sorukumar_975019"]
    for r in rows:
        if r["row"] in ("p2pkh", "p2wpkh", "p2sh", "p2wsh"):
            t = tcr.get(r["row"], {}).get("of_which_that_hash_also_funded_as_the_other_type_and_not_exposed_here", {"programs": 0, "sats": 0})
            r["matched_across_types_by_duncan0k"] = t
            r["exposed_sats_difference_after_that"] = r["exposed_sats"][2] + t["sats"]
            r["exposed_programs_difference_after_that"] = r["exposed_programs"][2] + t["programs"]
    R["sorukumar_975019"] = {"source": srk["source"], "p2wsh_exposed_btc_above_duncan0k": [BTC([r for r in rows if r["row"] == "p2wsh"][0]["exposed_sats"][2]), srk["p2wsh_exposed_btc_above_duncan0k"]]}
    if "x_coordinates" in S:
        R["duncan0k_975019"]["x_coordinates"] = [S["x_coordinates"]["counted_like_duncan0k"].get(l0), c["published_x_total"]]
        R["rerun_981048_x_coordinates"] = [S["x_coordinates"]["counted_like_duncan0k"].get(labels[2]), ref["rerun_981048"]["x_coordinates"]]
    # shridlock, 978,760: addresses spent from
    l1 = labels[1]; sh = ref["shridlock_978760"]; E1 = S["exposure"][l1]; P1_ = S["programs"][l1]
    R["shridlock_978760"] = {"columns": "[this census: that address spent from, shridlock]",
        "spent_from_btc": {f: [BTC(P1_[f]["spent_from_sats"]), sh["spent_from_btc"][f]] for f in sh["spent_from_btc"]},
        "spent_from_hash_addresses": [sum(P1_[f]["spent_from"] for f in ("p2pkh", "p2sh", "p2wpkh", "p2wsh")), sh["spent_from_hash_addresses"]],
        "spent_from_hash_addresses_btc": [BTC(sum(P1_[f]["spent_from_sats"] for f in ("p2pkh", "p2sh", "p2wpkh", "p2wsh"))), sh["spent_from_hash_addresses_btc"]],
        "p2tr_btc": [BTC(E1["p2tr"]["funded"]["sats"]), sh["by_form_btc"]["p2tr"]], "p2pk_btc": [BTC(types["pubkey"][1]), sh["by_form_btc"]["p2pk"]],
        "bare_multisig_btc": [BTC(types["multisig"][1]), sh["by_form_btc"]["bare_multisig"]]}
    l2 = labels[2]; rr = ref["rerun_981048"]; E2 = S["exposure"][l2]
    R["rerun_981048"] = {"columns": "[this census, rerun of duncan0k's tools]",
        "exposed_btc": dict({f: [BTC(E2[f]["exposed"]["sats"]), rr["exposed_btc"][f]] for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr")},
                            p2pk=[BTC(types["pubkey"][2]), rr["exposed_btc"]["p2pk"]], bare_multisig=[BTC(types["multisig"][2]), rr["exposed_btc"]["bare_multisig"]]),
        "unspent_sats_excluding_nulldata": [tot[2] - types["nulldata"][2], rr["unspent_sats"]]}
    # unspent output counts: outputs created minus inputs, by the dataset's type
    cnt = lambda name: utxo[name][0]
    R["duncan0k_975019"]["unspent_outputs"] = dict({f: [cnt(inv[TYPE_FORM_NAME[f]]), d["classes"][f]["utxo_count"]] for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr")},
        p2pk=[cnt("pubkey"), d["classes"]["p2pk"]["utxo_count"]], bare_multisig=[cnt("multisig"), d["classes"]["bare_multisig"]["utxo_count"]],
        other=[sum(utxo[n][0] for n in utxo if n not in TYPE_FORM and n not in ("pubkey", "multisig", "nulldata")), d["classes"]["other"]["utxo_count"]],
        nulldata=[cnt("nulldata"), 0])
    R["duncan0k_975019"]["unspent_outputs"]["total_without_nulldata"] = [sum(v[0] for k, v in R["duncan0k_975019"]["unspent_outputs"].items() if k != "nulldata"), d["totals"]["utxo_count"]]
    R["duncan0k_975019"]["transactions"] = [chk.get("transactions_up_to_height", {}).get(l0), d["transactions"]]

    # ---- programs whose only unspent outputs carry 0 satoshi (zero.py) -----------------------------
    zd = glob.glob(WORK + "/zero/done/*.json")
    if len(zd) == len(d1):
        zs = [json.load(open(f)) for f in zd]
        Z = S["zero_value_outputs"] = {k: sum(z[k] for z in zs) for k in ("outputs", "inputs", "outputs_of_the_five_types", "inputs_of_the_five_types", "without_address_field")}
        con.execute("CREATE OR REPLACE TABLE zc AS SELECT h, form, %s FROM read_parquet('%s/zero/*.parquet') GROUP BY ALL" %
                    (", ".join("sum(d) FILTER (part <= %d) z%d" % (p, p) for p in range(NP)), WORK))
        con.execute("CREATE OR REPLACE TABLE zf AS SELECT zc.*, %s FROM zc LEFT JOIN F USING (h, form)" % ", ".join("coalesce(F.b%d, 0) b%d" % (p, p) for p in range(NP)))
        # first spend of those programs, from the pass 1 files
        con.execute("""CREATE OR REPLACE TABLE zs AS SELECT h, form, min(fs) fs FROM read_parquet('%s/bal/*.parquet')
                       WHERE fs IS NOT NULL AND %s GROUP BY ALL""" % (P1, in_list(con, "SELECT DISTINCT h FROM zc")))
        Z["programs_with_only_zero_value_outputs"] = {}
        for p in range(NP):
            H = heights[p]
            Z["programs_with_only_zero_value_outputs"][labels[p]] = {FORMS[f]: {"programs": int(n), "unspent_zero_value_outputs": int(u), "of_which_spent_from": int(sp)}
                for f, n, u, sp in con.execute("""SELECT form, count(*), sum(z{p})::BIGINT, count(*) FILTER (zs.fs <= {H}) FROM zf LEFT JOIN zs USING (h, form)
                                                  WHERE z{p} > 0 AND b{p} <= 0 GROUP BY form ORDER BY form""".format(p=p, H=H)).fetchall()}
        Z["programs_with_negative_zero_value_count"] = int(con.execute("SELECT count(*) FROM zc WHERE z%d < 0" % (NP - 1)).fetchall()[0][0])
        zz = Z["programs_with_only_zero_value_outputs"][l0]
        for r in rows:
            if r["row"] in zz and "programs" in r:
                r["programs_with_only_zero_value_outputs"] = zz[r["row"]]["programs"]
                r["programs_difference_after_zero_value"] = r["programs"][2] + zz[r["row"]]["programs"]
                if "exposed_programs_difference_after_that" in r or r["row"] == "p2tr":
                    zsp = zz[r["row"]]["programs"] if r["row"] == "p2tr" else zz[r["row"]]["of_which_spent_from"]
                    r["exposed_programs_difference_after_zero_value"] = r.get("exposed_programs_difference_after_that", r["exposed_programs"][2]) + zsp
        z1 = Z["programs_with_only_zero_value_outputs"][labels[1]]
        R["shridlock_978760"]["addresses_with_only_zero_value_outputs_spent_from"] = sum(z1[f]["of_which_spent_from"] for f in ("p2pkh", "p2sh", "p2wpkh", "p2wsh") if f in z1)
    if os.path.exists(os.path.join(HERE, "run.json")):      # how the published run went; written by hand from its logs
        S["run"] = json.load(open(os.path.join(HERE, "run.json")))
    for name in ("known", "tip_check", "fee_check", "examples"):      # written by the check_*.py scripts
        if os.path.exists("%s/%s.json" % (FIN, name)):
            chk[name] = json.load(open("%s/%s.json" % (FIN, name)))
    json.dump(S, open(FIN + "/summary.json", "w"), indent=1)
    print("written", FIN + "/summary.json")

if __name__ == "__main__":
    main()
