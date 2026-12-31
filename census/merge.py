#!/usr/bin/env python3
# CC0-1.0
"""Pass 2: merge the per-month shard files written by census.py into final tables."""
import os, sys, json, glob, duckdb
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
NSHARD = 32
TYPES = ["pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v0_scripthash",
         "witness_v1_taproot", "anchor", "pubkey", "multisig", "nulldata", "nonstandard", "witness_unknown"]
def main():
    res = OUT + "/final"; os.makedirs(res, exist_ok=True)
    con = duckdb.connect()
    con.execute("SET threads=4; SET memory_limit='10GB'; SET temp_directory='%s/tmp'" % OUT)
    con.execute("CREATE TABLE tot(t UTINYINT, addrs_ever BIGINT, addrs_spent_ever BIGINT, funded BIGINT, funded_sats HUGEINT, funded_exposed BIGINT, funded_exposed_sats HUGEINT)")
    con.execute("CREATE TABLE fe(t UTINYINT, bal BIGINT, mp INTEGER, fs INTEGER)")
    for s in range(NSHARD):
        if not glob.glob("%s/shard=%02d/*.parquet" % (OUT, s)): continue
        con.execute("""CREATE OR REPLACE TEMP TABLE g AS SELECT h, any_value(t) t, sum(bal)::BIGINT bal, min(mp) mp, min(fs) fs
                       FROM read_parquet('%s/shard=%02d/*.parquet') GROUP BY h""" % (OUT, s))
        con.execute("""INSERT INTO tot SELECT t, count(*), count(mp), count(*) FILTER (bal>0), coalesce(sum(bal) FILTER (bal>0),0),
                       count(*) FILTER (bal>0 AND mp IS NOT NULL), coalesce(sum(bal) FILTER (bal>0 AND mp IS NOT NULL),0) FROM g GROUP BY t""")
        con.execute("INSERT INTO fe SELECT t, bal, mp, fs FROM g WHERE bal>0 AND mp IS NOT NULL")
        neg = con.execute("SELECT count(*) FROM g WHERE bal<0").fetchall()[0][0]
        print("shard", s, "negative balances:", neg, flush=True)
    out = {"types": {}, "noaddr": {}, "max_height": 0, "months": 0}
    for t, a, sp, f, fs_, fx, fxs in con.execute("SELECT t,sum(addrs_ever),sum(addrs_spent_ever),sum(funded),sum(funded_sats),sum(funded_exposed),sum(funded_exposed_sats) FROM tot GROUP BY t ORDER BY t").fetchall():
        out["types"][TYPES[t] if t < len(TYPES) else str(t)] = dict(addresses_ever=int(a), addresses_spent_from_ever=int(sp), funded=int(f), funded_btc=int(fs_)/1e8, funded_exposed=int(fx), funded_exposed_btc=int(fxs)/1e8)
    for f in glob.glob(OUT + "/done/*.json"):
        d = json.load(open(f)); out["months"] += 1; out["max_height"] = max(out["max_height"], d["max_height"])
        for ty, b, c in d["noaddr"]:
            o = out["noaddr"].setdefault(ty, {"net_btc": 0.0, "events": 0}); o["net_btc"] += b/1e8; o["events"] += c
    q = "quantile_cont(mp, [0.1,0.25,0.5,0.75,0.9,0.99,0.999])"
    out["proof_bytes"] = {}
    for t in (0, 2, 1, 3):
        for label, cond in (("all", "bal>0"), ("ge_100k_sat", "bal>=100000"), ("ge_1_btc", "bal>=100000000")):
            r = con.execute("SELECT count(*), sum(bal)/1e8, %s, avg((mp>10000)::INT), avg((mp>100000)::INT), sum(bal) FILTER (mp>10000)/1e8, sum(bal) FILTER (mp>100000)/1e8, min(mp), max(mp) FROM fe WHERE t=%d AND %s" % (q, t, cond)).fetchall()[0]
            out["proof_bytes"]["%s/%s" % (TYPES[t], label)] = dict(addresses=r[0], btc=r[1], quantiles_p10_p25_p50_p75_p90_p99_p999=r[2], share_gt_10kB=r[3], share_gt_100kB=r[4], btc_gt_10kB=r[5], btc_gt_100kB=r[6], min=r[7], max=r[8])
    con.execute("COPY (SELECT t, bal, mp, fs FROM fe) TO '%s/funded_exposed.parquet' (FORMAT parquet, COMPRESSION zstd)" % res)
    json.dump(out, open(res + "/summary.json", "w"), indent=1, default=str)
    print(json.dumps(out, indent=1, default=str))
if __name__ == "__main__":
    main()
