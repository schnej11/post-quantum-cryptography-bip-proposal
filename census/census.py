#!/usr/bin/env python3
# CC0-1.0
"""Address-level exposure census over the AWS public Bitcoin dataset.

Pass 1 (this script, `scan`): for every month, read each day's transactions
(only the columns needed), and write per-address aggregates into NSHARD
parquet files:  h (64-bit hash of address), t (type code), bal (net sats),
mp (smallest "proof bytes" of any transaction that spent from the address,
NULL if never spent), fs (first block height at which it was spent).
Outputs without an address (P2PK, bare multisig, nonstandard, nulldata) are
totalled by type.

"Proof bytes" is the size of the spending transaction in the serialization an
exposure proof would carry: without witness for pubkeyhash/scripthash inputs,
with witness for witness inputs.
"""
import os, sys, re, json, time, urllib.request
import duckdb, pyarrow.parquet as pq, pyarrow.fs as pafs

BUCKET = "aws-public-blockchain"
LIST = "https://aws-public-blockchain.s3.us-east-2.amazonaws.com/?list-type=2&prefix=v1.0/btc/transactions/"
NSHARD = 32
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
TYPES = ["pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v0_scripthash",
         "witness_v1_taproot", "anchor", "pubkey", "multisig", "nulldata", "nonstandard", "witness_unknown"]
COLS = ["size", "virtual_size", "block_number",
        "outputs.list.element.address", "outputs.list.element.type", "outputs.list.element.value",
        "inputs.list.element.address", "inputs.list.element.type", "inputs.list.element.value"]

def s3():
    port = int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1])
    return pafs.S3FileSystem(anonymous=True, region="us-east-2",
                             proxy_options={"scheme": "http", "host": "127.0.0.1", "port": port})

def list_keys():
    keys, tok = [], None
    while True:
        u = LIST + ("&continuation-token=" + urllib.request.quote(tok, safe="") if tok else "")
        t = urllib.request.urlopen(u, timeout=120).read().decode()
        keys += re.findall(r"<Key>(.*?)</Key>", t)
        m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", t)
        if not m:
            return keys
        tok = m.group(1)

def typecase(col):
    return "CASE " + " ".join("WHEN %s='%s' THEN %d" % (col, t, i) for i, t in enumerate(TYPES)) + " ELSE 255 END"

def scan_month(month, keys, fs):
    con = duckdb.connect()
    con.execute("SET threads=2; SET memory_limit='3GB'; SET temp_directory='%s/tmp'" % OUT)
    con.execute("CREATE TABLE a(h UBIGINT, t UTINYINT, bal BIGINT, mp INTEGER, fs INTEGER)")
    con.execute("CREATE TABLE n(t UTINYINT, bal BIGINT, cnt BIGINT)")
    maxh, ntx = -1, 0
    for k in keys:
        for attempt in range(5):
            try:
                pf = pq.ParquetFile(fs.open_input_file(BUCKET + "/" + k))
                names = set(pf.schema.names)
                top = set(pf.schema_arrow.names)
                have = {side: side in top and "address" in [f.name for f in pf.schema_arrow.field(side).type.value_type]
                        for side in ("inputs", "outputs")}
                cols = [c for c in COLS if c.split(".")[0] in top and (not c.endswith(".address") or have[c.split(".")[0]])]
                has_inputs = "inputs" in top
                tb = pf.read(columns=cols)
                break
            except Exception as e:
                if attempt == 4:
                    raise
                time.sleep(5 * (attempt + 1))
        ntx += tb.num_rows
        con.register("tb", tb)
        con.execute("""CREATE OR REPLACE TEMP TABLE ev AS
          SELECT %s addr, o.type ty, CAST(round(o.value*1e8) AS BIGINT) d, NULL::INTEGER pb, NULL::INTEGER ht
            FROM (SELECT unnest(outputs) o FROM tb)
          UNION ALL
          SELECT %s, i.type, -CAST(round(i.value*1e8) AS BIGINT),
                 CASE WHEN i.type LIKE 'witness%%' THEN size ELSE CAST((4*virtual_size - size)/3 AS INTEGER) END,
                 block_number
            FROM (SELECT unnest(%s) i, size, virtual_size, block_number FROM tb)""" % (
            "o.address" if have["outputs"] else "NULL::VARCHAR", "i.address" if have["inputs"] else "NULL::VARCHAR",
            "inputs" if has_inputs else "[]::STRUCT(type VARCHAR, value DOUBLE)[]"))
        con.execute("INSERT INTO a SELECT hash(addr), " + typecase("any_value(ty)") +
                    ", sum(d), min(pb), min(ht) FROM ev WHERE addr IS NOT NULL GROUP BY hash(addr)")
        con.execute("INSERT INTO n SELECT " + typecase("ty") + ", sum(d), count(*) FROM ev WHERE addr IS NULL GROUP BY 1")
        maxh = max(maxh, con.execute("SELECT max(block_number) FROM tb").fetchall()[0][0])
        con.unregister("tb")
    con.execute("CREATE TABLE g AS SELECT h, any_value(t) t, sum(bal)::BIGINT bal, min(mp) mp, min(fs) fs FROM a GROUP BY h")
    for s in range(NSHARD):
        d = "%s/shard=%02d" % (OUT, s)
        os.makedirs(d, exist_ok=True)
        con.execute("COPY (SELECT * FROM g WHERE h %% %d = %d) TO '%s/%s.parquet.tmp' (FORMAT parquet, COMPRESSION zstd)" % (NSHARD, s, d, month))
    noaddr = con.execute("SELECT t, sum(bal), sum(cnt) FROM n GROUP BY t").fetchall()
    for s in range(NSHARD):
        d = "%s/shard=%02d" % (OUT, s)
        os.replace("%s/%s.parquet.tmp" % (d, month), "%s/%s.parquet" % (d, month))
    json.dump({"month": month, "files": len(keys), "tx": ntx, "max_height": maxh,
               "noaddr": [[TYPES[t] if t < len(TYPES) else "other", int(b), int(c)] for t, b, c in noaddr]},
              open("%s/done/%s.json" % (OUT, month), "w"))

def main():
    worker, nworkers = int(sys.argv[1]), int(sys.argv[2])
    os.makedirs(OUT + "/done", exist_ok=True); os.makedirs(OUT + "/tmp", exist_ok=True)
    kf = OUT + "/keys.json"
    if not os.path.exists(kf):
        json.dump(list_keys(), open(kf + ".%d" % worker, "w")); os.replace(kf + ".%d" % worker, kf)
    months = {}
    for k in json.load(open(kf)):
        m = re.search(r"date=(\d{4}-\d{2})-\d{2}/", k)
        if m: months.setdefault(m.group(1), []).append(k)
    fs = s3()
    # newest months are the heaviest: interleave so workers get similar loads
    todo = sorted(months, reverse=True)[worker::nworkers]
    for m in todo:
        if os.path.exists("%s/done/%s.json" % (OUT, m)):
            continue
        t = time.time()
        scan_month(m, sorted(months[m]), fs)
        print(m, len(months[m]), "files", round(time.time() - t), "s", flush=True)

if __name__ == "__main__":
    main()
