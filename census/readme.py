#!/usr/bin/env python3
# CC0-1.0
"""Writes README.md from summary.json, so that every number in the README is one of summary.json
or is computed here from them. Usage: readme.py [summary.json] > README.md"""
import os, sys, json

HERE = os.path.dirname(os.path.abspath(__file__))
S = json.load(open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "summary.json")))
REF = json.load(open(os.path.join(HERE, "reference.json")))
out = []
P = lambda *a: out.append(" ".join(str(x) for x in a))
n = lambda v: "{:,}".format(int(v))
btc = lambda s: "{:,.0f}".format(s / 1e8)
btc2 = lambda s: "{:,.2f}".format(s / 1e8)
btc8 = lambda s: "{:,.8f}".format(s / 1e8)
sgn8 = lambda s: "{:+,.8f}".format(s / 1e8)
sgn2 = lambda s: "{:+,.2f}".format(s / 1e8)
pct = lambda a, b, d=1: ("%." + str(d) + "f%%") % (100.0 * a / b)
F = ["p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr"]
NAME = {"p2pkh": "P2PKH", "p2wpkh": "P2WPKH", "p2sh": "P2SH", "p2wsh": "P2WSH", "p2tr": "P2TR", "p2pk": "P2PK", "bare_multisig": "Bare multisig",
        "other": "Other", "total": "Total", "nulldata (not in the UTXO set)": "Nulldata outputs (not in the UTXO set)"}
g = lambda d, k: d.get(k, {"programs": 0, "sats": 0})
HASHED = ("p2pkh", "p2wpkh", "p2sh", "p2wsh")
OTHER_TYPES = lambda T: [k for k in T if k not in ("pubkeyhash", "scripthash", "witness_v0_keyhash", "witness_v0_scripthash", "witness_v1_taproot", "pubkey", "multisig", "nulldata")]

def size(b):
    return "%.2f GB" % (b / 1e9) if b >= 1e9 else "%.1f MB" % (b / 1e6)

tip = S["tip_height"]; TL = str(tip); L0 = str(S["evaluated_heights"][0]); LABELS = [str(h) for h in S["evaluated_heights"]]
T = S["net_by_dataset_type_sats"]; C = S["checks"]; R = S["reconciliation"]; D = R["duncan0k_975019"]
X = S["x_coordinates"]; M = S["M"]; Z = S["structure_sizes_bytes"]; PB = S["proof_bytes"]; KH = S["key_hashes_p2pkh_or_p2wpkh"]

def totals(label):
    E = S["exposure"][label]
    exp = sum(E[f]["exposed"]["sats"] for f in F) + T["pubkey"][label] + T["multisig"][label]
    allv = sum(v[label] for k, v in T.items() if k != "nulldata")
    return exp, allv

def exposure_table(label):
    E = S["exposure"][label]
    P("| Output type | Funded programs | BTC | Exposed by a spend from the same program | BTC | Exposed only through another form | BTC | Not exposed | BTC |")
    P("|:--|--:|--:|--:|--:|--:|--:|--:|--:|")
    tot = [0] * 8
    for f in HASHED:
        e = E[f]
        row = [e["funded"]["programs"], e["funded"]["sats"], g(e, "spent_from")["programs"], g(e, "spent_from")["sats"],
               e["exposed_only_via_other_form"]["programs"], e["exposed_only_via_other_form"]["sats"], g(e, "not_exposed")["programs"], g(e, "not_exposed")["sats"]]
        tot = [a + b for a, b in zip(tot, row)]
        P("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (NAME[f], n(row[0]), btc(row[1]), n(row[2]), btc(row[3]), n(row[4]), btc2(row[5]), n(row[6]), btc(row[7])))
    P("| Sum of the four | %s | %s | %s | %s | %s | %s | %s | %s |" % (n(tot[0]), btc(tot[1]), n(tot[2]), btc(tot[3]), n(tot[4]), btc2(tot[5]), n(tot[6]), btc(tot[7])))
    e = E["p2tr"]
    P("| P2TR | %s | %s | key is in the output | | | | 0 | 0 |" % (n(e["funded"]["programs"]), btc(e["funded"]["sats"])))
    P("| P2PK | not counted | %s | key is in the output | | | | 0 | 0 |" % btc(T["pubkey"][label]))
    P("| Bare multisig | not counted | %s | keys are in the output | | | | 0 | 0 |" % btc2(T["multisig"][label]))
    P("| Other | not counted | %s | not classified | | | | | |" % btc2(sum(T[k][label] for k in OTHER_TYPES(T))))

CAUSES = [("same_hash_spent_as_other_type", "Same 20-byte hash spent from as the other of P2PKH and P2WPKH"),
          ("same_key_shown_elsewhere", "Same serialized key shown elsewhere: P2PK or multisig output, inside a script, P2SH-P2WPKH spend, pushed data"),
          ("other_encoding_of_key_shown", "Only the other encoding of the key shown (compressed against uncompressed)"),
          ("nested_key_shown", "P2SH-P2WPKH whose key is shown elsewhere"),
          ("nested_key_shown_other_encoding", "P2SH-P2WPKH, only another encoding of the key shown"),
          ("script_shown_in_other_wrapping", "Script shown under another wrapping (P2SH, P2SH-P2WSH, P2WSH, tapscript)"),
          ("own_script_hit_without_spend", "Script shown by a spend that the dataset assigns to another program")]

def causes_table(label):
    E = S["exposure"][label]
    P("| Cause, first that applies | P2PKH programs | BTC | P2WPKH programs | BTC | P2SH programs | BTC | P2WSH programs | BTC |")
    P("|:--|--:|--:|--:|--:|--:|--:|--:|--:|")
    for k, name in CAUSES:
        cells = []
        for f in HASHED:
            v = g(E[f], k); cells += [n(v["programs"]) if v["programs"] else "", btc2(v["sats"]) if v["programs"] else ""]
        if any(cells):
            P("| %s | %s |" % (name, " | ".join(cells)))

def snapshots_table():
    P("| Height | Unspent BTC | Exposed BTC | Share | P2PKH exposed | P2WPKH exposed | P2SH exposed | P2WSH exposed | P2TR | P2PK | Only through another form |")
    P("|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
    for l in LABELS:
        E = S["exposure"][l]; exp, allv = totals(l)
        P("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (n(int(l)), btc(allv), btc(exp), pct(exp, allv), btc(E["p2pkh"]["exposed"]["sats"]), btc(E["p2wpkh"]["exposed"]["sats"]),
          btc(E["p2sh"]["exposed"]["sats"]), btc(E["p2wsh"]["exposed"]["sats"]), btc(E["p2tr"]["funded"]["sats"]), btc(T["pubkey"][l]),
          btc2(sum(E[f]["exposed_only_via_other_form"]["sats"] for f in HASHED))))

def sizes_table():
    names = [("N_x_coordinates", "N1: distinct keys shown (x-coordinates, estimate)"), ("N_hashed_programs_spent_from", "N2: hashed programs ever spent from"),
             ("N_key_hashes_spent_from_p2pkh_or_p2wpkh", "N3: P2PKH/P2WPKH key hashes ever spent from"),
             ("M_all_hashed_programs", "M: funded hashed programs, key or script shown"), ("M_single_key_hashed", "M1: of which single key (P2PKH, P2WPKH, P2SH-P2WPKH)")]
    P("| Set | Entries | List, 20 bytes | List, 32 bytes | Bloom 1% | Bloom 0.1% | Bloom 0.01% | Xor 1% | Xor 0.1% | Xor 0.01% | Fuse 1% | Fuse 0.1% | Fuse 0.01% |")
    P("|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
    for k, name in names:
        if k in Z:
            z = Z[k]
            P("| %s | %s | %s |" % (name, n(z["entries"]), " | ".join(size(z[c]) for c in ("list_20_byte", "list_32_byte", "bloom_1pct", "bloom_0.1pct", "bloom_0.01pct",
              "xor_7_bit", "xor_10_bit", "xor_14_bit", "binary_fuse_7_bit", "binary_fuse_10_bit", "binary_fuse_14_bit"))))

def growth_table():
    P("| Height | Distinct keys shown (N1, estimate) | P2PKH/P2WPKH key hashes spent from (N3) | P2SH programs spent from | P2WSH programs spent from | P2TR programs funded |")
    P("|--:|--:|--:|--:|--:|--:|")
    for r in S["growth_per_50000_blocks"]:
        P("| %s | %s | %s | %s | %s | %s |" % (n(r["height"]), n(r["x_coordinates_on_curve"]) if "x_coordinates_on_curve" in r else "", n(r["key_hashes_ever_spent_from"]),
                                           n(r["p2sh_ever_spent_from"]), n(r["p2wsh_ever_spent_from"]), n(r["p2tr_ever_funded"])))

def years_table():
    P("| Year end | Height | Funded P2PKH and P2WPKH programs | of which hash spent from | BTC on those | Funded P2SH and P2WSH programs | of which spent from | BTC on those |")
    P("|--:|--:|--:|--:|--:|--:|--:|--:|")
    for r in S["by_year_end"]:
        a = [r["p2pkh"][k] + r["p2wpkh"][k] for k in ("funded", "hash_spent_from", "hash_spent_from_sats")]
        b = [r["p2sh"][k] + r["p2wsh"][k] for k in ("funded", "spent_from", "spent_from_sats")]
        P("| %d | %s | %s | %s | %s | %s | %s | %s |" % (r["year"], n(r["height"]), n(a[0]), n(a[1]), btc(a[2]), n(b[0]), n(b[1]), btc(b[2])))

def perday_table():
    d = S["new_per_day_last_365_days"]["programs_first_spent_from"]
    P("| First spent from, per day | Mean | Median | Lowest | Highest | Mean of the last 30 days |")
    P("|:--|--:|--:|--:|--:|--:|")
    for k, name in (("key_hashes", "P2PKH/P2WPKH key hashes"), ("p2pkh", "P2PKH programs"), ("p2wpkh", "P2WPKH programs"), ("p2sh", "P2SH programs"), ("p2wsh", "P2WSH programs"), ("p2tr", "P2TR programs")):
        v = d[k]
        P("| %s | %s | %s | %s | %s | %s |" % (name, n(round(v["mean"])), n(round(v["median"])), n(v["min"]), n(v["max"]), n(round(v["mean_last_30_days"]))))

def proof_table():
    names = [("p2pkh", "P2PKH"), ("p2wpkh", "P2WPKH"), ("p2pkh_and_p2wpkh", "P2PKH and P2WPKH"), ("p2pkh_and_p2wpkh_100000_sat_or_more", "the same, holding 100,000 sat or more"),
             ("p2sh_nested_key", "P2SH-P2WPKH with the key shown"), ("p2sh_other", "Other exposed P2SH"), ("p2wsh", "P2WSH")]
    P("| Set | Programs | Median | 90th pct | 99th pct | Above 10 kB | BTC above 10 kB | Above 100 kB | BTC above 100 kB | Largest |")
    P("|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
    for k, name in names:
        p = PB[k]
        if not p["programs"]:
            continue
        P("| %s | %s | %s | %s | %s | %s (%s) | %s | %s (%s) | %s | %s |" % (name, n(p["programs"]), n(round(p["median"])), n(round(p["p90"])), n(round(p["p99"])),
          n(p["above_10kB"]), pct(p["above_10kB"], p["programs"], 2), btc(p["above_10kB_sats"]), n(p["above_100kB"]), pct(p["above_100kB"], p["programs"], 3), btc2(p["above_100kB_sats"]), n(p["max"])))

def recon_table():
    P("| Row | Unspent BTC here | duncan0k | Difference | Exposed BTC here | duncan0k | Difference | Programs here | duncan0k | Exposed programs here | duncan0k |")
    P("|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|")
    for r in D["rows"]:
        u, e = r["unspent_sats"], r["exposed_sats"]; p = r.get("programs"); x = r.get("exposed_programs")
        P("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (NAME[r["row"]], btc2(u[0]), btc2(u[1]), sgn8(u[2]), btc2(e[0]), btc2(e[1]), sgn8(e[2]),
          n(p[0]) if p else "", n(p[1]) if p else "", n(x[0]) if x else "", n(x[1]) if x else ""))

E = S["exposure"][TL]; exp, allv = totals(TL)
cross = sum(E[f]["exposed_only_via_other_form"]["sats"] for f in HASHED)
crossn = sum(E[f]["exposed_only_via_other_form"]["programs"] for f in HASHED)
sup = C["supply"][TL]; fc = C["fee_check"]; kn = C["known"]; tc = C["tip_check"]
xN = X["on_curve"][TL]; rec = X["new_per_day_recent"]; pd = S["new_per_day_last_365_days"]
both = PB["p2pkh_and_p2wpkh"]

P("# Key-level exposure census")
P()
P("Licence: CC0-1.0.")
P()
P("A scan of every Bitcoin transaction to block %s (%s transactions). It answers three questions raised in" % (n(tip), n(S["transactions"])))
P("[`rescue-claims.md`](../rescue-claims/rescue-claims.md): how much is held by outputs whose public key or script is already")
P("on chain, how many entries a consensus list or filter of such keys would hold, and how large the smallest transaction showing")
P("a funded key is. Keys are followed across output types: a key shown by a P2PKH spend also exposes the P2WPKH and")
P("P2SH-P2WPKH outputs of the same key, and so on.")
P()
P("Source: the public dataset `s3://aws-public-blockchain/v1.0/btc/transactions/`, %s files, read anonymously. The dataset" % n(S["files"]))
P("carries input witnesses (`inputs[].txinwitness`), so keys and scripts shown in witnesses are read directly. It was not")
P("checked against a node; the comparison below with a census made from a node is the check.")
P()
P("## Terms")
P()
P("- **Program**: the 20- or 32-byte hash or key in an output script. **Form**: P2PKH, P2SH, P2WPKH, P2WSH or P2TR.")
P("  A (program, form) pair is what an address encodes.")
P("- **Key hash**: HASH160 of a serialized public key. P2PKH and P2WPKH outputs of the same serialized key have the same program.")
P("- **Funded**: net balance above zero at the stated height.")
P("- **Exposed**: the public key or the script needed to spend is on chain at or before the stated height.")
P("  P2TR, P2PK and bare multisig are exposed by their outputs.")
P()
P("## Method")
P()
P("1. `pass1.py` reads each day's file and sums, per program and form, outputs minus inputs, separately for the blocks up to")
P("   each snapshot height (%s) and to the tip. Output forms come from exact" % ", ".join(n(h) for h in S["snapshot_heights"]))
P("   script patterns; inputs are keyed by the address the dataset gives for the spent output. It also keeps the first height at")
P("   which the program was spent from and the smallest such transaction. Other output types are totalled by the dataset's type.")
P("2. `merge1.py` adds the months and writes the programs funded at any of the four heights (%s)." % n(C["T_entries"]))
P("3. `pass2.py` reads every output script, scriptSig and witness and collects:")
P("   - public keys: P2PK and bare multisig outputs; every 33- or 65-byte push with a key prefix in a scriptSig, in a witness")
P("     or inside a revealed script; taproot internal keys from control blocks; 32-byte keys before a signature opcode in")
P("     tapscripts; P2TR output keys. Keys are identified by x-coordinate and checked to be on the curve;")
P("   - revealed scripts: the last push of a scriptSig of a P2SH input, the last witness item of a P2WSH or P2SH-P2WSH")
P("     input, and tapscripts.")
P("   For each key it derives HASH160 of the compressed and uncompressed encodings (both parities; hybrid encodings when one")
P("   was seen), and the P2SH-P2WPKH program HASH160(0014 || key hash) of each. For each script s it derives HASH160(s),")
P("   HASH160(0020 || SHA256(s)) and SHA256(s). Every derived hash that is a funded program is recorded with the first height")
P("   and the smallest transaction showing it. These are the twelve hashes per key of duncan0k's census, less the hybrid")
P("   ones for keys never seen in hybrid form. Distinct x-coordinates are counted with HyperLogLog sketches.")
P("4. `final.py` joins the two and writes `summary.json`. `readme.py` writes this file from `summary.json`.")
P()
P("A funded program is put in the first class that applies: spent from under its own form; for P2PKH and P2WPKH, the same")
P("20-byte hash spent from under the other form; the same serialized key shown anywhere else; only another encoding of the")
P("key shown; for P2SH and P2WSH, the script shown under another wrapping. The last classes are the gain from")
P("following keys across forms.")
P()
P("\"Another encoding\" means the compressed key was shown and the output commits to the uncompressed one, or the reverse.")
P("The point is the same, so the output is exposed to an attacker who can invert a public key. A P2WPKH output of an")
P("uncompressed key is counted too: spending it is non-standard under policy (BIP 143), not invalid under consensus.")
P()
P("```")
P("apt install libsecp256k1-dev libssl-dev; pip install duckdb pyarrow numpy")
P("export CENSUS_WORK=/path/with/45GB      # working files; default is this directory")
P("python3 pass1.py 0 2 & python3 pass1.py 1 2 & wait")
P("python3 merge1.py 0 2 & python3 merge1.py 1 2 & wait; python3 merge1.py")
P("python3 pass2.py 0 2 & python3 pass2.py 1 2 & wait")
P("python3 zero.py 0 2 & python3 zero.py 1 2 & wait")
P("python3 final.py")
P("python3 check_known.py; python3 check_tip.py; python3 check_fee.py; python3 check_examples.py")
P("python3 final.py && python3 readme.py $CENSUS_WORK/final/summary.json > README.md")
P("```")
P()
P("The first step lists the dataset's files and keeps the list, so the tip is the last block published at that time; a new run")
P("ends later and its tip figures differ. The snapshot heights are fixed in `cxlib.py`. `cx.c` is compiled on first use.")
run = S["run"]
P("All steps are resumable by month. As run: %d processes, %s GB of memory at most, about %d GB of disk at the peak, on a shared %d-core machine." % (
    run["processes"], run["peak_memory_gb"], run["peak_disk_gb"], run["cores"]))
P("Wall-clock time: pass 1 %d minutes, merge %d, pass 2 %d, zero-value scan %d, final tables %d; %.1f hours in all." % (
    run["pass1_minutes"], run["merge1_minutes"], run["pass2_minutes"], run["zero_minutes"], run["final_minutes"],
    (run["pass1_minutes"] + run["merge1_minutes"] + run["pass2_minutes"] + run["zero_minutes"] + run["final_minutes"]) / 60.0))
P("`test1.py` and `test2.py` compare both passes with plain Python on single days; see Checks.")
P()
P("## Results at block %s" % n(tip))
P()
exposure_table(TL)
P()
P("Exposed in all: %s BTC of %s BTC unspent (%s)." % (btc(exp), btc(allv), pct(exp, allv)))
P("Following keys across forms adds %s programs holding %s BTC to what the spends from each address show." % (n(crossn), btc2(cross)))
P()
causes_table(TL)
P()
P("Counts of keys:")
P()
P("- **N1**, distinct public keys (x-coordinates) shown on chain in any of the places listed under Method: about %s" % n(xN))
P("  (HyperLogLog estimate, standard error %s%%)." % X["relative_standard_error_pct"])
P("- **N2**, hashed programs ever spent from: %s. Of these, %s are P2PKH/P2WPKH key hashes (**N3**), %s are P2SH and %s are P2WSH." % (
    n(Z["N_hashed_programs_spent_from"]["entries"]), n(KH[TL]["ever_spent_from"]), n(S["programs"][TL]["p2sh"]["ever_spent_from"]), n(S["programs"][TL]["p2wsh"]["ever_spent_from"])))
P("- **M**, funded hashed programs whose key or script is shown: %s, namely %s P2PKH/P2WPKH key hashes, %s P2SH programs" % (
    n(M[TL]["all_hashed_programs"]), n(M[TL]["key_hashes_p2pkh_or_p2wpkh"]), n(M[TL]["p2sh_programs"])))
P("  (%s of them P2SH-P2WPKH programs of a shown key) and %s P2WSH programs. **M1**, key hashes plus P2SH-P2WPKH programs, is %s." % (
    n(M[TL]["of_which_p2sh_with_nested_key_shown"]), n(M[TL]["p2wsh_programs"]), n(M[TL]["single_key_hashed"])))
P("  Counting only spends from the hash itself gives %s key hashes." % n(M[TL]["key_hashes_p2pkh_or_p2wpkh_by_spend_only"]))
P("- Funded P2TR programs: %s. %s key hashes are funded as both P2PKH and P2WPKH." % (n(M[TL]["p2tr_programs"]), n(KH[TL]["funded_as_both_p2pkh_and_p2wpkh"])))
P()
P("### The four heights")
P()
snapshots_table()
P()
ex_h = [(totals(l)[0], int(l)) for l in LABELS]
P("Exposed balance fell by %s BTC between blocks %s and %s, mostly in P2SH, P2WPKH and P2PKH addresses that had been spent from." % (
    btc(max(ex_h)[0] - min(ex_h)[0]), n(max(ex_h)[1]), n(min(ex_h)[1])))
P("Any figure for it is tied to its height.")
P()
P("## Size of a list or filter")
P()
P("A rule that treats a key as already public needs the set of such keys. Sizes for an exact list and for approximate")
P("filters, in decimal units:")
P()
sizes_table()
P()
P("Formulas, for n entries and false-positive rate p:")
P()
P("- list: 20n or 32n bytes;")
P("- Bloom filter with the optimal number of hash functions: n log2(1/p) / ln 2 bits;")
P("- xor filter with k-bit fingerprints: 1.23 k n bits, false-positive rate 2^-k (Graf and Lemire, 2020);")
P("- 3-wise binary fuse filter: 1.125 k n bits (Graf and Lemire, 2022);")
P("- k = %d, %d and %d bits for the three rates, that is 2^-%d = %.2f%%, 2^-%d = %.3f%% and 2^-%d = %.4f%%." % (
    7, 10, 14, 7, 100 / 2.0**7, 10, 100 / 2.0**10, 14, 100 / 2.0**14))
P()
P("N grows only; M also shrinks when exposed outputs are spent. A filter over M must be rebuilt or kept per block, and a false")
P("positive there treats an unexposed key as exposed, so the rate has to be set against the number of keys tested.")
P()
P("## Growth")
P()
growth_table()
P()
P("N1 is an estimate at each height; the other columns are exact counts of first spends.")
P()
years_table()
P()
P("Per day, over the %d days from %s to %s (blocks %s to %s):" % (pd["days"], pd["first_day"], pd["last_day"], n(pd["first_height"]), n(pd["last_height"])))
P()
perday_table()
P()
P("New distinct keys (N1) between blocks %s and %s: about %s per day at %s blocks per day." % (n(rec["from_height"]), n(rec["to_height"]), n(rec["new_x_per_day"]), rec["blocks_per_day"]))
P()
P("## Smallest transaction showing a funded key")
P()
P("For each funded exposed program, the smallest transaction that shows its key or script, in bytes: the size without witness data")
P("when the key is in an output or a scriptSig, the full size when it is in a witness. Block %s." % n(tip))
P()
proof_table()
P()
P("For P2PKH and P2WPKH together the median is %s bytes, the 90th percentile %s and the 99th %s. %s are above 10 kB and %s above 100 kB." % (
    n(round(both["median"])), n(round(both["p90"])), n(round(both["p99"])), pct(both["above_10kB"], both["programs"], 2), pct(both["above_100kB"], both["programs"], 3)))
P("A proof that must fit a size limit therefore needs another route for those keys, such as a fresh signature.")
P()
# ---------------------------------------------------------------------------------------------------------
rows = {r["row"]: r for r in D["rows"]}
UO = D["unspent_outputs"]; TC = D["type_confusion"]; ZV = S.get("zero_value_outputs"); un = C["unspendable_outputs_not_typed_nulldata"][L0]
zz = ZV["programs_with_only_zero_value_outputs"][L0] if ZV else {}
zg = lambda f, k: zz.get(f, {}).get(k, 0)
tot_row = rows["total"]; nd = rows["nulldata (not in the UTXO set)"]["unspent_sats"][0]
d_total = tot_row["unspent_sats"][2] - nd
shift_ms = -rows["bare_multisig"]["unspent_sats"][2]; shift_pk = kn["sats_listed_but_not_in_utxo_set"] - rows["p2pk"]["unspent_sats"][2]
P("## Reconciliation with duncan0k at block %s" % n(int(L0)))
P()
P("duncan0k's census ([delvingbitcoin.org/t/3088](https://delvingbitcoin.org/t/3088), repository `btc-exposure-index`) was made from a node:")
P("a scan of the block files for keys and scripts, and the UTXO set from `dumptxoutset`. Its figures are in `reference.json`.")
P("Same height here, all transactions up to it (%s in both)." % n(D["transactions"][0]) if D["transactions"][0] == D["transactions"][1] else "TRANSACTION COUNTS DIFFER")
P()
recon_table()
P()
P("\"Programs\" in duncan0k's columns are distinct programs of unspent outputs; here, programs with a balance above zero.")
P()
P("**Unspent amounts.**")
P()
P("- P2PKH, P2WPKH, P2SH, P2WSH and P2TR are equal to the satoshi, and so are the numbers of unspent outputs:")
P("  %s." % ", ".join("%s %s" % (NAME[f], n(UO[f][0])) for f in F if UO[f][0] == UO[f][1]))
kh_ = sorted(r_["height"] for r_ in kn["rows"] if r_["txid"] in kn["duplicate_txids"])
P("- Total without nulldata: %s BTC here. Of this, %s BTC is the genesis output and the two coinbase outputs of blocks %s and" % (sgn8(d_total), btc8(kn["sats_listed_but_not_in_utxo_set"]), n(kh_[0])))
P("  %s, overwritten by the coinbases of blocks %s and %s with the same txid (BIP 30); the dataset lists all of them" % (n(kh_[1]), n(kh_[2]), n(kh_[3])))
P("  (`check_known.py`) and the UTXO set holds none of the three. The other %s sat are on %s outputs whose script starts with" % (n(un["sats"]), n(un["outputs"])))
P("  OP_RETURN or is longer than 10,000 bytes, which the node keeps out of the UTXO set and the dataset does not type as nulldata")
P("  (counted in `pass2.py`). Remainder: %s sat." % n(d_total - kn["sats_listed_but_not_in_utxo_set"] - un["sats"]))
P("- Unspent outputs without nulldata: %s here, %s there; the difference %s is those %s outputs and the three above." % (
    n(UO["total_without_nulldata"][0]), n(UO["total_without_nulldata"][1]), n(UO["total_without_nulldata"][0] - UO["total_without_nulldata"][1]), n(un["outputs"])))
P("- P2PK, bare multisig and other differ by class only. The dataset's types are Bitcoin Core's, which name a script P2PK or")
P("  multisig only when each key has a valid prefix for its length; duncan0k's census classifies by structure and key length.")
P("  %s BTC (%s outputs) that it counts as bare multisig and %s sat (%s outputs) that it counts as P2PK are \"other\" here." % (
    btc8(shift_ms), n(UO["bare_multisig"][1] - UO["bare_multisig"][0]), n(shift_pk), n(UO["p2pk"][1] - UO["p2pk"][0] + 3)))
P("  With these, the three rows agree: other is %s BTC and %s outputs higher here, which is the sum of the two shifts and the %s sat on %s outputs." % (
    sgn8(rows["other"]["unspent_sats"][2]), n(UO["other"][0] - UO["other"][1]), n(un["sats"]), n(un["outputs"])))
P("  This is shown by the sums, not output by output.")
P()
P("**Exposed amounts.**")
P()
r = rows["p2pkh"]; t = r["matched_across_types_by_duncan0k"]
P("- P2PKH: %s BTC. duncan0k's key table holds, for every shown key, HASH160 of the key when funded as P2PKH or P2WPKH and the" % sgn8(r["exposed_sats"][2]))
P("  P2SH-P2WPKH script hash of the key when funded as P2SH, without recording which. A P2PKH output whose 20 bytes are the")
P("  P2SH-P2WPKH script hash of a shown key, with the same 20 bytes also funded as P2SH, is therefore counted there. Such an")
P("  output was paid to the wrong address type; no key hashing to it is shown, and it is not exposed here. These are")
P("  %s programs holding %s BTC. After them the P2PKH difference is %s sat." % (n(t["programs"]), btc8(t["sats"]), n(r["exposed_sats_difference_after_that"])))
r = rows["p2wpkh"]; t = r["matched_across_types_by_duncan0k"]
P("- P2WPKH: %s sat. The same cross-type match covers %s programs holding %s sat. Remainder: %s sat more here, unexplained." % (
    "{:+,}".format(r["exposed_sats"][2]), n(t["programs"]), n(t["sats"]), n(r["exposed_sats_difference_after_that"])))
P("  A possible cause, not shown: keys inside the P2WSH scripts of the P2WSH item below, which his scan does not read.")
r = rows["p2sh"]; t = r["matched_across_types_by_duncan0k"]; sp = D["p2sh_split"]
P("- P2SH: %s BTC. The reverse match: a P2SH output whose 20 bytes are the HASH160 of a shown key, also funded as P2PKH or" % sgn8(r["exposed_sats"][2]))
P("  P2WPKH: %s programs holding %s BTC, not exposed here. Remainder: %s sat, unexplained; it sits in duncan0k's class" % (n(t["programs"]), btc8(t["sats"]), "{:+,}".format(r["exposed_sats_difference_after_that"])))
P("  \"script revealed, key not\" (%s programs and %s sat here, %s and %s there). A possible cause, not shown: his scan takes scripts by the shape of an input" % (
    n(sp["script_only"]["programs"][0]), n(sp["script_only"]["sats"][0]), n(sp["script_only"]["programs"][1]), n(sp["script_only"]["sats"][1])))
P("  without looking up the spent output and can record a script pushed in an input of another type, while this census reads")
P("  scripts only from inputs of the matching type. The other two classes agree in amount once the cross-type match is taken out:")
P("  key only %s BTC here plus %s against %s there; both %s BTC here and %s there." % (btc8(sp["key_only"]["sats"][0]), btc8(t["sats"]), btc8(sp["key_only"]["sats"][1]),
    btc8(sp["both"]["sats"][0]), btc8(sp["both"]["sats"][1])))
r = rows["p2wsh"]; sk = R["sorukumar_975019"]
P("- P2WSH: %s BTC, %s programs. duncan0k's scan reads a native P2WSH spend as a taproot script-path spend when the witness" % (sgn8(r["exposed_sats"][2]), "{:+,}".format(r["exposed_programs"][2])))
P("  script has the length and bytes of a control block, and then does not record the script (his extraction rules, section 11.2")
P("  item 3). sorukumar, with an index that looks up the spent output, reported P2WSH %.2f BTC higher than duncan0k at this" % sk["p2wsh_exposed_btc_above_duncan0k"][1])
P("  height ([t/3088/5](https://delvingbitcoin.org/t/3088/5)). This census, which takes the input type from the dataset, finds %.8f." % sk["p2wsh_exposed_btc_above_duncan0k"][0])
P("  The scripts concerned were not listed here, so the attribution rests on the agreement of the two figures.")
P("- P2TR: equal. P2PK and bare multisig: the unspent differences above.")
ex = sum(rows[f]["exposed_sats"][2] for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "bare_multisig"))
P("- Total exposed: %s BTC here, %s there, %s." % (btc2(tot_row["exposed_sats"][0]), btc2(tot_row["exposed_sats"][1]), sgn8(tot_row["exposed_sats"][2])))
P()
P("**Program counts.**")
P()
if ZV:
    P("- Funded programs are fewer here by %s." % ", ".join("%s %s" % (n(-rows[f]["programs"][2]), NAME[f]) for f in F if rows[f]["programs"][2]))
    P("  duncan0k counts the programs of all unspent outputs, zero-value outputs included; here a program needs a balance above zero.")
    P("  `zero.py` lists the zero-value outputs: programs whose only unspent outputs carry 0 sat are %s." % ", ".join("%s %s" % (n(zg(f, "programs")), NAME[f]) for f in F if zg(f, "programs")))
    left = [(rows[f]["programs"][2] + zg(f, "programs"), f) for f in F]
    P("  Differences left: %s." % (", ".join("%s %s" % ("{:+,}".format(v), NAME[f]) for v, f in left if v) or "none"))
    P("- Exposed programs: after the cross-type matches above, the zero-value programs that were spent from (%s)" % ", ".join(
        "%s %s" % (n(zg(f, "of_which_spent_from")), NAME[f]) for f in HASHED if zg(f, "programs")))
    P("  and the %s zero-value P2TR programs," % n(zg("p2tr", "programs")))
    xleft = [(rows[f].get("exposed_programs_difference_after_zero_value", rows[f].get("exposed_programs_difference_after_that")), f) for f in F]
    P("  the differences left are %s." % (", ".join("%s %s" % ("{:+,}".format(v), NAME[f]) for v, f in xleft if v) or "none"))
ef = D["ever_funded_programs"]
P("- Programs ever funded: %s; equal to duncan0k's `funded_hash20_*` and `funded_hash32_p2wsh` counters." % ", ".join("%s %s" % (NAME[f], n(ef[f][0])) for f in HASHED if ef[f][2] == 0))
hb = D["hashes_funded_as_both_p2pkh_and_p2wpkh"]
P("- 20-byte hashes holding funds both as P2PKH and as P2WPKH: %s with %s BTC here, %s with %s BTC there." % (n(hb["hashes"][0]), btc8(hb["sats"][0]), n(hb["hashes"][1]), btc8(hb["sats"][1])))
xc = D["x_coordinates"]; xr = R["rerun_981048_x_coordinates"]
P("- Distinct x-coordinates counted as he counts them (P2TR output keys and 33-byte candidates before the curve check): about %s here," % n(xc[0]))
P("  %s there (%s). At block 981,048: about %s here, %s in the rerun below (%s). The estimate's standard error is %s%%." % (
    n(xc[1]), "{:+.3f}%".format(100.0 * (xc[0] - xc[1]) / xc[1]), n(xr[0]), n(xr[1]), "{:+.3f}%".format(100.0 * (xr[0] - xr[1]) / xr[1]), X["relative_standard_error_pct"]))
P()
P("**Unexplained, in all:** P2WPKH %s sat and P2SH %s sat of exposed amount; the attribution of the P2WSH difference;" % (
    "{:+,}".format(rows["p2wpkh"]["exposed_sats_difference_after_that"]), "{:+,}".format(rows["p2sh"]["exposed_sats_difference_after_that"])))
P("the differences in exposed programs left in the list above; the split of P2PK, multisig and other output by output.")
P()
P("### Two later comparisons")
P()
rr = R["rerun_981048"]; sh = R["shridlock_978760"]
P("Block 981,048, duncan0k's tools rerun by jonathanbulkeley ([t/3834](https://delvingbitcoin.org/t/3834)), figures published in whole BTC:")
P()
P("| | P2PKH | P2WPKH | P2SH | P2WSH | P2TR | P2PK | Bare multisig |")
P("|:--|--:|--:|--:|--:|--:|--:|--:|")
P("| Exposed BTC here | %s |" % " | ".join("{:,.2f}".format(rr["exposed_btc"][f][0]) for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "bare_multisig")))
P("| Rerun | %s |" % " | ".join(n(rr["exposed_btc"][f][1]) for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "bare_multisig")))
P("| Difference | %s |" % " | ".join("{:+,.2f}".format(rr["exposed_btc"][f][0] - rr["exposed_btc"][f][1]) for f in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "bare_multisig")))
P()
ud = rr["unspent_sats_excluding_nulldata"]
P("Unspent without nulldata: %s BTC here%s. The differences in exposed BTC have the signs and sizes of those at %s;" % (sgn8(ud[0] - ud[1]),
    ", the same amount as at %s" % n(int(L0)) if ud[0] - ud[1] == d_total else "", n(int(L0))))
P("they were not itemised at this height.")
P()
za = sh.get("addresses_with_only_zero_value_outputs_spent_from")
P("Block 978,760, shridlock's count of funded hash addresses that were themselves spent from ([t/3255](https://delvingbitcoin.org/t/3255)):")
P("%s addresses holding %s BTC there; %s addresses holding %s BTC here." % (n(sh["spent_from_hash_addresses"][1]), n(sh["spent_from_hash_addresses_btc"][1]),
    n(sh["spent_from_hash_addresses"][0]), "{:,.2f}".format(sh["spent_from_hash_addresses_btc"][0])))
if za is not None:
    P("Addresses that hold only zero-value outputs and were spent from: %s, which leaves a difference of %s." % (n(za), "{:+,}".format(sh["spent_from_hash_addresses"][0] + za - sh["spent_from_hash_addresses"][1])))
P("P2TR %s BTC here, %s there." % ("{:,.2f}".format(sh["p2tr_btc"][0]), "{:,.2f}".format(sh["p2tr_btc"][1])))
P()
P("## Checks")
P()
P("- Files: %s of %s read in both passes; %s transactions in each pass; %s blocks, heights 0 to %s without a gap." % (n(S["files"]), n(S["files"]), n(C["pass2_transactions"]), n(C["blocks_seen"]), n(tip)))
P("- Output forms from script patterns against the dataset's type: %s mismatches in outputs, %s in inputs." % (n(C["type_vs_pattern_mismatches"]["outputs"]), n(C["type_vs_pattern_mismatches"]["inputs"])))
P("- Per form, the funded balances add up to the net amount of the dataset's type at all four heights (difference %s sat)." % n(max(abs(v) for h in C["funded_sats_minus_dataset_type_net"].values() for v in h.values())))
P("- Supply at block %s: all net values sum to %s BTC; the subsidy schedule gives %s BTC; difference %s BTC." % (n(tip), btc8(sup["sum_of_all_net_values_sats"]), btc8(sup["subsidy_schedule_sats"]), btc8(sup["subsidy_minus_sum_sats"])))
P("  Subsidy plus the dataset's fee column minus coinbase outputs (reward not claimed by miners) is %s BTC. The other %s sat are" % (btc8(sup["unclaimed_by_miners_sats"]), n(sup["subsidy_minus_sum_sats"] - sup["unclaimed_by_miners_sats"])))
P("  the fee column itself: in blocks %s it is zero for %s transactions whose inputs exceed their outputs by %s sat in all" % (
    ", ".join(n(int(b)) for m in fc["months"].values() for b in m["blocks"]), n(fc["total_transactions_with_input_value_column_off"]), n(-fc["total_fee_column_minus_nested_inputs_less_outputs_sats"])))
P("  (`check_fee.py`). Balances use the values of the input and output lists, not that column. The total counts the %s BTC of" % btc(kn["sats_listed_but_not_in_utxo_set"]))
P("  the genesis and BIP 30 outputs and %s BTC on nulldata outputs." % btc8(T["nulldata"][TL]))
P("- Negative balances: %s at the three snapshot heights. At block %s: %s programs, %s BTC in all. Cause: the dataset's" % (
    n(sum(C["negative_balances"][l]["programs"] for l in LABELS[:-1])), n(tip), n(C["negative_balances"][TL]["programs"]), btc8(-C["negative_balances"][TL]["sats"])))
b0 = tc["blocks_of_first_listing"][0]
P("  block %s. Of its %s transactions, %s are listed again in blocks %s (`check_tip.py`), and inputs in later blocks spend" % (n(b0["height"]), n(b0["transactions"]), n(b0["listed_again_later"]),
    " and ".join(n(x[0]) for x in tc["second_listing_by_block"])))
P("  outputs that the dataset does not have. The file holds a block that is not the one on the chain at that height. Figures at")
P("  block %s carry this error; those at the three snapshot heights do not. Programs with a negative balance count as not funded." % n(tip))
P("- Both passes agree: each of the %s funded programs that were spent from has a hit from its own spend in pass 2, at the same height." % n(sum(v["funded_spent_from"] for v in C["spent_from_vs_hits"].values()))
  if all(v["no_own_hit"] == 0 and v["own_hit_later_than_spend"] == 0 for v in C["spent_from_vs_hits"].values()) else "- PASSES DISAGREE")
P("- `test1.py` and `test2.py` recompute single days in plain Python from the address strings and scripts (days in 2009, 2010, 2012,")
P("  2017, 2023 and 2026 were run): programs, balances and hits equal, except keys that only the x-only rules find.")
exm = C["examples"]["genesis"]["rows"][0]
P("- `check_examples.py`: the genesis address (HASH160 `%s`) has never been spent from and comes out as exposed since block %s," % (C["examples"]["genesis"]["hash160"], exm["shown"]))
P("  its key being in the genesis output.")
P("- Programs are keyed by a 64-bit hash of the program. Expected number of false matches between derived hashes and the %s funded" % n(C["T_entries"]))
P("  programs: %.2f." % C["expected_false_hits_from_64_bit_keys"])
P("- %s candidate keys were not on the curve and %s 65-byte candidates had a wrong y; they are not counted in N1." % (n(C["pass2_counters"]["x_not_on_curve"]), n(C["pass2_counters"]["bad_65_byte_key"])))
P()
P("## Limits")
P()
P("- **P2PK and bare multisig per key.** The dataset gives no address for the spent output of a P2PK or multisig input, and inputs")
P("  were not joined to outputs by outpoint. Those two rows are totals by type; keys and outputs are not counted per key.")
P("  duncan0k's census gives %s unspent P2PK outputs at block 975,019; outputs minus inputs of that type here: %s." % (n(UO["p2pk"][1]), n(UO["p2pk"][0])))
P("- **Scripts.** A P2SH or P2WSH output counts as exposed when its script is shown, whatever keys the script holds. Keys inside")
P("  scripts not yet revealed cannot be seen. Keys inside revealed scripts are read and matched to single-key outputs.")
P("- **Taproot.** Every P2TR output is counted as exposed by its output key. Internal keys and tapscript keys are read as keys.")
P("  TapLeaf and TapBranch hashes are not matched against P2WSH programs.")
P("- **Key positions.** A key is recognised as a whole push or witness item of 33 or 65 bytes with a key prefix, or by the")
P("  x-only rules above. Keys that appear only inside other data, and keys recoverable only from signatures, are not read.")
P("  Hybrid encodings are derived only for keys seen in hybrid form.")
P("- **Off chain.** Keys disclosed off chain or shown only on forks of Bitcoin are not visible.")
P("- **N1 is an estimate** with standard error %s%%. The other counts are exact up to 64-bit key collisions." % X["relative_standard_error_pct"])
P("- **Inputs are keyed by the dataset's address field**, decoded without checking the checksum; %s inputs in early files without" % n(C["inputs_keyed_from_scriptsig"]))
P("  that field are keyed by HASH160 of the last scriptSig push.")
P("- **The dataset** is not a node. Its newest days are rewritten by the publisher; the error at block %s above is of that kind." % n(b0["height"]))
P("  The three snapshot heights reconcile with a node-based census as shown.")
P()
P("## First pass")
P()
fp = S["programs"][TL]
P("The first version of this directory counted an address as exposed only when that address itself had been spent from. Those")
P("figures are the column \"Exposed by a spend from the same program\" above: %s BTC in P2PKH and %s BTC in P2WPKH at block %s." % (btc(fp["p2pkh"]["spent_from_sats"]), btc(fp["p2wpkh"]["spent_from_sats"]), n(tip)))
e0 = S["exposure"][L0]
P("It compared them with duncan0k's %s and %s BTC at block 975,019 and left the gap open. The gap is the height:" % (btc(rows["p2pkh"]["exposed_sats"][1]), btc(rows["p2wpkh"]["exposed_sats"][1])))
P("at 975,019 the same column gives %s and %s BTC, and following keys across forms adds %s and %s BTC." % (btc(g(e0["p2pkh"], "spent_from")["sats"]), btc(g(e0["p2wpkh"], "spent_from")["sats"]),
    btc2(e0["p2pkh"]["exposed_only_via_other_form"]["sats"]), btc2(e0["p2wpkh"]["exposed_only_via_other_form"]["sats"])))
P()
P("## Files")
P()
P("| File | Purpose |")
P("|:--|:--|")
for f, t in (("cx.c", "hashing, script patterns, key and script extraction, key derivation (libsecp256k1, OpenSSL), sketches"),
             ("cxlib.py", "dataset access, snapshot heights, bindings"), ("pass1.py, merge1.py", "balances per program; funded programs"),
             ("pass2.py", "keys and scripts shown; hits; sketches"), ("zero.py", "zero-value outputs per program"),
             ("final.py", "joins, tables, comparison; writes `summary.json`"), ("readme.py", "writes this file from `summary.json`"),
             ("check_known.py, check_tip.py, check_fee.py, check_examples.py", "the checks named above"), ("test1.py, test2.py", "single-day tests against plain Python"),
             ("reference.json", "published figures used for comparison, with sources"), ("run.json", "resources and wall-clock time of the published run"), ("summary.json", "all results")):
    P("| `%s` | %s |" % (f.replace(", ", "`, `"), t))
sys.stdout.write("\n".join(out) + "\n")
