# Key-level exposure census

Licence: CC0-1.0.

A scan of every Bitcoin transaction to block 982,413 (1,507,261,967 transactions). It answers three questions raised in
[`rescue-claims.md`](../rescue-claims/rescue-claims.md): how much is held by outputs whose public key or script is already
on chain, how many entries a consensus list or filter of such keys would hold, and how large the smallest transaction showing
a funded key is. Keys are followed across output types: a key shown by a P2PKH spend also exposes the P2WPKH and
P2SH-P2WPKH outputs of the same key, and so on.

Source: the public dataset `s3://aws-public-blockchain/v1.0/btc/transactions/`, 6,600 files, read anonymously. The dataset
carries input witnesses (`inputs[].txinwitness`), so keys and scripts shown in witnesses are read directly. It was not
checked against a node; the comparison below with a census made from a node is the check.

## Terms

- **Program**: the 20- or 32-byte hash or key in an output script. **Form**: P2PKH, P2SH, P2WPKH, P2WSH or P2TR.
  A (program, form) pair is what an address encodes.
- **Key hash**: HASH160 of a serialized public key. P2PKH and P2WPKH outputs of the same serialized key have the same program.
- **Funded**: net balance above zero at the stated height.
- **Exposed**: the public key or the script needed to spend is on chain at or before the stated height.
  P2TR, P2PK and bare multisig are exposed by their outputs.

## Method

1. `pass1.py` reads each day's file and sums, per program and form, outputs minus inputs, separately for the blocks up to
   each snapshot height (975,019, 978,760, 981,048) and to the tip. Output forms come from exact
   script patterns; inputs are keyed by the address the dataset gives for the spent output. It also keeps the first height at
   which the program was spent from and the smallest such transaction. Other output types are totalled by the dataset's type.
2. `merge1.py` adds the months and writes the programs funded at any of the four heights (55,388,583).
3. `pass2.py` reads every output script, scriptSig and witness and collects:
   - public keys: P2PK and bare multisig outputs; every 33- or 65-byte push with a key prefix in a scriptSig, in a witness
     or inside a revealed script; taproot internal keys from control blocks; 32-byte keys before a signature opcode in
     tapscripts; P2TR output keys. Keys are identified by x-coordinate and checked to be on the curve;
   - revealed scripts: the last push of a scriptSig of a P2SH input, the last witness item of a P2WSH or P2SH-P2WSH
     input, and tapscripts.
   For each key it derives HASH160 of the compressed and uncompressed encodings (both parities; hybrid encodings when one
   was seen), and the P2SH-P2WPKH program HASH160(0014 || key hash) of each. For each script s it derives HASH160(s),
   HASH160(0020 || SHA256(s)) and SHA256(s). Every derived hash that is a funded program is recorded with the first height
   and the smallest transaction showing it. These are the twelve hashes per key of duncan0k's census, less the hybrid
   ones for keys never seen in hybrid form. Distinct x-coordinates are counted with HyperLogLog sketches.
4. `final.py` joins the two and writes `summary.json`. `readme.py` writes this file from `summary.json`.

A funded program is put in the first class that applies: spent from under its own form; for P2PKH and P2WPKH, the same
20-byte hash spent from under the other form; the same serialized key shown anywhere else; only another encoding of the
key shown; for P2SH and P2WSH, the script shown under another wrapping. The last classes are the gain from
following keys across forms.

"Another encoding" means the compressed key was shown and the output commits to the uncompressed one, or the reverse.
The point is the same, so the output is exposed to an attacker who can invert a public key. A P2WPKH output of an
uncompressed key is counted too: spending it is non-standard under policy (BIP 143), not invalid under consensus.

```
apt install libsecp256k1-dev libssl-dev; pip install duckdb pyarrow numpy
export CENSUS_WORK=/path/with/45GB      # working files; default is this directory
python3 pass1.py 0 2 & python3 pass1.py 1 2 & wait
python3 merge1.py 0 2 & python3 merge1.py 1 2 & wait; python3 merge1.py
python3 pass2.py 0 2 & python3 pass2.py 1 2 & wait
python3 zero.py 0 2 & python3 zero.py 1 2 & wait
python3 final.py
python3 check_known.py; python3 check_tip.py; python3 check_fee.py; python3 check_examples.py
python3 final.py && python3 readme.py $CENSUS_WORK/final/summary.json > README.md
```

The first step lists the dataset's files and keeps the list, so the tip is the last block published at that time; a new run
ends later and its tip figures differ. The snapshot heights are fixed in `cxlib.py`. `cx.c` is compiled on first use.
All steps are resumable by month. As run: 2 processes, 5 GB of memory at most, about 45 GB of disk at the peak, on a shared 4-core machine.
Wall-clock time: pass 1 76 minutes, merge 25, pass 2 223, zero-value scan 47, final tables 4; 6.2 hours in all.
`test1.py` and `test2.py` compare both passes with plain Python on single days; see Checks.

## Results at block 982,413

| Output type | Funded programs | BTC | Exposed by a spend from the same program | BTC | Exposed only through another form | BTC | Not exposed | BTC |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| P2PKH | 20,763,882 | 4,189,803 | 3,811,762 | 911,792 | 43,456 | 1,576.41 | 16,908,664 | 3,276,434 |
| P2WPKH | 24,103,614 | 9,323,552 | 3,994,204 | 1,457,045 | 9,617 | 553.26 | 20,099,793 | 7,865,954 |
| P2SH | 5,886,062 | 2,828,208 | 1,009,883 | 441,897 | 5,576 | 508.80 | 4,870,603 | 2,385,802 |
| P2WSH | 1,256,085 | 1,925,160 | 97,331 | 770,847 | 160 | 5,935.81 | 1,158,594 | 1,148,377 |
| Sum of the four | 52,009,643 | 18,266,722 | 8,913,180 | 3,581,581 | 58,809 | 8,574.27 | 43,037,654 | 14,676,567 |
| P2TR | 5,171,242 | 168,796 | key is in the output | | | | 0 | 0 |
| P2PK | not counted | 1,694,269 | key is in the output | | | | 0 | 0 |
| Bare multisig | not counted | 50.91 | keys are in the output | | | | 0 | 0 |
| Other | not counted | 2,626.80 | not classified | | | | | |

Exposed in all: 5,453,270 BTC of 20,132,464 BTC unspent (27.1%).
Following keys across forms adds 58,809 programs holding 8,574.27 BTC to what the spends from each address show.

| Cause, first that applies | P2PKH programs | BTC | P2WPKH programs | BTC | P2SH programs | BTC | P2WSH programs | BTC |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| Same 20-byte hash spent from as the other of P2PKH and P2WPKH | 3,502 | 401.94 | 4,886 | 466.87 |  |  |  |  |
| Same serialized key shown elsewhere: P2PK or multisig output, inside a script, P2SH-P2WPKH spend, pushed data | 38,970 | 589.30 | 4,094 | 84.44 |  |  |  |  |
| Only the other encoding of the key shown (compressed against uncompressed) | 984 | 585.18 | 637 | 1.95 |  |  |  |  |
| P2SH-P2WPKH whose key is shown elsewhere |  |  |  |  | 5,101 | 483.06 |  |  |
| P2SH-P2WPKH, only another encoding of the key shown |  |  |  |  | 264 | 24.17 |  |  |
| Script shown under another wrapping (P2SH, P2SH-P2WSH, P2WSH, tapscript) |  |  |  |  | 211 | 1.57 | 160 | 5,935.81 |

Counts of keys:

- **N1**, distinct public keys (x-coordinates) shown on chain in any of the places listed under Method: about 1,793,555,606
  (HyperLogLog estimate, standard error 0.025%).
- **N2**, hashed programs ever spent from: 1,447,028,928. Of these, 1,021,132,173 are P2PKH/P2WPKH key hashes (**N3**), 385,709,773 are P2SH and 40,186,982 are P2WSH.
- **M**, funded hashed programs whose key or script is shown: 8,968,367, namely 7,855,417 P2PKH/P2WPKH key hashes, 1,015,459 P2SH programs
  (645,082 of them P2SH-P2WPKH programs of a shown key) and 97,491 P2WSH programs. **M1**, key hashes plus P2SH-P2WPKH programs, is 8,500,499.
  Counting only spends from the hash itself gives 7,810,773 key hashes.
- Funded P2TR programs: 5,171,242. 6,957 key hashes are funded as both P2PKH and P2WPKH.

### The four heights

| Height | Unspent BTC | Exposed BTC | Share | P2PKH exposed | P2WPKH exposed | P2SH exposed | P2WSH exposed | P2TR | P2PK | Only through another form |
|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 975,019 | 20,109,357 | 7,164,879 | 35.6% | 1,162,400 | 2,137,832 | 1,177,690 | 749,584 | 222,545 | 1,714,769 | 5,614.81 |
| 978,760 | 20,121,048 | 7,283,070 | 36.2% | 1,162,184 | 2,249,375 | 1,154,762 | 801,046 | 205,976 | 1,709,669 | 5,617.22 |
| 981,048 | 20,128,198 | 5,617,143 | 27.9% | 925,577 | 1,494,061 | 555,740 | 779,254 | 168,191 | 1,694,269 | 6,329.47 |
| 982,413 | 20,132,464 | 5,453,270 | 27.1% | 913,369 | 1,457,598 | 442,405 | 776,783 | 168,796 | 1,694,269 | 8,574.27 |

Exposed balance fell by 1,829,799 BTC between blocks 978,760 and 982,413, mostly in P2SH, P2WPKH and P2PKH addresses that had been spent from.
Any figure for it is tied to its height.

## Size of a list or filter

A rule that treats a key as already public needs the set of such keys. Sizes for an exact list and for approximate
filters, in decimal units:

| Set | Entries | List, 20 bytes | List, 32 bytes | Bloom 1% | Bloom 0.1% | Bloom 0.01% | Xor 1% | Xor 0.1% | Xor 0.01% | Fuse 1% | Fuse 0.1% | Fuse 0.01% |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| N1: distinct keys shown (x-coordinates, estimate) | 1,793,555,606 | 35.87 GB | 57.39 GB | 2.15 GB | 3.22 GB | 4.30 GB | 1.93 GB | 2.76 GB | 3.86 GB | 1.77 GB | 2.52 GB | 3.53 GB |
| N2: hashed programs ever spent from | 1,447,028,928 | 28.94 GB | 46.30 GB | 1.73 GB | 2.60 GB | 3.47 GB | 1.56 GB | 2.22 GB | 3.11 GB | 1.42 GB | 2.03 GB | 2.85 GB |
| N3: P2PKH/P2WPKH key hashes ever spent from | 1,021,132,173 | 20.42 GB | 32.68 GB | 1.22 GB | 1.84 GB | 2.45 GB | 1.10 GB | 1.57 GB | 2.20 GB | 1.01 GB | 1.44 GB | 2.01 GB |
| M: funded hashed programs, key or script shown | 8,968,367 | 179.4 MB | 287.0 MB | 10.7 MB | 16.1 MB | 21.5 MB | 9.7 MB | 13.8 MB | 19.3 MB | 8.8 MB | 12.6 MB | 17.7 MB |
| M1: of which single key (P2PKH, P2WPKH, P2SH-P2WPKH) | 8,500,499 | 170.0 MB | 272.0 MB | 10.2 MB | 15.3 MB | 20.4 MB | 9.1 MB | 13.1 MB | 18.3 MB | 8.4 MB | 12.0 MB | 16.7 MB |

Formulas, for n entries and false-positive rate p:

- list: 20n or 32n bytes;
- Bloom filter with the optimal number of hash functions: n log2(1/p) / ln 2 bits;
- xor filter with k-bit fingerprints: 1.23 k n bits, false-positive rate 2^-k (Graf and Lemire, 2020);
- 3-wise binary fuse filter: 1.125 k n bits (Graf and Lemire, 2022);
- k = 7, 10 and 14 bits for the three rates, that is 2^-7 = 0.78%, 2^-10 = 0.098% and 2^-14 = 0.0061%.

N grows only; M also shrinks when exposed outputs are spent. A filter over M must be rebuilt or kept per block, and a false
positive there treats an unexposed key as exposed, so the rate has to be set against the number of keys tested.

## Growth

| Height | Distinct keys shown (N1, estimate) | P2PKH/P2WPKH key hashes spent from (N3) | P2SH programs spent from | P2WSH programs spent from | P2TR programs funded |
|--:|--:|--:|--:|--:|--:|
| 49,999 | 50,329 | 98 | 0 | 0 | 0 |
| 99,999 | 162,736 | 60,308 | 0 | 0 | 0 |
| 149,999 | 1,866,156 | 1,713,879 | 0 | 0 | 0 |
| 199,999 | 5,914,568 | 5,728,904 | 35 | 0 | 0 |
| 249,999 | 14,947,772 | 14,753,563 | 115 | 0 | 0 |
| 299,999 | 33,559,867 | 33,338,079 | 6,243 | 0 | 0 |
| 349,999 | 67,042,615 | 66,352,172 | 139,661 | 0 | 0 |
| 399,999 | 129,593,152 | 120,026,435 | 3,234,471 | 0 | 0 |
| 449,999 | 237,517,474 | 190,528,381 | 16,588,767 | 0 | 0 |
| 499,999 | 381,501,819 | 291,694,126 | 33,280,410 | 753 | 0 |
| 549,999 | 502,556,250 | 367,073,276 | 64,713,265 | 66,690 | 0 |
| 599,999 | 633,634,097 | 430,532,751 | 114,851,702 | 601,452 | 0 |
| 649,999 | 793,426,637 | 505,030,827 | 178,012,655 | 2,184,140 | 2 |
| 699,999 | 973,269,639 | 588,402,298 | 249,731,549 | 4,162,515 | 4 |
| 749,999 | 1,134,118,017 | 660,761,730 | 306,198,132 | 10,744,484 | 517,556 |
| 799,999 | 1,302,661,407 | 745,182,740 | 343,371,971 | 18,407,151 | 14,264,629 |
| 849,999 | 1,486,528,619 | 819,228,292 | 361,546,155 | 24,152,752 | 55,415,976 |
| 899,999 | 1,608,488,022 | 897,186,061 | 372,906,938 | 29,962,116 | 66,613,001 |
| 949,999 | 1,722,490,551 | 972,365,237 | 381,379,030 | 36,245,960 | 77,946,502 |
| 982,413 | 1,793,555,606 | 1,021,132,173 | 385,709,773 | 40,186,982 | 85,226,820 |

N1 is an estimate at each height; the other columns are exact counts of first spends.

| Year end | Height | Funded P2PKH and P2WPKH programs | of which hash spent from | BTC on those | Funded P2SH and P2WSH programs | of which spent from | BTC on those |
|--:|--:|--:|--:|--:|--:|--:|--:|
| 2009 | 32,489 | 32 | 5 | 6,620 | 0 | 0 | 0 |
| 2010 | 100,409 | 13,094 | 912 | 750,414 | 0 | 0 | 0 |
| 2011 | 160,036 | 526,336 | 28,235 | 1,271,497 | 0 | 0 | 0 |
| 2012 | 214,562 | 1,039,470 | 282,387 | 2,541,185 | 194 | 6 | 13 |
| 2013 | 277,995 | 2,312,662 | 713,624 | 2,887,671 | 11,478 | 77 | 1,518 |
| 2014 | 336,860 | 3,851,075 | 1,109,283 | 2,759,878 | 30,675 | 2,099 | 521,766 |
| 2015 | 391,181 | 6,334,011 | 1,640,381 | 2,603,944 | 421,591 | 127,931 | 941,185 |
| 2016 | 446,032 | 11,304,705 | 2,404,333 | 2,739,664 | 1,557,140 | 542,383 | 1,069,087 |
| 2017 | 501,960 | 22,829,299 | 3,476,788 | 2,413,548 | 3,864,955 | 920,552 | 1,329,751 |
| 2018 | 556,458 | 18,593,223 | 3,311,074 | 2,139,055 | 3,577,473 | 549,231 | 2,010,311 |
| 2019 | 610,690 | 22,554,743 | 4,239,450 | 2,034,484 | 5,625,139 | 811,246 | 2,235,594 |
| 2020 | 663,912 | 26,295,127 | 4,767,530 | 1,973,419 | 6,729,890 | 1,068,647 | 1,680,934 |
| 2021 | 716,598 | 30,562,120 | 5,561,015 | 1,951,773 | 8,973,354 | 1,433,096 | 2,109,637 |
| 2022 | 769,786 | 34,045,647 | 5,476,037 | 2,249,235 | 8,972,048 | 1,335,515 | 1,922,705 |
| 2023 | 823,785 | 39,528,329 | 6,549,478 | 2,280,847 | 10,396,038 | 1,648,889 | 1,876,356 |
| 2024 | 877,258 | 40,321,996 | 6,975,167 | 2,460,589 | 8,135,764 | 1,480,793 | 2,007,618 |
| 2025 | 930,340 | 42,916,170 | 7,365,399 | 2,878,580 | 7,517,399 | 1,274,088 | 1,990,464 |
| 2026 | 982,413 | 44,867,496 | 7,814,354 | 2,369,706 | 7,142,147 | 1,107,214 | 1,212,743 |

Per day, over the 365 days from 2025-12-31 to 2026-12-30 (blocks 930,208 to 982,379):

| First spent from, per day | Mean | Median | Lowest | Highest | Mean of the last 30 days |
|:--|--:|--:|--:|--:|--:|
| P2PKH/P2WPKH key hashes | 213,940 | 211,917 | 154,088 | 433,097 | 225,006 |
| P2PKH programs | 17,114 | 16,216 | 6,922 | 48,599 | 14,217 |
| P2WPKH programs | 196,935 | 196,004 | 143,914 | 409,779 | 210,826 |
| P2SH programs | 19,908 | 19,213 | 11,354 | 53,435 | 19,207 |
| P2WSH programs | 17,407 | 16,473 | 8,396 | 69,208 | 14,151 |
| P2TR programs | 30,895 | 28,595 | 20,527 | 277,909 | 40,285 |

New distinct keys (N1) between blocks 919,999 and 982,413: about 317,314 per day at 142.95 blocks per day.

## Smallest transaction showing a funded key

For each funded exposed program, the smallest transaction that shows its key or script, in bytes: the size without witness data
when the key is in an output or a scriptSig, the full size when it is in a witness. Block 982,413.

| Set | Programs | Median | 90th pct | 99th pct | Above 10 kB | BTC above 10 kB | Above 100 kB | BTC above 100 kB | Largest |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| P2PKH | 3,855,218 | 256 | 930 | 51,258 | 154,627 (4.01%) | 2,962 | 30 (0.001%) | 0.01 | 357,201 |
| P2WPKH | 4,003,821 | 223 | 785 | 40,175 | 190,450 (4.76%) | 5,549 | 22,707 (0.567%) | 96.56 | 234,152 |
| P2PKH and P2WPKH | 7,859,039 | 225 | 818 | 48,145 | 345,077 (4.39%) | 8,511 | 22,737 (0.289%) | 96.57 | 357,201 |
| the same, holding 100,000 sat or more | 2,191,321 | 225 | 1,697 | 46,096 | 132,565 (6.05%) | 8,460 | 3,651 (0.167%) | 91.79 | 218,337 |
| P2SH-P2WPKH with the key shown | 645,082 | 141 | 856 | 38,636 | 25,197 (3.91%) | 295 | 0 (0.000%) | 0.00 | 97,228 |
| Other exposed P2SH | 370,377 | 475 | 12,734 | 71,568 | 42,590 (11.50%) | 1,371 | 0 (0.000%) | 0.00 | 99,402 |
| P2WSH | 97,491 | 1,264 | 44,472 | 88,752 | 17,680 (18.14%) | 14,762 | 156 (0.160%) | 27.19 | 299,175 |

For P2PKH and P2WPKH together the median is 225 bytes, the 90th percentile 818 and the 99th 48,145. 4.39% are above 10 kB and 0.289% above 100 kB.
A proof that must fit a size limit therefore needs another route for those keys, such as a fresh signature.

## Reconciliation with duncan0k at block 975,019

duncan0k's census ([delvingbitcoin.org/t/3088](https://delvingbitcoin.org/t/3088), repository `btc-exposure-index`) was made from a node:
a scan of the block files for keys and scripts, and the UTXO set from `dumptxoutset`. Its figures are in `reference.json`.
Same height here, all transactions up to it (1,476,123,483 in both).

| Row | Unspent BTC here | duncan0k | Difference | Exposed BTC here | duncan0k | Difference | Programs here | duncan0k | Exposed programs here | duncan0k |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| P2PKH | 4,502,293.81 | 4,502,293.81 | +0.00000000 | 1,162,400.03 | 1,162,510.91 | -110.88301550 | 21,105,312 | 21,105,963 | 3,990,697 | 3,991,254 |
| P2WPKH | 8,310,066.71 | 8,310,066.71 | +0.00000000 | 2,137,831.72 | 2,137,831.72 | +0.00214550 | 23,668,476 | 23,668,481 | 3,859,075 | 3,859,077 |
| P2SH | 3,678,167.10 | 3,678,167.10 | +0.00000000 | 1,177,690.50 | 1,177,704.69 | -14.19242636 | 6,104,543 | 6,104,553 | 1,103,659 | 1,103,774 |
| P2WSH | 1,678,829.15 | 1,678,829.15 | +0.00000000 | 749,583.86 | 749,474.34 | +109.51484963 | 1,207,164 | 1,207,164 | 94,562 | 94,557 |
| P2TR | 222,545.28 | 222,545.28 | +0.00000000 | 222,545.28 | 222,545.28 | +0.00000000 | 5,114,498 | 5,114,606 | 5,114,498 | 5,114,606 |
| P2PK | 1,714,768.81 | 1,714,618.81 | +149.99956527 | 1,714,768.81 | 1,714,618.81 | +149.99956527 |  |  |  |  |
| Bare multisig | 58.37 | 68.36 | -9.99827591 | 58.37 | 68.36 | -9.99827591 |  |  |  |  |
| Other | 2,628.14 | 2,618.15 | +9.99871664 | 0.00 | 0.00 | +0.00000000 |  |  |  |  |
| Nulldata outputs (not in the UTXO set) | 51.18 | 0.00 | +51.17780502 | 0.00 | 0.00 | +0.00000000 |  |  |  |  |
| Total | 20,109,408.54 | 20,109,207.36 | +201.17781102 | 7,164,878.56 | 7,164,754.12 | +124.44284263 |  |  |  |  |

"Programs" in duncan0k's columns are distinct programs of unspent outputs; here, programs with a balance above zero.

**Unspent amounts.**

- P2PKH, P2WPKH, P2SH, P2WSH and P2TR are equal to the satoshi, and so are the numbers of unspent outputs:
  P2PKH 43,720,752, P2WPKH 49,586,772, P2SH 11,715,505, P2WSH 2,838,697, P2TR 53,016,095.
- Total without nulldata: +150.00000600 BTC here. Of this, 150.00000000 BTC is the genesis output and the two coinbase outputs of blocks 91,722 and
  91,812, overwritten by the coinbases of blocks 91,842 and 91,880 with the same txid (BIP 30); the dataset lists all of them
  (`check_known.py`) and the UTXO set holds none of the three. The other 600 sat are on 367 outputs whose script starts with
  OP_RETURN or is longer than 10,000 bytes, which the node keeps out of the UTXO set and the dataset does not type as nulldata
  (counted in `pass2.py`). Remainder: 0 sat.
- Unspent outputs without nulldata: 163,659,117 here, 163,658,747 there; the difference 370 is those 367 outputs and the three above.
- P2PK, bare multisig and other differ by class only. The dataset's types are Bitcoin Core's, which name a script P2PK or
  multisig only when each key has a valid prefix for its length; duncan0k's census classifies by structure and key length.
  9.99827591 BTC (176,156 outputs) that it counts as bare multisig and 43,473 sat (440 outputs) that it counts as P2PK are "other" here.
  With these, the three rows agree: other is +9.99871664 BTC and 176,963 outputs higher here, which is the sum of the two shifts and the 600 sat on 367 outputs.
  This is shown by the sums, not output by output.

**Exposed amounts.**

- P2PKH: -110.88301550 BTC. duncan0k's key table holds, for every shown key, HASH160 of the key when funded as P2PKH or P2WPKH and the
  P2SH-P2WPKH script hash of the key when funded as P2SH, without recording which. A P2PKH output whose 20 bytes are the
  P2SH-P2WPKH script hash of a shown key, with the same 20 bytes also funded as P2SH, is therefore counted there. Such an
  output was paid to the wrong address type; no key hashing to it is shown, and it is not exposed here. These are
  445 programs holding 110.88301550 BTC. After them the P2PKH difference is 0 sat.
- P2WPKH: +214,550 sat. The same cross-type match covers 4 programs holding 101,655 sat. Remainder: 316,205 sat more here, unexplained.
  A possible cause, not shown: keys inside the P2WSH scripts of the P2WSH item below, which his scan does not read.
- P2SH: -14.19242636 BTC. The reverse match: a P2SH output whose 20 bytes are the HASH160 of a shown key, also funded as P2PKH or
  P2WPKH: 104 programs holding 14.19202636 BTC, not exposed here. Remainder: -40,000 sat, unexplained; it sits in duncan0k's class
  "script revealed, key not" (372,879 programs and 37,186,956,174,169 sat here, 372,883 and 37,186,956,214,169 there). A possible cause, not shown: his scan takes scripts by the shape of an input
  without looking up the spent output and can record a script pushed in an input of another type, while this census reads
  scripts only from inputs of the matching type. The other two classes agree in amount once the cross-type match is taken out:
  key only 556.47427780 BTC here plus 14.19202636 against 570.66630416 there; both 805,264.46212109 BTC here and 805,264.46212109 there.
- P2WSH: +109.51484963 BTC, +5 programs. duncan0k's scan reads a native P2WSH spend as a taproot script-path spend when the witness
  script has the length and bytes of a control block, and then does not record the script (his extraction rules, section 11.2
  item 3). sorukumar, with an index that looks up the spent output, reported P2WSH 109.51 BTC higher than duncan0k at this
  height ([t/3088/5](https://delvingbitcoin.org/t/3088/5)). This census, which takes the input type from the dataset, finds 109.51484963.
  The scripts concerned were not listed here, so the attribution rests on the agreement of the two figures.
- P2TR: equal. P2PK and bare multisig: the unspent differences above.
- Total exposed: 7,164,878.56 BTC here, 7,164,754.12 there, +124.44284263.

**Program counts.**

- Funded programs are fewer here by 651 P2PKH, 5 P2WPKH, 10 P2SH, 108 P2TR.
  duncan0k counts the programs of all unspent outputs, zero-value outputs included; here a program needs a balance above zero.
  `zero.py` lists the zero-value outputs: programs whose only unspent outputs carry 0 sat are 651 P2PKH, 5 P2WPKH, 10 P2SH, 108 P2TR.
  Differences left: none.
- Exposed programs: after the cross-type matches above, the zero-value programs that were spent from (112 P2PKH, 3 P2WPKH, 9 P2SH)
  and the 108 zero-value P2TR programs,
  the differences left are +5 P2WPKH, -2 P2SH, +5 P2WSH.
- Programs ever funded: P2PKH 608,915,048, P2WPKH 437,595,697, P2SH 389,693,448, P2WSH 40,521,584; equal to duncan0k's `funded_hash20_*` and `funded_hash32_p2wsh` counters.
- 20-byte hashes holding funds both as P2PKH and as P2WPKH: 6,927 with 93,972.88842416 BTC here, 6,927 with 93,972.88842416 BTC there.
- Distinct x-coordinates counted as he counts them (P2TR output keys and 33-byte candidates before the curve check): about 1,777,395,940 here,
  1,776,932,637 there (+0.026%). At block 981,048: about 1,791,631,004 here, 1,791,313,471 in the rerun below (+0.018%). The estimate's standard error is 0.025%.

**Unexplained, in all:** P2WPKH +316,205 sat and P2SH -40,000 sat of exposed amount; the attribution of the P2WSH difference;
the differences in exposed programs left in the list above; the split of P2PK, multisig and other output by output.

### Two later comparisons

Block 981,048, duncan0k's tools rerun by jonathanbulkeley ([t/3834](https://delvingbitcoin.org/t/3834)), figures published in whole BTC:

| | P2PKH | P2WPKH | P2SH | P2WSH | P2TR | P2PK | Bare multisig |
|:--|--:|--:|--:|--:|--:|--:|--:|
| Exposed BTC here | 925,576.82 | 1,494,060.84 | 555,740.33 | 779,254.41 | 168,190.71 | 1,694,268.72 | 50.91 |
| Rerun | 925,688 | 1,494,061 | 555,755 | 779,144 | 168,191 | 1,694,119 | 60 |
| Difference | -111.18 | -0.16 | -14.67 | +110.41 | -0.29 | +149.72 | -9.09 |

Unspent without nulldata: +150.00000600 BTC here, the same amount as at 975,019. The differences in exposed BTC have the signs and sizes of those at 975,019;
they were not itemised at this height.

Block 978,760, shridlock's count of funded hash addresses that were themselves spent from ([t/3255](https://delvingbitcoin.org/t/3255)):
8,920,673 addresses holding 5,361,749 BTC there; 8,920,549 addresses holding 5,361,749.31 BTC here.
Addresses that hold only zero-value outputs and were spent from: 124, which leaves a difference of +0.
P2TR 205,975.95 BTC here, 205,975.95 there.

## Checks

- Files: 6,600 of 6,600 read in both passes; 1,507,261,967 transactions in each pass; 982,414 blocks, heights 0 to 982,413 without a gap.
- Output forms from script patterns against the dataset's type: 0 mismatches in outputs, 0 in inputs.
- Per form, the funded balances add up to the net amount of the dataset's type at all four heights (difference 0 sat).
- Supply at block 982,413: all net values sum to 20,132,514.79155096 BTC; the subsidy schedule gives 20,132,543.75000000 BTC; difference 28.95844904 BTC.
  Subsidy plus the dataset's fee column minus coinbase outputs (reward not claimed by miners) is 28.90332770 BTC. The other 5,512,134 sat are
  the fee column itself: in blocks 955,173, 956,337, 962,722, 963,853 it is zero for 21,812 transactions whose inputs exceed their outputs by 5,512,134 sat in all
  (`check_fee.py`). Balances use the values of the input and output lists, not that column. The total counts the 150 BTC of
  the genesis and BIP 30 outputs and 51.23340836 BTC on nulldata outputs.
- Negative balances: 0 at the three snapshot heights. At block 982,413: 33 programs, 0.81286849 BTC in all. Cause: the dataset's
  block 982,106. Of its 5,193 transactions, 1,043 are listed again in blocks 982,113 and 982,121 (`check_tip.py`), and inputs in later blocks spend
  outputs that the dataset does not have. The file holds a block that is not the one on the chain at that height. Figures at
  block 982,413 carry this error; those at the three snapshot heights do not. Programs with a negative balance count as not funded.
- Both passes agree: each of the 12,299,768 funded programs that were spent from has a hit from its own spend in pass 2, at the same height.
- `test1.py` and `test2.py` recompute single days in plain Python from the address strings and scripts (days in 2009, 2010, 2012,
  2017, 2023 and 2026 were run): programs, balances and hits equal, except keys that only the x-only rules find.
- `check_examples.py`: the genesis address (HASH160 `62e907b15cbf27d5425399ebf6f0fb50ebb88f18`) has never been spent from and comes out as exposed since block 0,
  its key being in the genesis output.
- Programs are keyed by a 64-bit hash of the program. Expected number of false matches between derived hashes and the 55,388,583 funded
  programs: 0.08.
- 1,035,314 candidate keys were not on the curve and 368,672 65-byte candidates had a wrong y; they are not counted in N1.

## Limits

- **P2PK and bare multisig per key.** The dataset gives no address for the spent output of a P2PK or multisig input, and inputs
  were not joined to outputs by outpoint. Those two rows are totals by type; keys and outputs are not counted per key.
  duncan0k's census gives 44,972 unspent P2PK outputs at block 975,019; outputs minus inputs of that type here: 44,535.
- **Scripts.** A P2SH or P2WSH output counts as exposed when its script is shown, whatever keys the script holds. Keys inside
  scripts not yet revealed cannot be seen. Keys inside revealed scripts are read and matched to single-key outputs.
- **Taproot.** Every P2TR output is counted as exposed by its output key. Internal keys and tapscript keys are read as keys.
  TapLeaf and TapBranch hashes are not matched against P2WSH programs.
- **Key positions.** A key is recognised as a whole push or witness item of 33 or 65 bytes with a key prefix, or by the
  x-only rules above. Keys that appear only inside other data, and keys recoverable only from signatures, are not read.
  Hybrid encodings are derived only for keys seen in hybrid form.
- **Off chain.** Keys disclosed off chain or shown only on forks of Bitcoin are not visible.
- **N1 is an estimate** with standard error 0.025%. The other counts are exact up to 64-bit key collisions.
- **Inputs are keyed by the dataset's address field**, decoded without checking the checksum; 4,368 inputs in early files without
  that field are keyed by HASH160 of the last scriptSig push.
- **The dataset** is not a node. Its newest days are rewritten by the publisher; the error at block 982,106 above is of that kind.
  The three snapshot heights reconcile with a node-based census as shown.

## First pass

The first version of this directory counted an address as exposed only when that address itself had been spent from. Those
figures are the column "Exposed by a spend from the same program" above: 911,792 BTC in P2PKH and 1,457,045 BTC in P2WPKH at block 982,413.
It compared them with duncan0k's 1,162,511 and 2,137,832 BTC at block 975,019 and left the gap open. The gap is the height:
at 975,019 the same column gives 1,160,831 and 2,137,324 BTC, and following keys across forms adds 1,569.35 and 507.55 BTC.

## Files

| File | Purpose |
|:--|:--|
| `cx.c` | hashing, script patterns, key and script extraction, key derivation (libsecp256k1, OpenSSL), sketches |
| `cxlib.py` | dataset access, snapshot heights, bindings |
| `pass1.py`, `merge1.py` | balances per program; funded programs |
| `pass2.py` | keys and scripts shown; hits; sketches |
| `zero.py` | zero-value outputs per program |
| `final.py` | joins, tables, comparison; writes `summary.json` |
| `readme.py` | writes this file from `summary.json` |
| `check_known.py`, `check_tip.py`, `check_fee.py`, `check_examples.py` | the checks named above |
| `test1.py`, `test2.py` | single-day tests against plain Python |
| `reference.json` | published figures used for comparison, with sources |
| `run.json` | resources and wall-clock time of the published run |
| `summary.json` | all results |
