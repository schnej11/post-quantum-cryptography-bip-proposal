# Address-level exposure scan

Licence: CC0-1.0.

A scan of every Bitcoin transaction to block 982,413 (1,507,261,967 transactions), made to
put numbers on two questions in [`rescue-claims.md`](../rescue-claims/rescue-claims.md): how
many keys a consensus index or filter of exposed keys would hold, and how large the smallest
transaction showing a reused address's key is.

Source: the public dataset `s3://aws-public-blockchain/v1.0/btc/transactions/`, 6,600 daily
files, read anonymously. I did not check the dataset against a node.

## Method

`census.py` reads each day's file and writes, per address, the net balance and the smallest
"proof bytes" of any transaction that spent from it. Proof bytes is the transaction's size
without witness data for P2PKH and P2SH inputs, and with witness data for witness inputs.
`merge.py` adds the months together. An address counts as **exposed** when that address has
been spent from at least once.

```
pip install duckdb pyarrow
python3 census.py 0 3 & python3 census.py 1 3 & python3 census.py 2 3 & wait
python3 merge.py        # writes out/final/summary.json
```

The scan is resumable. It took about four hours on four cores and needs about 25 GB of disk.
`summary.json` here is the output.

## Results at block 982,413

| Output type | Addresses ever used | Ever spent from | Funded now | BTC | Funded and exposed | BTC exposed |
|:--|--:|--:|--:|--:|--:|--:|
| P2PKH | 609,547,074 | 592,594,415 | 20,763,882 | 4,189,803 | 3,811,762 | 911,792 |
| P2WPKH | 448,830,483 | 428,721,071 | 24,103,614 | 9,323,552 | 3,994,204 | 1,457,045 |
| P2SH | 390,585,953 | 385,709,773 | 5,886,062 | 2,828,208 | 1,009,883 | 441,897 |
| P2WSH | 41,345,736 | 40,186,982 | 1,256,085 | 1,925,160 | 97,331 | 770,847 |
| P2TR | 85,226,820 | 82,073,256 | 5,171,242 | 168,796 | (key always shown) | 168,796 |
| P2PK | n/a | n/a | n/a | 1,694,269 | (key always shown) | 1,694,269 |
| Bare multisig | n/a | n/a | n/a | 51 | (keys always shown) | 51 |
| Nonstandard | n/a | n/a | n/a | 2,627 | not classified | |

P2PKH and P2WPKH together: 1,021,315,486 addresses ever spent from; 7,805,966 of them hold
2,368,837 BTC.

Smallest transaction spending from the address, over funded exposed addresses, in bytes:

| Set | Addresses | Median | 90th pct | 99th pct | Above 10 kB | BTC above 10 kB | Above 100 kB | BTC above 100 kB |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| P2PKH | 3,811,762 | 256 | 941 | 51,346 | 4.0% | 2,957 | 3 addresses | 0.0007 |
| P2WPKH | 3,994,204 | 223 | 785 | 40,357 | 4.8% | 5,580 | 0.57% | 96 |
| Both | 7,805,966 | 225 | 819 | 48,404 | 4.4% | 8,537 | 0.29% | 96 |
| Both, holding 100,000 sat or more | 2,182,913 | 225 | 1,698 | 46,383 | 6.1% | 8,486 | 0.17% | 92 |

## Checks

- Total of all balances is 20,132,515.60 BTC. The subsidy schedule gives 20,132,543.75 BTC at
  this height. The difference is 28.15 BTC. I did not itemise it; block rewards that miners
  did not fully claim are of this order.
- Every monthly file list was complete: 6,600 of 6,600 files read.
- 33 addresses of about 1.58 billion end with a negative balance (0.004 BTC at most among those inspected).
  Addresses are keyed by a 64-bit hash, so collisions of this number are expected.

## Limits

- **Lower bound on exposure.** A key shown under one output type is not matched to an address
  of another type: P2PKH against P2WPKH for the same key, P2SH-wrapped P2WPKH, keys inside
  multisig scripts, and P2PK. duncan0k's census at block 975,019 does such matching and finds
  1,162,511 BTC in P2PKH and 2,137,832 BTC in P2WPKH with the key on chain, against 911,792 and
  1,457,045 here. The heights differ by 7,394 blocks. I have not reconciled the two.
- Other totals also differ from that census and are not reconciled: P2PK 1,694,269 BTC here
  against 1,714,619; P2TR 168,796 against 222,545.
- "Proof bytes" covers only transactions that spend from the address. A key shown elsewhere
  can give a smaller proof.
- Script types are those assigned by the dataset. P2SH and P2WSH rows say nothing about which
  keys their scripts hold.
- Keys disclosed off chain, and keys shown only on forks of Bitcoin, are not visible here.
