# Upstream files

Copied without modification. `sha256sum` of each file is listed so that the copies can be compared with their sources.

| File | Source repository | Commit | Path at source |
|---|---|---|---|
| `bip-schnorr-secp521r1/reference.py` | https://github.com/BitcoinWaystone/bips (pull request 3) | `32ad551193791e36c4aad572d3f42951129798d9` | `bip-schnorr-secp521r1/reference.py` |
| `bip-schnorr-secp521r1/test-vectors.csv` | same | same | `bip-schnorr-secp521r1/test-vectors.csv` |
| `bip-schnorr-secp521r1/point-test-vectors.csv` | same | same | `bip-schnorr-secp521r1/point-test-vectors.csv` |
| `bip-0363/impl/shrincs.py` | https://github.com/bitcoin/bips (pull request 2407) | `19e39029f73ff8a1b096ec67798d8d9675955406` | `bip-0363/impl/shrincs.py` |
| `bip-0340/test-vectors.csv` | https://github.com/bitcoin/bips (master) | `c050b5afcd11571f65e0d3b7cf6a6e5b735c6d79` | `bip-0340/test-vectors.csv` |

The SHRINCS commit is the one that BIP-Wayscript links to as [BIP363].

```
a8be1df27dc457a2f5acddc636a64ee7d87b15537f73a30f09e95188b1ddc82a  bip-schnorr-secp521r1/reference.py
267485e0d764665fefdad9537921c5f97eefc82226266f02aa3417e874b0f2ae  bip-schnorr-secp521r1/test-vectors.csv
dbaa44680b2885bdead66eca6523fb558846c9c3dc2f733807a969ba90b227be  bip-schnorr-secp521r1/point-test-vectors.csv
cd481acc116bab3ada824498389e76735ca4a8f0beccfa7ee0fb8ab22228778a  bip-0363/impl/shrincs.py
34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d  bip-0340/test-vectors.csv
```

## Licenses

The files carry no license header of their own. Their licenses are those stated by the documents they belong to:

- BIP-Schnorr-secp521r1: "This document and its auxiliary files are available under CC0 1.0 Universal or the MIT License, at your choice."
- BIP363: "This document is licensed under either the CC0-1.0 or MIT license, at your option."
- BIP340: test vectors and code are licensed "under the BSD-2-Clause License, or the MIT License, or CC0 1.0, at your choice."
