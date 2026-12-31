# Differential test of bip-tapscript-c2 against its reference implementation

License: CC0-1.0 (files in `upstream/` keep their own, see `upstream/README.md`)

An independent Python implementation of leaf version `0xc2` (bip-tapscript-c2) in P2TR and P2MR spends, 780 new test vectors in the format of the draft's `test-vectors.json`, and a harness that runs vector files through `VerifyScript` of the Bitcoin Core branch the draft names.
The expected result of every new vector was fixed from the specification text before the vector was run through Bitcoin Core.

## Versions tested

| What | Where | Commit |
|---|---|---|
| `bip-tapscript-c2.md`, its `test-vectors.json` (200 vectors), `bip-p521-schnorr.md` | https://github.com/bitcoin-hashstone/bips pull request 5 | `811d34e` |
| BIP363 (SHRINCS) and `impl/shrincs.py` | https://github.com/bitcoin/bips pull request 2407 | `19e39029f73ff8a1b096ec67798d8d9675955406` |
| BIP360, BIP341, BIP342 | https://github.com/bitcoin/bips master | `c050b5afcd11571f65e0d3b7cf6a6e5b735c6d79` |
| Bitcoin Core branch `hashstone-c2-p521` | https://github.com/bitcoin-hashstone/bitcoin | `643704dc72bd4e998b6d4c6db902175c574f548d` |

The Core commit is the one the draft's "Reference implementation" section names as the head of the branch. It was still the head of the branch on 2026-12-31.

## Result

1. **Bitcoin Core at the named commit charges SHRINCS checks 160 and 750, the draft says 250 and 1,000.** Finding 1 below. Two of the 200 published vectors and six new ones are valid in Core and invalid under the draft.
2. With those two constants changed to the draft's values (`core-harness/shrincs-charges-250-1000.patch`), Core agrees with the draft on all 980 vectors (200 published, 780 new) in validity, and on every error string but one (observation 2).
3. No other difference in validity was found. No ambiguity in the draft was found that changes validity.

| Vectors | Python (`tapc2_ref.py`) | Core at `643704dc72` | Core with the patch |
|---|---|---|---|
| 200 published | 200 agree, with error strings | 198 agree; 2 differ in validity | 200 agree, with error strings |
| 780 new | 780 agree (by construction) | 774 agree in validity; 6 differ; 4 more differ in the error string | 780 agree in validity; 1 differs in the error string |

Per-vector results: `results/core-results.tsv`.

## Findings

### 1. SHRINCS charges: Core 160 / 750, draft 250 / 1,000 (Core at the named commit differs from the draft)

Draft, "Signature check", step 3:

> SHRINCS: 1,000 if *pk* is 48 bytes and *sig*[0] = 255 (stateless), and 250 if *pk* is 48 bytes otherwise (stateful);

Core, `src/script/script.h` lines 82 and 83 at `643704dc72`:

```
inline constexpr int64_t VALIDATION_WEIGHT_SHRINCS_STATEFUL{160};
inline constexpr int64_t VALIDATION_WEIGHT_SHRINCS_STATELESS{750};
```

They are used in `EvalChecksigTapscript`, `src/script/interpreter.cpp` line 388.

Vectors that Core accepts and the draft rejects (`Too much signature validation relative to witness weight`):

| File | Index | Comment |
|---|---|---|
| published | 38 | `c2/mix_stateful: ... budget of 1599 does not` |
| published | 40 | `c2/mix_stateless: ... budget of 6649 does not` |
| new | 66 | `budget/p2tr: 4 checks of a SHRINCS key, stateful signature at depth 1: budget of 999 does not` |
| new | 68 | the same in P2MR |
| new | 70 | `budget/p2tr: 20 checks of a SHRINCS key, stateful signature at depth 255: budget of 4999 does not` |
| new | 72 | `budget/p2tr: 6 checks of a SHRINCS key, stateless signature: budget of 5999 does not` |
| new | 74 | the same in P2MR |
| new | 81 | `budget/one check of each key type and 7 stateless checks: budget of 7550 does not` |

The smallest are new 66 and 68: one 548-byte signature, the script `<pk> (OP_2DUP OP_CHECKSIGVERIFY)*3 OP_CHECKSIG`, and an annex that makes the budget 999.

Context:

- The draft raised the charges in commit `1b9d8fa` ("raise SHRINCS charges to 250 and 1,000") and regenerated its vectors; the Core commit it names predates that (2026-12-22).
- The vector file in the Core tree, `src/test/data/pq_script_assets.json`, has 168 entries and encodes 160 / 750 (`charged 160, then verified`, `budget of exactly 1610 suffices`). It shares 136 entries with the published file.
- The draft says its vectors "come from the reference implementation". The implementation that produced them is not at the named commit, nor on any branch or pull request head of bitcoin-hashstone/bitcoin (`hashstone`, `hashstone-c2`, `hashstone-crypto`, `hashstone-rest`, pull requests 6 to 9), nor on shrincsnet/bitcoin-dev (`hashstone-pr7`, `hashstone-signet`): all have 160 / 750.

Either the draft's "Reference implementation" section needs a new commit, or the branch needs the two constants and the 200-vector file.
A node built from the named commit and one built from the draft text would disagree on block validity.

### 2. Order of the empty-key check and the charge (no effect on validity)

Draft, "Signature check": step 1 fails the script for an empty *pk*; step 3 charges the budget.
Core charges first and tests for the empty key afterwards (`interpreter.cpp` lines 381 to 398).
The script fails either way, so validity is the same; only the reported error differs, and only when the charge also exhausts the budget.
New vector 79 (`budget/budget of exactly 0 left, then an empty key with a non-empty signature`) shows it: the draft's order gives `Empty public key in tapscript`, Core gives `Too much signature validation relative to witness weight`.
BIP342 and Core have the same relation for leaf version `0xc0`.
This is the one error-string difference that remains with the patch.

### 3. Notes on the texts (no effect on validity)

- BIP360: "Fail if the witness stack has exactly two elements and the first byte of the last element is 0x50." Without this rule such a witness fails anyway: the last element would be the control block, and `0x50` has its lowest bit unset. The rule changes only which check rejects it (mutant `p2mr_two_elements_annex_ok`).
- bip-tapscript-c2 says the 200 vectors include 82 invalid; the count is correct. The file in the Core tree at the named commit is an older one (finding 1).
- For error strings of P2MR spends with fewer than two elements the texts say nothing. `tapc2_ref.py` first reported `Invalid Taproot control block size`; Core reports `Witness program hash mismatch`. `tapc2_ref.py` was changed to Core's string. Validity was the same.
- One expectation was wrong before any run of Core and was corrected from the text: a 64-byte signature for a 48-byte key in a witness with a budget of 201 fails on the charge of 250 (step 3), not on the size (step 6). It is now two vectors (`shrincs/48-byte key that is a secp256k1 key ...`).

## Files

- `tapc2_ref.py`: the implementation. Python 3, standard library only. `verify_input()` validates one input; `python3 tapc2_ref.py [FILE.json ...]` checks vector files (default: the 200 published).
- `gen_vectors.py`: generates `new-vectors.json`, deterministically. `--check` regenerates and compares.
- `new-vectors.json`: 780 vectors (352 valid, 428 invalid), same format as the published file. `error` is the error string expected from the draft's order of checks, in Bitcoin Core's wording.
- `mutants.py`: mutation analysis of vector files against `tapc2_ref.py`.
- `core-harness/c2harness.cpp`: reads a vector file, calls `VerifyScript` for each entry with the entry's flags, prints the result and the error string.
- `core-harness/build.sh`: fetches the Core commit and builds `c2harness` twice, as is and with the patch. `core-harness/run.py`: runs both builds on the vector files and writes `results/core-results.tsv`.
- `core-harness/shrincs-charges-250-1000.patch`: the two-constant change.
- `results/`: `core-results.tsv`, `mutants-published-200.txt`, `mutants-published-and-new.txt`.
- `upstream/`: unmodified copies of the published vectors and of the two signature reference implementations.

## Reproducing

```
python3 tapc2_ref.py                  # the 200 published vectors through the Python implementation (about 40 s)
python3 gen_vectors.py                # rewrite new-vectors.json (about 5 min; under 1 min with .cache/)
python3 gen_vectors.py --check        # regenerate and compare with new-vectors.json
core-harness/build.sh                 # fetch and build Core twice into build/ (about 2 min, 240 MB)
python3 core-harness/run.py           # both builds on both files, results/core-results.tsv
python3 mutants.py upstream/bip-tapscript-c2/test-vectors.json                    # about 2 min
python3 mutants.py upstream/bip-tapscript-c2/test-vectors.json new-vectors.json   # about 5 min
```

`build.sh` needs git, cmake, ninja, a C++20 compiler and the Boost and libevent headers. `build/` and `.cache/` are git-ignored.

## The Python implementation

`tapc2_ref.py` was written from the texts: bip-tapscript-c2 for leaf version `0xc2` (key type by length, the signature check steps 1 to 9, charges, *key_version*, the 6,000-byte limit), BIP342 for everything it inherits, BIP341 for P2TR and the signature message, BIP360 for P2MR.
The C++ changes of the branch were not read until all new vectors had been run.
SHRINCS and P-521 verification are the upstream reference implementations; BIP340 is implemented in the file.
Its first run failed the eight published vectors with a valid secp256k1 signature, because of a line lost when copying the BIP340 verifier; with that line restored it reproduced all 200, error strings included, without a change to any rule.

Where the texts are silent (rules of BIP141 script execution that BIP342 inherits), it follows Bitcoin Core's tapscript behaviour: the push limit applies in unexecuted branches (the draft states this for `0xc2`), `OP_VERIF` and `OP_VERNOTIF` fail in unexecuted branches, `0xff` fails only when executed, `OP_CHECKMULTISIG` fails only when executed, `OP_ELSE` may repeat, numeric results may have 5 bytes.

Scope: one input spending a native witness version 1 or 2 output with a 32-byte program, with the flags `WITNESS`, `TAPROOT`, `P2MR`, `TAPSCRIPT_C2`, `CHECKLOCKTIMEVERIFY`, `CHECKSEQUENCEVERIFY`. Policy flags are not implemented.

## The new vectors

| Group | Vectors | Content |
|---|---|---|
| `budget/` | 47 | For each key type (secp256k1, unknown of 33 bytes and of 1 byte, P-521, SHRINCS stateful at depths 1 and 255, SHRINCS stateless), *n* checks with a budget of exactly *n* times the charge and one less, in P2TR and P2MR; all types in one script; an empty signature at a budget of 0 for each type; the charge chosen by `sig[0]` and taken before the size check; leaf version `0xc0` |
| `shrincs/` | 83 | Stateful depths 1, 2, 8, 9, 16, 17, 31, 64, 254; *S* − 1, *S* + 1, *S* + 2 at depths 1, 9, 17, 255 and stateless; indicator and length that disagree; leaf index out of range (BIP363) at depths 1, 5, 9, 33; *key_version*, context, leaf version in the message; undefined hash types signed for; annex; 47-byte key |
| `p521/` | 61 | Both parities of *P* and *R*; reserved bits of *P* and of *R* (challenge over the bytes as given, and altered after signing); *s* + 2^521 to 2^527, *s* + *n*, *s* = *n*, 0, *n* − *s*; *R* with *x* = *p*; keys of 64 and 65 bytes; *key_version*; undefined hash types signed for |
| `secp256k1/` | 39 | 32-byte keys in `0xc2`, every hash type, in P2TR and P2MR; sizes 63, 65, 66; a P2TR signature used in P2MR; key path spends, including a signature that starts with `0x50` |
| `keys/` | 45 | Empty key in each opcode, with and without a signature; unknown key lengths 1 to 6,000; empty signatures for each type in each opcode; stack underflow |
| `checksigadd/` | 23 | 3-of-3 over the three schemes; signatures in the wrong places; *n* at 2^31 − 1, negative, non-minimal, 5 bytes, 6,000 bytes; operand order |
| `codesep/` | 24 | Opcode position against byte position; two separators; unexecuted and executed branches; three key types around two separators |
| `limits/` | 70 | Pushes and elements at 6,000 and 6,001 (520 and 521 in `0xc0`); no limit on script size, opcode count or annex; numeric and `OP_IF` operands from large elements; 1,000 and 1,001 elements by eight routes; the final stack |
| `large/` | 49 | Hash opcodes on copies of elements of 520, 521 and 6,000 bytes in two orders; truth value of 520- and 521-byte elements; `OP_EQUAL` of separate and of copied elements |
| `success/` | 240 | Every opcode value from `0x4f` to `0xff` after `OP_RETURN` (valid if and only if it is an `OP_SUCCESSx`); truncated pushes before and after; `OP_SUCCESSx` against the limits and the Merkle proof |
| `structure/` | 99 | Control block lengths and Merkle paths of 128 and 129 nodes for P2TR and P2MR; the P2MR control bit; annex rules of BIP360; 14 undefined leaf versions; both output key parities; each deployment without the other; `0xc0` leaves with 48- and 66-byte keys |

156 of the 780 spend P2MR outputs. 14 use other flag sets than the full one.

The stateful SHRINCS signatures reuse one-time leaves across vectors. This is of no consequence for test vectors.

## Mutation analysis

170 mutants of `tapc2_ref.py`, each with one rule changed (`python3 mutants.py --list`). A mutant is killed when it gives a vector a different validity than the file.

| Vectors | Killed | Survived | Differ in the error string only | Equivalent |
|---|---|---|---|---|
| 200 published | 103 | 50 | 12 | 5 |
| 200 published + 780 new | 162 | 0 | 3 | 5 |

The 50 survivors on the published vectors include: the charge for secp256k1 keys and for leaf version `0xc0` (49 or 51), keys of 1, 47, 64, 65 and more than 520 bytes, an invalid secp256k1 or stateless SHRINCS signature treated as satisfied, the position of `OP_CODESEPARATOR` (byte position, first instead of last, unexecuted), the number of elements (999, 1,000, 1,001, altstack), most members of the `OP_SUCCESSx` set, truncated pushes, the final stack size, Merkle path lengths, the P2MR control bit, the P2MR annex, and the `P2MR` flag.
The published file has no P2MR vector that fails for a P2MR rule; the file in the Core tree has several (`p2mr/secp: lowest bit of the control byte unset` and others) that were not carried over.

The three that remain "error string only" cannot differ in validity; `mutants.py` gives the reason for each. The five equivalent mutants are marked with their reasons.

## Public implementations of the sibling draft (Wayscript)

Checked on 2026-12-31, by `git ls-remote` on guessed repository names; the list of an organization's repositories could not be read from here.

- BIP-Wayscript (https://github.com/BitcoinWaystone/bips, branch `bip-wayscript` at `4e627caf92`) has "TK" under both "Reference Implementation" and "Test Vectors". BIP-Waystone says "Test vectors and reference code are to follow". No node repository was found under BitcoinWaystone.
- https://github.com/shrincsnet/bitcoin-dev, branches `hashcover` (`7c25529b55`), `26-12-08-p2mr-shrincs-p521` and `p521-tapscript`, implements an earlier design with key-type prefix bytes in leaf version `0xc2` of P2MR (`doc/p2mr-pqc.md`). It is not Wayscript: its type bits are `0x01` SHRINCS, `0x02` P-521, `0x04` secp256k1 and only `0x01`, `0x03`, `0x07` are defined (Wayscript: `0x01` secp256k1, `0x02` secp521r1, `0x40` SHRINCS, any combination); the SHRINCS context is empty (Wayscript: `bitcoin0`); every check costs 50 (Wayscript: by type and signature size); its P-521 scheme is the x-only one of SHRINCSnet; a tree of one leaf is spendable by anyone; and the signature message is BIP342's (Waystone commits to more). The 556 vectors in `../wayscript-vectors/test-vectors.json` cannot be run against it meaningfully, and were not.
- The other branches of that repository (`hashstone`, `hashstone-pr7`, `hashstone-signet`) are bip-tapscript-c2 with the charges 160 / 750.

## Limits

- The Core harness calls `VerifyScript` with `TransactionSignatureChecker`. The signature cache, policy (`IsWitnessStandard`, the `DISCOURAGE_*` flags), block validation, activation and the wallet were not tested.
- Flags are used as each vector lists them. The subset and superset runs of the branch's own unit test were not repeated.
- Each vector checks one input. No vector has more than two inputs.
- SHRINCS and P-521 verification in Python are the upstream reference implementations, so a fault shared by a reference implementation and its specification would not show. Core's own C++ SHRINCS code and libsecp521r1 agreed with them on every vector.
- Validation time, memory, and the "Implementation assumption" of the draft were not measured.
- The mutants are a hand-written list; a score on it says which rules the vectors pin down, not that the implementation is correct.
- The Core unit and functional tests of the branch were not built or run.
