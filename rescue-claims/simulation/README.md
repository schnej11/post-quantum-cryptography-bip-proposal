<!-- SPDX-License-Identifier: CC0-1.0 -->
# Scenario simulator for the rescue claims note

End-to-end scenarios that test whether [`rescue-claims.md`](../rescue-claims.md) (v0.4.0)
behaves as its text says when actors are adversarial. Every rule that
[`reference.py`](../reference.py) implements is decided by `reference.py`, which is imported
from the parent directory.

## Run

```
python3 rescue-claims/simulation/sim.py
```

Python 3.9 or later, standard library only. It takes about 10 seconds, prints one line per
scenario, rewrites `results.md`, and exits non-zero if any assertion fails. All randomness is
seeded, so `results.md` is the same on every run.

## Files

| File | Contents |
|:--|:--|
| `sim.py` | The model: transactions, toy chain, mempool, miners, actors, report writer |
| `scenarios.py` | The scenarios. Each quotes the sentence it tests and asserts an outcome |
| `results.md` | Generated. Summary, findings against v0.3.0, then one section per scenario |

Every quoted passage is checked to appear verbatim in `rescue-claims.md`. A quotation that no
longer matches the note fails its scenario.

## Model

- **Chain.** Blocks at consecutive heights starting at 500,000 (above `SEGWIT_HEIGHT`). Each block
  has a coinbase with a BIP 141 witness commitment, a txid Merkle tree and a wtxid Merkle tree.
  The header is reduced to the Merkle root. Exposure proofs of both kinds are built from these
  trees and checked by `reference.verify_exposure_proof`.
- **Transactions** are serialized in the real stripped and extended formats, so txids, wtxids,
  sizes and substring matches are real.
- **UTXO set** stores value, scriptPubKey and height. Blocks keep undo data. `World.reorg(n)`
  disconnects `n` blocks, returns their transactions to the mempool, and gives replacement blocks
  different coinbases.
- **Mempool** is one list visible to every actor. Conflicting transactions may both be in it.
- **Miners** have a hash rate share and two optional policies: `censor(tx)` leaves a transaction
  out; `first(tx)` moves it ahead of arrival order. The miner of each block is drawn from a seeded
  generator by share.
- **Validation** (`World.check_tx`). Claim inputs, the empty-scriptSig rule, both rescue kinds,
  veto mode, the bond, the fee-only veto rule: `reference.rescue_context`. Restriction: `reference.sigcheck_allowed` for
  every signature check that succeeds on a legacy input.
- **Keys** are real secp256k1 points and BIP 32 derivations computed with `reference.py`, so
  `claims` blobs and commitments are real. `sim.ckd_pub` adds public derivation for the leaked
  xpub scenarios.
- **Actors** hold a set of keys they can sign for. A CRQC actor can also sign for any key whose
  x-coordinate has appeared in a mempool or block transaction, or that it was given privately
  (leaked xpub, fork chain). A key revealed through a `claims` blob is learned by deriving it from
  the parent key in the blob.

## What is abstracted

- **Script execution.** `legacy_eval` recognises P2PKH, P2WPKH, P2SH-P2WPKH, P2PK, P2TR key path,
  P2WSH m-of-n and a bare `OP_TRUE`, and reports which public keys had a successful check. No
  other script is supported.
- **Signatures.** A signature is a placeholder of realistic length. `World.sign` issues one only
  to an actor that can sign for the key and records the (key, message) pair; validation accepts a
  signature only if that pair was recorded. The message covers all outpoints and all outputs.
- **Post-quantum outputs.** `OP_2 <32 bytes>` stands for P2MR. Its owner can always spend it and
  nobody else can. Signature sizes of real post-quantum schemes are not modelled.
- **Peer-to-peer.** No network, propagation delay or eclipse. A transaction is seen by everyone
  when submitted. A transaction that is not yet valid cannot be submitted.
- **Fee market.** Miners take valid transactions in arrival order. There is no fee-rate ordering,
  replacement, package relay or pinning. Fees are accounted and go to the miner's output.
- **Proof of work.** No difficulty or timestamps. A reorganization is an operation of the
  scenario, not the outcome of a race, except in the two analytic race models of scenario 2.
- **History.** `World.mint` creates outputs without inputs to stand for coins that predate the
  scenario. Coinbase maturity and block size and sigop limits are not enforced.

Two probabilistic results (reveal censorship, veto censorship) are computed on an abstraction of
the chain, a sequence of block winners, because a full chain per trial would add nothing. Each
has one full-chain run at 100% censoring share beside it. The bond recovery rate is measured on
the full chain.

## Not modelled

- P2TR script path, MuSig2 and FROST outputs, Lightning commitment outputs.
- Pinning of a rescue by a large low-feerate input (open question 5 of the note).
- The 64-byte coinbase and 64-byte transaction cases, and kind 1 proofs below `SEGWIT_HEIGHT`.
  These are covered by the self-tests in `reference.py`.
- Second-preimage attacks on the 20-byte values, and forging a `claims` blob by search.
- Sigop accounting for `claims` blobs.
- Activation, and the interval between activation of a part and `H_R`.
