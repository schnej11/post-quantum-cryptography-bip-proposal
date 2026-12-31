```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Contestable Rescue Claims: Commit-Delay-Reveal Spending for Quantum-Vulnerable Outputs
  Authors: Jake Schneider <jacobnealschneider@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-3-Clause
  Version: 0.3.0
  Requires: 32, 141, 341
```

## Abstract

This document specifies one candidate rescue mechanism for outputs secured by secp256k1
signatures. It would be used only if a restriction on those signatures, such as the one
[BIP 361][bip361] proposes, were ever deployed.

A holder first publishes a *claim output* that commits to a secret and to the outputs of the
transaction that will move the coins. After the claim output has aged, the holder spends it
together with the vulnerable outputs and reveals the secret. Someone who learns the secret from
the reveal needs a claim output of the same age to use it.

Two kinds of secret are supported.

- **Preimage rescue** uses the public key behind a single-key hashed output (P2PKH, P2WPKH,
  P2SH-P2WPKH). A preimage claim names its target and carries a bond. Anyone who shows that the
  key was on chain before the claim matured can cancel it; this is the *veto*. The veto is a
  challenge game: a reused address is protected only if someone submits that proof, and a miner
  includes it, during the four-week maturity window.
- **Ancestry rescue** uses a [BIP 32][bip32] parent private key above a hardened derivation
  step. It applies to any output type whose signing keys are BIP 32 children.

Coins that fit neither kind cannot be spent once the restriction applies. Whoever knows a
holder's public key can cancel that holder's preimage claims.

## Status of this document

This is an early draft for discussion. No BIP number has been requested.

- Implemented and tested: a Python reference of the rules in the Specification section, without
  script execution, with test vectors. It is checked against the published vectors of BIP 32
  and [BIP 86][bip86].
- Not implemented: a node implementation, wallet software, mempool policy.
- Review: no external review yet.

## Motivation

The Waystone draft[^waystone] defines Pay to Merkle Root (P2MR), an output type without an
exposed key, and states that it replaces [BIP 360][bip360]. With a post-quantum signature scheme
such as [BIP 363][bip363] it lets holders move coins. Coins that have not moved when a
cryptographically relevant quantum computer (CRQC) exists remain exposed.

BIP 361, an Informational BIP, proposes restricting legacy signatures after a pre-announced
height and giving holders a "quantum-safe rescue protocol". It leaves the protocol open. Other
candidates exist (see [Related work](#related-work)). This document is one more.

Whether legacy spending should ever be restricted is contested. This document takes no position
and fixes no height. Its first part does not need a restriction.

Design goals:

1. Validation uses only SHA-256, RIPEMD-160, HMAC-SHA512 and secp256k1 point multiplication.
2. No new consensus database. Claims are ordinary unspent outputs.
3. Theft by a CRQC through the rescue path must require either a secret the chain does not show,
   or four weeks in which no proof that the secret is on chain is mined.
4. Rescue must remain possible for a holder who owns nothing but vulnerable coins.

## Overview

### Commit, delay, reveal

If spending requires a commitment to a secret that is at least `T` blocks old, then learning the
secret at reveal time is too late: the attacker's commitment is `T` blocks younger.

Commit-reveal authentication dates from 1998.[^cr1998] Lifeboat and DropKick develop it for
Bitcoin in detail (see [Related work](#related-work)). This document takes DropKick's delayed
reveal and holds commitments as unspent outputs. The part not taken from earlier work is the
[veto](#veto-mode).

### The flow

1. The holder computes a commitment `c` over the secret, the legacy outpoints to spend and the
   outputs to create. A claim output carrying `c` is confirmed at height `h`. Anyone can fund it.
2. At height `h + T` or later the holder broadcasts the rescue transaction. It spends the claim
   output and the legacy outputs, reveals the secret, and pays to P2MR outputs.

### Which outputs can be rescued

| Output | Preimage rescue | Ancestry rescue |
|:--|:--|:--|
| P2PKH, P2WPKH, P2SH-P2WPKH; key known to nobody else | Yes | If BIP 32 |
| The same; key on chain (address reuse) | Only if no veto is mined | If BIP 32 |
| The same; key known to another party off chain | That party can veto or claim | If BIP 32 |
| P2SH, P2WSH scripts, including multisig | No | If the signing keys are BIP 32 |
| P2TR, single key | No | If BIP 32 |
| P2TR, aggregated key (MuSig2, FROST) | No | No |
| P2PK, bare multisig | No | If BIP 32 |

An output with no usable path is unspendable from the restriction height.

"If BIP 32" means the signing key descends from a parent private key through at least one
hardened step, and that parent's extended public key has not left the signer. An imported key
does not qualify.

### How much value is involved

Figures are from published censuses of the UTXO set.[^census] At block 975,019, hashed outputs
with no key or script found on chain held about 12.9 million BTC. This is an upper bound for
preimage rescue: it includes script outputs and keys disclosed off chain. Hashed outputs with
the key or script on chain held about 5.2 million BTC, of which about 3.3 million in P2PKH and
P2WPKH; their safety here depends on vetoes. P2PK held about 1.7 million BTC and P2TR about 0.2
million.

How much ancestry rescue reaches has not been measured. Exposed value on scripts first used
before BIP 32 existed is 1,806,048 BTC, of which 94% is P2PK. Ancestry rescue cannot reach it.

## Specification

"MUST", "MUST NOT", "SHOULD" and "MAY" are to be interpreted as in BCP 14 when in capitals.
This text is normative. [`reference.py`](reference.py) is illustrative and does not execute
script.

### Notation

- `||` is concatenation. `x[a:b]` is the bytes of `x` from offset `a` up to but excluding `b`.
- `HASH160(x) = RIPEMD160(SHA256(x))` and `dSHA256(x) = SHA256(SHA256(x))`.
- `H(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)` is the tagged hash of
  [BIP 340][bip340], with `tag` in ASCII.
- `CompactSize(n)` is the canonical Bitcoin variable-length integer. Non-canonical encodings are
  invalid wherever this document parses one.
- `n` is the order of secp256k1 and `G` its generator.
- The *height* of an output is the height of the block that created it. The *spend height* of a
  transaction is the height of the block that contains it, or of the next block for a mempool
  transaction. The *age* of an input is the spend height minus the height of the output it
  spends.
- A *stripped transaction* is a byte string that parses, with no bytes left over, as: a 4-byte
  version; a CompactSize input count of at least 1; per input a 36-byte outpoint, a
  CompactSize-prefixed scriptSig and a 4-byte sequence; a CompactSize output count; per output
  an 8-byte value and a CompactSize-prefixed scriptPubKey; a 4-byte lock time.
- An *extended transaction* is the same with the bytes `00 01` after the version and, before the
  lock time, per input a CompactSize count of CompactSize-prefixed witness elements.

### Constants

| Name | Value | Meaning |
|:--|:--|:--|
| `T_ANCESTRY` | 1008 | Minimum age of an ancestry claim |
| `T_PREIMAGE` | 4032 | Minimum age of a preimage claim |
| `PREIMAGE_BOND` | 100,000 | Floor of the bond, in satoshis |
| `BOND_DIVISOR` | 1000 | Value moved per unit of bond |
| `VETO_BURIAL` | 100 | Depth of an exposing block below a veto |
| `MAX_BRANCH` | 32 | Maximum Merkle branch length |
| `MAX_PATH_DEPTH` | 8 | Maximum derivation steps per path |
| `SEGWIT_HEIGHT` | 481,824 | First mainnet height with enforced witness commitments |
| `H_R` | not set | Restriction height, set only by [part 2](#deployment) |

### Definitions

A **legacy scriptPubKey** is a scriptPubKey that is one of:

- a version 0 witness program ([BIP 141][bip141]);
- a version 1 witness program of exactly 32 bytes; or
- not a witness program.

A **legacy input** spends an output with a legacy scriptPubKey. Only the scriptPubKey counts, so
a P2SH output is legacy whatever its redeem script. Version 1 programs of other lengths, such as
P2A, and all programs of version 2 and above, including P2MR and claim outputs, are not legacy.

For a transaction, define:

- `sha_legacy_prevouts`: the SHA256 of the concatenation of the 36-byte outpoints of all legacy
  inputs, in input order. If there are none, it is the SHA256 of the empty string.
- `sha_outputs`: the SHA256 of the serialization of all outputs in `CTxOut` format, as in
  [BIP 341][bip341].
- `tx_digest = sha_legacy_prevouts || sha_outputs` (64 bytes).

Inputs that are not legacy inputs are not covered by `tx_digest`.[^digest]

### Claim outputs

A **claim output** is an output whose scriptPubKey is a version 3 witness program of 32 or 40
bytes.

| Kind | scriptPubKey | Defined by |
|:--|:--|:--|
| Preimage claim | `OP_3 OP_PUSHBYTES_40 <c \|\| t>`, 20 bytes each | Part 1 |
| Ancestry claim | `OP_3 OP_PUSHBYTES_32 <c>` | Part 2 |

Other version 3 programs, and the 32-byte program until part 2 is deployed, remain subject only
to BIP 141.

An input that spends a claim output is valid only if its scriptSig is empty and its witness
matches one of these modes:

| Claim kind | Witness stack | Mode |
|:--|:--|:--|
| Preimage | 1 element | [Preimage rescue](#preimage-rescue) |
| Preimage | 3 elements | [Veto](#veto-mode) |
| Ancestry | 1 element | [Ancestry rescue](#ancestry-rescue) |

Any other witness stack is invalid, including 3 elements on an ancestry claim. An empty witness
is invalid, so a claim output can never be swept.[^noexpiry]

Witness elements of a claim input are not executed as script and have no 520-byte limit.

### Preimage rescue

The single witness element MUST be empty. Let `c = program[0:20]` and `t = program[20:40]`. The
input is valid if and only if:

1. its age is at least `T_PREIMAGE`;
2. the transaction has at least one input that spends an output whose scriptPubKey `S` is
   *eligible* (below) and satisfies `H("QRescue/target", S)[0:20] = t`;
3. for the first such input in input order, the rescue preimage `X` defined below exists and
   links to `S`;
4. the value of the claim output is at least `PREIMAGE_BOND`, and at least `V / BOND_DIVISOR`
   rounded up, where `V` is the sum of the values of all outputs with scriptPubKey `S` spent by
   the transaction; and
5. `c = H("QRescue/preimage", inner || tx_digest)[0:20]`, where
   `inner = H("QRescue/preimage/inner", X || tx_digest)`.

If valid, `S` is added to the transaction's **covered set**.

`X` is a public key encoding: 33 bytes beginning with `02` or `03`, or 65 bytes beginning with
`04`, `06` or `07`. The eligible templates, the rescue preimage and the link condition are:

| `S` | `X` | Link |
|:--|:--|:--|
| P2PKH `76 a9 14 <h> 88 ac` | top stack element after executing scriptSig | `HASH160(X) = h` |
| P2WPKH `00 14 <h>` | second of exactly two witness elements | `HASH160(X) = h` |
| P2SH `a9 14 <h> 87` | second of exactly two witness elements, where the top stack element after executing scriptSig is 22 bytes beginning `00 14` | `HASH160(00 14 \|\| HASH160(X)) = h` |

Outputs that commit to a script are not eligible.

### Veto mode

The witness stack is `[X, S, proof]`. The input is valid if and only if:

1. `H("QRescue/target", S)[0:20] = t`;
2. `S` is an eligible template and `X` links to it; and
3. `proof` is a valid exposure proof for the 32-byte string `e = X[1:33]`.

There is no age requirement and no bond requirement.

A transaction with one or more veto inputs is invalid unless the sum of its output values is at
most the sum of its input values minus the sum of the values of the claim outputs spent in veto
mode. The value of a vetoed claim output is therefore paid as fee.

### Exposure proofs

```
proof := height (4, little-endian) || kind (1)
         || CompactSize(len) || tx (len) || CompactSize(offset)
         || CompactSize(index) || CompactSize(m) || branch (32 × m)
         || CompactSize(cb_len) || coinbase (cb_len) || cb_branch (32 × m)
         || [reserved (32), only if kind = 1]
```

Trailing bytes are invalid. Let `root` be the Merkle root in the header at height `height` on
the chain being validated: the ancestor at that height of the block that contains the veto, or
of the current tip for a mempool transaction. The proof is valid if and only if all of the
following hold.

- `height + VETO_BURIAL` is at most the spend height.
- `height` is less than the claim output's height plus `T_PREIMAGE`.
- `m` is at most `MAX_BRANCH`.
- `tx[offset : offset + 32] = e`.
- `coinbase` is a stripped transaction, is not 64 bytes long, and has exactly one input, whose
  outpoint is 32 zero bytes followed by `ff ff ff ff`.
- Folding `dSHA256(coinbase)` with `cb_branch` at position 0 yields `root`.
- **If `kind = 0`**: `tx` is a stripped transaction, is not 64 bytes long, and folding
  `dSHA256(tx)` with `branch` at position `index` yields `root`.
- **If `kind = 1`**: `height` is at least `SEGWIT_HEIGHT`, `tx` is an extended transaction, and
  `index` is not 0. Let `witness_root` be the result of folding `dSHA256(tx)` with `branch` at
  position `index`. The last output of `coinbase` whose scriptPubKey is at least 38 bytes and
  begins with `6a 24 aa 21 a9 ed` MUST exist and MUST have `dSHA256(witness_root || reserved)`
  as the following 32 bytes.
- Any other `kind` is invalid.

A transaction without witness data has no `00 01` marker and is proven with `kind = 0` only.

Folding is the usual Merkle branch computation. At each level the running hash is the right
child if the low bit of the position is set, and the position is shifted right by one. The
position MUST be zero after the last level.

`branch` and `cb_branch` have the same length. The coinbase is the leftmost leaf, so its branch
fixes the depth of the tree.[^depth]

`e` is matched as a substring. This covers a key in a scriptPubKey, a scriptSig, a witness
element, a taproot output key and an `OP_RETURN` output, in any encoding of the key.

### Ancestry rescue

This section is part of [part 2](#deployment). The single witness element is a `claims` blob. The
input is valid if and only if:

1. the spend height is at least `H_R`;[^gate]
2. its age is at least `T_ANCESTRY`;
3. `claims` parses and verifies as described below; and
4. `c = H("QRescue/ancestry", inner || tx_digest)`, where
   `inner = H("QRescue/ancestry/inner", claims || tx_digest)`.

`claims` is one or more groups with no trailing bytes:

```
group := k_par (32) || c_par (32) || CompactSize(path_count) || path{path_count}
path  := depth (1) || index{depth} (4 each, big-endian) || mode (1) || [merkle_root (32)]
```

`path_count` MUST be at least 1. `depth` MUST be between 1 and `MAX_PATH_DEPTH`. `k_par`, as a
big-endian integer, MUST satisfy `0 < k_par < n`.

For each path, starting from `(k, c) = (k_par, c_par)`, apply `CKDpriv` of BIP 32 once per
index, hardened if `index >= 2^31`. Fail where BIP 32 declares the resulting key invalid
(`parse256(I_L) >= n` or `k = 0`).

The first index of every path MUST be at least `2^31` (hardened).[^hardened]

Let `x` be the x-coordinate of `k·G` after the last step. `mode` selects the proven key:

| `mode` | Proven x-coordinate |
|:--|:--|
| 0 | `x` |
| 1 | x-coordinate of `lift_x(x) + int(H("TapTweak", x))·G`, as in BIP 86 |
| 2 | x-coordinate of `lift_x(x) + int(H("TapTweak", x \|\| merkle_root))·G`; `merkle_root` is present only in this mode |

Fail if the tweak is `>= n` or the result is the point at infinity. Any other `mode` is invalid.

The set of proven x-coordinates from all ancestry rescue inputs of a transaction is its
**ancestry key set**.

Each path adds `depth + 1` to the transaction's signature operation cost as defined in BIP 141.

### Restriction

This section is part of [part 2](#deployment). In a block at height `H_R` or above, while
validating a legacy input, every secp256k1 signature check that succeeds against a public key
`pk` MUST also satisfy at least one of:

- the scriptPubKey of the output being spent is in the transaction's covered set; or
- the x-coordinate of `pk` is in the transaction's ancestry key set.

Otherwise the transaction is invalid.

This applies to every ECDSA check by the `OP_CHECKSIG` and `OP_CHECKMULTISIG` families, to
BIP 340 checks in tapscript, and to the taproot key path, where `pk` is the output key. The
x-coordinate of an ECDSA public key is bytes 1 to 32 of its encoding. The existing signature
check is still performed.

Scope:

- Legacy inputs with no successful signature check, such as a hash lock, are unaffected.
- Inputs that are not legacy inputs are outside this rule. That includes secp256k1 checks in
  leaves of version 2 and higher outputs, for example Wayscript key type `0x01` in a P2MR leaf.
  Those belong to the BIP that defines the output type.
- Creating legacy outputs is not forbidden at any height. One created at or after `H_R` is
  spendable only through rescue.

### Deployment

Activation parameters are unspecified. There are two separable parts.

**Part 1: preimage claim outputs, preimage rescue and veto.** It can be deployed at any time and
does not refer to `H_R`. Before any restriction, a preimage rescue is an ordinary spend with one
extra input.

**Part 2: the restriction at `H_R`, with ancestry claim outputs and ancestry rescue.** It would
be part of a fork that restricts secp256k1 signature checks, if there ever is one. The 32-byte
version 3 program is undefined until then, so defining it then is a tightening.

Constraints:

- A post-quantum signature scheme usable in P2MR outputs MUST be active before `H_R`.
- `H_R` MUST be at least `T_PREIMAGE` blocks after part 1 is active and at least `T_ANCESTRY`
  blocks after part 2 is active.
- The set of rescue kinds is closed once part 2 is locked in. Adding a kind later relaxes the
  rules and is a hard fork. conduition made this observation on 2025-07-28 about deploying a
  restriction with bare-key commit/reveal and adding BIP 32 commit/reveal
  afterwards.[^hardfork] Part 1 alone closes nothing.

## Rationale

### Why claims are outputs, and why none has priority

Lifeboat has nodes keep a commitment set so that only the earliest valid commitment for a coin
can spend it. Shrinc-ray bounds the storage this needs. DropKick keeps no state: any commitment
of sufficient age can spend, the reveal proves the commitment's age SPV-style, and many holders
can share one commitment. Its article lists commitments as UTXOs as another option.

This document takes DropKick's model with the UTXO option. A claim output needs no new database
and no proof of age, and the veto needs commitments that are individually visible and
spendable. The cost is about 104 vbytes for an ancestry claim proving one key, 3.5 vbytes for
each further key under the same parent, and about 93 vbytes for a preimage claim. Aggregation is
given up: each address needs its own preimage claim and bond.

### Why the commitment fixes the outputs, and why it is nested

DropKick commits to a post-quantum public key that signs the reveal, so the holder can replace
the transaction after committing. Fixing the outputs is less flexible and needs only hashing.
The "quarantine-mode" proposal of 2026-01-13 also binds the full output set in the commitment and
proves it with an SPV-style inclusion proof.[^quarantine]

A helper who funds a claim output must be able to check that the committed outputs pay them. The
holder gives the helper `inner`, the legacy outpoints and the outputs, and the helper recomputes
`c`. `inner` is bound to one `tx_digest`, so no commitment to other outputs can be derived from
it. This is the nested commitment `H(H(w, m), m)` of DropKick's salvage fees.

The commitment covers the legacy outpoints so that a revealed witness cannot be reused in a
transaction that leaves some of the holder's coins behind. Other inputs are uncovered so that
anyone can add fees. Everything except the legacy inputs and the outputs is malleable, because
anyone with a CRQC can re-make legacy signatures.

### Why the veto exists

Without it, anyone with a CRQC could take coins from reused addresses through preimage rescue.
Preventing that by rule requires consensus to know which keys have appeared on chain.
Lifejacket calls this the known-key distinguisher and describes it as likely its hardest
implementation problem. It lists an address index, a filter, and an accumulator against which
wallets give non-inclusion proofs. Boris Nagaev proposed a one-time scan at fork time.

With the veto, consensus keeps no record of keys. A preimage claim names its target, and anyone
can cancel it with an inclusion proof of the key against block headers. The rule is replaced by
a challenge that someone must make. If nobody makes it in time, a claim on an exposed key
succeeds.

### Why the bond is proportional and the veto pays only fees

A veto has to be worth including. DropKick's condition for a miner with hash rate share `h` to
prefer including a transaction over joining an attempt to censor it for `d` blocks is

```
(1 - (1 - h)^d) · δ · v  >  h · v
```

where `v` is the value at stake and `δ·v` the fee. For small `h` this requires `δ > 1/d`.
DropKick states that this minimum is exclusive. For a veto of a key published right after the
claim appears, `d = T_PREIMAGE - VETO_BURIAL = 3932`. Later publication shortens `d`. The fee is
the bond, so `δ` is at least `1/BOND_DIVISOR = 1/1000`, about 3.9 times `1/d`. With `δ = 1/1000`
the inequality holds for miners with less than about 0.098% of hash rate and fails for larger
ones. The model treats the prize as shared among censoring miners, which overstates their gain
when the claimant is not a miner. A fixed bond would fail the condition for any target above
`bond × d`.

An honest holder gets the bond back as an input of the rescue transaction.

Paying the vetoed value as fee has three effects. A veto needs no funds: one input and a
zero-value `OP_RETURN` output suffice. Nobody profits from vetoing except through mining. A
hostile claimant recovers the bond only by mining the block that contains the veto.

`PREIMAGE_BOND` is a floor for small targets. A veto with a 250-byte exposing transaction is
about 400 vbytes, so the floor pays about 250 sat/vB. With a 10,000-byte one it pays 35 sat/vB.

### Why script outputs are not eligible for preimage rescue

For a script, the preimage is the script. Every co-signer of a multisig knows it, so one
co-signer with a CRQC could spend alone. A script can also be reconstructed from keys published
separately, and then no exposure proof exists. Under ancestry rescue each signature check needs
its own proven key. Nagaev raised the related requirement that a commitment cover all keys of a
multisig.

### Why exposure must be buried and must come before the claim matures

If the exposing block were reorganized away, a confirmed veto would become invalid.
`VETO_BURIAL` equals coinbase maturity.

Exposure may follow the claim's creation, so that a claim made with a key seen in the mempool
stays vetoable. Exposure after maturity must not count, or an honest reveal seen in the mempool
could be copied on chain to cancel the claim it depends on. A key first exposed in the last
`VETO_BURIAL` blocks before a hostile claim matures cannot be vetoed in time.

### Why preimage claims wait longer

Watchers need time to veto. A holder of a hierarchical wallet who sees a hostile preimage claim
on one of their addresses can also complete an ancestry rescue first. This is much weaker than
Dryja's recovery eras, which give holders of essential secrets two years before accidental
secrets such as a public key are accepted. Here the holder has three weeks from an event they
must detect themselves.

### Why the ancestry proof is in the clear

A zero-knowledge proof of BIP 32 derivation would put a proof system into consensus. Revealing
the parent key makes every descendant key public, so the holder must have claims for every
output under that parent mature before the first reveal. Nagaev pointed out this requirement on
2025-07-25, and DropKick discusses it under batching.

### Why 20-byte values in the preimage claim

Witness programs are limited to 40 bytes, and the veto needs the target to be visible.

A second preimage on `c` lets an attacker who knows `X` redirect a claim, at about
2<sup>80</sup> quantum evaluations. For a key that is secret until the reveal, the attack must
finish before the reveal confirms. For a key known off chain there is no time limit, but that
attacker can make their own claim.

A second preimage on `t` lets its finder veto claims for the victim's address. The margin is
that of the 20-byte address hashes; see Assumption 1.

### Why the restriction gates signature checks

One rule covers every script, and scripts that check no signature are left alone. BIP-UQM
(bitcoin-dev, 2026-12-06) has the same rule: tightening applies only to legacy inputs whose
script execution invokes elliptic-curve verification.[^uqm]

### Outputs that cannot be rescued

Besides the rows of the [table](#which-outputs-can-be-rescued):

- Hashed single-key outputs of non-hierarchical wallets whose public key is known to any party
  willing to publish it.
- Outputs of Lightning commitment transactions. Their keys are a basepoint tweaked by a
  per-commitment hash (BOLT 3). Channels must be closed before `H_R`.

This document does not burn or reassign unspendable outputs.

## Security

### Assumptions

1. SHA-256, RIPEMD-160 and HMAC-SHA512 keep their generic preimage and second-preimage
   resistance against quantum adversaries. For `t` and the 20-byte address hashes, a multi-target
   second preimage costs roughly 2<sup>66</sup> quantum evaluations against 2<sup>27</sup>
   targets.
2. A reorganization deeper than `VETO_BURIAL` blocks is infeasible.
3. A rescue transaction confirms within `T_ANCESTRY` blocks of first broadcast.
4. For preimage rescue by the holder: the public key is unknown to every other party until it is
   revealed.
5. For every eligible output whose key is on chain: some party notices each claim on it and
   submits a veto, and at least one veto is mined before the claim matures.
6. For ancestry rescue: the parent private key is unknown to the attacker. This fails if the
   parent's extended public key has been disclosed.

The attacker is assumed to know the private key of every secp256k1 public key they have seen.

### What the veto does and does not protect

A preimage claim on an exposed key is valid unless it is vetoed. With an index or accumulator
it would be invalid by rule. The safety of every reused P2PKH, P2WPKH and P2SH-P2WPKH output is
the liveness condition of Assumption 5. Reused P2PKH and P2WPKH outputs alone held about 3.3
million BTC at block 975,019.

For each hostile claim, a party that knows the key must be watching, and a veto must be mined
before the claim matures. If the key must first be published, the publication must be mined
more than `VETO_BURIAL` blocks before maturity. The bond is the only incentive. The watcher is
not paid. A claimant with hash rate share `h` recovers the bond with about that probability.

Holders of reused addresses with no ancestry path depend on the veto permanently, because a
claim can be made at any later time.

### Freeze by a party that knows the key

Anyone who knows a holder's public key can publish it on chain, for example in an `OP_RETURN`
output, and veto the holder's preimage claims before they mature. This needs no quantum
computer. Every later preimage claim for that address is then vetoable too. If the wallet has no
ancestry path, the output cannot be spent from `H_R` on. The party gains nothing and pays for
the publication. Without this design that party could do nothing to the holder. Wallet back ends
and co-signers hold public keys in bulk.

Conversely, a party with the key and a CRQC can make claims on a holder's addresses. Only
someone who knows the key can veto. A holder who is not watching loses the coins.

These costs cannot be removed while exposure before maturity cancels a claim.

### Keys known off chain

A key can be known to others without being on Bitcoin's chain: through an extended public key, a
signed message, or a spend on a fork of Bitcoin. About 111,000 addresses holding about 123,000
BTC have keys shown only on Bitcoin Cash and four other chains.[^census]

Anyone can make such a key vetoable by publishing its x-coordinate in a small transaction more
than `VETO_BURIAL` blocks before the claim matures. The same step handles a key that appears
only in a very large transaction, or in a block with a 64-byte coinbase. The publisher pays for
the transaction and receives nothing. Nothing here shows that anyone will do it.

### Claim flooding

A preimage claim output is 51 bytes and its veto about 400 vbytes. Each vetoed claim forfeits
at least `PREIMAGE_BOND` to miners.

### Forging and front-running

Forging an ancestry claim for a target key needs `(k_par, c_par, path)` that derives to it, at
about 2<sup>128</sup> quantum HMAC-SHA512 evaluations.

To use a secret seen in the mempool an attacker needs a mature claim output that commits to the
attacker's outputs. Creating one before the reveal requires the secret; the value `inner` that a
helper holds does not suffice. Creating one after the reveal requires `T` blocks.

### Censorship and stalled rescues

An attacker who keeps a rescue transaction unconfirmed for `T` blocks while confirming their own
claim defeats the scheme. So does a fee too low to confirm in that time. Lifeboat lacks this
weakness. DropKick has it and analyses it with the inequality above: the reveal's fee must be
more than the rescued value divided by the delay, which is 0.099% for `T_ANCESTRY` and 0.025%
for `T_PREIMAGE`. Wallets SHOULD pay more than that.

DropKick's analysis does not carry over unchanged. Its certified key lets the holder replace the
reveal and raise its fee during a censorship attempt. Here the outputs are fixed when the claim
is made, and the fee can grow only through added non-legacy inputs or a child.

A sustained censoring majority of hash rate, or an eclipse of the holder's node, defeats the
scheme.

### Validation cost

An ancestry path of depth `d` costs `d` HMAC-SHA512 evaluations and at most `d + 1` point
multiplications and is charged `d + 1` sigops. This has not been benchmarked. Validating a veto
needs block headers during input validation, a new dependency for that code path.

A miner can produce a block whose coinbase is exactly 64 bytes. No exposure in that block can be
proven, and the key must be published again in another block.

## Wallet requirements

These are not consensus rules. A wallet that ignores them can lose funds.

- **Keep one preimage claim per key outstanding.** The first rescue puts the key on chain, and
  any other claim for that key that is still immature can then be vetoed. One key can sit behind
  a P2PKH, a P2WPKH and a P2SH-P2WPKH address.
- **Wait 6 blocks past maturity before broadcasting a rescue**, and 6 blocks past `H_R` for
  ancestry rescue. A reorganization could otherwise place the reveal below maturity or below
  `H_R`.
- **Check for exposure before making a preimage claim.** This needs an index of the whole chain
  that finds 32 bytes at any offset. A light wallet must ask a server, which discloses the key.
- **A superseded claim loses its bond.** A claim whose committed outpoints have been spent can
  never be used. If it was mature when the key first appeared it cannot be vetoed either. Its
  value stays locked in the UTXO set.
- **Sweep everything under a revealed parent.** Before the first ancestry rescue, claims MUST be
  confirmed and mature for every legacy output under the parent key.
- **Choose the parent.** Reveal the lowest node directly above a hardened step whose extended
  public key has not left the signer. For `m/84'/0'/0'/0/5` with an exported account key that is
  `m/84'/0'`. Every account beneath it becomes public.
- **Never reuse a revealed key or subtree.** A later payment to an address under a revealed
  parent can be taken by anyone after `T_ANCESTRY` blocks. One to an address whose key was
  revealed by preimage rescue depends on the veto.
- **Pay enough fee.** See [Censorship](#censorship-and-stalled-rescues).
- **Pay to P2MR outputs whose every leaf requires a post-quantum signature.**
- **Hardware signers** need firmware that emits a `claims` blob.

### Rescue without quantum-resistant funds

From `H_R` a holder with only legacy coins cannot pay for a claim output. A helper can create
it, given `inner`, the legacy outpoints, the outputs and, for a preimage claim, the target. The
outputs can pay the helper. The helper locks the claim's value, including the bond, for one or
four weeks, and loses it if the holder never completes the rescue or the claim is vetoed.

## Backward compatibility

All rules restrict what was previously valid, so each part is a soft fork.

Part 2 invalidates pre-signed transactions that spend legacy outputs with signatures from `H_R`
on. That affects timelocked recovery transactions, vaults and Lightning channel states.

## Related work

- **BIP 362** (draft) classifies outputs by key exposure. Its `EXPOSED_AT_REST` level differs
  from the set of vetoable outputs in both directions: it includes P2PK, P2TR and bare multisig,
  and the veto accepts exposures at positions its rules do not read.
- **Commit-reveal origins.** A 1998 paper[^cr1998]; FawkesCoin (Bonneau and Miller, 2014); Tim
  Ruffing on bitcoin-dev in 2018.
- **Lifeboat and Lifejacket** (Tadge Dryja; list post of 2025-05-28 and a later write-up) are a
  soft-fork commit-reveal design with first-valid-commitment ordering. Lifejacket's worked
  BIP 32 case is the unhardened relation, proven from the parent public key; it notes that
  hardened derivation needs to reveal private key information. **Shrinc-ray** (Dryja) describes
  "interactive claims", in which a later claim must disprove an earlier one, with a variant in
  which claims deposit coins.
- **BIP 32 ancestry as a rescue secret** is from Sattath and Wyborski (ePrint 2023/362).
  conduition proposed on 2025-07-25 to put a BIP 32 parent xpriv in the commitment, citing that
  paper, and worked out details with Boris Nagaev in the same thread.[^hardfork] shinobi
  attributes BIP 32 hierarchical proofs to Adam Back.
- **DropKick** (conduition, 2026) drops ordering in favour of a long consensus delay, proves
  commitment age with SPV-style openings, allows aggregated commitments with salvage fees, and
  certifies a post-quantum key. This document uses its security model, its nested commitment and
  its fee condition.
- **BIP-UQM** also describes eras, the account-xpub escalation, and an optional collateral
  challenge model for bare-key spends.
- **Contested Recovery** delays every spend of an exposed coin. If a second, conflicting
  signature appears, the coin is burned and the challenger gets a bounty. **Evidence-graded
  settlement** sends spends without prior evidence into an escrow with a challenge window.

I have not found the exposure veto proposed before. Its closest relatives are the non-inclusion
proofs against a key accumulator that Lifejacket lists, of which it is the dual; the "interactive
claims" in the Shrinc-ray note; and the challenge windows of Contested Recovery and
evidence-graded settlement. The inclusion-proof technique is DropKick's. Corrections on
attribution are welcome.

## Open questions

1. The values of the constants.
2. Whether the veto is worth its costs compared with an accumulator, given
   [Freeze by a party that knows the key](#freeze-by-a-party-that-knows-the-key).
3. Whether the target should be named by a tag of `X` instead of `S`. Every party able to veto
   knows `X`, and the claim would no longer announce which address will reveal its key. Not
   analysed.
4. Whether witness version 3 is the right carrier, and whether the 64-byte test on `coinbase`
   can be dropped.
5. Pinning. Anyone can re-make a rescue with a large low-feerate input. Not tested against
   current relay policy.
6. Which parent nodes common hardware signers export with a chain code. No device was tested.
7. Whether Lightning funding outputs are rescuable. Funding key derivation differs between
   implementations and was not checked.
8. Whether script outputs with non-hierarchical keys, or derivations with no hardened step,
   deserve a rescue kind. This must be settled before part 2, because the set of kinds closes.

## Reference implementation

[`reference.py`](reference.py) implements the rules above except script execution. Its
self-tests have a passing and a failing case for each rule.
[`test-vectors.json`](test-vectors.json) is generated by it.

## Acknowledgements

This document builds on the work of Tadge Dryja, conduition, Boris Nagaev, Or Sattath and Shai
Wyborski cited above.

## Copyright

This document is licensed under the 3-clause BSD license.

## Footnotes

[^waystone]: <https://github.com/BitcoinWaystone/bips/pull/2>. Its preamble says "Replaces: 360".
    Its leaf language, Wayscript, defines key type `0x01` as secp256k1 alone.

[^cr1998]: <https://doi.org/10.1145/302350.302353>, cited as the origin in the DropKick article.

[^digest]: A claim output's outpoint depends on the transaction that creates it, which contains
    the commitment.

[^noexpiry]: If anyone could spend an old claim output, an attacker could destroy one whose
    secret has just been revealed in the mempool and race the holder with a fresh one. Abandoned
    claim outputs stay in the UTXO set. An abandoned preimage claim costs its creator the bond.

[^gate]: Below `H_R` an ordinary signature spends a legacy output. A revealed parent key would
    let anyone sign for every sibling output.

[^hardened]: A non-hardened child's parent private key can be computed from the child private
    key and the parent's extended public key.

[^depth]: An inner node of the transaction Merkle tree is 64 bytes and hashes the same way as a
    transaction (CVE-2017-12842). A fabricated transaction could be "proven" one level below a
    64-byte transaction. The coinbase's null outpoint would have to appear inside a hash for it
    to be an inner node, so its branch length is the depth of the tree.

[^hardfork]: "Against Allowing Quantum Recovery of Bitcoin", bitcoin-dev, July and August 2025,
    <https://gnusha.org/pi/bitcoindev/4wCyWdzfJTskjdcX3WSpbV53KAhAc_CwqS-65RAA9cD1lcttvdFgG4LPY1U8YRlcJrPJMAc_aR_d4uLiUxMypdxmoMAhN5WDlCByp1mWHnM=@proton.me/>.

[^quarantine]: <https://gnusha.org/pi/bitcoindev/28f8d816-cc97-4913-8912-0aa955d3322cn@googlegroups.com/>.

[^uqm]: <https://gnusha.org/pi/bitcoindev/1caf9ec6-47eb-4c8a-91c5-746a346f4cafn@googlegroups.com/>.

[^census]: Block 975,019: duncan0k's census, <https://delvingbitcoin.org/t/3088> (7,164,754 BTC
    exposed, including P2TR), and the same author's breakdown of 2026-11-24 in
    <https://delvingbitcoin.org/t/3099> (6,942,209 BTC outside P2TR, 222,545 BTC in P2TR,
    12,941,835 BTC in hashed outputs with nothing found on chain). Fork-only exposure: shridlock,
    123,091 BTC on 111,152 addresses at block 980,869, posted 2026-12-22 in
    <https://delvingbitcoin.org/t/3834>; the survey is <https://delvingbitcoin.org/t/3255>.
    Pre-BIP 32 figure: Faycal, <https://delvingbitcoin.org/t/3637>, block 978,959.

[bip32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
[bip86]: https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki
[bip141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[bip340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[bip341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[bip360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[bip361]: https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
[bip363]: https://github.com/bitcoin/bips/pull/2407
