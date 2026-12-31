```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Anchored Rescue: Commit-Delay-Reveal Spending for Quantum-Vulnerable Outputs
  Authors: Jake Schneider <jacobnealschneider@gmail.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-3-Clause
  Version: 0.2.0
  Requires: 32, 141, 341, 360
```

## Abstract

This document specifies a rescue protocol for outputs secured by secp256k1 signatures, for use once
those signatures can no longer be trusted. It is the consensus mechanism that
[BIP 361](bip-0361.mediawiki) calls for but does not define.

A holder first publishes an *anchor*: a small output that commits to a secret and to the
transaction that will move the coins. After the anchor has aged, the holder spends it together with
the vulnerable outputs and reveals the secret. An attacker who learns the secret from the reveal
cannot produce an anchor that is old enough, so a quantum computer that can derive private keys from
public keys is not sufficient to steal the coins.

Two kinds of secret are supported, and neither requires new cryptographic assumptions:

- **Preimage rescue** proves early knowledge of the public key behind a single-key hashed output
  (P2PKH, P2WPKH, P2SH-P2WPKH). Anchors of this kind name their target publicly, carry a bond, and
  can be cancelled by anyone who shows that the key was on chain before the anchor matured, so
  reused addresses cannot be taken with it.
- **Ancestry rescue** proves early knowledge of a [BIP 32](bip-0032.mediawiki) parent private key
  above a hardened derivation step. It works for any output type, including scripts, P2TR and
  reused addresses, because a hardened parent cannot be computed from its children.

The document also gives exact consensus rules for the two phases of BIP 361: the prohibition on
creating new quantum-vulnerable outputs, and the restriction of secp256k1 signature checks to
rescue transactions.

## Motivation

[BIP 360](bip-0360.mediawiki) gives Bitcoin an output type without an exposed key.
[BIP 363](https://github.com/bitcoin/bips/pull/2407) specifies a hash-based signature scheme, and
the Waystone and Hashstone drafts published in December 2026 make it available in P2MR script.
Together these let holders
*move* to quantum-resistant outputs. They do nothing for coins that have not moved by the time a
cryptographically relevant quantum computer (CRQC) exists.

BIP 361 addresses those coins by proposing that legacy signatures be restricted after a
pre-announced height and that holders be given a "quantum-safe rescue protocol". It is an
Informational BIP. It states the requirement and leaves the protocol open:

> Any context where an asymmetry exists in favor of the authentic holder can theoretically be
> turned into a rescue protocol.

Without a concrete rescue protocol the restriction in BIP 361 is a freeze, and the debate about it
cannot be settled on technical grounds. This document supplies a protocol so that the trade-off
can be evaluated: which coins can be rescued, by whom, at what cost, and under which assumptions.

Whether legacy spending should ever be restricted is contested, and the authors of the output-type
proposals have said that question is outside their work. This document does not argue that it
should be. It specifies what a restriction with a rescue path would look like, so that the option
is defined before it is needed and so that its coverage and its failures are known. If legacy
spending is never restricted, nothing here is used.

The design goals are:

1. **No new cryptographic assumptions.** Validation uses SHA-256, RIPEMD-160, HMAC-SHA512 and
   secp256k1 point multiplication, all of which nodes already implement. There is no proof system
   to audit and no trusted setup.
2. **No new consensus database.** Anchors are ordinary unspent outputs. Their age comes from the
   height already stored with every UTXO.
3. **Theft by a CRQC must not become possible through the rescue path.** In particular, a reused
   address must not be rescuable by someone who only knows what the chain already shows.
4. **Rescue must remain possible for a holder who owns nothing but vulnerable coins.**
5. **Honest scope.** Outputs for which no knowledge asymmetry exists are identified, not papered
   over.

## Overview

### Why commit, delay, reveal

After a CRQC exists, a signature proves nothing about who made it. What an attacker cannot do is
go back in time. If spending requires showing that a secret was *committed to* at least `T` blocks
ago, then learning the secret when it is revealed is too late: the attacker's own commitment would
be `T` blocks younger than the holder's, and the holder's transaction confirms first.

None of this is new. Commit-reveal spending goes back to Fawkescoin (2014), was proposed for
Bitcoin's quantum transition in 2018, and has been developed in detail in Lifeboat and DropKick
(see [Related work](#related-work)). This document takes one point in that design space, the
delayed reveal of DropKick with commitments held as unspent outputs, and writes it down as
consensus rules with test vectors. The part that is not taken from earlier work is the
[veto](#veto-mode): a way to keep exposed keys out of the hashed-address path without a consensus
index of every key ever published.

### The flow

```
 height h          h + T                    
   │                 │                      
   ▼                 ▼                      
 anchor tx        rescue tx                 
 ┌──────────┐     ┌───────────────────────┐ 
 │ out: A   │────▶│ in:  A   (reveals)    │ 
 └──────────┘     │ in:  legacy output(s) │ 
                  │ out: P2MR destination │ 
                  └───────────────────────┘ 
```

1. The holder builds the rescue transaction's outputs and decides which legacy outputs it spends.
2. The holder computes a commitment `c` over the secret, the legacy outpoints and the outputs, and
   has an anchor output carrying `c` confirmed. Anyone can fund the anchor; it contains no secret.
3. After `T` blocks the holder broadcasts the rescue transaction, which spends the anchor and the
   legacy outputs and reveals the secret.

### Which outputs can be rescued

| Output | Preimage rescue | Ancestry rescue | Neither |
|:--|:--|:--|:--|
| P2PKH, P2WPKH, P2SH-P2WPKH; key never published | Yes | If BIP 32 | |
| The same; key on chain (address reuse) | No (veto) | If BIP 32 | Otherwise frozen |
| P2SH, P2WSH scripts, including multisig | No | If the signing keys are BIP 32 | Otherwise frozen |
| P2TR, single key ([BIP 86](bip-0086.mediawiki) and similar) | No | Yes | |
| P2TR, aggregated key (MuSig2, FROST) | No | No | Frozen |
| P2PK, bare multisig | No | If BIP 32 | Otherwise frozen |

"If BIP 32" means the signing key descends from a parent private key through at least one hardened
step, which is true of the standard derivation paths of BIPs 44, 48, 49, 84 and 86 and of Bitcoin
Core HD wallets. It is not true of wallets whose derivation has no hardened step, which includes
some Electrum seed types.

"Frozen" outputs cannot be spent at all after Phase B. Their holders must move them before then.
See [Outputs that cannot be rescued](#outputs-that-cannot-be-rescued).

### How much is in each row

The figures below are from published censuses of the UTXO set, not from this document, and are
quoted to give a sense of scale. They move by hundreds of thousands of BTC between snapshots as
large holders migrate.[^census]

| Class | BTC | Source |
|:--|--:|:--|
| Hashed outputs with no key or script found on chain | about 12.9 million | block 975,019 |
| Hashed outputs with key or script on chain | about 5.2 million | block 975,019 |
| P2PK | about 1.7 million | block 975,019 |
| P2TR | about 0.2 million | block 975,019 |
| P2PKH and P2WPKH with the key shown only on a fork of Bitcoin | about 0.12 million | block 980,869 |

The first row is the upper bound for preimage rescue; it includes script outputs, which are not
eligible, and keys disclosed off chain, which are not safe. How much of the other rows ancestry
rescue can reach depends on how many of those keys were derived through a hardened BIP 32 step.
That cannot be read from the chain and nobody has measured it. About 1.8 million BTC of the
exposed value sits on scripts first used before BIP 32 existed, almost all of it P2PK, and is out
of reach of ancestry rescue.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" in this document are to be
interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all
capitals.

[`reference.py`](reference.py) implements the rules in this section, apart from script
execution, and is normative where this text is ambiguous.

### Notation

- `||` is byte concatenation. `x[a:b]` is the byte range from offset `a` up to but not including
  `b`.
- `SHA256`, `HASH160(x) = RIPEMD160(SHA256(x))` and `dSHA256(x) = SHA256(SHA256(x))` are as used
  elsewhere in Bitcoin.
- `H(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)` is the tagged hash of
  [BIP 340](bip-0340.mediawiki), with `tag` in ASCII.
- `CompactSize(n)` is the canonical Bitcoin variable-length integer. Non-canonical encodings are
  invalid wherever this document parses one.
- `n` is the order of secp256k1 and `G` its generator.
- The *height* of an unspent output is the height of the block that contains the transaction that
  created it. The *spend height* of a transaction is the height of the block that contains it; for
  a transaction being considered for the mempool it is the height of the next block. The *age* of
  an input is the spend height minus the height of the output it spends.

### Constants

| Name | Value | Meaning |
|:--|:--|:--|
| `T_ANCESTRY` | 1008 | Minimum age of an ancestry anchor in rescue mode |
| `T_PREIMAGE` | 4032 | Minimum age of a preimage anchor in rescue mode |
| `PREIMAGE_BOND` | 100,000 | Minimum value in satoshis of a preimage anchor in rescue mode |
| `VETO_BURIAL` | 100 | Blocks by which an exposing block must precede a veto |
| `MAX_BRANCH` | 32 | Maximum Merkle branch length in an exposure proof |
| `MAX_PATH_DEPTH` | 8 | Maximum derivation steps in one ancestry path |
| `SEGWIT_HEIGHT` | 481,824 | First mainnet height at which witness commitments are enforced |
| `H_A` | TBD | First height at which the Phase A rule applies |
| `H_B` | TBD | First height at which the Phase B rule applies |

### Definitions

A **legacy scriptPubKey** is any scriptPubKey that is not a witness program
([BIP 141](bip-0141.mediawiki)) of version 2 or higher. A **legacy input** is an input that spends
an output with a legacy scriptPubKey.

For a transaction, define:

- `sha_legacy_prevouts`: the SHA256 of the concatenation of the 36-byte outpoints of all legacy
  inputs, in input order. If there are none, it is the SHA256 of the empty string.
- `sha_outputs`: the SHA256 of the serialization of all outputs in `CTxOut` format, exactly as in
  [BIP 341](bip-0341.mediawiki).
- `tx_digest = sha_legacy_prevouts || sha_outputs` (64 bytes).

Inputs that are not legacy inputs, including anchors and P2MR inputs, are not covered by
`tx_digest`.[^digest]

### Anchor outputs

An **anchor** is an output whose scriptPubKey is a version 3 witness program of 32 or 40 bytes.

| Kind | scriptPubKey | Program |
|:--|:--|:--|
| Ancestry anchor | `OP_3 OP_PUSHBYTES_32 <c>` | `c` (32 bytes) |
| Preimage anchor | `OP_3 OP_PUSHBYTES_40 <c \|\| t>` | `c` (20 bytes), `t` (20 bytes) |

Version 3 witness programs of any other length remain subject only to existing BIP 141 rules.

From activation, an input that spends an anchor is valid only if its witness matches one of the
modes below. An anchor input MUST have an empty scriptSig.

| Anchor kind | Witness stack | Mode |
|:--|:--|:--|
| Ancestry | 1 element | [Ancestry rescue](#ancestry-rescue) |
| Preimage | 1 element | [Preimage rescue](#preimage-rescue) |
| Preimage | 3 elements | [Veto](#veto-mode) |

Any other witness stack is invalid. In particular an anchor can never be spent with an empty
witness.[^noexpiry]

Witness elements of an anchor input are not executed as script and are not subject to the
520-byte element limit. Their size is bounded by transaction weight.

### Ancestry rescue

The single witness element is a `claims` blob. The input is valid if and only if:

1. the spend height is at least `H_B`;[^gate]
2. its age is at least `T_ANCESTRY`;
3. `claims` parses and verifies as described below; and
4. `c = H("QRescue/ancestry", SHA256(claims) || tx_digest)`.

`claims` is one or more *groups* with no trailing bytes:

```
group := k_par (32) || c_par (32) || CompactSize(path_count) || path{path_count}
path  := depth (1) || index{depth} (4 each, big-endian) || mode (1) || [merkle_root (32)]
```

`path_count` MUST be at least 1. `depth` MUST be between 1 and `MAX_PATH_DEPTH`. `k_par`,
interpreted as a big-endian integer, MUST satisfy `0 < k_par < n`.

For each path, starting from `(k, c) = (k_par, c_par)`, apply `CKDpriv` of BIP 32 once per index:

- If `index >= 2^31`, let `I = HMAC-SHA512(key = c, data = 0x00 || ser256(k) || ser32(index))`.
- Otherwise, let `I = HMAC-SHA512(key = c, data = serP(k·G) || ser32(index))`.
- Split `I` into two 32-byte halves `I_L` and `I_R`. Fail if `parse256(I_L) >= n`.
- Let `k = (parse256(I_L) + k) mod n` and `c = I_R`. Fail if `k = 0`.

The first index of every path MUST be at least `2^31` (hardened).[^hardened]

Let `x` be the x-coordinate of `k·G` after the last step. `mode` selects the proven key:

| `mode` | Proven x-coordinate |
|:--|:--|
| 0 | `x` |
| 1 | the x-coordinate of `lift_x(x) + int(H("TapTweak", x))·G` (BIP 341 with no script tree, as in BIP 86) |
| 2 | the x-coordinate of `lift_x(x) + int(H("TapTweak", x \|\| merkle_root))·G`; `merkle_root` is present only in this mode |

Fail if the tweak is `>= n` or the result is the point at infinity. Any other `mode` is invalid.

The set of all proven x-coordinates from all ancestry rescue inputs of a transaction is the
transaction's **ancestry key set**.

Each path adds `depth + 1` to the transaction's signature operation cost as defined in BIP 141.
This bounds the number of derivation steps in a block by the existing sigop limit.

### Preimage rescue

The single witness element MUST be empty. Let `c = program[0:20]` and `t = program[20:40]`. The
input is valid if and only if:

1. its age is at least `T_PREIMAGE`;
2. the value of the anchor is at least `PREIMAGE_BOND`;
3. the transaction has at least one input that spends an output whose scriptPubKey `S` is
   *eligible* (below) and satisfies `H("QRescue/target", S)[0:20] = t`;
4. for the first such input in input order, the rescue preimage `X` defined below exists and
   links to `S`; and
5. `c = H("QRescue/preimage", SHA256(X) || tx_digest)[0:20]`.

If valid, `S` is added to the transaction's **covered set**.

`X` is always a public key encoding: 33 bytes beginning with `02` or `03`, or 65 bytes beginning
with `04`, `06` or `07`. The eligible scriptPubKey templates, the rescue preimage of an input, and
the link condition are:

| `S` | `X` | Link |
|:--|:--|:--|
| P2PKH `76 a9 14 <h> 88 ac` | top stack element after executing scriptSig | `HASH160(X) = h` |
| P2WPKH `00 14 <h>` | second of exactly two witness elements | `HASH160(X) = h` |
| P2SH `a9 14 <h> 87` | second of exactly two witness elements, where the top stack element after executing scriptSig is 22 bytes beginning `00 14` | `HASH160(00 14 \|\| HASH160(X)) = h` |

Outputs that commit to a script are not eligible.[^noscripts]

### Veto mode

A preimage anchor can be spent by anyone who shows that the x-coordinate of its target's public
key is already on chain. The witness stack is `[X, S, proof]`. The input is valid if and only if:

1. `H("QRescue/target", S)[0:20] = t`;
2. `S` is an eligible template and `X` links to it; and
3. `proof` is a valid exposure proof for the 32-byte string `e = X[1:33]`.

There is no age requirement, no bond requirement and no constraint on the transaction's outputs:
whoever vetoes collects the anchor's value.

An **exposure proof** shows that `e` appears in a transaction confirmed on the active chain, in a
block that is at least `VETO_BURIAL` blocks below the spend height and below the height at which
the anchor matures.

```
proof := height (4, little-endian) || kind (1)
         || CompactSize(len) || tx (len) || CompactSize(offset)
         || CompactSize(index) || CompactSize(m) || branch (32 × m)
         || CompactSize(cb_len) || coinbase (cb_len) || cb_branch (32 × m)
         || [reserved (32), only if kind = 1]
```

Trailing bytes are invalid. The proof is valid if and only if all of the following hold.

- `height + VETO_BURIAL` is at most the spend height.
- `height` is less than the anchor's height plus `T_PREIMAGE`.[^mature]
- `m` is at most `MAX_BRANCH`.
- `tx[offset : offset + 32] = e`.
- `coinbase` is a complete transaction in the serialization without witness, is not 64 bytes
  long, and has exactly one input, whose outpoint is 32 zero bytes followed by `ff ff ff ff`.
- Folding `dSHA256(coinbase)` with `cb_branch` at position 0 yields the Merkle root in the header
  of the active-chain block at `height`.
- **If `kind = 0`** (`e` in non-witness data): `tx` is a complete transaction in the
  serialization without witness, is not 64 bytes long, and folding `dSHA256(tx)` with `branch` at
  position `index` yields the same Merkle root.
- **If `kind = 1`** (`e` in witness data): `height` is at least `SEGWIT_HEIGHT`, `tx` is a
  complete transaction in the BIP 144 serialization, `index` is not 0, and the last output of
  `coinbase` whose scriptPubKey is at least 38 bytes and begins with `6a 24 aa 21 a9 ed` has
  `dSHA256(witness_root || reserved)` as its following 32 bytes, where `witness_root` is obtained
  by folding `dSHA256(tx)` with `branch` at position `index`.
- Any other `kind` is invalid.

Folding is the usual Merkle branch computation: at each level the running hash is the right child
if the low bit of the position is set and the left child otherwise, and the position is shifted
right by one. The position MUST be zero after the last level.

`branch` and `cb_branch` have the same length by construction of the format. The coinbase is the
leftmost leaf, so its branch fixes the depth of the tree, and a transaction cannot be "proven" at
any other depth.[^depth]

Matching the x-coordinate as a substring is deliberate. It covers a key in a P2PK or bare
multisig scriptPubKey, a push in a scriptSig, a witness element, a taproot output key that equals
the x-coordinate, and data in an `OP_RETURN` output, in any of the key's encodings, with one
rule.

### Phase A: no new legacy outputs

In a block at height `H_A` or above, a transaction, including the coinbase transaction, is
invalid if any of its outputs has a scriptPubKey that is:

- a version 0 witness program;
- a version 1 witness program of 32 bytes; or
- not a witness program and does not begin with `OP_RETURN` (`0x6a`).

Witness programs of version 2 and above, version 1 programs of other lengths, and `OP_RETURN`
outputs remain permitted.[^phasea]

### Phase B: legacy signature checks require rescue

In a block at height `H_B` or above, while validating a legacy input, every secp256k1 signature
check that succeeds against a public key `pk` MUST additionally satisfy at least one of:

- the scriptPubKey of the output being spent is in the transaction's covered set; or
- the x-coordinate of `pk` is in the transaction's ancestry key set.

Otherwise the transaction is invalid.

This applies to ECDSA checks by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKMULTISIG` and
`OP_CHECKMULTISIGVERIFY`, to BIP 340 checks by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and
`OP_CHECKSIGADD` in tapscript, and to the taproot key path, where `pk` is the output key. The
x-coordinate of an ECDSA public key is bytes 1 to 32 of its encoding.

A tapscript check against a public key of an unknown type (BIP 342) is not a secp256k1 signature
check and is unaffected.

The existing signature check is still performed. Legacy inputs that execute no successful
signature check, such as a hash lock, are unaffected. Inputs spending witness programs of version
2 and above are unaffected; rules for secp256k1 keys inside such outputs belong to the BIP that
defines them.

### Policy

Anchor outputs and all three anchor spending modes SHOULD be standard from activation. Nodes
SHOULD NOT relay a veto whose exposure proof carries a transaction larger than 100,000 bytes when
a smaller proof for the same anchor is known.

### Deployment

Activation parameters are intentionally unspecified. This BIP has three parts:

1. Anchor outputs and their spending rules.
2. Phase A at `H_A`.
3. Phase B at `H_B`.

The following constraints are part of this specification:

- `H_B` is a parameter of part 1, because ancestry rescue is invalid below it. It MUST be fixed
  when anchors activate. Parts 1 and 3 are therefore one deployment. Part 2 can be deployed with
  them or separately.
- A quantum-resistant signature scheme usable in P2MR outputs MUST be active before `H_A`.
  Without one, rescued coins have nowhere safe to go.
- `H_B` MUST be at least `T_PREIMAGE` blocks after anchors activate, so that anchors can be
  mature when Phase B begins.
- The set of rescue kinds is closed once this deployment is locked in. See
  [Extensibility](#extensibility-and-the-hard-fork-boundary).

BIP 361 suggests roughly three years from activation to Phase A and two further years to
Phase B. This document does not depend on those numbers.

## Rationale

### Why anchors are outputs and not a new index

Earlier designs take one of two routes. Lifeboat records commitments in `OP_RETURN` outputs and
has nodes keep them in a new commitment set, so that the earliest valid commitment for a coin can
be found; its author has since described the resource-exhaustion problem this creates and
proposed Shrinc-ray to bound it. DropKick keeps no state at all: the reveal carries an SPV-style
proof that the commitment is in an old block, which also lets many holders share one on-chain
commitment through a Merkle tree. DropKick's write-up lists commitments-as-outputs as a third
option and notes that it moves the storage question into the UTXO set without removing it.

This document takes that third option, for these reasons.

An anchor that is a UTXO needs no new database and no proof of age. Its age is the height nodes
already store with every coin, it is removed when spent, and it cannot be used twice. Creating one
costs what any output costs, so the growth it can cause is the growth any output can cause. The
veto needs commitments that are individually visible and individually spendable, which a
commitment buried in a Merkle tree is not. The cost is one output and one input per anchor: about
104 vbytes for an ancestry anchor proving one key, 3.5 vbytes for each further key under the same
parent, and about 93 vbytes for a preimage anchor.

What is given up is aggregation. A holder cannot share an anchor with strangers, and someone has
to pay for each one. See [Rescue without quantum-resistant funds](#rescue-without-quantum-resistant-funds).

### Why there is no first-commitment-wins rule

Lifeboat lets only the earliest valid commitment for a coin spend it. That makes a confirmed
commitment final, removes the long delay, and removes any dependence on miners including the
reveal promptly. It requires every commitment to be published in the clear and indexed by coin,
and the index has to cope with junk commitments placed in front of the real one.

This document follows DropKick instead: any commitment of sufficient age can spend, and safety
comes from the delay being much longer than the time an honest reveal needs to confirm. The
price is the assumption in [Censorship and stalled rescues](#censorship-and-stalled-rescues). A
junk anchor here blocks nothing, because no anchor has priority over another.

### Why the commitment fixes the outputs instead of certifying a key

DropKick commits to a post-quantum public key and has that key sign the reveal, so the holder
can change the transaction, including its fee, after committing. That is more flexible. It also
makes the rescue rules depend on a particular signature scheme and on how that scheme is verified
outside script. The schemes are not final. Fixing the outputs needs only hashing, leaves the
choice of scheme to the P2MR leaves the outputs pay to, and still allows the fee to be raised by
an added input or a child transaction.

### Why two kinds of secret

Neither kind covers everything. In the terms of Dryja's recovery framework, the first uses an
*accidental* secret, something that was never meant to be secret and often is not, and the second
an *essential* one.

Preimage rescue needs nothing but the public key the holder already has, so it works for paper
wallets and wallets that predate BIP 32. It is only as strong as the secrecy of that key, which
address reuse destroys.

Ancestry rescue relies on a secret that never leaves the signer and cannot be computed from
anything on chain: the parent private key of a hardened derivation. It therefore works after the
public key is known to everyone. It requires the wallet to be hierarchical.

### Why the veto exists

Without it, preimage rescue would let anyone with a CRQC take coins from reused addresses, because
the key is on chain and the attacker can anchor it as easily as the holder. Preventing that by
rule would require consensus to know whether a key has ever appeared on chain, which means an
index over the entire history.

Lifejacket calls this the known-key distinguisher and describes it as likely its hardest implementation
problem; later proposals that separate exposed from unexposed keys by rule have run into the same
need for a committed index that pruned nodes can check.

The veto replaces the index with a proof. Showing that 32 bytes appear in a confirmed transaction
needs only block headers, which every node has. Because a preimage anchor names its target in the
clear, anyone watching can check the target against history and cancel the anchor during the
`T_PREIMAGE` window.

A vetoed anchor is consumed, and the legacy output is untouched. A holder who can use ancestry
rescue is not harmed by a veto of someone else's anchor.

A veto needs the public key, and needs it on chain before the anchor matures. A holder whose key
is known to nobody else, and who reveals it only after the anchor has matured, cannot be vetoed.

### Why preimage anchors carry a bond

A veto is larger than the anchor it cancels: it carries the exposing transaction, a coinbase and
two Merkle branches. With an exposing transaction of a few hundred bytes that is 400 to 500
vbytes. If anchors were free to make, an attacker could
create them faster than watchers could afford to cancel them and would need only one to survive.

Requiring `PREIMAGE_BOND` in the anchor makes every hostile anchor pay for its own veto. The bond
is checked when the anchor is spent in rescue mode, using the value stored in the UTXO, so no
rule is needed at output creation. An honest holder gets the bond back as an input to the rescue
transaction. An anchor below the bond can never be used for rescue and does not need to be
vetoed.

The constant is 0.001 BTC, which pays for a 500 vbyte veto at 200 sat/vB. It does not cover
every case. A watcher uses the smallest transaction that shows the key, but if a key appears only
in a 10 kB transaction the veto is about 2,900 vbytes and the bond covers 35 sat/vB, and a key
that appears only in a transaction of hundreds of kilobytes is uneconomic to veto. A proof format
that carries a SHA-256 midstate instead of the whole transaction would remove this limit and is
left as an [open question](#open-questions).

### Why the veto matches an x-coordinate and not the key encoding

What an attacker needs is the key, in any form. A key that appears on chain compressed can be
re-encoded uncompressed, and the reverse. Matching the 32-byte x-coordinate catches every
encoding, including an x-only key, with a single comparison.

### Why script outputs are not eligible for preimage rescue

For a script, the preimage is the script. Everyone who helped build a multisig knows it, so
preimage rescue would let any one co-signer with a CRQC spend alone. A script can also be
reconstructed from keys that were published separately, without ever appearing on chain itself,
and then no exposure proof exists.

Ancestry rescue does not have these problems. Each signature check in the script still needs its
own claim, so an m-of-n policy stays m-of-n.

The cost is that script outputs whose keys are not BIP 32 children cannot be rescued. See
[Open questions](#open-questions).

### Why an exposing block must be buried

A veto is valid only relative to the active chain. If the exposing block were reorganized away, a
confirmed veto would become invalid along with everything that spent its outputs. Requiring
`VETO_BURIAL` confirmations, the same depth as coinbase maturity, makes that as unlikely as a
coinbase output disappearing.

### Why exposure must come before the anchor matures

Exposure does not have to precede the anchor's creation. An attacker who learns a key from a
rescue transaction in the mempool and gets an anchor confirmed in the next block must still be
vetoable, and the rescue that exposes the key confirms after that anchor exists.

Exposure after the anchor has matured must not count. Otherwise an honest holder's reveal, seen
in the mempool, could be copied on chain by anyone, and a rescue that took more than
`VETO_BURIAL` blocks to confirm would lose its anchor and its bond.

The rule that satisfies both is that the exposing block must be below the anchor's maturity
height. The duty this places on the holder is to have every anchor for a key mature before
revealing the key in any transaction.

One gap remains. A key first exposed in the last `VETO_BURIAL` blocks before a hostile anchor
matures cannot be vetoed in time. That requires the holder's own rescue to have been stalled for
almost the whole of `T_PREIMAGE`, which is already outside the
[assumptions](#assumptions).

### Why preimage anchors wait longer than ancestry anchors

`T_PREIMAGE` is four times `T_ANCESTRY` for two reasons. Watchers need time to veto. And a holder
of a hierarchical wallet whose extended *public* key has leaked can be attacked through preimage
rescue by someone the watchers know nothing about. Since the hostile anchor names the address,
the holder or a watchtower can see it and has three weeks either to publish the key and veto, or
to complete an ancestry rescue first.

This gives the ordering Dryja's "recovery eras" aim for, in which essential secrets are honoured
before accidental ones, without making holders of hidden keys wait out a fixed era: a claim on an
accidental secret is announced four weeks ahead, and a holder with the essential secret can
overtake it in one.

### Why the ancestry proof is revealed in the clear

A zero-knowledge proof of BIP 32 derivation would avoid publishing the parent key. It would also
put a proof system into consensus: tens to hundreds of kilobytes per proof, a verifier far larger
than anything in Script today, and a new set of assumptions to audit, all for a code path that
exists to be used once per wallet.

Revealing the parent key has a cost, which is that every descendant key becomes public. The
commit-delay-reveal structure is what makes that tolerable: anyone who learns the parent key from
a rescue transaction still needs an anchor that is `T_ANCESTRY` blocks old before using it. The
holder must therefore sweep every legacy output under that parent within `T_ANCESTRY` blocks of
the first reveal. See [Wallet requirements](#wallet-requirements).

A zero-knowledge claim kind can be added later, subject to the
[hard-fork boundary](#extensibility-and-the-hard-fork-boundary).

### Why the commitment covers legacy inputs and outputs only

Covering the outputs fixes the destination, so a revealed secret cannot be redirected. Covering
the legacy outpoints stops a third party from re-using a revealed witness in a transaction that
leaves some of the holder's coins behind. Leaving other inputs uncovered allows fees to be added
after the commitment is made, including by someone other than the holder.

A consequence is that rescue transactions are malleable by third parties. Once a CRQC exists,
legacy signatures can be re-made by anyone, so the transaction's version, lock time, sequence
numbers and non-legacy inputs can be changed without invalidating it. The outputs cannot.

This has three consequences. A helper who adds a fee input cannot receive change. An attacker can
re-make the transaction with an added large, low-feerate input in order to delay it. And a child
transaction that spends a rescued output refers to one particular version of its parent. The
remedy for a delayed rescue is still child-pays-for-parent: the outputs are the same in every
version, so the holder can attach a paying child to whichever version is propagating. Wallets
SHOULD be prepared to do so and SHOULD NOT pre-sign anything else on top of an unconfirmed
rescue.

### Why 20-byte values in the preimage anchor

Witness programs are limited to 40 bytes, and the target must be visible in the scriptPubKey for
the veto to work.

For `c`, the only attack is a second preimage found between reveal and confirmation. That costs
about 2<sup>160</sup> classical or 2<sup>80</sup> quantum hash evaluations inside a window of
minutes to hours. A collision in `c` can only be produced by the holder, at a cost of about
2<sup>80</sup>, and would let them swap between two prepared transactions, for example to drop a
payment to a helper. A helper risks only the anchor's value.

For `t`, an attacker who finds a different eligible scriptPubKey with the same 20-byte identifier,
and publishes its key, could veto anchors for the victim's address. Every unspent output's `t` is
public, so this is an offline, multi-target search: about 2<sup>160</sup> divided by the number of
targets classically, and roughly 2<sup>66</sup> quantum evaluations against 2<sup>27</sup>
targets. It
yields a cancelled anchor, not coins. This margin is thinner than elsewhere in the design and is
listed under [Open questions](#open-questions).

### Why Phase B gates signature checks and not output types

Gating at the signature check handles every script uniformly. A P2WSH multisig, a taproot script
path and a bare `OP_CHECKSIG` are all covered by one rule, and scripts that never check a
signature are left alone.

### Extensibility and the hard-fork boundary

Nodes that enforce Phase B reject legacy spends that are not covered by a rescue kind they know.
Adding a kind after this deployment is locked in would therefore be a hard fork, even if `H_B`
is still in the future. Unknown kinds cannot be accepted in advance without making every frozen
coin spendable by anyone.

This is the strongest reason to treat the set of rescue kinds as something to get right before
activation, and it is why the classes below are listed explicitly.

### Outputs that cannot be rescued

These classes have no secret that a quantum attacker lacks, or none this document can check:

- keys that are public and were not derived through a hardened BIP 32 step, such as early P2PK
  coinbase outputs and reused addresses from non-hierarchical wallets;
- aggregated keys, such as MuSig2 and FROST outputs, whose signing key is not a BIP 32 child;
- script outputs whose signing keys are not BIP 32 children; and
- wallets whose derivation has no hardened step.

After `H_B` these outputs cannot be spent. This document does not burn them or assign them to
anyone. It is compatible with any separate proposal that does, and with a rate-limited release
such as Hourglass, but takes no position on those.

Holders who still control such outputs have until `H_B` to move them with an ordinary
transaction.

## Security

### Assumptions

1. SHA-256, RIPEMD-160 and HMAC-SHA512 remain preimage and second-preimage resistant against
   quantum adversaries at their generic levels.
2. A reorganization deeper than `VETO_BURIAL` blocks is infeasible.
3. A rescue transaction can be confirmed within `T_ANCESTRY` blocks of first broadcast.
4. For preimage rescue: the public key is unknown to the attacker until it is revealed, at least
   one party submits a veto for anchors that target keys that are on chain, and the holder's
   rescue confirms within `T_PREIMAGE - VETO_BURIAL` blocks of first broadcast.
5. For ancestry rescue: the parent private key is unknown to the attacker until it is revealed.
   This fails if the parent's extended *public* key has been disclosed, since the attacker can
   then compute the private key.

The attacker is assumed to know the private key of every secp256k1 public key they have seen.

### Forging an ancestry claim

Given a target private key `k`, a forger needs `(k_par, c_par, path)` that derives to `k`. Each
candidate requires an HMAC-SHA512 evaluation whose output must match a 256-bit value, so the
generic cost is about 2<sup>256</sup> classical evaluations or 2<sup>128</sup> quantum
evaluations. Attacking many targets at once improves this by at most the number of targets. The
taproot modes add a hash that must also match and do not help the forger.

A forger who holds the account-level extended public key still needs the parent of a hardened
step, which is why the first index must be hardened.

### Front-running the reveal

A rescue transaction in the mempool discloses its secret. To use it, an attacker needs a valid
anchor of sufficient age that commits to the attacker's outputs. Creating one before the reveal
requires the secret. Creating one after the reveal requires waiting `T` blocks, or a
reorganization of `T` blocks, while the holder's transaction needs one confirmation.

### Censorship and stalled rescues

An attacker controlling enough hash rate to keep a rescue transaction unconfirmed for
`T_ANCESTRY` consecutive blocks while confirming their own anchor defeats the scheme. The same
happens if the rescue transaction's fee, which is largely fixed when the anchor is made, is too
low to confirm in that time and nobody adds a fee input. `T_ANCESTRY` is one week for this
reason. A longer delay is safer and makes rescue slower; the constant is open to review.

This is the weakness DropKick accepts and Lifeboat does not have. DropKick's analysis of it
applies here unchanged: a miner with a small share of hash rate earns more by including a reveal
than by joining an attempt to censor it when the reveal's fee exceeds the rescued value divided
by the delay. For `T_ANCESTRY` that is about 0.1% of the value and for `T_PREIMAGE` about 0.025%.
Wallets SHOULD pay at least that on rescues of significant value. A sustained majority of hash
rate that censors is outside what this design resists.

A holder whose node is eclipsed can be made to believe a reveal has propagated when it has not,
which hands the attacker the whole delay. Wallets SHOULD confirm inclusion through more than one
source before treating a rescue as done.

### Keys known off chain

Preimage rescue treats a key as secret until it is revealed. A key can be known to others
without being on Bitcoin's chain: through a leaked extended public key, a signed message, a
transaction that was broadcast and never confirmed, an orphaned block, or a spend on a fork of
Bitcoin that shares its history.

Someone who knows such a key can do one of two things.

- **With a CRQC, anchor it and take the coins.** Watchers who do not know the key cannot veto.
  The holder can: the hostile anchor names the address, and the holder has `T_PREIMAGE` blocks to
  publish the key and veto, or to complete an ancestry rescue if the wallet is hierarchical. A
  holder who is not watching loses the coins. This is the same exposure those keys have today.
  So can anyone else who knows the key. Keys shown on a fork are public data: a watcher can put
  them in an `OP_RETURN` output on Bitcoin, which the substring rule accepts as exposure, and
  veto from there. Roughly 110,000 addresses holding 120,000 to 130,000 BTC are in this position
  from Bitcoin Cash and four other chains alone.[^census]
- **Without a CRQC, publish the key and veto the holder's anchors.** This must be done before
  the holder's anchor matures. It turns an output that could have been rescued by preimage into
  one that cannot. It does not give the griefer the coins, and it does not affect ancestry
  rescue.

### Validation cost

An ancestry path of depth `d` costs `d` HMAC-SHA512 evaluations and at most `d + 1` point
multiplications, and occupies as little as `2 + 4d` bytes. Per byte that is far more work than a
signature check, which is why each path is charged `d + 1` against the sigop limit. With that
charge a block can require fewer than 80,000 derivation steps, in line with the worst case for
signature checks today.

An exposure proof costs a double SHA-256 of each supplied transaction and of each level of two
Merkle branches, and is bounded by block weight.

Validating a veto requires access to block headers during input validation, which is a new
dependency for that code path.

## Wallet requirements

These are not consensus rules, but a wallet that ignores them can lose funds.

- **Never broadcast an ancestry rescue before `H_B`.** Consensus rejects it, but peers would
  still see the parent key, and while legacy signatures are accepted that hands every sibling
  output to anyone.
- **Sweep everything under a revealed parent.** Before broadcasting the first ancestry rescue,
  a wallet MUST have anchors confirmed and mature for every legacy output descending from the
  parent key it will reveal, and SHOULD broadcast all of the rescue transactions together.
- **Choose the parent carefully.** The revealed node must sit directly above a hardened step, and
  its extended public key must never have left the signer. For a path `m/84'/0'/0'/0/5` that is
  `m/84'/0'`. Revealing it exposes every account beneath it, so all of them must be swept.
- **Never reuse a revealed subtree.** Once revealed, every key under the parent is public. That
  includes keys used in P2MR leaves, Lightning channels or any other protocol.
- **Let every anchor for a key mature before revealing the key.** One key can sit behind a
  P2PKH, a P2WPKH and a P2SH-P2WPKH address, each needing its own anchor. An anchor that is still
  immature when the key first appears on chain can be vetoed.
- **Check for exposure before using preimage rescue.** If the key is already on chain the anchor
  will be vetoed and the bond lost.
- **Pay enough fee, and be ready to bump it.** The outputs are fixed when the anchor is made.
  The fee can be raised by adding an input or by a child transaction that spends a rescued
  output.
- **Rescue destinations must be quantum-resistant.** The outputs of a rescue transaction SHOULD
  be P2MR outputs whose every leaf requires a post-quantum signature.
- **Hardware signers** do not export private keys today. Supporting ancestry rescue requires
  firmware that emits a claims blob only after displaying the commitment's destination.

### Rescue without quantum-resistant funds

After `H_B` a holder with only legacy coins cannot pay for an anchor. Because an anchor contains
no secret and cannot be redirected, anyone can create it on the holder's behalf. The holder gives
a helper the 32- or 40-byte program, and may include an output paying the helper in the committed
rescue transaction. The helper risks the anchor's value, including any bond, and the fee if the
holder never completes the rescue.

## Backward compatibility

All rules are restrictions on what was previously valid, so this is a soft fork. Nodes that have
not upgraded treat version 3 witness programs as spendable by anyone and continue to follow the
chain as long as a majority of hash rate enforces the new rules.

Phase A invalidates any pre-signed transaction that creates a legacy output, and Phase B
invalidates any pre-signed transaction that spends one. This affects timelocked recovery
transactions, vault constructions and channel states that are not updated before the relevant
height. This consequence is inherited from BIP 361 and is the main reason those heights need to
be announced years in advance.

Wallets that are not updated cannot receive after `H_A` or spend after `H_B`.

## Related work

- **BIP 360** defines the P2MR output type that rescue transactions pay to.
- **BIP 361** proposes the two phases given exact rules here and states the need for a rescue
  protocol. It mentions both hardened-derivation proofs and commit-reveal as candidates.
- **BIP 362** (draft) classifies outputs by key exposure. Its `EXPOSED_AT_REST` level corresponds
  to outputs for which a veto is possible, and its matching rules are a suitable basis for
  watcher software.
- **BIP 363** (draft) specifies SHRINCS, a candidate signature scheme for rescue destinations.
- **Fawkescoin** (Bonneau and Miller, 2014) is the origin of commit-reveal spending without
  public-key cryptography. Tim Ruffing proposed it for Bitcoin's quantum transition on the
  bitcoin-dev list in 2018, and Stewart et al. analysed it in "Committing to Quantum Resistance"
  (2018).
- **Lifeboat and Lifejacket** (Tadge Dryja, 2025) are a soft-fork commit-reveal design with
  first-valid-commitment ordering. Lifeboat is the counterpart of preimage rescue. Lifejacket
  introduces "pre-keys", including a BIP 32 pre-key that reveals private key material, and is the
  counterpart of ancestry rescue. **Shrinc-ray** (Dryja, 2026) bounds Lifeboat's commitment
  storage by making each claim verifiable when it is posted.
- **DropKick** (conduition, 2026) generalizes commit-reveal to any "knowledge asymmetry", drops
  ordering in favour of a long consensus delay, proves commitment age with SPV-style openings,
  allows aggregated commitments with salvage fees, and certifies a post-quantum key instead of a
  transaction. This document uses DropKick's security model and its fee analysis. It differs in
  holding commitments as outputs, in fixing outputs instead of certifying a key, and in the veto.
- **Layered recovery** (shinobi, 2026) argues that hierarchical proofs, timestamped proofs and
  commit-reveal should all be accepted so that every hashed output has some path. Dryja's
  **recovery framework** (2026) separates accidental from essential secrets and proposes
  honouring them in successive eras.
- **Zero-knowledge seed proofs** (`bip32-pq-zkp`, `bip32-pq-opt`, QSAVE and others) prove a
  BIP 32 derivation without revealing the parent key, in tens to hundreds of kilobytes per proof.
  They are the alternative to clear-text ancestry claims.
- **Evidence-graded settlement** and **Contested Recovery** let unevidenced spends proceed into
  an escrow that better evidence can contest. The veto here is a narrower contest: it disproves a
  claim of secrecy and awards nothing but the bond.
- **Hourglass** and other rate limits on exposed outputs are orthogonal to this document.

To the author's knowledge the stateless exposure veto, with its bond, has not been proposed
before. The rest of the design is a selection among existing ideas, and corrections on
attribution are welcome.

## Open questions

1. The values of `T_ANCESTRY`, `T_PREIMAGE`, `PREIMAGE_BOND` and `VETO_BURIAL`, and whether
   exposure proofs should carry a hash midstate so that large exposing transactions can be
   vetoed cheaply.
2. Whether witness version 3 is the right carrier for anchors. Several drafts and suggestions
   claim it for new signature output types, and none has been adopted. Anchors need only a
   recognizable output template and could move to another version or to a fixed-length version 2
   program that P2MR does not use. Also whether the 20-byte target identifier should be widened by carrying it outside
   the witness program.
3. Whether preimage rescue should be available at all for wallets that can use ancestry rescue,
   given the risk from keys known off chain.
4. Whether script outputs with non-hierarchical keys deserve a rescue kind, and what it could
   safely prove.
5. Whether derivation schemes with no hardened step should have their own claim kinds, for
   example a proof from the wallet seed to the master key.
6. Whether the commitment should also cover the transaction version and lock time.
7. How much of the exposed supply ancestry rescue covers. The exposure classes are measured
   (see [How much is in each row](#how-much-is-in-each-row)); the share that descends from a
   hardened BIP 32 step is not, and wallet-format history is the only evidence available.
8. Activation. Because the set of rescue kinds closes at lock-in, this BIP should not activate
   before questions 4 and 5 are settled.

## Reference implementation

[`reference.py`](reference.py) is a Python implementation of commitment construction, claims
verification and sigop cost, preimage extraction, exposure proofs, the transaction-level anchor
rules, and the Phase A and Phase B predicates. It does not include a script interpreter; the
Phase B predicate is the function an interpreter would call on each successful signature check.
It is checked against the published test vectors of BIP 32 and BIP 86.

[`test-vectors.json`](test-vectors.json) contains valid and invalid ancestry claims, preimage
anchors for each eligible template, and exposure proofs of both kinds.

An implementation for Bitcoin Core does not yet exist.

## Acknowledgements

This document builds directly on BIP 360 by Hunter Beast, Ethan Heilman and Isabel Foxen Duke,
and on BIP 361 by Jameson Lopp, Christian Papathanasiou, Ian Smith, Joe Ross, Steve Vaile and
Pierre-Luc Dallaire-Demers. The commit-reveal construction is due to Bonneau and Miller, Tim
Ruffing, and Stewart, Ilie, Zamyatin, Werner, Torshizi and Knottenbelt. Its soft-fork form, the
use of BIP 32 ancestry as a rescue secret, the delayed-reveal security model and the fee analysis
are due to Tadge Dryja's Lifeboat and Lifejacket and conduition's DropKick.

## Copyright

This document is licensed under the 3-clause BSD license.

## Footnotes

[^digest]: **Why are anchors excluded from the digest?** An anchor's outpoint depends on the
    transaction that creates it, which contains the commitment, so the commitment cannot cover
    it.

[^noexpiry]: **Why can abandoned anchors not be swept?** An earlier design let anyone spend an
    anchor after a year. That would let an attacker destroy an old anchor whose secret has just
    been revealed in the mempool and then race the holder with a fresh one. Abandoned anchors
    therefore stay in the UTXO set. Each one cost its creator an output's worth of fees.

[^mature]: **Why must exposure come before the anchor matures?** See
    [Why exposure must come before the anchor matures](#why-exposure-must-come-before-the-anchor-matures).

[^gate]: **Why is ancestry rescue unavailable before Phase B?** Before `H_B` an ordinary
    signature still spends a legacy output. A parent key revealed then would let anyone, with no
    quantum computer, sign for every sibling output immediately.

[^hardened]: **Why must the first step be hardened?** A non-hardened child's parent private key
    can be computed from the child private key and the parent's extended public key. Extended
    public keys are widely shared, so a claim made only of non-hardened steps would prove
    nothing an attacker with a CRQC could not also prove.

[^noscripts]: **Why only single-key outputs?** See
    [Why script outputs are not eligible for preimage rescue](#why-script-outputs-are-not-eligible-for-preimage-rescue).

[^depth]: **Why is the coinbase part of every proof?** An inner node of the transaction Merkle
    tree is 64 bytes and hashes the same way as a transaction (CVE-2017-12842). If a 64-byte
    transaction were mined whose bytes equal two chosen hashes, a fabricated transaction could be
    "proven" one level below it. The coinbase cannot be faked this way, because its fixed null
    outpoint would have to appear inside a hash, so its branch length is the true depth of the
    tree, and the proven transaction must sit at exactly that depth. Rejecting 64-byte
    transactions in the proof is an additional precaution.

[^phasea]: **Why is the prohibition a deny-list?** An allow-list would make future witness
    versions invalid as outputs, and re-allowing them would be a hard fork.

[^census]: Exposure classes at block 975,019 are from duncan0k, "How much BTC sits behind keys
    or scripts already on chain" (Delving Bitcoin, November 2026), which counts 6,942,209 BTC
    with no hidden key or script outside P2TR, 222,545 BTC in P2TR and 12,941,835 BTC in hashed
    outputs with nothing found on chain. Fork-only exposure is from shridlock's survey of keys
    shown on Bitcoin Cash, Litecoin, Dogecoin, Dash and Zcash (Delving Bitcoin, December 2026):
    111,152 addresses holding 123,091 BTC at block 980,869, a lower bound because other forks
    were not read. The pre-BIP 32 figure is from Faycal, "What survives an elliptic-curve
    break?" (Delving Bitcoin, December 2026), at block 978,959.
