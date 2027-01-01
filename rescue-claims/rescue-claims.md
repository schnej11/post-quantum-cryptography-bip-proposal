# Contestable rescue claims: a headers-only challenge to hashed-key rescue

Version 0.4.2. Status: discussion draft. Licence: BSD-3-Clause.
Author: Jake Schneider <jacobnealschneider@gmail.com>

## Summary

Proposals to restrict secp256k1 spending after a quantum break need a rescue path for coins
that have not moved. One path lets the holder of a single-key hashed output (P2PKH, P2WPKH,
P2SH-P2WPKH) spend with the public key, on the assumption that nobody else knows it. That path
must refuse keys that are already public. Lifejacket calls this test the known-key
distinguisher and lists an index, a filter or an accumulator of seen keys.[^lifeboat]

This note describes another test. A claim made with a public key is an output that names its
target address and holds a bond. Until it matures, anyone can cancel it with a Merkle proof,
against a block header, that the key appears in a confirmed transaction. Nodes need headers and
keep no record of keys.

- **[Part 1](#part-1-preimage-claims-the-exposure-proof-and-the-veto)** specifies the claim
  output, the exposure proof and the cancellation, called the *veto*. It is what this note puts
  forward for discussion.
- **[Part 2](#part-2-sketch-not-proposed)** is a sketch and is not proposed. It shows what
  Part 1 would plug into: a claim that reveals a [BIP 32][bip32] parent private key, and a rule
  that restricts signature checks.

Main costs, detailed under [Security](#security):

- A reused address is safe only if someone submits the proof and a miner includes it within four
  weeks.
- Whoever knows a holder's public key can cancel the holder's honest claim, and the holder's
  bond goes to the miner of the cancelling block.
- Whoever knows only an address can post a claim that the holder cannot tell from a hostile one.
- Part 1 alone protects no coin. It needs a rule like the one in Part 2.

Measured result: a scan of the chain to block 982,413 ([`census/`](../census/README.md)) puts
what the veto saves at 3.2 GB for a filter over every key ever shown, or 170 MB for a list of
exposed single-key addresses that hold coins. At those sizes I expect a list or filter to be the better
design for keys on chain; see [What the veto replaces](#what-the-veto-replaces). The exposure
proof and the rule for keys known off chain may still be of use.

This note takes no position on whether legacy spending should be restricted. No BIP number is
requested. There is no node code and no external review.

## Background

[BIP 361][bip361] proposes restricting legacy signatures after a pre-announced height and
giving holders a "quantum-safe rescue protocol", which it leaves open. Rescued coins would move
to an output type with no exposed key, such as Pay to Merkle Root (P2MR) of the Waystone
draft.[^waystone]

Lifeboat and DropKick[^dropkick] develop commit-reveal spending for Bitcoin. Here the holder
first confirms a commitment `c` to a secret, to the legacy outpoints to spend and to the outputs
to create. Once the commitment is `T` blocks old, the holder spends and reveals the secret. An
attacker who learns the secret from the reveal needs `T` more blocks. This note takes
DropKick's delayed reveal and holds each commitment as an unspent output, the *claim output*,
which anyone can fund. The veto is the part that is new here.

### Design goal

A claim on a key that is on chain can be cancelled by anyone for four weeks. Part 1 gives no
stronger guarantee: if no veto is mined in that time, the claim succeeds.

### How much value is involved

A published census of the UTXO set at block 975,019[^census] finds about 12.9 million BTC in
hashed outputs with no key or script on chain. This is an upper bound for preimage rescue: it
includes script outputs and keys disclosed off chain. Reused P2PKH and P2WPKH outputs, whose
safety here depends on vetoes, held about 3.3 million BTC.

A scan made for this note is in [`census/`](../census/README.md). It follows keys across
output types. At block 975,019 it gives the published census's unspent amounts to the satoshi
and its exposed P2PKH and P2WPKH amounts to within 111 BTC, a difference it itemises. Exposed
balances have fallen since: at block 982,413 the scan finds 2,370,967 BTC on 7,859,039 funded
P2PKH and P2WPKH addresses whose key is on chain, and 313,805 BTC on 645,082 P2SH-P2WPKH
addresses.

## Part 1: preimage claims, the exposure proof and the veto

"MUST" and "MUST NOT" are to be interpreted as in BCP 14 when in capitals.

### Notation

- `||` is concatenation. `x[a:b]` is the bytes of `x` from offset `a` up to but excluding `b`.
- `HASH160(x) = RIPEMD160(SHA256(x))` and `dSHA256(x) = SHA256(SHA256(x))`.
- `H(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)`, the tagged hash of
  [BIP 340][bip340].
- `CompactSize(n)` is the canonical Bitcoin variable-length integer. Other encodings are
  invalid.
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
| `T_PREIMAGE` | 4032 | Minimum age of a preimage claim |
| `PREIMAGE_BOND` | 100,000 | Floor of the bond, in satoshis |
| `BOND_DIVISOR` | 1000 | Value moved per unit of bond |
| `VETO_BURIAL` | 100 | Depth of an exposing block below a veto |
| `MAX_BRANCH` | 32 | Maximum Merkle branch length |
| `SEGWIT_HEIGHT` | 481,824 | First mainnet height with enforced witness commitments |

### Definitions

A **legacy scriptPubKey** is a version 0 witness program ([BIP 141][bip141]), a version 1
witness program of exactly 32 bytes, or any scriptPubKey that is no witness program. A **legacy
input** spends an output with a legacy scriptPubKey. Only the scriptPubKey counts, so a P2SH
output is legacy whatever its redeem script. Version 1 programs of other lengths, such as P2A,
and all programs of version 2 and above, including P2MR and claim outputs, are excluded.

For a transaction, define:

- `sha_legacy_prevouts`: the SHA256 of the concatenation of the 36-byte outpoints of all legacy
  inputs, in input order. With no legacy input it is the SHA256 of the empty string.
- `sha_outputs`: the SHA256 of the serialization of all outputs in `CTxOut` format, as in
  [BIP 341][bip341].
- `tx_digest = sha_legacy_prevouts || sha_outputs` (64 bytes).

`tx_digest` leaves out inputs that are not legacy inputs.[^digest]

### Claim outputs

A **preimage claim output** has the scriptPubKey `OP_3 OP_PUSHBYTES_40 <c || t>`, a version 3
witness program of 40 bytes: a 20-byte commitment `c` and a 20-byte target tag `t`. Nothing is
checked when the output is created.

An input that spends a preimage claim output is valid only if its scriptSig is empty and its
witness stack has:

- 1 element: [preimage rescue](#preimage-rescue); or
- 3 elements: [veto](#veto-mode).

Any other witness stack is invalid. An empty witness is invalid, so a claim output can never be
swept.[^noexpiry] Witness elements of a claim input are not executed as script and have no
520-byte limit. Other version 3 programs remain subject only to BIP 141.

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

If valid, `S` is added to the transaction's **covered set**. Part 1 gives the covered set no
effect. A rule that restricts signature checks, such as the one in [Part 2](#restriction),
consults it.

`X` is a public key encoding: 33 bytes beginning with `02` or `03`, or 65 bytes beginning with
`04`, `06` or `07`. The eligible templates, the rescue preimage and the link condition are:

| `S` | `X` | Link |
|:--|:--|:--|
| P2PKH `76 a9 14 <h> 88 ac` | top stack element after executing scriptSig | `HASH160(X) = h` |
| P2WPKH `00 14 <h>` | second of exactly two witness elements | `HASH160(X) = h` |
| P2SH `a9 14 <h> 87` | second of exactly two witness elements, where the top stack element after executing scriptSig is 22 bytes beginning `00 14` | `HASH160(00 14 \|\| HASH160(X)) = h` |

Outputs that commit to a script are ineligible. Every co-signer of a multisig knows the script,
so one co-signer with a CRQC could spend alone. A script can also be rebuilt from keys published
separately, and then no exposure proof exists.

### Veto mode

The witness stack is `[X, S, proof]`. The input is valid if and only if:

1. `H("QRescue/target", S)[0:20] = t`;
2. `S` is an eligible template and `X` links to it; and
3. `proof` is a valid exposure proof for the 32-byte string `e = X[1:33]`.

There is no age requirement and no bond requirement.

A transaction with one or more veto inputs is invalid unless the sum of its output values is at
most the sum of its input values minus the sum of the values of the claim outputs spent in veto
mode. The value of a vetoed claim output is therefore paid as fee to the miner of the block
that contains the veto.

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
- `coinbase` is a stripped transaction, has a length other than 64 bytes, and has exactly one
  input, whose outpoint is 32 zero bytes followed by `ff ff ff ff`.
- Folding `dSHA256(coinbase)` with `cb_branch` at position 0 yields `root`.
- **If `kind = 0`**: `tx` is a stripped transaction, has a length other than 64 bytes, and
  folding `dSHA256(tx)` with `branch` at position `index` yields `root`.
- **If `kind = 1`**: `height` is at least `SEGWIT_HEIGHT`, `tx` is an extended transaction (one
  without witness data is proven with `kind = 0`), and `index` is nonzero. Let `witness_root` be the result of folding `dSHA256(tx)` with `branch` at
  position `index`. The last output of `coinbase` whose scriptPubKey is at least 38 bytes and
  begins with `6a 24 aa 21 a9 ed` MUST exist and MUST have `dSHA256(witness_root || reserved)`
  as the following 32 bytes.
- Any other `kind` is invalid.

Folding is the Merkle branch computation. At each level the running hash is the right
child if the low bit of the position is set, and the position is shifted right by one. The
position MUST be zero after the last level.

`branch` and `cb_branch` have the same length. The coinbase is the leftmost leaf, so its branch
fixes the depth of the tree.[^depth]

`e` is matched as a substring. This covers a key in a scriptPubKey, a scriptSig, a witness
element, a taproot output key and an `OP_RETURN` output, in any encoding of the key.

### Design notes

#### What the veto replaces

Without a known-key test, anyone with a cryptographically relevant quantum computer (CRQC)
could take coins from reused addresses through preimage rescue. Lifejacket lists an address index, a filter, and a sorted Merkle tree against
which wallets give non-inclusion proofs. Boris Nagaev proposed a one-time scan at fork
time.[^hardfork]

With the veto, consensus keeps no record of keys. A watcher still needs an index, to find the
key behind a named address.

The size of what consensus avoids depends on what is recorded. The scan gives two counts at
block 982,413. `N` is the number of distinct public keys shown anywhere on chain, about
1,793,555,606 (an estimate, standard error 0.025%). `M` = 8,500,499 is the number of funded
P2PKH, P2WPKH and P2SH-P2WPKH addresses whose key is among them.

| Structure | Size | At `N` (every key ever shown) | At `M` (funded at a snapshot) |
|:--|:--|:--|:--|
| Index, 20-byte entries | 20 bytes each | 35.9 GB | 170 MB |
| Index, 32-byte entries | 32 bytes each | 57.4 GB | 272 MB |
| Bloom filter, false-positive rate `p` = 1% | `log2(1/p)/ln 2` bits each | 2.15 GB | 10.2 MB |
| Bloom filter, `p` = 0.1% | same formula | 3.22 GB | 15.3 MB |
| Xor filter,[^xor] `k`-bit fingerprints, `p` = 2<sup>-k</sup>, `k` = 7 | `1.23·k` bits each | 1.93 GB | 9.1 MB |
| Xor filter, `k` = 10 | same formula | 2.76 GB | 13.1 MB |

A consensus filter is the alternative to weigh. Lifejacket notes that a false positive "would
not destroy coins, but only require what would otherwise be a lifeboat spend to instead use the
lifejacket mechanism", its BIP 32 proof. Under a filter:

- a reused address is refused by rule, with no watcher, window or bond;
- an unexposed address hits a false positive with probability `p` and falls back to the
  essential-secret path. A holder without a BIP 32 path then loses the output;
- every node stores the filter.

A snapshot list is exact and small. If spending by EC signature stops at a height, no key is
shown by an ordinary spend after it, and the addresses that matter are the exposed ones that
hold coins then: 170 MB as a plain list of 20-byte hashes. The list misses an exposed address
that is empty at the snapshot and is paid later. `N` grows by about 317,000 keys a day. Keys
inside scripts that have not been revealed are not counted.

At these sizes I expect a snapshot list or a filter to be the better design for keys on chain.
The veto adds a liveness assumption and three ways to harm an honest holder to save at most
3.2 GB, or 170 MB. Two things remain of this note. One is the exposure proof format. The other is
the rule for keys known off chain, a case Lifejacket leaves as a TODO: a key counts once it is
published on chain. A filter can take that rule by adding keys published in a defined position,
with no bond and no window.

Any design that counts later publications lets a third party close a holder's pubkey path by
publishing the key. A filter fixed at fork height avoids that and does not cover keys disclosed
off chain.

#### Bond and veto inclusion

A veto has to be worth including. The miner of each block in which a veto is valid can take the
claim's value as fee. A claimant who wants every veto left out must pay each of those miners
more than that. Let `d` be the number of blocks in which the veto is valid before maturity, `h`
the claimant's own hash rate share, and `V / BOND_DIVISOR` the bond on a target worth `V`.
Suppression by payment costs about

```
d · (1 - h) · V / 1000
```

This exceeds `V` while `d · (1 - h) > 1000`. For a key published in the block of the claim,
`d = T_PREIMAGE - VETO_BURIAL = 3932` and the condition holds for `h` below about 74.6%. For a
key already buried, `d = 4031` and the bound is about 75.2%. With 1,000 or fewer blocks left,
payment costs no more than the prize at any `h`.

The argument does not cover:

- A coalition that refuses to build on blocks containing a veto. In the simulation's orphaning
  model it succeeds with probability 8.9e-322 at 30% of hash rate, 8.7e-5 at 50% and 1.0 at
  70%.[^sim]
- Miners who decline the fee, through policy or because the veto never reaches them. Each one
  lowers the attacker's cost. Relay policy for vetoes is undefined.

An attacker's claim on an exposed key has positive expected value when the chance that no veto
is mined exceeds 1 in 1,001: the stake is `V / 1000` and the prize is `V`. A claimant with hash
rate share `h` recovers the bond with probability about `h`, by mining the veto.

An honest holder gets the bond back as an input of the rescue transaction. A veto needs no
funds: one input and a zero-value `OP_RETURN` output suffice.

A veto's virtual size is about `86 + (len(tx) + len(coinbase) + 64·m) / 4` vbytes. With a
250-byte coinbase and `m = 12` this is 402 vbytes for a 250-byte exposing transaction, 2,840
for 10 kB and 25,341 for 100 kB. The floor of 100,000 sat then pays 249, 35 and 3.9 sat/vB. The
watcher picks the smallest transaction that shows the key. Over the 7,859,039 funded P2PKH and P2WPKH addresses with the key on chain in the
[scan](../census/README.md), that size has median 225 bytes, 90th percentile 818 bytes and
99th percentile 48.1 kB. It is above 10 kB for 4.4% of them, holding 8,511 BTC, and above
100 kB for 0.29%, holding 97 BTC.
[Republishing the key](#keys-known-off-chain) gives a smaller proof.

#### Burial and the maturity bound

If the exposing block were reorganized away, a confirmed veto would become invalid, so the
exposing block must be `VETO_BURIAL` deep, the depth of coinbase maturity.

Exposure may follow the claim's creation, so that a claim made with a key seen in the mempool
stays vetoable. Exposure at or after maturity does not count. Otherwise an honest reveal seen
in the mempool could be copied on chain to cancel the claim it depends on. A key first exposed
in the last `VETO_BURIAL` blocks before a hostile claim matures cannot be vetoed in time.

#### Claims as outputs, and the nested commitment

DropKick lets many holders share one commitment and lists commitments as UTXOs as an option.
The veto needs commitments that are individually visible and spendable, so aggregation is given
up: each address needs its own claim and bond. A preimage claim adds about 93 vbytes to a
rescue.[^sim]

A helper who funds a claim output must be able to check that the committed outputs pay them.
The holder gives the helper `inner`, the legacy outpoints, the outputs and the target, and the
helper recomputes `c`. `inner` is bound to one `tx_digest`, so no commitment to other outputs
can be derived from it. This is the nested commitment `H(H(w, m), m)` of DropKick's salvage
fees.

The commitment covers the legacy outpoints so that a revealed witness cannot be reused in a
transaction that leaves some coins behind. Other inputs are uncovered so that anyone can add
fees.

#### 20-byte values

Witness programs are limited to 40 bytes, and the veto needs the target to be visible, so `c`
and `t` have 20 bytes each.

- A second preimage on `c` lets an attacker who knows `X` redirect a claim. One on `t` lets its
  finder veto claims for the victim's address.
- A collision on `c` costs about 2<sup>80</sup> hash evaluations classically. A holder who
  finds two output sets with one `c` can show a helper the set that repays it and reveal the
  other. The helper loses the bond it funded.

## Security

This section covers Part 1. Part 2 lists its own problems.

### Assumptions

1. SHA-256 and RIPEMD-160 keep their generic preimage and second-preimage resistance against
   quantum adversaries.
2. A reorganization deeper than `VETO_BURIAL` blocks is infeasible.
3. A rescue transaction confirms within `T_PREIMAGE` blocks of first broadcast.
4. For preimage rescue by the holder: the public key is unknown to every other party until it
   is revealed.
5. For every eligible output whose key is on chain: some party notices each claim on it and
   submits a veto, and a veto is mined before the claim matures.
6. A rule that restricts ordinary signatures is in force. Without one, an attacker who sees the
   key in a reveal signs an ordinary conflicting spend.

The attacker knows the private key of every secp256k1 public key they have seen.

### Reused addresses depend on liveness

A preimage claim on an exposed key is valid unless it is vetoed. The safety of every reused
P2PKH, P2WPKH and P2SH-P2WPKH output is Assumption 5. The watcher is unpaid. The bond is the only incentive, and it goes to the miner.

A claim can be made at any later time. A reused address with no other rescue path depends on a
watcher permanently.

### Cancelling an honest claim

Anyone who knows a holder's public key can publish its x-coordinate on chain, for example in an
`OP_RETURN` output, and veto the holder's claim once the publication is 100 blocks deep. This
needs no quantum computer.

- **The holder loses the bond.** It is at least 100,000 sat, and `V / 1000` above 1 BTC: 1 BTC
  for a target of 1,000 BTC and 10 BTC for 10,000 BTC.
- **The holder loses the preimage path.** The key is on chain, so every later claim for the
  address is vetoable at once. With no other rescue path the output is unspendable once ordinary
  signatures are restricted.
- **The miner of the block that contains the veto receives the bond.**

A party that does not mine gains nothing and pays for the publication, 165 vbytes in the
simulation.[^sim] A miner, or someone colluding with one, gains. A miner can publish the key in
its own block, hold the veto back, and include it in a later block of its own. A key published
one block after the claim leaves 3,931 blocks before maturity. A pool with 0.1% of hash rate
mines at least one of them with probability 98%. If someone else broadcasts a veto first, the
next miner collects.

Collections of public keys held by wallet back ends and co-signers therefore acquire a price
of up to 0.1% of the value behind them. Without this mechanism such a party could do nothing to
the holder. No fix is known while exposure before maturity cancels a claim.

### Decoy claims

`t` is computed from the scriptPubKey alone, and `c` is checked only at rescue. Anyone who
knows only an address can post a bonded claim that names it, with an arbitrary `c`. The claim
can never be used. On chain it looks the same as a claim by an attacker who holds the key.
Publishing the key to veto it destroys the holder's own preimage path, as above. The holder's
response:

- **HD wallet with a Part 2 path**: do not publish the key. Complete an ancestry rescue before
  the claim matures. The simulation gives a window of 3,023 blocks.[^sim]
- **Non-HD wallet, before any restriction**: move the coins with an ordinary spend.
- **Non-HD wallet, after a restriction**: rescue at once with a claim that is already mature.
  Without one there is no safe response. Waiting loses the coins if the claim is real, and
  publishing the key freezes them.

The poster of a decoy loses the bond: 0.1% of the smallest output at the address, with the
100,000 sat floor. It stays locked permanently unless the claim is vetoed.

### Under-bonded and abandoned claims

The bond is checked only at rescue. A claim output of any value is a valid output. A claim
worth less than the bond for the smallest output at its target can never be used and need not
be vetoed. A veto of it pays only its value. Watchers must apply that filter.

Flooding with claims therefore costs 51 bytes of output and a dust value per claim. Abandoned
and superseded claims are permanent entries in the UTXO set.

### Large bonds

The bond on a target above 3,125 BTC exceeds the 3.125 BTC block subsidy. A veto of such a
claim is one transaction that pays more than the subsidy, which gives other miners a reason to
re-mine the block that contains it (fee sniping). See [open question 3](#open-questions).

### Keys known off chain

A key can be known to others without being on Bitcoin's chain: through an extended public key,
a signed message, or a spend on a fork of Bitcoin. About 111,000 addresses holding about 123,000
BTC have keys shown only on five other chains.[^census]

Anyone can make such a key vetoable by publishing its x-coordinate in a small transaction more
than `VETO_BURIAL` blocks before the claim matures. The same step handles a key that appears
only in a very large transaction, or in a block with a 64-byte coinbase, where no exposure can
be proven. The publisher pays and receives nothing. Nothing here shows that anyone will do it.

Until then only someone who knows the key can veto a claim made with it. A holder who is not
watching loses the coins.

### Forging and front-running

To use a secret seen in the mempool an attacker needs a mature claim output that commits to the
attacker's outputs. Creating one before the reveal requires the secret; the value `inner` that a
helper holds does not suffice. Creating one after the reveal requires `T_PREIMAGE` blocks.

### Wallet rules for Part 1

- **Keep one preimage claim per key outstanding.** The first rescue puts the key on chain, and
  any other claim for that key that is still immature can then be vetoed.
- **Check for exposure before making a claim.** This needs an index of the whole chain that
  finds 32 bytes at any offset. A light wallet must ask a server, which discloses the key.
- **A superseded claim loses its bond.** A claim whose committed outpoints have been spent can
  never be used. If it was mature when the key first appeared it cannot be vetoed either.
- **A helper can fund the claim**, and the outputs can repay it. The helper locks the bond for
  four weeks and loses it if the holder never completes the rescue or the claim is vetoed.

## Part 2: sketch, not proposed

This part is context. It shows one way to supply what Part 1 assumes: a restriction on ordinary
signatures, and a rescue path for wallets whose public keys are known. Its problems are
listed [below](#problems-of-this-part).

Additional constants: `T_ANCESTRY = 1008`, the minimum age of an ancestry claim;
`MAX_PATH_DEPTH = 8`; and the restriction height `H_R`, which is unset. `n` is the order of
secp256k1 and `G` its generator.

### Ancestry rescue

An **ancestry claim output** has the scriptPubKey `OP_3 OP_PUSHBYTES_32 <c>`. It has no minimum
value, names no target and has no veto mode. An input that spends one is valid only if its
scriptSig is empty, its witness stack is a single element `claims`, and:

1. the spend height is at least `H_R`;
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
index, hardened if `index >= 2^31`. Fail where BIP 32 declares the resulting key invalid. The
first index of every path MUST be at least `2^31` (hardened).[^hardened]

Let `x` be the x-coordinate of `k·G` after the last step. `mode` selects the proven key:

| `mode` | Proven x-coordinate |
|:--|:--|
| 0 | `x` |
| 1 | x-coordinate of `lift_x(x) + int(H("TapTweak", x))·G`, as in [BIP 86][bip86] |
| 2 | x-coordinate of `lift_x(x) + int(H("TapTweak", x \|\| merkle_root))·G`; `merkle_root` is present only in this mode |

Fail if the tweak is `>= n` or the result is the point at infinity. Any other `mode` is invalid.

The proven x-coordinates from all ancestry rescue inputs of a transaction form its **ancestry
key set**. Each path adds `depth + 1` to the transaction's signature operation cost as defined
in BIP 141.

### Restriction

In a block at height `H_R` or above, while validating a legacy input, every secp256k1 signature
check that succeeds against a public key `pk` MUST also satisfy at least one of:

- the scriptPubKey of the output being spent is in the transaction's covered set; or
- the x-coordinate of `pk` is in the transaction's ancestry key set.

Otherwise the transaction is invalid.

This applies to every ECDSA check by the `OP_CHECKSIG` and `OP_CHECKMULTISIG` families, to
BIP 340 checks in tapscript, and to the taproot key path, where `pk` is the output key. The
x-coordinate of an ECDSA public key is bytes 1 to 32 of its encoding.

- Legacy inputs with no successful signature check, such as a hash lock, are unaffected.
- Inputs that are not legacy inputs are outside this rule.
- Creating legacy outputs is not forbidden at any height. One created at or after `H_R` is
  spendable only through rescue.

### Deployment constraints

- The 32-byte version 3 program is undefined until this part is deployed and is spendable by
  anyone before then.
- A post-quantum signature scheme usable in P2MR outputs MUST be active before `H_R`. `H_R`
  MUST be at least `T_PREIMAGE` blocks after Part 1 is active and `T_ANCESTRY` blocks after this
  part is active.
- The set of rescue kinds is closed once `H_R` is locked in. Adding a kind later is a hard
  fork, as conduition observed.[^hardfork]
- Pre-signed transactions that spend legacy outputs become invalid from `H_R`.

### Problems of this part

**A disclosed extended public key gives a theft path with no warning.** Take any node of a
wallet's tree that has a hardened step below it. If that node's extended public key has been
disclosed, a quantum attacker computes the node's private key from it and forges an ancestry
claim for everything under the node. The claim names no target and cannot be vetoed. The coins
are taken `T_ANCESTRY` blocks later.[^sim] The holder's own choice of which parent to reveal
does not help, because the attacker chooses the parent.

- Safe to have exported: an account-level extended public key with only non-hardened steps
  below it, the usual export under BIP 44, 84 and 86. The hardened-first-step rule blocks it.
- Unsafe: any export above the account level, and BIP 48 style trees in which the shared
  cosigner key still has a hardened step below it.
- How often keys above the account level are exported is unknown.

**After a reveal, unswept siblings are lost with no veto.** A reveal puts the parent private
key and chain code on chain. Every output under that parent that is left unswept, or paid to
later, can be taken by anyone after `T_ANCESTRY` blocks. In the simulation a holder who
swept three of five outputs lost the other two, 90,000,000 of 150,000,000 sat, 1,009 blocks
after broadcasting the reveal.[^sim] Before the first reveal, claims must be mature for every
legacy output under the parent. Nagaev pointed out this requirement on 2025-07-25.[^hardfork]

**A revealed parent key works on other chains.** It exposes the keys for the same derivation
paths on forks of Bitcoin to classical attackers, with no quantum computer.

**Hardware signers would have to export private keys.** A `claims` blob contains a parent
private key and chain code, which current devices are designed never to release. A device
cannot check that every claim under the parent has matured first. No device was tested.

**Reveal censorship.** An attacker who keeps a reveal of either kind unconfirmed for `T` blocks
while confirming their own claim takes the coins. DropKick's condition for a miner with hash
rate share `h` to prefer including a reveal over censoring it for `d` blocks is

```
(1 - (1 - h)^d) · δ · v  >  h · v
```

where `v` is the value and `δ·v` the fee. For small `h` this requires `δ > 1/d`, an exclusive
minimum:[^dropkick] more than 0.099% of the value for `T_ANCESTRY` and 0.025% for `T_PREIMAGE`.
Here the outputs are fixed at claim time, and the fee can grow only through added inputs or a
child.

**Reorganizations around `H_R`.** Once a reveal has been seen, its key is public. If a
reorganization replaces a block below `H_R`, an ordinary signature is valid in the replacement
and the attacker spends there. A reveal first confirmed in block `H_R + w` is lost to a
reorganization of depth `w + 2`. In the simulation `w = 6`, the wait version 0.3.0 recommended,
survives depth 7 and is lost at depth 8; `w = 100` survives depth 101.[^sim] The loss is
everything under the revealed parent and the wait costs only time, so a wallet should let no
reveal confirm before `H_R + 100`, the depth Assumption 2 treats as final. The simulation found
no loss from a reorganization at claim maturity, and no wait is recommended there.

## Which outputs have a path

| Output | Preimage rescue (Part 1) | Ancestry rescue (Part 2) |
|:--|:--|:--|
| P2PKH, P2WPKH, P2SH-P2WPKH; key known to nobody else | Yes | If BIP 32 |
| The same; key on chain (address reuse) | Only if no veto is mined | If BIP 32 |
| The same; key known to another party off chain | That party can veto or claim | If BIP 32 |
| The same; key held by threshold ECDSA (MPC) | As the rows above | No |
| P2SH, P2WSH scripts, including multisig | No | If the signing keys are BIP 32 |
| P2TR single key, P2PK, bare multisig | No | If BIP 32 |
| P2TR, aggregated key (MuSig2, FROST) | No | No |

"If BIP 32" means the signing key descends from a parent private key through at least one
hardened step, the signer can release that private key, and no extended public key above the
hardened step has left the signer.

Cases with no path, or a weaker one than the table suggests:

- **Threshold ECDSA and MPC custody.** The output has no script. No single party holds a
  BIP 32 parent private key to reveal.
- **Hardware signers and HSMs that do not export private keys** have no ancestry path.
- **Lightning keys.** Commitment output keys are a basepoint tweaked by a per-commitment hash
  (BOLT 3), which is no BIP 32 step, and both peers know them. Channels must be closed before
  `H_R`. Funding key derivation differs between implementations and was not checked.
- **Scripts first used before BIP 32 existed** hold 1,806,048 BTC of exposed value, of which
  94% is P2PK.[^census]

How much value ancestry rescue reaches has not been measured. An output with no usable path is
unspendable from `H_R`.

## Related work

- **Lifeboat and Lifejacket** (Tadge Dryja)[^lifeboat] are a soft-fork commit-reveal design in
  which nodes keep a commitment set and the first valid commitment wins. **Shrinc-ray** (Dryja)
  describes "interactive claims", in which a later claim must disprove an earlier one, with a
  variant in which claims deposit coins. Dryja's recovery eras give holders of essential secrets
  two years before accidental secrets such as a public key are accepted.[^census]
- **DropKick** (conduition, 2026)[^dropkick] drops ordering in favour of a long consensus
  delay, proves commitment age with SPV-style openings, and allows aggregated commitments with
  salvage fees. This note uses its security model, its nested commitment and, for reveals, its
  fee condition.
- **BIP 32 ancestry as a rescue secret** is from Sattath and Wyborski (ePrint 2023/362).
  conduition proposed on 2025-07-25 to put a BIP 32 parent xpriv in the commitment, and worked
  out details with Boris Nagaev in the same thread.[^hardfork]
- **Commit-reveal origins.** A 1998 paper;[^cr1998] FawkesCoin (2014); Tim Ruffing on
  bitcoin-dev in 2018.

I have not found the exposure veto proposed before. Its closest relatives are Lifejacket's
non-inclusion proofs, of which it is the dual, Shrinc-ray's interactive claims, the optional
collateral challenge model of BIP-UQM,[^uqm] and the challenge windows of Contested Recovery
and evidence-graded settlement. The inclusion-proof technique is DropKick's. Corrections on
attribution are welcome.

## Open questions

1. Whether anything favours the veto over a snapshot list or a filter for keys on chain, given
   the sizes above. I have not found a reason.
2. The constants.
3. Whether the fee share of a vetoed bond should be capped, with the remainder burned, to
   remove the [large-bond](#large-bonds) incentive. The cost: the bribery argument then counts
   only the capped share. With a cap of one subsidy, suppression by payment costs less than the
   prize for targets above about 12,288 BTC at `h = 0` and 6,144 BTC at `h = 0.5`.
4. Whether the target should be named by a tag of `X` in place of `S`, so that the claim does
   not announce which address will reveal its key.
5. Relay policy for claims, vetoes and rescues, including pinning of a rescue by a large
   low-feerate input.
6. For Part 2: which parent nodes hardware signers export, how much value has a BIP 32 path,
   and whether Lightning funding outputs are rescuable.

## Reference implementation and simulation

[`reference.py`](reference.py) implements the rules of both parts except script execution.
`rescue_context` checks the empty-scriptSig rule when it is given a claim input's scriptSig.
Figures in this note that are neither cited nor taken from the simulation are computed by its
self-tests, which also write [`test-vectors.json`](test-vectors.json).

[`simulation/`](simulation/) runs adversarial scenarios against `reference.py`. Each scenario
quotes the sentence of this note that it tests. Its output is
[`simulation/results.md`](simulation/results.md).

## Footnotes

[^lifeboat]: <https://github.com/adiabat/lifeboat/blob/0ac1d0e1999530cbbf291a6513ab16144624432e/lifeboat.md>,
    section "Known key distinguisher". Shrinc-ray is `shrincray.md` at the same commit.

[^dropkick]: <https://conduition.io/bitcoin/dropkick/>, sections "Parameters" and the appendix.

[^waystone]: <https://github.com/BitcoinWaystone/bips/pull/2>.

[^cr1998]: <https://doi.org/10.1145/302350.302353>, cited in the DropKick article.

[^xor]: Graf and Lemire, "Xor Filters: Faster and Smaller Than Bloom and Cuckoo Filters", ACM
    Journal of Experimental Algorithmics 25 (2020), <https://arxiv.org/abs/1912.08258>.

[^sim]: [`simulation/results.md`](simulation/results.md), scenarios 2 (orphaning), 6 (extended
    public keys), 7 (partial sweeps), 8 (reorganizations) and 12 (sizes).

[^digest]: A claim output's outpoint depends on the transaction that creates it, which contains
    the commitment.

[^noexpiry]: If anyone could spend an old claim output, an attacker could destroy one whose
    secret has just been revealed in the mempool and race the holder with a fresh one.

[^hardened]: A non-hardened child's parent private key can be computed from the child private
    key and the parent's extended public key.

[^depth]: An inner node of the transaction Merkle tree is 64 bytes and hashes the same way as a
    transaction (CVE-2017-12842), so a fabricated transaction could be "proven" one level below
    a 64-byte transaction. The coinbase's null outpoint cannot appear inside a hash, so its
    branch length is the depth of the tree.

[^hardfork]: "Against Allowing Quantum Recovery of Bitcoin", bitcoin-dev, July and August 2025,
    <https://gnusha.org/pi/bitcoindev/4wCyWdzfJTskjdcX3WSpbV53KAhAc_CwqS-65RAA9cD1lcttvdFgG4LPY1U8YRlcJrPJMAc_aR_d4uLiUxMypdxmoMAhN5WDlCByp1mWHnM=@proton.me/>.

[^uqm]: bitcoin-dev, 2026-12-06,
    <https://gnusha.org/pi/bitcoindev/1caf9ec6-47eb-4c8a-91c5-746a346f4cafn@googlegroups.com/>.

[^census]: Block 975,019: duncan0k's census, <https://delvingbitcoin.org/t/3088> (P2PKH
    1,162,511 BTC and P2WPKH 2,137,832 BTC with the key on chain), and the same author's
    breakdown in <https://delvingbitcoin.org/t/3099> (12,941,835 BTC in hashed outputs with
    nothing found on chain), a thread that opens with Dryja's recovery eras. Fork-only exposure:
    shridlock, 123,091 BTC on 111,152 addresses at block 980,869,
    <https://delvingbitcoin.org/t/3834>. Pre-BIP 32 figure: Faycal,
    <https://delvingbitcoin.org/t/3637>, block 978,959.

[bip32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
[bip86]: https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki
[bip141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
[bip340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[bip341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[bip361]: https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
