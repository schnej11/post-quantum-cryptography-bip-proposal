# Registering a key as known: a rule for keys that are public but not on chain

Status: short note for discussion. Licence: BSD-3-Clause.
Author: Jake Schneider <jacobnealschneider@gmail.com>

## The gap

Lifeboat lets the holder of a single-key hashed output spend with the public key alone, on the
assumption that nobody else knows the key. The rule must refuse keys that are already public.
For keys shown on chain, a list or filter built from the chain does this; the
[scan](../census/README.md) in this repository puts its size between a few megabytes and about
2 GB depending on what is recorded.

Some keys are public without being on chain: keys derived from a disclosed xpub, keys given to
a payment processor or a watch-only service, keys in a leaked database, keys shown only on a
fork of Bitcoin. Lifejacket leaves this open: "TODO - write about public keys known but not
seen in the blockchain. Maybe commit some kind of blob of them somewhere."[^lifeboat]

No list built from the chain contains these keys. A quantum attacker who has one can use the
public-key path against it.

## The rule

A key becomes known to consensus when someone publishes it on chain in a defined position.

1. **Format.** An output whose scriptPubKey is `OP_RETURN <tag> <key>`, with a fixed 4-byte tag
   and a 33-byte compressed or 65-byte uncompressed key. Nothing else in the transaction
   matters. Anyone can publish any key.
2. **Effect.** From the block that confirms it, the key's HASH160 is in the known-key set, for
   every output form that commits to it (P2PKH, P2WPKH, P2SH-P2WPKH).
3. **Cut-off.** Registrations count if they confirm before the public-key path opens. A node
   building the set scans only tagged outputs, so the cost is one pass over `OP_RETURN` outputs
   in a bounded range of blocks.

After registration the holder still has the path that needs a secret no one else has, such as
a BIP 32 parent key. A holder with no such secret loses the output, exactly as if the key had
been shown by a spend.

## What it costs

- **Anyone who knows a key can close its holder's public-key path.** This is the purpose of
  the rule and also its harm: a counterparty, a wallet vendor or an exchange can do it to a
  customer. The same party, with a quantum computer, could take the coins instead, so the rule
  removes no safety the holder had. It does remove the holder's access if they have no other
  path.
- **Someone has to do it.** The rule protects a key only if a party who knows it publishes it
  before the cut-off. A holder whose xpub has leaked can register their own funded addresses,
  or move the coins. Nobody is paid to register a stranger's key.
- **One registration per key.** A disclosed xpub covers an unbounded number of child keys.
  Registering the funded ones costs about 49 vbytes each, as one more output of a
  transaction. Registering the xpub itself, with
  consensus deriving children, would need a rule for which children count; I have not worked
  one out.
- **It is a tagged data output.** It adds no UTXO entries, since `OP_RETURN` outputs are
  unspendable.

## Registration after the cut-off

If public-key spends are made by commit, delay and reveal, a registration that confirms during
the delay can cancel the pending spend. That is the veto of
[`rescue-claims.md`](rescue-claims.md) with a defined position in place of a Merkle proof, and
it brings the same costs: the holder's safety depends on someone watching, and a hostile
registration during the delay costs the holder a commit. I would leave it out unless the
cut-off alone proves too rigid.

## Questions

1. Is a cut-off acceptable, given that keys leak after it too?
2. Should registration require a fee or burn, to limit use against others? A griefer who knows
   the key has, by assumption, as much standing as the attacker the rule defends against.
3. Is there a workable rule for registering an xpub once?

[^lifeboat]: Tadge Dryja, <https://github.com/adiabat/lifeboat/blob/0ac1d0e1999530cbbf291a6513ab16144624432e/lifeboat.md>,
    section "Known key distinguisher".
