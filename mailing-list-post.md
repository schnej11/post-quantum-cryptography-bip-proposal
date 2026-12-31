Subject: A stateless "known-key distinguisher" for commit/reveal rescue, and a written-out spec

Hi all,

This is about rescue of unmigrated coins, not about the output type or the signature scheme.

Lifejacket's write-up says its hardest implementation problem is the known-key distinguisher:
nodes have to know whether a public key has already been seen, so that a hashed-address rescue
(where the secret is the public key) is refused for reused addresses. The options listed there
are an address index, a filter, or an accumulator. The rate-limit thread on Delving reached the
same wall from another direction: an exposed-key index cannot be rebuilt from the UTXO set, so
pruned nodes would need a committed snapshot.

I'd like to put forward a different answer and get it attacked: don't have nodes know. Let
anyone prove it.

* The hashed-address commitment is an unspent output that names its target (a 20-byte tag of the
  scriptPubKey) in the clear and must be worth at least a fixed bond to be used.
* Until it matures, anyone can spend that output, and keep the bond, by supplying the public key
  and an SPV-style proof against headers that the key's 32-byte x-coordinate appears somewhere in
  a confirmed transaction: scriptPubKey, scriptSig, witness or OP_RETURN, any encoding. The proof
  always includes the coinbase and its branch, which pins the tree depth (CVE-2017-12842).
* Exposure has to be buried 100 blocks and has to predate the commitment's maturity, so an
  honest reveal copied out of the mempool cannot be used to cancel the commitment that authorized
  it.

Nodes need headers and nothing else. Matching the x-coordinate means the cross-format cases
(P2PKH that looks hash-only but whose key was shown through P2WPKH, P2TR or P2PK) are caught by
the same rule. Keys shown only on a fork can be brought in by anyone: publish them in an
OP_RETURN, then veto.

To check that this holds together I wrote the whole thing out as consensus rules with a Python
reference and test vectors:

https://github.com/schnej11/post-quantum-cryptography-bip-proposal

The rest of the design is deliberately not new, and I'd rather be told where I've misread the
prior work than be credited for it:

* The security model is DropKick's: no ordering of commitments, a long consensus delay, and
  DropKick's fee argument against censorship. So it inherits DropKick's weakness against
  sustained miner censorship and eclipse, which Lifeboat does not have.
* Commitments are UTXOs (the "UTXOs" option in the DropKick article) and are not aggregated,
  because the veto needs each one to be visible and spendable. That costs DropKick's aggregators.
* The commitment fixes the legacy outpoints and the outputs instead of certifying a PQ key. Less
  flexible than DropKick, but it needs only hashing and does not depend on which signature
  scheme is chosen.
* The second rescue kind is Lifejacket's BIP 32 pre-key in its plainest form: the parent private
  key above a hardened step, in the clear, valid only once EC spending is restricted, with a
  one-week delay against a four-week delay for the hashed-address kind. The hashed-address
  commitment names its target, so a holder who has the seed can see a hostile claim made with a
  leaked xpub and overtake it. That is meant to give the "essential before accidental" ordering
  of the recovery-eras idea without a fixed era.
* Script outputs are only rescuable through the BIP 32 kind, one claim per signature check, so
  m-of-n stays m-of-n.

It also writes down rules for BIP 361's two phases, because the rescue rule has to attach to
something exact. I'm not arguing for or against a freeze here. If there is never a restriction
on EC spending, none of this is needed.

Where I most expect it to be wrong:

1. The bond (100,000 sat). It pays for a veto whose exposing transaction is small. A key that
   appears only inside a very large transaction is expensive to veto; a midstate-based proof
   would fix that and I haven't specified one.
2. The 20-byte target tag. A multi-target quantum search for a colliding tag is around 2^66. It
   yields a cancelled commitment, not coins, but it's the thinnest margin in the design.
3. Griefing: someone who knows a holder's key off chain can publish it and cancel their
   commitments without having a quantum computer. The holder loses the hashed-address path, not
   the coins, and keeps the BIP 32 path if they have one.
4. Whether clear-text xpriv reveal is acceptable at all, given the sweep-everything requirement,
   compared with the ZK derivation proofs that are now down to tens of kilobytes.
5. Whether anything here conflicts with where the output-type design is heading.

I have not requested a BIP number and don't intend to until this has been through discussion.

Thanks,
Jake
