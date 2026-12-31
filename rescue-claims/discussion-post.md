Subject: Challenging hashed-key rescue claims with a proof of exposure instead of a known-key index?

Hi Tadge, conduition, all,

A question about the known-key distinguisher, for the authors of Lifeboat/Lifejacket and DropKick.

Lifejacket says its likely hardest implementation problem is that "all nodes must be able to
tell" whether a public key has been seen, and lists an address index, a filter, or a sorted tree
with non-inclusion proofs. In the July 2025 thread Boris suggested a one-time scan at fork time.

Has this alternative been considered and rejected? I could not find it.

* A hashed-key (bare pubkey) claim is a UTXO that names its target address by a 20-byte tag and
  must hold a bond of at least 0.1% of the value it will move.
* Until it matures (4,032 blocks), anyone can cancel it by supplying the public key and a Merkle
  proof against headers that the key's 32-byte x-coordinate appears in a confirmed transaction:
  scriptPubKey, scriptSig, witness or OP_RETURN. The proof includes the coinbase and its branch,
  which fixes the tree depth.
* The exposure must be 100 blocks deep and below the claim's maturity height, so an honest
  reveal cannot be used against the claim it depends on.
* The cancelled claim's value goes to fees. Nobody is paid for cancelling.

Consensus then needs headers and no record of keys. I think the costs are serious, and I would
like to know whether they are disqualifying:

1. It is a challenge game. A claim on a reused address is valid unless someone who is watching
   submits the proof and a miner includes it within four weeks. With an index those coins are
   safe by rule. By duncan0k's census that is about 3.3 million BTC in reused P2PKH and P2WPKH.
   Holders without a BIP 32 path must watch indefinitely.
2. The only inclusion incentive is the bond. Applying DropKick's condition with d = 3,932, a bond
   of 1/1000 clears the exclusive minimum 1/d, but only for miners below about 0.1% of hash rate.
   A claimant who mines recovers the bond in proportion to hash rate.
3. Anyone who knows a holder's public key, with no quantum computer, can publish it and cancel
   the holder's claims. For a non-hierarchical wallet that makes the coins unspendable once EC
   spending is restricted. I do not see a fix while exposure cancels a claim.
4. Claims must be individually visible and spendable, so DropKick's aggregated commitments are
   lost. Each address needs its own output and bond.

The exposure-proof format, a Python reference and vectors are here, inside a longer draft that
also writes out a BIP 32 xpriv kind and uses the nested commitment from DropKick's salvage fees:

https://github.com/schnej11/post-quantum-cryptography-bip-proposal

What exists: a Python reference of the rules without script execution, with self-tests. There
is no node implementation and no external review. I am not arguing for or against restricting EC
spending.

If this was already discussed and dropped, a pointer would be enough.

Thanks,
Jake
