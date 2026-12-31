<!--
Draft reply, not posted. Where: Delving Bitcoin topic 3099, "Post Quantum Recovery Framework"
(https://delvingbitcoin.org/t/3099), as a reply in the existing thread. To be rewritten in the
poster's own words. Re-check every number against rescue-claims.md on the day of posting.
-->

Hi Tadge,

A question on the item Lifejacket leaves open: "TODO - write about public keys known but not
seen in the blockchain. Maybe commit some kind of blob of them somewhere."

One rule for it: a key counts as known once someone publishes it on chain and shows where. I
wrote that up as a challenge. A pubkey-only claim is an output that names its address by a
20-byte tag and holds a bond of 0.1% of what it will move, 100,000 sat at least. Until it
matures (4,032 blocks), anyone can cancel it with the public key and a Merkle proof against a
header that the key's 32-byte x-coordinate appears in a transaction at least 100 blocks deep.
Nodes need headers and no record of keys.

What it costs:

1. Safety of reused addresses becomes a liveness assumption: someone submits the proof and a
   miner includes it within four weeks. An index or filter gives it by rule. duncan0k's census
   has about 3.3M BTC in reused P2PKH and P2WPKH.
2. Anyone who holds a holder's pubkey can cancel that holder's honest claim with no quantum
   computer. The holder loses the bond and the miner of that block is paid it, so a miner who
   learns the key profits. A non-HD wallet is then frozen once EC spending is restricted. I see
   no fix.
3. Anyone who knows only the address can post a decoy claim that the holder cannot tell from a
   real one.
4. No aggregation: one output and one bond per address.

Two things I could not work out:

- How large is the index or filter really? A Bloom filter at 0.1% false positives is about
  180 MB per 100 million keys, but I have no count of keys. If it is a few hundred MB I assume
  the trade above is bad, and the part worth keeping is "publish the key on chain, then it
  counts" as the way off-chain keys enter the filter.
- Was this discussed and dropped? I found Shrinc-ray's interactive claims and Boris's one-time
  scan.

Proof format, a Python checker with vectors and a simulator (no node code, not reviewed by
anyone):
https://github.com/schnej11/post-quantum-cryptography-bip-proposal/blob/main/rescue-claims/rescue-claims.md

I am not proposing a BIP, and I am not arguing for or against restricting EC spending.

Jake
