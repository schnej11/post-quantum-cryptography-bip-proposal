Subject: [BIP Draft] Anchored Rescue: a concrete rescue protocol for BIP 361

Hi all,

BIP 361 says legacy spends should eventually require a "quantum-safe rescue protocol" and leaves
the protocol open. I've written a draft that tries to fill that gap with something small enough
to review. I'd like to know where it breaks before asking for a number.

Draft, reference code and test vectors: https://github.com/schnej11/post-quantum-cryptography-bip-proposal

The short version:

* A holder publishes an "anchor": a witness v3 output carrying a hash commitment to a secret, to
  the legacy outpoints being rescued and to the outputs of the rescue transaction. After the
  anchor has aged, the holder spends it alongside the legacy outputs and reveals the secret.
  Someone who learns the secret from the reveal has no anchor old enough to use it.

* Anchors are plain UTXOs. Their age is the coin height nodes already store. There is no new
  index and no new cryptography: validation is SHA-256, HASH160, HMAC-SHA512 and point
  multiplication.

* Two kinds of secret:

  - Preimage: the public key behind a single-key hashed output (P2PKH, P2WPKH, P2SH-P2WPKH). The
    anchor names its target and carries a bond. Anyone can cancel it, and take the bond, by
    showing SPV-style against headers that the key's x-coordinate was on chain before the anchor
    matured. That is
    how reused addresses are kept out without an index of every key ever revealed.

  - Ancestry: a BIP 32 parent private key above a hardened step, revealed in the clear. This
    works for scripts, P2TR and reused addresses, and keeps m-of-n policies intact since every
    signature check needs its own claim. The cost is that the holder has to sweep everything
    under that parent within the delay window, since the parent becomes public. It is only
    valid from Phase B onward.

* It also writes down exact consensus rules for BIP 361's Phase A and Phase B, since the rescue
  rule has to hang off something precise.

What it does not do: it cannot rescue exposed keys with no hardened BIP 32 ancestry (early P2PK,
reused non-HD addresses), scripts with non-HD keys, or aggregated keys (MuSig2/FROST). Those stay
frozen after Phase B under this draft, and the document says so. It takes no position on
Hourglass or on what should happen to those coins.

Things I'm least sure about and would most like feedback on:

1. The delays (1008 blocks for ancestry, 4032 for preimage) and the 100,000 sat bond.
2. Whether revealing the parent xpriv is acceptable given the sweep requirement, versus waiting
   for a ZK proof of derivation.
3. Keys that are known off chain (leaked xpubs, signed messages), where the veto cannot help.
   This is described in the Security section.
4. Using witness v3 for anchors.
5. Anything in the commit/reveal threads on this list or on Delving that already covers this
   ground. I've cited what I know of; if I've missed prior work, please point me at it.

I'm not proposing activation parameters. The draft only becomes relevant if a post-quantum
signature scheme and something like BIP 361 move forward.

Thanks,
Jake
