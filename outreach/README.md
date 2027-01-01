# Texts for upstream

Final texts, not yet posted. Checked against the upstream pull requests on 2026-12-31:
BitcoinWaystone/bips PR 1 at `4e627ca`, PR 2 at `e656aab`, PR 3 at `32ad551`;
bitcoin-hashstone/bips PR 5 at `811d34e`. If a pull request has moved since, re-check the
quoted sentences before posting.

Suggested order: H2, then H1, then W1 and W2, then W3 a few days later, then the forum reply in
[`../rescue-claims/discussion-post.md`](../rescue-claims/discussion-post.md) about a week in.
C1 is independent of the others and can go at any time.

| Text | Where |
|:--|:--|
| [H1](#h1) | New issue on bitcoin-hashstone/bips |
| [H2](#h2) | New issue on bitcoin-hashstone/bips |
| [W1](#w1) | Review comment on BitcoinWaystone/bips PR 2 (bip-waystone) |
| [W2](#w2) | Review comment on BitcoinWaystone/bips PR 1 (bip-wayscript) |
| [W3](#w3) | New issue on BitcoinWaystone/bips |
| [C1](#c1) | Reply in Delving Bitcoin topic 3088 (duncan0k's census) |

## H1

Title: **bip-p521-schnorr: test vectors don't pin rejection of reserved point bits or the high bits of s**

Looked at PR 5 at `811d34e` (`bip-p521-schnorr/reference.py` and `test-vectors.csv`).

I changed `reference.py` in two ways and re-ran the 27 vectors:

1. `decode_point` ignores reserved bits 1–6 of byte 0. All 27 still pass.
2. `s` is read as its low 521 bits. All 27 still pass, and a valid signature with `2^521` or
   `2^527` added to `s` is then accepted.

Rows 6 and 11 (reserved bit set) don't catch the first change, because the challenge hashes the
raw `r` and `pk` bytes: the relaxed verifier computes a different `e` and rejects anyway. A row
that catches it has to be signed over the non-canonical bytes.

Here are 19 rows in the CSV's format that do: reserved bits 1–6 of the public key, the same for
R, and `s + 2^b` for b = 521..527. The unmodified reference rejects all 19 and each relaxed
verifier accepts the ones aimed at it.

- Rows: https://github.com/schnej11/post-quantum-cryptography-bip-proposal/blob/main/waystone-hashstone-comparison/results/out_p521_hs_candidate_vectors.csv
- Script that makes them: https://github.com/schnej11/post-quantum-cryptography-bip-proposal/blob/main/waystone-hashstone-comparison/scripts/p521_hs_missing_vectors.py

To be clear, this is not a bug report. libsecp521r1 at `0b8f672835` rejects all 19, and agrees
with `reference.py` on 20,088 random cases that include these encodings
(https://github.com/schnej11/post-quantum-cryptography-bip-proposal/tree/main/waystone-hashstone-comparison/c-check).
I did not run the Core, rbitcoin or libbitcoin branches.

Happy to send a PR against `gen_vectors.py` that adds the rows and keeps the CSV regenerating
byte for byte, if that's wanted.

## H2

Title: **bip-tapscript-c2: the reference implementation commit charges 160/750 for SHRINCS, the text says 250/1,000**

The Reference implementation section names `643704dc72` of `hashstone-c2-p521`. At that commit
`src/script/script.h` has `VALIDATION_WEIGHT_SHRINCS_STATEFUL{160}` and
`VALIDATION_WEIGHT_SHRINCS_STATELESS{750}`. The text (step 3 of the signature check, since
`1b9d8fa`) says 250 and 1,000.

The effect: I built a small `VerifyScript` harness on that commit and ran the 200 published
vectors. 198 agree. #38 and #40 are accepted, and the file says they fail. With the two
constants changed to 250 and 1,000 all 200 agree. A minimal case is one 548-byte stateful
signature checked four times with a budget of 999.

I couldn't find a public branch with the new charges, so I assume the vectors were made with a
newer tree than the one named. If so this only needs the commit id in the BIP updated (and the
branch pushed).

While at it I wrote a Python implementation from the text and 780 more vectors in the same JSON
format, aimed at rules the 200 don't pin (most of the OP_SUCCESS set, the 1,000-element limits,
CODESEPARATOR positions, the secp256k1 and 0xc0 charges, P2MR control-block rules). With the
constants patched, Core agrees with all 980 on validity. One error string differs: for an empty
key with the budget exactly used up, the text fails on the empty key (step 1) and Core fails on
the budget, because it charges first. Validity is the same.

Everything, including the harness and the two-line patch:
https://github.com/schnej11/post-quantum-cryptography-bip-proposal/tree/main/tapscript-c2-vectors

Limits: the harness calls `VerifyScript` directly, so no policy, block validation or activation
logic is exercised, and I didn't run the branch's own test suite.

## W1

**Is leaf version 0x50 invalid, or just never assigned?**

At `e656aab` the rationale says of the leaf version: "It still cannot be 0x50, which would be
ambiguous with the annex." I can't find a rule in the Specification that rejects it.

As written, an output can commit to a leaf with version 0x50, and then:

- witness `<script> <control block>`: the control block is taken as the annex, and the spend
  fails;
- witness `<script> <control block> <annex>`: only the last element is removed, 0x50 is an
  undefined leaf version, and the spend succeeds.

If the sentence is meant as a constraint on which versions a later soft fork may define, saying
so would settle it. If 0x50 is meant to be invalid, the Specification needs the rule.

Two vectors that come out differently under the two readings (`leaf_version_50`,
`leaf_version_50_with_annex`):
https://github.com/schnej11/post-quantum-cryptography-bip-proposal/blob/main/wayscript-vectors/test-vectors.json

## W2

**Three small questions on the text: SHRINCS cost for a short signature, the 6,000-byte limit, pushes in unexecuted branches**

At `4e627ca`.

1. "A SHRINCS component costs the size of its component signature, which is what remains of
   *sig* after the hash type byte and the other components' signatures." When *sig* is shorter
   than the hash type byte plus the fixed-size components, nothing remains, and the footnote
   mentions a cost that is "zero or negative". Is the cost the signed difference, or floored at
   0? Validity is the same either way, since such a signature fails later, but the rule that
   fails and the budget differ. With key type 0x43 and a 1-byte signature I get cost −14 and a
   failure on the *key_data* size under the first reading, and cost 181 and a budget failure
   under the second. Writing the formula into step 2 would settle it.

2. The abstract says the document "allows witness elements of up to 6,000 bytes". The rule
   limits elements of the initial stack only. The script, control block and annex aren't
   limited, so a 7,001-byte annex is valid. Maybe "stack elements" in the abstract.

3. "The 520-byte limit on pushes in the script is unchanged" doesn't say whether a push in an
   unexecuted branch counts. Bitcoin Core applies the limit there too, and I assumed the same,
   but a reader working from the text alone could go the other way, and the two readings give
   different validity.

Vectors for each (`key_data_43_short_nonempty_sig`, `annex_7001_bytes`,
`cond_unexecuted_push_521`):
https://github.com/schnej11/post-quantum-cryptography-bip-proposal/blob/main/wayscript-vectors/test-vectors.json

## W3

Title: **Python implementation of P2MR/Wayscript validation with 556 test vectors, for cross-checking**

Both drafts list test vectors as still to do. I wrote a Python implementation from the
Specification sections (bip-wayscript at `411ae09`, bip-waystone at `e656aab`, the secp521r1
draft at `32ad551`, BIP 363 at `19e3902`) and 556 vectors, 255 valid and 301 invalid, covering
each item under "Test vectors must include" in bip-wayscript and the BIP 342 opcodes:

https://github.com/schnej11/post-quantum-cryptography-bip-proposal/tree/main/wayscript-vectors

I checked the diff from `411ae09` to the current `4e627ca` and saw only rationale changes, so I
believe the vectors still apply.

What they are worth:

- A second implementation written separately agrees on all 556, including every signature
  message. Of 252 deliberate one-rule changes to it, the vectors catch 241; the README lists
  the other 11 and why no vector can tell them apart.
- Neither implementation has been run against the Core branch. Both use your secp521r1
  reference and `shrincs.py` for signature checks, so a mistake there would not show up.
- Where the text was silent I followed Bitcoin Core's P2WSH behaviour. The README lists those
  places.

What would help most: if someone runs them against the Core branch, I'd like to hear about
every disagreement. Each vector carries the transaction, the prevouts, the expected result and
intermediate values (leaf hash, root, cost per check, message fields, result per component), so
a mismatch should be easy to place.

I'm not asking for these to be merged. If another format (Core's `script_assets_test.json`,
say) is easier to use, I can convert. The files are CC0-1.0.

## C1

Where: Delving Bitcoin topic 3088, "How much BTC sits behind keys or scripts already on chain
(block 975,019)" (https://delvingbitcoin.org/t/3088), as a reply. Not posted. Re-check the
numbers against `census/README.md` on the day of posting.

Hi duncan0k,

I ran your census a third way, from the AWS public transaction dataset instead of a node, at
975,019. Unspent amounts and UTXO counts for P2PKH, P2WPKH, P2SH, P2WSH and P2TR equal yours to
the satoshi, and the transaction count is the same.

Exposed amounts differ in three places:

1. P2PKH is 110.88301550 BTC lower here. As I read it, your key table stores HASH160(key) and the
   P2SH-P2WPKH script hash of the key in one set, without the form. A P2PKH output whose 20
   bytes are the P2SH-P2WPKH script hash of a shown key, where the same 20 bytes are also
   funded as P2SH, then counts as exposed. I find 445 such programs. No key hashing to them is
   shown. After them the P2PKH difference is 0 sat.
2. P2SH is 14.19 BTC lower here, the same match in reverse (104 programs), with 40,000 sat I
   can't explain.
3. P2WSH is 109.51484963 BTC higher here, which is sorukumar's 109.51 from #5. I didn't list
   the scripts, so that rests on the two figures agreeing.

P2WPKH is 316,205 sat higher here after the same match, unexplained.

Is item 1 intended? The outputs are payments to the wrong address type. Whether they can be
spent at all I haven't checked.

Method, scripts and the full table:
https://github.com/schnej11/post-quantum-cryptography-bip-proposal/tree/main/census

The dataset was not checked against a node, and its block 982,106 is not the block on chain,
so figures after that height carry a small error; those at 975,019 don't.

Jake
