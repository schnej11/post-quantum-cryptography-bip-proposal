# Outreach drafts

These are drafts. None has been posted.

- Rewrite each text in the poster's own words before posting.
- Re-check every link, commit id and line reference against the upstream pull requests on the
  day of posting. The drafts were written against the commits they name, and the upstream text
  is still moving.
- Replace each `[link]` with a link to the file it refers to.

| Draft | Where | Status |
|:--|:--|:--|
| [H1](#h1-issue-on-bitcoin-hashstonebips) | Issue on bitcoin-hashstone/bips | **Do not file until the 19 candidate rows have been run against the C library** |
| [W1](#w1-review-comment-on-bitcoinwaystonebips-pr-2) | Review comment on BitcoinWaystone/bips PR 2 | Draft |
| [W2](#w2-review-comment-on-bitcoinwaystonebips-pr-1) | Review comment on BitcoinWaystone/bips PR 1 | Draft |
| [W3](#w3-issue-on-bitcoinwaystonebips) | Issue on BitcoinWaystone/bips | Draft |

## H1. Issue on bitcoin-hashstone/bips

**Do not file until the 19 candidate rows have been run against the C library** (libsecp521r1 at
the commit Hashstone's Core PR uses). The result decides whether this is a report that the
vectors are incomplete or a report that an implementation accepts malleable signatures. Once
the run is done, replace the "Not tested" paragraph with its result.

> **bip-p521-schnorr: vectors do not detect a verifier that ignores reserved point bits or bits 521–527 of s**
>
> Tested at `811d34e` (PR 5): `bip-p521-schnorr/reference.py` and `test-vectors.csv`.
>
> I modified `reference.py` in two ways and re-ran the 27 vectors.
>
> 1. `decode_point` ignores reserved bits 1–6 of byte 0: 27 of 27 still pass.
> 2. `s` is read as its low 521 bits: 27 of 27 still pass, and a valid signature with `s + 2^521` or
>    `s + 2^527` is accepted.
>
> Rows #6 and #11 (reserved bit set) do not catch (1) because the challenge hashes the raw `r` and `pk`
> bytes. The relaxed verifier computes a different `e` and rejects anyway. A row that catches it has to
> be signed over the non-canonical bytes.
>
> Attached: 19 rows in the CSV's format (reserved bits 1–6 of the public key, the same for R, and
> `s + 2^b` for b = 521..527). The unmodified reference rejects all 19. The relaxed verifier accepts
> all 19. Scripts: [link]
>
> Not tested: libsecp521r1 and the Core, rbitcoin and libbitcoin branches. I have not found an
> implementation that accepts these.
>
> If useful I can send a PR against `gen_vectors.py` so that the CSV still regenerates byte for byte.

## W1. Review comment on BitcoinWaystone/bips PR 2

> **bip-waystone: is control byte 0x50 invalid, or only never assigned?**
>
> At `e656aab` the rationale says a leaf version "still cannot be 0x50, which would be ambiguous with
> the annex." The Specification has no rule that rejects it.
>
> As specified, an output can commit to a leaf with version 0x50, and then:
>
> - witness `<script> <control block>`: the control block is taken as the annex and the spend fails;
> - witness `<script> <control block> <annex>`: only the last element is removed, 0x50 is an undefined
>   leaf version, and the spend succeeds.
>
> If the sentence is a constraint on which versions later soft forks may define, saying so would settle
> it. If 0x50 is meant to be invalid, the Specification needs the rule.
>
> Two vectors that differ between the readings (`leaf_version_50`, `leaf_version_50_with_annex`): [link]

## W2. Review comment on BitcoinWaystone/bips PR 1

> **bip-wayscript: SHRINCS component cost for a short signature; scope of the 6,000-byte limit**
>
> At `411ae09`.
>
> 1. "A SHRINCS component costs the size of its component signature, which is what remains of *sig*
>    after the hash type byte and the other components' signatures." When *sig* is shorter than the hash
>    type byte plus the fixed-size components, nothing remains. The footnote mentions a cost that is
>    "zero or negative". Is the cost the signed difference, so that the total can be negative and raise
>    the budget, or is it floored at 0? Validity is the same, since such a signature fails in step 3,
>    but the failing rule and the budget differ. With key type 0x43 and a 1-byte signature the first
>    reading gives cost −14 and failure on the *key_data* size; the second gives 181 and failure on the
>    budget. Writing the formula in step 2 would settle it.
>
> 2. The abstract says the document "allows witness elements of up to 6,000 bytes". The rule limits
>    only elements of the initial stack. The script, control block and annex are not limited, so a
>    7,001-byte annex is valid. Suggest "stack elements" in the abstract.
>
> Vectors for both (`key_data_43_short_nonempty_sig`, `annex_7001_bytes`): [link]

## W3. Issue on BitcoinWaystone/bips

> **Independent Python implementation of P2MR/Wayscript validation with 220 vectors, offered for cross-checking**
>
> Both drafts list test vectors as to be done. I wrote a Python implementation from the Specification
> sections (`411ae09`, `e656aab`, `32ad551`; BIP363 at `19e3902`) and 220 vectors (107 valid, 113
> invalid) covering each item under "Test vectors must include" in bip-wayscript: [link]
>
> Limits:
>
> - They have not been run against any other implementation. A misreading of the text would be in both
>   the code and the vectors.
> - No conditionals, CLTV or CSV. Scripts that use them are refused, not judged.
> - The SHRINCS vectors depend on `shrincs.py` at the commit above.
>
> What would help me most: if someone runs them against the Core branch, I would like to know every
> disagreement. Each vector has the transaction, the prevouts, the expected result and intermediate
> values (leaf hash, root, per-check cost, message fields, per-component result), so a mismatch can be
> located.
>
> I am not asking for these to be merged. If another format (for example Core's
> `script_assets_test.json`) or licence is easier to use, I can convert. The files are CC0-1.0.
