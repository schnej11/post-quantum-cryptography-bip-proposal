# Waystone/Wayscript vs Hashstone (tapscript-c2): technical comparison and P-521 Schnorr differential

All results below were produced from the following revisions, read with `git show <ref>:<path>` and
copied into this directory before anything was run.

| Proposal | Document | Ref | Commit |
|---|---|---|---|
| Waystone | `bip-wayscript.md` | `pr/1` | `411ae09` (2026-12-30) |
| Waystone | `bip-waystone.md` | `pr/2` | `e656aab` (2026-12-30) |
| Waystone | `bip-schnorr-secp521r1.md`, `reference.py`, `test-vectors.csv`, `point-test-vectors.csv` | `pr/3` | `32ad551` (2026-12-30) |
| Hashstone | `bip-tapscript-c2.md`, `test-vectors.json`, `bip-p521-schnorr.md`, `reference.py`, `test-vectors.csv` | `pr/5` | `811d34e` (2026-12-28) |
| Hashstone (earlier design) | `bip-checkshrincs.md` | `pr/3` | `98761c1` (2026-12-15) |
| BIP360 / BIP363 | `bip-0360.mediawiki`, `bip-0363.md` | `pr2407` | `19e39029f7` (2026-12-18) |

`pr/4` (`8d59a4c`) is an ancestor of `pr/5`; the two commits on top of it touch only
`bip-p521-schnorr*` (four more vectors, one comment). `bip-tapscript-c2.md` and its JSON vectors are
identical in `pr/4` and `pr/5`. Both proposals pin BIP363 to the same commit, `19e39029f7`.

Contents: [A. Parameter table](#a-consensus-parameters-side-by-side) ·
[B. P-521 differential](#b-p-521-schnorr-differential) ·
[C. Edge cases](#c-edge-case-probing-of-the-two-p-521-reference-verifiers) ·
[D. Hashstone vectors under Wayscript](#d-hashstone-tapscript-c2-vectors-under-the-wayscript-rules) ·
[E. Findings](#e-findings-worth-reporting) ·
[F. Reproduction](#f-reproduction)

---

## A. Consensus parameters, side by side

"W" quotes are from `bip-waystone.md` (Waystone), `bip-wayscript.md` (Wayscript) or
`bip-schnorr-secp521r1.md` (W-521). "H" quotes are from `bip-tapscript-c2.md` (c2),
`bip-p521-schnorr.md` (H-521) or `bip-0360.mediawiki` (BIP360), which c2 builds on.

### A.1 Output type, leaf version, scope

| Parameter | Waystone / Wayscript | Hashstone (BIP360 + tapscript-c2) |
|---|---|---|
| Witness version | **2**. Waystone: "A P2MR output is a native segwit output (see [BIP141][]) with version number 2, and a 32-byte witness program." | **2** for P2MR. BIP360: "A P2MR output is a native SegWit output ... with version 2 and a 32-byte witness program." The c2 rules also apply to **witness v1**: "The transaction input is a **taproot spend** that is a **script path spend** as defined in BIP341, or a P2MR spend as defined in BIP360." |
| Applies to P2TR? | **No.** Wayscript: "These rules apply only to script path spends of P2MR outputs whose leaf version is `0xc2`." | **Yes.** c2 rationale: "Defining 0xc2 only for P2MR would leave it meaning something else, or nothing, under P2TR." |
| Leaf version | **0xc2, the whole control byte.** Waystone: "Let *v = c[0]* and call it the *leaf version*." Footnote: "the leaf version is the whole byte. Unlike in Taproot, a leaf version can therefore be odd." | **0xc2 in the upper 7 bits.** c2: "The leaf version is 0xc2. That is, the first byte *c[0]* of the control block satisfies *c[0] & 0xfe = 0xc2*." BIP360: "Let *v = c[0] & 0xfe* ... the last bit of c[0] is unused and must be 1." |
| Control byte on the wire for a P2MR 0xc2 leaf | **0xc2** | **0xc3** (all 16 `p2mr/` vectors use 0xc3) |
| Leaf hash | `hash_TapLeaf(v ‖ compact_size(len s) ‖ s)` with v = 0xc2 | the same bytes: `hash_TapLeaf(0xc2 ‖ ...)`. The scriptPubKey for a given script tree is therefore **identical** in both proposals; only the spend differs. |
| Other leaf versions in P2MR | **Undefined, including 0xc0.** Waystone: "[BIP-Wayscript] defines script rules for leaf version 0xc2. All other leaf versions, including 0xc0, are undefined, and can be given rules by future soft forks." and "If the *leaf version* *v* is undefined, succeed with no further execution." | **0xc0 is BIP342 tapscript.** BIP360: "Execute the script, according to the script rules specified in BIP 342 ... This implies that for the future leaf versions (non-*0xC0*) the execution must succeed." c2: "No opcode is added. Leaf version 0xc0 is not changed." |
| Annex detection | Waystone: "If there are at least two witness elements, and the first byte of the top witness stack element is 0x50, this top element is called *annex* *a* and is removed from the witness stack." then "Fail if the witness stack is empty or has only 1 element." | BIP360: "Fail if the witness stack has exactly two elements and the first byte of the last element is 0x50." and "If there are at least three witness elements, and the first byte of the last element is 0x50, this last element is called *annex a* and is removed from the witness stack." (Same accept set, stated differently.) |
| Control block length | both: `1 + 32m`, `0 ≤ m ≤ 128` | |
| OP_SUCCESSx | BIP342's set, by inheritance. Wayscript: "apply [BIP342] starting at opcode decoding, with the changes below". | BIP342's set, listed explicitly: "If any opcode that BIP342 names `OP_SUCCESSx` (80, 98, 126-129, 131-134, 137-138, 141-142, 149-153, 187-254) is encountered, validation succeeds". |

### A.2 Keys, signatures, scheme selection

| Parameter | Waystone / Wayscript | Hashstone |
|---|---|---|
| Scheme selection | **Key type prefix byte, one bit per scheme.** "A public key is *t* ‖ *key_data*, where the first byte *t* is its key type and *key_data* is the remaining bytes." "*t* is a *defined key type* if it is not `0x00` and every bit set in it is one of these three." | **Key length.** "The signature opcodes determine the type of a public key by its length." |
| secp256k1 (BIP340) key | `0x01` ‖ 32 bytes = **33 bytes** in script | **32 bytes** |
| secp256k1 signature on stack | 64 ‖ hash_type = **65 bytes**, always | **64 or 65 bytes** |
| P-521 key | `0x02` ‖ 66 bytes = **67 bytes**; 66-byte body is header byte `0x08..0x0B` ‖ low 65 bytes of x (W-521: "Public key \| a point *P* \| `0000 10yx` \| 8 to 11 \| 66 bytes") | **66 bytes** `packed66`: "bit 7 is the parity of *y*, bits 6 to 1 are zero, and bit 0 is the top bit of *x*". c2: "The 67-byte and 133-byte SEC1 encodings are of unknown type." |
| P-521 signature on stack | 131 ‖ hash_type = **132 bytes**, always (W-521: "Signature \| a point *R* and a scalar *s* \| `0001 1syx` \| 24 to 31 \| 131 bytes") | **132 or 133 bytes** (R packed66 ‖ 66-byte s, optional hash_type) |
| SHRINCS key | `0x40` ‖ 48 bytes = **49 bytes** | **48 bytes**: "A SHRINCS public key is the 48-byte key `pk_seed ‖ sl_root ‖ sf_root` defined by BIP363" |
| SHRINCS signature on stack | BIP363 signature ‖ hash_type: 549–4,616 (stateful) or 5,778 (stateless). Length is not parsed by the interpreter: "assigning the remainder of *sig_body* to the SHRINCS component if present". | *S* or *S*+1, *S* derived from the indicator byte: "If *b* = 255, the signature is stateless and *S* = 5,777. Otherwise it is stateful at depth *D* = 255 − *b*, and *S* = 1 + 16 + ⌈min(*D*, 32)/8⌉ + 2 + 512 + 16·*D*." |
| SHRINCS parameter set | BIP363 at `19e39029f7` (single set; link in Wayscript references) | BIP363 at `19e39029f7`: "as of commit `19e39029f7` of its pull request until that is merged" |
| SHRINCS context string | **`bitcoin0`** (8 bytes): "`shrincs_verify`(*m_i*, *sig_i*, *ctx*, *pk_i*) of [BIP363] with *ctx* the 8 ASCII bytes `bitcoin0` for SHRINCS." | **`bitcoin/tapscript`** (17 bytes): "`shrincs_verify(msg, sig', ctx, pk)` as defined in BIP363, with *ctx* the 17 ASCII bytes `bitcoin/tapscript`." |
| Hybrid keys | **Native.** Key types `0x03`, `0x41`, `0x42`, `0x43`: "*key_data* is the concatenation of its component keys in component order", "its *component order* is from the lowest bit to the highest: secp256k1, secp521r1, SHRINCS." Each component signs a chained message: "let *m_{i+1}* = hash_TapCombine(*m_i* ‖ *sig_i*)". Largest: key 147 bytes, signature 5,973 bytes. | **None at key level.** Composition is done in script: "`<secp256k1> OP_CHECKSIG <p521> OP_CHECKSIGADD <shrincs> OP_CHECKSIGADD OP_2 OP_NUMEQUAL`". Component signatures are independent (each can be replaced separately by whoever can forge that scheme). |
| Standalone secp256k1 | Allowed as key type `0x01` in a 0xc2 leaf; discouraged. Waystone footnote: "It is possible, but not recommended, to create a P2MR output with one leaf that requires only weaker signatures (in this case, standalone secp256k1)". BIP342 0xc0 leaves are not available in P2MR. | Allowed as a 32-byte key in a 0xc2 leaf (key_version 0x00) and, through BIP360, in a 0xc0 leaf. c2: "Scripts that hold only secp256k1 keys can stay in leaf version 0xc0." |
| Empty public key | "If *pubkey* is empty, fail." | "If *pk* is the empty vector, the script fails." |
| Empty signature | unsatisfied, not charged, key not examined: "an empty *sig* is a failed check (failing `OP_CHECKSIGVERIFY`, pushing an empty vector for `OP_CHECKSIG`, ...)" | "If *sig* is the empty vector, return *unsatisfied*. Nothing is charged, and *pk* is not examined further." |
| Failing non-empty signature | Script fails: "If any verification fails, fail." (Design: "a non-empty signature that fails verification fails the script.") | Script fails: "Verify *sig'* over *msg*. If verification fails, the script fails." |
| Unknown key types | Every *t* that is `0x00` or has a bit outside `0x43`: "If *t* is an unknown key type and *sig* is not empty, signature verification is skipped and treated as successful." **Cost 0**: "An unknown key type costs 0." | Every non-zero length other than 32, 48, 66: "If *pk* is of unknown type, return *satisfied*." **Cost 50**: "50 if *pk* is any other size." |
| Defined type, malformed key | Script fails if the signature is non-empty: "If the byte length of *key_data* does not equal the expected *key_data* size for *t*, fail." | No such state for 32/48-byte keys (every length is either a defined type or unknown). For P-521: "A *pk* that does not decode to a point fails verification." |
| Upgrade hook for new schemes | New bit in *t* (bits `0x04..0x20` free, `0x80` reserved "for a later extension of the key type encoding"); new leaf version. | New key length, or a later type prefix: "it is expected that we could prefix the new pubkey types with a disambiguating "type" byte." |

### A.3 Signature message

| Parameter | Waystone / Wayscript | Hashstone |
|---|---|---|
| Message | "*m* = hash_TapSighash(0x01 ‖ *msg*)" | "*msg* = hash_TapSighash(0x00 ‖ *SigMsg(hash_type, 1)* ‖ *ext*)" |
| Epoch | **0x01**: "the epoch byte is `0x01`, not `0x00`." | **0x00** (BIP341/342 unchanged) |
| Tags | `TapSighash`, plus new `TapLeafPath` and `TapCombine` | `TapSighash`, `TapLeaf` only |
| Key binding | **Whole public key**: "the whole *pubkey* takes the place of the 1-byte *key_version*", "including its key type byte, without a length prefix." | **1-byte key_version**: 0x00 secp256k1, 0x03 SHRINCS, 0x04 P-521. "Distinct values guarantee that the messages signed by secp256k1, SHRINCS, and P-521 keys differ for the same transaction." |
| Leaf commitment | **Leaf and Merkle path**: "*leaf_path_hash* (32): hash_TapLeafPath(*tapleaf_hash* ‖ *merkle_path*) ... *merkle_path* is the control block after its first byte." | **Leaf only**: "*tapleaf_hash* (32): hash_TapLeaf(0xc2 ‖ compact_size(size of script) ‖ script)." |
| Annex commitment | **All P2MR inputs' annexes** unless ANYONECANPAY: "*sha_annexes* (32): the SHA256 of the concatenation of compact_size(size of *a*) ‖ *a* over every input of the transaction in order"; own annex only with ANYONECANPAY. | **Own annex only** (BIP341 `sha_annex`), unchanged. |
| spend_type | "2 + *annex_present*" | BIP341: `ext_flag·2 + annex_present` with ext_flag 1 (same value) |
| codesep_pos | as BIP342 | as BIP342 |
| Hash type byte | **Mandatory.** "Let *hash_type* be the last byte of *sig* ... If *hash_type* is not one of `0x01`, `0x02`, `0x03`, `0x81`, `0x82`, `0x83`, or if *hash_type* & 3 is `SIGHASH_SINGLE` and the transaction has no output with the same index as the input, fail." No `SIGHASH_DEFAULT`. | **Optional, as BIP342.** "If *len(sig)* = *S*, let *hash_type* = 0x00 and *sig'* = *sig*. If *len(sig)* = *S* + 1, let *hash_type* = *sig*[*S*] ... If *hash_type* = 0x00, the script fails." |

### A.4 Resource limits

| Parameter | Waystone / Wayscript | Hashstone |
|---|---|---|
| Budget at start | **Witness size, no +50.** "the signature operation budget, which starts at the size in bytes of the input's serialized witness" (footnote: "without the 50 that [BIP342] adds") | **50 + witness size.** "Sigops budget \| 50 + serialized size of the input's witness, including CompactSize prefixes \| the same" |
| secp256k1 cost | 50 | 50 |
| P-521 cost | **131** ("The cost matches the byte size of a secp521r1 signature.") | **201** ("each additional P-521 check adds exactly 201 bytes to the witness ... The charge is set at that ceiling.") |
| SHRINCS cost | **signature length in bytes** (548–5,777): "A SHRINCS component costs the size of its component signature" | **250** stateful, **1,000** stateless, chosen by the indicator byte before any hashing |
| Hybrid cost | sum of components | n/a |
| Unknown key type cost | **0** | **50** |
| Max P-521 verifications in a 4 MWU block | ≈ 4,000,000/131 ≈ **30,500** (each with a 256-bit challenge scalar) | ≈ 4,000,000/201 ≈ **19,900** (each with a 521-bit challenge scalar), plus 50/201 per input |
| Initial stack element limit | **6,000**: "An element of the initial stack larger than 6,000 bytes fails the script" | **6,000**: "any of its elements is larger than 6,000 bytes, fail" |
| Push limit in script | **520, unchanged**: "The 520-byte limit on pushes in the script is unchanged, so large elements only come from the witness." | **6,000**: "Fail if more than 6,000 bytes are pushed (including in unexecuted branches)." |
| Opcodes that may touch elements > 520 bytes | Only moves/drops, `OP_SIZE`, and the three signature opcodes: "An executed opcode other than `OP_SIZE`, `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` fails if it reads or copies a large element." Table: `OP_DROP, OP_2DROP, OP_NIP, OP_SWAP, OP_2SWAP, OP_ROT, OP_2ROT, OP_TOALTSTACK, OP_FROMALTSTACK, OP_DEPTH` unrestricted; `OP_TUCK`/`OP_OVER`/`OP_2OVER`/`OP_PICK` fail on the copied element; "any other \| any operand". | **All of them.** "Opcodes that copy, move, or drop elements ... accept elements of up to 6,000 bytes", hash opcodes "hash inputs of up to 6,000 bytes", `OP_EQUAL(VERIFY)` compare them, `OP_VERIFY`/`OP_IFDUP`/final check test them. |
| How the cost of large elements is bounded | **By consensus rule** (the rule above). "Both invariants follow from the validity rules alone, independent of how an implementation stores elements." | **By an implementation assumption**: "Other opcodes are not charged, on the assumption that implementations share copied stack elements and compute each hash of a large element once." "This is not a consensus rule and cannot be observed in validation results." Without it: "A node whose implementation lacks it can be made to spend more than ten seconds validating one block." |
| Stack item count | 1,000 (BIP342) | 1,000 |

### A.5 Status of supporting material

| | Waystone / Wayscript | Hashstone |
|---|---|---|
| Script-level test vectors | "TK." (a list of required cases only) | 200 vectors (118 valid, 82 invalid; groups c2 134, p521 50, p2mr 16 — counts confirmed) |
| Script-level reference implementation | "TK" | Bitcoin Core branch `hashstone-c2-p521` (not examined here) |
| P-521 vectors | 103 signature rows + 13 point rows; three nonce cXOFs | 27 rows |
| P-521 formal specs | Rocq and Lean 4, proven equivalent ("Neither formal specification has been manually reviewed yet.") | none; differential harness against libsecp521r1 |

### A.6 The earlier Hashstone design (`pr/3:bip-checkshrincs.md`)

Superseded by tapscript-c2, listed for completeness: three new opcodes `OP_CHECKSHRINCS(VERIFY/ADD)`
at 0xd2–0xd4 in leaf version **0xc0**; 6,000-byte limit only for scripts containing one of them;
charges 75 (stateful) / 750 (stateless); unknown key lengths not charged; key_version 0x03 and
context `bitcoin/tapscript` (both kept in c2); no P-521; BIP363 pinned to an earlier commit with
`⌈min(D, 64)/8⌉` leaf-index width (max 4,619 bytes) where c2 has `min(D, 32)` (max 4,615, matching
BIP363 at `19e39029f7`: `SHRINCS_SF_SIGNATURE_SIZE_MAX` = 4615).

---

## B. P-521 Schnorr differential

### B.1 How the two schemes differ

Both use the same curve, generator, verification equation `s·G = R + e·P`, full-point (not
x-only) keys and nonces with the y parity carried in a spare bit, key-prefixed challenges, and an
aux-masked secret key in nonce derivation. Everything else differs:

| | Waystone `bip-schnorr-secp521r1` | Hashstone `bip-p521-schnorr` (libp521/v4, packed66) |
|---|---|---|
| Public key | 66 bytes: header `8 + 2·(y&1) + (x>>520)` then low 520 bits of x. Type bits in the header (`0x08` = "contains a point"). | 66 bytes: big-endian x with `y&1` in bit 7 of byte 0; bits 6..1 must be zero. |
| Secret key encoding | 66 bytes with header `0x10`/`0x14` | 66 bytes, plain big-endian integer |
| Signature | **131 bytes**: one shared header `24 + 4·(s>>520) + 2·(y(R)&1) + (x(R)>>520)`, 65 bytes of x(R), 65 bytes of s | **132 bytes**: packed66(R) ‖ 66-byte big-endian s |
| Spare bits | header bits 5–7 must be 0, bits 3–4 are fixed type tags; s and x have exactly 521 bits, so `s + n` is not encodable | 6 reserved bits per point must be 0; s has 7 spare bits and is range-checked (`s ≥ n` fails) |
| Challenge hash | SHA-256 tagged hash, tag `secp521r1-schnorr/challenge`, over `point_to_bytes(R) ‖ point_to_bytes(P) ‖ m` (canonical re-encodings, unframed) | SHAKE256, 66-byte output, over `frame("libp521/v4") ‖ frame("SHAKE256") ‖ frame("schnorr/challenge") ‖ u64(66) ‖ frame(r) ‖ frame(pk) ‖ frame(m)` where r and pk are the **raw input bytes** |
| Challenge range | **256-bit integer, not reduced** ("the challenge *e* is ... much shorter than the 521-bit scalars") | 528-bit output **reduced mod n** (≈521 bits) |
| Nonce derivation | xSHA256 (MGF1-style SHA-256 XOF, new in the document); mask = XOF_aux(a ‖ pk, 66); k = XOF_nonce(t ‖ pk ‖ m, 66) **mod 2^521**, fail if `k = 0` or `k ≥ n`. cSHAKE128 / SHAKE128 permitted alternatives. | SHAKE256 expand; mask = expand(aux, a) (**no pk**); k = expand(nonce, t, pk, m) **mod n**, fail if `k = 0` |
| Tags | `secp521r1-schnorr/{aux,nonce,challenge}` | `schnorr/{aux,nonce,challenge}` under profile `libp521/v4` |
| Hash primitives needed by a verifier | SHA-256 only | SHAKE256 (Keccak) in consensus, in addition to SHA-256 |
| Verifier cost driver | e·P with a 256-bit scalar | e·P with a 521-bit scalar |
| Stated security target | 128-bit SUF-CMA; curve is margin only | 2^260 ECDLP, hash matched to curve |
| Message length | < 2^32 − 132 for default signing | arbitrary |
| Wrong-length inputs | not addressed in the algorithm (inputs are typed "a 66-byte array", "a 131-byte array"); reference raises `ValueError` | "Fail if *len(pk)* ≠ 66 or *len(sig)* ≠ 132." |

Incidental identity: for the same point, the two public-key encodings differ **only in byte 0**
(e.g. for d = 3: `0B A73D…` vs `81 A73D…`), and conversion in either direction is a table lookup on
that byte (`p521_common.py`; checked on 40 random points, `out_p521_differential.txt` §B4).

### B.2 Each implementation on its own vectors

| | key generation | signing | verification | other |
|---|---|---|---|---|
| Waystone `reference.py` on `test-vectors.csv` (103 rows) | 66/66 | 66/66 (22 each xSHA256, cSHAKE128, SHAKE128) | 91/91 (67 valid, 24 invalid) | 12/12 invalid-secret-key rows; 13/13 `point-test-vectors.csv` |
| Hashstone `reference.py` on `test-vectors.csv` (27 rows) | 6/6 | 6/6 | 27/27 (6 valid, 21 invalid) | `gen_vectors.py` regenerates the CSV byte for byte |

The Waystone file's own `__main__` also exits 0 (182 "Passed" lines, 0 "Failed").

### B.3 Cross-feeding

| Direction | Fed unchanged | Re-encodable | Valid accepted after re-encoding | Invalid accepted after re-encoding | Valid, other side's decoder and curve code but own challenge |
|---|---|---|---|---|---|
| 91 Waystone vectors → Hashstone verifier | 0 accepted (131 ≠ 132 bytes) | 80 (67 valid + 13 invalid); 11 not re-encodable | **0 / 67** | 0 / 13 | **67 / 67** satisfy `s·G = R + e·P` |
| 27 Hashstone vectors → Waystone verifier | 0 accepted (`ValueError`: length) | 21 (6 valid + 15 invalid); 6 not re-encodable | **0 / 6** | 0 / 15 | **6 / 6** satisfy `s·G = R + e·P` |

Not re-encodable, Waystone → Hashstone (11): #74–#79 (invalid public-key header bits) and #84–#88
(invalid signature header bits); these states have no packed66 counterpart. Hashstone → Waystone
(6): #6 and #11 (reserved bit set), #14 (`s + n` needs more than 521 bits), #16 and #20 (wrong
signature length), #19 (67-byte key).

The last column isolates the cause: after converting the encodings, the other implementation's
point decoder and curve arithmetic accept every valid signature **if the originating scheme's
challenge is used**. The schemes are incompatible by construction, and the first point of
divergence in verification is the challenge `e`; there is no re-encoding that makes one verifier
accept the other's signatures.

### B.4 First point of divergence, with intermediate values

Secret key d = 3, message = 32 zero bytes, aux = 32 zero bytes (this is Waystone vector #1 and
Hashstone vector #0; both signatures below match the published vectors).

```
P.x = 01A73D352443DE29195DD91D6A64B5959479B52A6E5B123D9AB9E5AD7A112D7A8DD1AD3F164A3A4832051DA6BD16B59FE21BAEB490862C32EA05A5919D2EDE37AD7D
P.y = 013E9B03...86C0E5 (odd)

public key   way: 0BA73D35...37AD7D      (66 bytes, header 0x0B = 8 + 2·1 + 1)
             hs : 81A73D35...37AD7D      (66 bytes, 0x80 | 0x01)      -- bytes 1..65 identical

aux mask     way: AB6C0F018666B0E0...   = xSHA256_{secp521r1-schnorr/aux}(aux || pk, 66)
             hs : 2F4E9822374E0E4A...   = SHAKE256(frame(libp521/v4)||frame(SHAKE256)||frame(schnorr/aux)||u64(66)||frame(aux))[:66]
nonce k      way: 09964F2618053A83B79446EA84C7C572...
             hs : 0A08980BAD30C340F183B713BF6DE876...
R.x          way: 0D3D16923E7CF845A36F7C708DAE0A10...
             hs : 1A1E4DB6967154C560429B2985F98BBB...
challenge e  way: E8A842222146313B46175D4A81B429728335F7016EA62E87C642AA603CE02F4F               (256 bits)
             hs : BCC9E67C37AD6DBBA65B555B8C142EE9...C024AB                                       (520 bits)
```

Holding P, R (Waystone's) and m fixed and changing only the challenge function:

```
e_way = E8A842222146313B46175D4A81B429728335F7016EA62E87C642AA603CE02F4F
e_hs  = 188BA33D564176609FFEBB5570F72D1C37720A9C4EECE6DB6C7DB10ADD6F94E70F3C23C3C50B411CB201E8350A122809A68A6837C0425433F05DE230DF29CF5AF8D
Waystone signature re-encoded to 132 bytes -> Hashstone verify: False
Hashstone signature re-encoded to 131 bytes -> Waystone verify: False
```

For a signer the divergence is earlier (the aux mask and nonce already differ), but that is not
observable to a verifier. Full values are in `out_p521_differential.txt` §B3.

### B.5 Helper primitives checked

`out_p521_aux_checks.txt`: Waystone's pure-Python cSHAKE128 reproduces the SP 800-185 cSHAKE128
sample #1 and its Keccak-f[1600] reproduces `hashlib.shake_128`; `xSHA256` equals MGF1-SHA256 on
the seed stated in the text; Hashstone's `expand()` equals the framing written in its text; the
SEC1 conversion sentences of the Waystone text hold; `n` is not an x coordinate; x = 0 is.

---

## C. Edge-case probing of the two P-521 reference verifiers

Method: one secret key and message, a valid signature from each scheme's own signer, then the same
abstract mutation applied in each native encoding (`p521_edge_cases.py`, output
`out_p521_edge_cases.txt`). 49 paired cases (one of them the valid baseline, accepted by both)
plus five exhaustive 256-value byte sweeps.

### C.1 Result

**No case was found in which either reference verifier accepts an input that its own text says
must be rejected, and no case in which the two verifiers disagree on equivalent inputs.**

| Class | Cases | Waystone | Hashstone |
|---|---|---|---|
| P or R with x not on the curve | 2 | reject | reject |
| P or R with x = p (parity bit 0 and 1) | 4 | reject | reject |
| P or R with x = n | 2 | reject | reject |
| P or R with x = 0 (a curve point) and another key's signature | 3 | reject (decodes; equation fails) | reject (decodes; equation fails) |
| P negated; R negated; s negated; R and s both negated | 4 | reject | reject |
| R replaced by P or G | 2 | reject | reject |
| s ∈ {0, 1, n−1, n, n+1, 2^521−1} | 6 | reject | reject |
| s + n, s + 2n, s + 2^521, s + 2^527 | 4 | not encodable (521-bit field) | reject |
| key lengths 0, 1, 32, 33, 65, 67 (SEC1), 133 (SEC1) | 7 | `ValueError` | reject |
| signature lengths 0, 64, 65, 130, 131, 132, 133 | 7 | `ValueError` except 131 (accept) | reject except 132 (accept) |
| P = 66 zero bytes; P = 66 bytes 0xFF | 2 | reject (invalid header) | reject (x = 0 decodes, equation fails; reserved bits) |
| other scheme's key / signature bytes; secret key as public key | 3 | reject / `ValueError` | reject |
| message changed / emptied | 2 | reject | reject |
| every value 0..255 of pk byte 0 | 256 | only the original | only the original |
| every value 0..255 of signature byte 0 | 256 | only the original | only the original |
| every value 0..255 of the top byte of s (Hashstone `sig[66]`) | 256 | n/a | only the original |
| secret key d ∈ {0, n, n+1, 2^521−1}, 65-byte key, 31-byte aux | 6 | `ValueError` | `ValueError` |

Decoder accept sets for byte 0 with a fixed 65-byte tail: Waystone `point_from_bytes` {0x08..0x0B},
`scalar_from_bytes_checked` {0x10, 0x14}, `sig_from_bytes` ⊆ {0x18..0x1F}; Hashstone
`decode_point` {0x00, 0x01, 0x80, 0x81}. These match the texts ("fail if *h < 8* or *h > 11*",
"fail if *h ≠ 16* and *h ≠ 20*", "fail if *h < 24* or *h > 31*"; "fails if *enc*[0] & 0x7e ≠ 0").

Point at infinity: neither scheme has an encoding for it, and neither decoder can return it.
`s = 0` is not rejected by either text (Waystone: scalar "in the range *0..n-1*"; Hashstone: "Fail
if *s* ≥ *n*"); a signature with s = 0 would need `R = −e·P` with e a hash of R, so it is
unreachable, and both verifiers handle the `s·G = ∞` comparison correctly (Waystone vector #83
exercises exactly this).

### C.2 Text and code: differences that are not acceptance bugs

1. **Waystone, wrong-length inputs.** Text: "The public key *pk*: a 66-byte array", "A signature
   *sig*: a 131-byte array" (a precondition, no failure rule). Code:
   `if len(pubkey) != 66: raise ValueError('The public key must be a 66-byte array.')` and likewise
   for 131. The verifier therefore has three outcomes (True, False, exception) where the text has
   two. Not reachable from Wayscript, which fixes both lengths before calling ("If the byte length
   of *key_data* does not equal the expected *key_data* size for *t*, fail"; the *sig_body* length
   rule). Hashstone's text has the explicit rule.
2. **Hashstone, unreachable branch.** `reference.py` line 89: `if y & 1 != parity:  # y = 0 has no
   odd lift (never on this curve)` → `return None`. The text has no such step ("Return (*x*, *y*)
   if *y* mod 2 equals bit 7 of *enc*[0], and (*x*, *p* − *y*) otherwise"). Dead code on this curve.
3. **Hashstone hashes raw bytes, Waystone hashes re-encoded points.** H-521 step 5: "*e* =
   *hash_to_scalar*(`schnorr/challenge`, *r*, *pk*, *m*)" with *r* = *sig*[0:66] and *pk* the input
   bytes; W-521: "*e* = int_from_bytes(hash(point_to_bytes(*R*) ‖ point_to_bytes(*P*) ‖ *m*))".
   Equivalent while decoding is strict; it changes what the test vectors can detect (C.3).

### C.3 What the static vectors do not pin down (mutation check)

Each reference verifier was modified with one relaxed check and re-run on its own vectors
(`p521_mutants.py`, `out_p521_mutants.txt`).

| Mutant | Vectors |
|---|---|
| **Hashstone**: reserved bits 2–5 of a point's first byte ignored | survives 27/27 |
| **Hashstone**: reserved bit 6 ignored | survives 27/27 |
| **Hashstone**: reserved bit 1 ignored | survives 27/27 |
| **Hashstone**: s read as its low 521 bits (bits 521–527 ignored) | survives 27/27; **accepts** a valid signature with `s + 2^521` and with `s + 2^527` |
| **Hashstone**: s read as its low 522 bits | survives 27/27; **accepts** `s + 2^527` |
| Hashstone: s reduced mod n instead of rejected | caught by #14 |
| Hashstone: x ≥ p reduced instead of rejected | survives (no distinguishing verification vector can be constructed; there is no decode-level vector file) |
| Hashstone: R parity bit dropped from the challenge | caught by #3, #4, #23 |
| Waystone: public-key header bit 2 ignored | caught by #75 |
| Waystone: signature header bits 5–7 ignored | caught by #86–#88 |
| Waystone: x ≥ p reduced instead of rejected | caught by point vectors #3, #4 |
| Waystone: challenge over `sig[0:66]` instead of `point_to_bytes(R)` | caught (first at #0) |
| Waystone: challenge truncated to 255 bits | caught (first at #0) |
| Waystone: s ≥ n reduced instead of rejected | survives (a distinguishing vector needs a valid s below 2^521 − n ≈ 2^259; infeasible, as the text says for the analogous check on k) |

Why the Hashstone reserved-bit vectors (#6 "public key reserved bit set", #11 "R reserved bit set")
do not distinguish: they reuse a signature whose challenge was computed over the canonical bytes.
Because the challenge hashes the raw bytes, a verifier that ignores the reserved bit computes a
different e and rejects anyway. A distinguishing vector must be **signed over the non-canonical
bytes**. The same holds for the mutations in `differential.py` (bit flips without recomputing the
challenge; `s + k·n` and random s, never `s + j·2^521`).

`p521_hs_missing_vectors.py` constructs 19 such rows in the CSV's format
(`out_p521_hs_candidate_vectors.csv`): reserved bits 1–6 of the public key, reserved bits 1–6 of R
(each with the challenge computed over those bytes), and `s + 2^b` for b = 521..527. All 19 are
rejected by the unmodified `reference.py` and accepted by a relaxed verifier that passes all 27
published vectors (`out_p521_hs_candidate_vectors.log`). Whether libsecp521r1 is strict on these
was not tested here (no C build).

---

## D. Hashstone tapscript-c2 vectors under the Wayscript rules

Two readings (`c2_under_wayscript.py`, output `out_c2_under_wayscript.txt`; structure dump in
`c2_vectors_dump.txt`).

### D.1 As serialized: 84 of 200 vectors change outcome

| Vectors | Hashstone | Waystone | Reason |
|---|---|---|---|
| **73** P2TR vectors with a 0xc2 leaf and `failure` (#3–7, 11, 14–17, 20–23, 25, 30, 31, 33–36, 38, 40, 42, 44, 45, 67, 69, 75–77, 98, 104–113, 116, 118, 120, 122, 124, 126, 127, 129, 131, 132, 134, 137, 139, 140, 150, 157, 160, 162–164, 166–168, 173, 176, 178, 179, 184, 185, 193, 194) | invalid | **valid** | Wayscript applies "only to script path spends of P2MR outputs". Leaf version 0xc2 in P2TR stays undefined, and BIP341 makes such a spend valid without running the script. |
| **11** P2MR vectors with `success` (#86, 87, 89, 90, 92, 95, 96, 195–198) | valid | **invalid** | Control byte 0xc3. Waystone: "Let *v = c[0]*" → leaf hash over 0xc3, while the output commits to `hash_TapLeaf(0xc2 ‖ …)` (BIP360: "*v = c[0] & 0xfe*") → "If *k_m* ≠ *r*, fail." Recomputed for all 16 `p2mr/` vectors: root matches with v = 0xc2, not with v = 0xc3. |
| 5 P2MR `failure` vectors (#88, 91, 93, 94, 199) | invalid | invalid | same Merkle failure (a different reason than Hashstone's) |
| 103 P2TR `success` vectors with leaf 0xc2/0xc4 | valid | valid | undefined leaf version in P2TR |
| 6 P2TR leaf 0xc0 vectors (#78–82, 114) | 4 valid, 2 invalid | same | BIP342, untouched by both |
| 2 P2TR parity vectors (#145, 146) | invalid | invalid | BIP341 output-key commitment fails |

Conversely, a Waystone P2MR spend (control byte 0xc2) is invalid under BIP360, whose rule is "the
last bit of c[0] is unused and must be 1". The two proposals claim the same witness version and
produce the same scriptPubKey for the same tree, but no P2MR script-path spend is valid under both.

### D.2 Same leaf script and stack, moved into a Waystone P2MR 0xc2 leaf: 79 of 194 change outcome

This is the outcome a wallet would get by reusing a Hashstone script unchanged. 6 vectors are not
comparable (4 pre-activation, 2 P2TR parity). The structural interpreter never needed to verify a
signature: in every vector, each check with a non-empty signature is decided by the key's first
byte alone.

| Count | Direction | Wayscript rule |
|---|---|---|
| 39 | invalid → **valid** | First key byte is an **unknown key type**, so any non-empty signature passes at cost 0. Wayscript: "Without the prefix, the first byte of the 32-byte key becomes *t*. If *t* is unknown, any non-empty signature passes the check." Hit by 48-byte SHRINCS keys starting 0x3c/0x3a/0xb7/0x9e, packed66 P-521 keys starting 0x80/0x00, and a 32-byte key starting 0x10: all invalid-signature, bad-hash-type, wrong-length and over-budget vectors (#3–7, 11, 14–17, 20, 33–36, 45, 88, 93, 94, 98, 104–113, 127, 129, 132, 134, 137, 139, 140, 184, 185). |
| 8 | valid → **invalid** | First key byte is a **defined key type with the wrong key_data length**: "If the byte length of *key_data* does not equal the expected *key_data* size for *t*, fail." #26, 27, 29 (49-byte key starting 0x01), #130 (packed66 key starting 0x01), #37, 39 (33-byte key starting 0x02), #147, 198 (SEC1 key starting 0x03 = secp256k1+secp521r1 hybrid, 66 bytes where 98 are expected). |
| 26 | valid → **invalid** | **Large-element rule**: hash opcodes (#47, 152–156), `OP_DUP` (#57, 65, 158, 159, 197), `OP_2DUP`/`OP_3DUP` (#58, 59), `OP_OVER`/`OP_2OVER`/`OP_PICK`/`OP_TUCK` (#60–63), `OP_IFDUP` (#64, 171, 172, 174, 175), `OP_EQUAL(VERIFY)` (#161, 165), `OP_VERIFY` (#169, 170) on an element larger than 520 bytes. |
| 4 | valid → **invalid** | **Push limit stays 520** (#68, 70, 72, and #151 in an unexecuted branch). |
| 2 | invalid → **valid** | Leaf version 0xc0 is undefined in Waystone P2MR (#80, 81): no execution. |
| 115 | same | The valid-signature vectors that stay valid do so only because the key's first byte is an unknown type under Wayscript, not because a signature was checked. |

Moves, drops and `OP_SIZE` on large elements (#48–56, 66), a large element left as the final result
(#71, 177–179), the 6,000/6,001-byte witness limits (#66, 67), 1,001 elements (#77) and
`OP_SUCCESSx` (#73, 74) come out the same under both rule sets.

Not exercised by any Hashstone vector, so not compared: the +50 budget difference, per-scheme
costs, the mandatory hash-type byte, the epoch-1 message, and hybrid keys — all sit behind a
defined key type with correct key_data, which no Hashstone key encoding produces.

---

## E. Findings worth reporting

Each item was checked by two independent means, named in brackets.

### For both groups

**E.1 Same witness version, same leaf version number, same scriptPubKey, mutually invalid spends.**
A tree with one 0xc2 leaf hashes to the same 32-byte program under both drafts; a spend carries
control byte 0xc2 under Waystone ("Let *v = c[0]*") and 0xc3 under BIP360/Hashstone ("must be 1").
Each proposal rejects the other's control byte, and under each the other's key encoding is
dangerous: a Hashstone 48-byte, packed66 or 32-byte key in a Wayscript leaf is, for most first
bytes, an unknown key type that any non-empty signature satisfies (39 Hashstone "invalid" vectors
become valid). Wallet and library code written for one will produce anyone-can-spend or unspendable
outputs under the other. [Merkle roots recomputed for the 16 `p2mr/` vectors; structural run of all
200 vectors.]

### For the Hashstone authors

**E.2 `bip-p521-schnorr` vectors do not pin canonical encoding of points or of s.** A verifier that
ignores all six reserved bits of a packed66 point, or one that ignores bits 521–527 of s, passes all
27 vectors. The second accepts 127 extra encodings of every valid signature (third-party
malleability and a consensus split against strict implementations). Vectors #6 and #11 cannot
detect the first because the challenge is over the raw bytes and they reuse a canonical-bytes
signature. `differential.py` has the same blind spot. 19 candidate rows are in
`out_p521_hs_candidate_vectors.csv`. [Mutants in `p521_mutants.py` with one key; candidates in
`p521_hs_missing_vectors.py` with another key, each asserted rejected by the reference and accepted
by the relaxed verifier.]

**E.3 No decode-level vectors.** "x ≥ p rejected" for P and R cannot be distinguished from "x
reduced mod p" by any verification vector (it would need a signature under the point with x = 0).
Waystone ships a separate `point-test-vectors.csv` for this; a relaxed Hashstone decoder survives
all 27 vectors. [Mutant H7; reading of the 27 rows.]

**E.4 (minor) Rationale arithmetic.** "a block full of P-521 checks can take 20% to 50% longer":
with the quoted 4.65–5.95× verification ratio and a charge of 201 the figures are 4.65·50/201 =
1.157 and 5.95·50/201 = 1.480, i.e. 16% to 48%. [Computed in `p521_aux_checks.py`; by hand.]

**E.5 (minor) Two libp521 commits.** The abstract cites the packed66 specification at `848ce8e457`;
`gen_vectors.py` cites the example data "at e364d0e". Neither could be checked offline.

### For the Waystone authors

**E.6 Nothing to compare against at script level.** Wayscript's "Reference Implementation" and
"Test Vectors" sections are "TK". Part D shows the Hashstone vectors exercise none of Wayscript's
signature paths; the cases listed in Wayscript's own "Test vectors must include" are the ones that
matter and do not exist yet.

**E.7 (minor) Wrong-length behaviour of *Verify* is outside the P-521 text.** The algorithm types
its inputs as 66- and 131-byte arrays and has no failure rule for other lengths; the reference
raises `ValueError`, and the decoders use `assert`. Harmless for Wayscript, which fixes both
lengths first, but other callers get three outcomes. Hashstone's text makes this an explicit
"Fail". [Read text and code; 13 wrong-length cases run.]

**E.8 (editorial) Cross-references.** `bip-waystone.md` names its dependency "BIP-schnorr-521" and
links it and Wayscript as "TK"; `bip-wayscript.md` calls the same document
"[BIP-Schnorr-secp521r1]"; the file is `bip-schnorr-secp521r1.md`.

No acceptance bug, and no disagreement between specification text and reference code that changes
a verification result, was found in either P-521 reference implementation.

Checked and found consistent (not findings): Wayscript's 5,973 / 147 / 196-byte maxima, 4,000,000 /
131 ≈ 30,500 and the 2.6 break-even; Waystone's list of leaf versions that cannot begin a P2WPKH
key or P2WSH script; Hashstone's 201-byte per-check witness cost, the 243-charge examples (2-of-2
P2MR budget 458 < 486; 3-of-3 P2TR budget 691 < 729), 601 and 5,780 bytes per SHRINCS check, the
SHRINCS length formula against BIP363 (548 … 4,615, 5,777), and the vector counts (200 / 82 invalid
/ 134 + 50 + 16).

---

## F. Reproduction

Everything runs with the system Python 3 (3.13 used), standard library only. Run from any
directory; `-I` keeps the interpreter from importing anything out of the working directory.

```sh
W=$PWD/work
S=$PWD/src

# extraction (already done; files are in $W/way, $W/hash, $W/shrincs)
git -C $S/BitcoinWaystone_bips show pr/3:bip-schnorr-secp521r1/reference.py    > $W/way/reference.py
git -C $S/BitcoinWaystone_bips show pr/3:bip-schnorr-secp521r1/test-vectors.csv > $W/way/test-vectors.csv
git -C $S/bitcoin-hashstone_bips show pr/5:bip-p521-schnorr/reference.py        > $W/hash/reference.py
git -C $S/bitcoin-hashstone_bips show pr/5:bip-p521-schnorr/test-vectors.csv    > $W/hash/test-vectors.csv
git -C $S/bitcoin-hashstone_bips show pr/5:bip-tapscript-c2/test-vectors.json   > $W/hash/tapscript-c2-test-vectors.json
# (and the .md files, point-test-vectors.csv, gen_vectors.py, differential.py likewise)

# Part B
python3 -I $W/scripts/p521_differential.py      # ~3 min  -> out_p521_differential.txt
python3 -I $W/scripts/p521_aux_checks.py        # seconds -> out_p521_aux_checks.txt
(cd $W/way  && python3 reference.py)            # the Waystone file's own self-test -> out_way_reference_selftest.txt
(cd $W/hash && python3 gen_vectors.py | diff - test-vectors.csv)

# Part C
python3 -I $W/scripts/p521_edge_cases.py        # ~1 min  -> out_p521_edge_cases.txt
python3 -I $W/scripts/p521_mutants.py           # ~3 min  -> out_p521_mutants.txt
python3 -I $W/scripts/p521_hs_missing_vectors.py > out.csv 2> out.log
                                                # ~1 min  -> out_p521_hs_candidate_vectors.{csv,log}

# Part D
python3 -I $W/scripts/dump_c2_vectors.py    $W/hash/tapscript-c2-test-vectors.json   # -> c2_vectors_dump.txt
python3 -I $W/scripts/c2_under_wayscript.py $W/hash/tapscript-c2-test-vectors.json   # -> out_c2_under_wayscript.txt
```

Scripts (`$W/scripts/`):

| File | Purpose |
|---|---|
| `p521_common.py` | loads both reference modules by path; encoding converters; verifier wrappers |
| `p521_differential.py` | B: own vectors, cross-feed, intermediate values, encoding bijection |
| `p521_aux_checks.py` | B/E: cSHAKE128, MGF1, framing, and the arithmetic quoted from the script-level texts |
| `p521_edge_cases.py` | C: 49 paired edge cases, byte sweeps, secret-key cases |
| `p521_mutants.py` | C.3: one-line mutants of each reference verifier against its own vectors |
| `p521_hs_missing_vectors.py` | C.3: 19 candidate negative vectors for `bip-p521-schnorr` |
| `dump_c2_vectors.py` | D: structure of the 200 tapscript-c2 vectors |
| `c2_under_wayscript.py` | D: as-is and transplanted readings under Waystone/Wayscript |

Limits of this work: no C code was built (libsecp521r1 and the Bitcoin Core branches were not
run); BIP363 verification was not executed (no SHRINCS signature was checked); the Wayscript
reading in Part D is a structural interpreter written from the text, valid for these vectors
because none reaches a cryptographic check; Lean/Rocq specifications of the Waystone P-521 scheme
were not built.
