# Appendix: Hashstone tapscript-c2 vectors read under the Wayscript rules

Licence: CC0-1.0. Part of the [comparison](README.md). The two drafts define different rules, so
different outcomes are expected; the tables show where the rules differ in effect.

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
