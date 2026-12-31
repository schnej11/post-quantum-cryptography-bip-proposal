# Wayscript reference implementation and test vectors

License: CC0-1.0

A Python reference implementation of P2MR spend validation ([BIP-Waystone]) and of the Wayscript script rules for leaf version `0xc2` ([BIP-Wayscript]), with test vectors.
Both drafts list their reference implementation and test vectors as to be done; this directory is a proposal for them.

It is written against these versions of the drafts:

| Document | Repository | Commit |
|---|---|---|
| `bip-wayscript.md` | https://github.com/BitcoinWaystone/bips (pull request 1) | `411ae09456b249a0410ce0a06d2600cd4137f228` |
| `bip-waystone.md` | https://github.com/BitcoinWaystone/bips (pull request 2) | `e656aaba7c9838165a531de302e754f3c4307cac` |
| `bip-schnorr-secp521r1.md`, `reference.py` | https://github.com/BitcoinWaystone/bips (pull request 3) | `32ad551193791e36c4aad572d3f42951129798d9` |
| `bip-0363.md`, `impl/shrincs.py` | https://github.com/bitcoin/bips (pull request 2407) | `19e39029f73ff8a1b096ec67798d8d9675955406` |
| `bip-0340/test-vectors.csv` | https://github.com/bitcoin/bips (master) | `c050b5afcd11571f65e0d3b7cf6a6e5b735c6d79` |

## Files

- `wayscript_ref.py`: the implementation. Python 3, standard library only. BIP340 is implemented in the file; secp521r1 Schnorr and SHRINCS are the unmodified upstream reference implementations in `upstream/` (see `upstream/README.md`).
- `gen_vectors.py`: generates and checks the vectors.
- `test-vectors.json`: 220 vectors (107 valid, 113 invalid).

The implementation is for demonstration only. It is slow and not constant time.

## Running

```
python3 wayscript_ref.py            # self-tests of the three signature schemes (about 20 s)
python3 gen_vectors.py --check      # re-verify test-vectors.json against wayscript_ref.py (about 5 s)
python3 gen_vectors.py --mutate     # one-byte mutation tests on three valid vectors
python3 gen_vectors.py --regen      # regenerate in memory, compare byte for byte (about 35 s)
python3 gen_vectors.py              # rewrite test-vectors.json
```

Each command exits with status 0 on success.

`--check` does the following for every vector:
parses the transaction and requires that it serializes back to the same bytes;
validates the input and compares the result, the failure reason and all intermediate values with the file;
recomputes every signature message *m* with a second routine (`independent_m` in `gen_vectors.py`) that does not use `signature_message_fields`;
and checks the stated relations between messages of different vectors.

`--mutate` takes the vectors `full_01`, `full_03` and `full_43` and changes one byte at a time in:
the annex of the other P2MR input, the input's own annex, the Merkle path, the key type byte in the script, an output script, an output amount, a spent amount, an nSequence and nLockTime.
Each change must make validation fail.
A changed Merkle path or key type byte already fails the Merkle proof, so for these two the test also requires that *m* changes and that the original first component signature does not verify on the changed *m*.

## Scope of the implementation

`validate_p2mr_input(tx, spent_outputs, index)` follows the Specification of BIP-Waystone step by step, and for leaf version `0xc2` applies BIP342 from opcode decoding on with the changes of BIP-Wayscript:
key types, costs and the signature operation budget, sequential combining of hybrid signatures, the signature message, and the large-element rules.

Implemented opcodes: all data pushes, `OP_0`, `OP_1NEGATE`, `OP_1` to `OP_16`, `OP_NOP`, `OP_VERIFY`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_2DROP`, `OP_DEPTH`, `OP_DROP`, `OP_DUP`, `OP_NIP`, `OP_OVER`, `OP_PICK`, `OP_ROLL`, `OP_ROT`, `OP_SWAP`, `OP_TUCK`, `OP_SIZE`, `OP_EQUAL`, `OP_EQUALVERIFY`, `OP_NUMEQUAL`, `OP_NUMEQUALVERIFY`, `OP_CODESEPARATOR`, `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`, the disabled `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY`, and `OP_SUCCESSx`.

A script that contains any other opcode (and no `OP_SUCCESSx`) raises `NotImplementedError`, as does an input that does not spend a P2MR output.
In particular there are no conditionals, so every decoded opcode is executed, and the MINIMALIF rule and `OP_CHECKLOCKTIMEVERIFY`/`OP_CHECKSEQUENCEVERIFY` are not covered.

Choices that do not affect validity:

- Only consensus rules are implemented. Numeric operands need not be minimally encoded, as in BIP342 without the MINIMALDATA policy rule.
- Checks are made in the order of the specification, and the first one that fails gives the failure reason. An implementation that orders checks differently reports other reasons for some vectors; the reasons are informative, the validity is not.
- All components of a hybrid signature are verified and reported even after one has failed.
- A non-empty scriptSig fails the input (BIP141, native witness program).

## Vector format

`test-vectors.json` has three members: `description`, `component_keys` and `vectors`.

`component_keys` lists every secp256k1, secp521r1 and SHRINCS key used, with its secret key (for SHRINCS also the 48-byte seed and the FXMSS structure).
All keys, auxiliary randomness and SHRINCS state counters are derived from fixed labels with SHA-256; no stateful SHRINCS leaf is used twice.

Each vector has:

- `id`, `description`.
- `tx`: the serialized transaction, with witnesses.
- `prevouts`: `amount` and `scriptPubKey` of the output spent by each input, in input order.
- `input_index`: the input to validate. Other inputs are not validated and some are deliberately not valid spends.
- `expected.valid` and `expected.reason`. For a valid input the reason is `SCRIPT` (script executed and succeeded), `UNDEFINED_LEAF_VERSION` or `OP_SUCCESS`. For an invalid input it names the first rule that fails.
- `intermediate`: `annex_present`, `leaf_version`, `leaf_hash` (*k*<sub>0</sub>), `merkle_root` (*k*<sub>m</sub>), `budget_start`, and `sig_checks`, one entry per executed signature opcode:
  `opcode`, `opcode_pos`, `pubkey`, `sig_size`, `key_type`, `key_type_defined`;
  for a non-empty signature `cost` and `budget_after`;
  for a defined key type as far as the checks got: `hash_type`, `msg_fields` (the fields of *msg* in order), `msg`, `m`, and `components` with `scheme`, `pubkey`, `sig_offset` and `sig_size` (position of the component signature in *sig*), `m_i` and `valid`;
  and `result` (`successful check`, `failed check` for an empty signature, or `fail: <reason>`).
- `relations`: statements that *m* of one signature check of this vector equals (`same_m`) or differs from (`different_m`) *m* of a signature check of another vector.

Failure reasons: `SCRIPTSIG_NOT_EMPTY`, `WITNESS_TOO_FEW_ELEMENTS`, `CONTROL_BLOCK_SIZE`, `MERKLE_ROOT_MISMATCH` (BIP-Waystone);
`BAD_OPCODE`, `STACK_SIZE`, `INITIAL_STACK_ELEMENT_SIZE`, `PUSH_SIZE`, `LARGE_ELEMENT`, `STACK_UNDERFLOW`, `NUM_OVERFLOW`, `VERIFY`, `EQUALVERIFY`, `NUMEQUALVERIFY`, `CHECKSIGVERIFY`, `DISABLED_OPCODE`, `CLEANSTACK`, `EVAL_FALSE` (script);
`PUBKEY_EMPTY`, `SIGOPS_BUDGET`, `KEY_DATA_SIZE`, `HASH_TYPE`, `SIGHASH_SINGLE_NO_OUTPUT`, `SIG_BODY_SIZE`, `SIG_VERIFY` (signature opcodes, in the order of the specification).

## Coverage

The items of "Test vectors must include" in BIP-Wayscript, by vector id prefix:

| Item | Vectors |
|---|---|
| undefined key types `0x00`, `0x04`, `0x05` succeed | `unknown_key_type_*`, `bare_bip340_key_unknown_type` |
| key type `0x01`, no hash type byte or BIP342 message | `no_hash_type_byte*`, `bip342_message_*` |
| two hybrid keys sharing their first component key | `hybrid_shared_first_component*` |
| hybrid component keys or signatures in another order | `hybrid_03_*`, `hybrid_43_reverse_order` |
| a leaf at two depths | `same_leaf_two_depths_*` |
| annex added, removed or changed on another P2MR input, with and without `SIGHASH_ANYONECANPAY` | `annex_other_01_*`, `annex_other_81_*`, `annex_other_undefined_leaf_version_*` |
| annex `0x50` changes the message | `annex_own_01_*`, `annex_own_81_*` |
| P2TR, P2A and other inputs whose last witness element starts with `0x50` | `non_p2mr_inputs*` |

Further groups:
`keytype_*` (each defined key type, stateful and stateless SHRINCS, the 548-byte minimum and the 5973-byte maximum signature);
`hash_type_*` (the six allowed values, six rejected values, `SIGHASH_SINGLE` without matching output);
`sig_body_*`, `sig_40_*` (signature sizes, SHRINCS context);
`key_data_*`, `pubkey_empty_*` (wrong key sizes with empty and non-empty signatures);
`budget_*` (exactly sufficient, one short, a signature used by several checks, unknown key types, annex bytes);
`checksig_drop_*`, `checksigadd_2of3_*`, `codeseparator*`;
`control_block_*`, `merkle_path_modified`, `leaf_version_*`;
`witness_*`, `end_*`, `script_*` (witness shape, end conditions, decoding, `OP_SUCCESSx`, push and stack limits);
`initial_stack_element_*`, `large_element_*`, `large_signature_*`, `large_pubkey_*` (the 6000-byte cap and each implemented opcode on a large element);
`full_*` (bases of the mutation tests).

Vectors whose outcome is easy to get wrong:

- `no_hash_type_byte` and `no_hash_type_byte_last_byte_allowed`: a 64-byte signature fails on its hash type, unless its last byte happens to be an allowed hash type, in which case it fails on the size of *sig_body*.
- `bare_bip340_key_defined_type`: a ported 32-byte key whose first byte is `0x01` is a defined key type with 31 bytes of *key_data*.
- `leaf_version_50` and `leaf_version_50_with_annex`: see observation 3 below.
- `script_op_success_large_initial_element`, `leaf_version_c0_no_script_rules`: `OP_SUCCESSx` and undefined leaf versions succeed before the 6000-byte limit is applied.
- `large_element_final_check`: an empty script with one non-zero 6000-byte element succeeds; the final check reads a large element.
- `annex_7001_bytes`: the annex is not limited to 6000 bytes.
- `annex_other_single_element_50`: a P2MR input whose witness is the single element `0x50` has no annex and contributes `0x00` to *sha_annexes*.
- `hybrid_shared_first_component_spliced`, `hybrid_41_first_component_replaced`: the per-component results show which component fails.

## Validation

- BIP340: the 19 official vectors pass (key generation, signing, verification).
- secp521r1: the upstream self-test passes (103 signature vectors, 13 point vectors); the 91 vectors that have a verification case give the expected result through the wrapper used here.
- SHRINCS: BIP363 has no test vectors yet. 53 checks pass: the size constants, and for a balanced and an unbalanced key, with two stateful signatures and a stateless one each, acceptance of the signature and rejection under another key, message, length, context or with one bit changed.
- `gen_vectors.py --check`: 220 of 220 vectors reproduced, 204 signature checks, 136 messages recomputed independently, 14 relations.
- `gen_vectors.py --mutate`: 27 of 27 mutations rejected.
- `gen_vectors.py --regen`: output identical.
- The expected result of every vector is written by hand in `gen_vectors.py` and compared with the implementation at generation time.

Limits of this validation:
the vectors have not been checked against a second implementation, so an error in reading the specification would be in both the code and the vectors;
the SHRINCS vectors depend on `shrincs.py` at the commit above and change if BIP363 changes;
opcodes outside the list above are not covered.

Numbers stated in BIP-Wayscript that the code confirms:
the smallest SHRINCS signature is 548 bytes;
the largest signature of a defined key type is 5973 bytes (`keytype_43_stateless`);
the largest defined key is 147 bytes and the largest signature without a SHRINCS component 196 bytes;
the cost of a check never exceeds the size of its signature.

## Spec observations

Each was checked against the text and footnotes of the commits above.
Observation 1 has no effect on validity. Observations 2 and 3 concern sentences outside the rules that, read as rules, would give different results.

### 1. Cost of a SHRINCS component when *sig* is shorter than the other components (BIP-Wayscript, no effect on validity)

> A SHRINCS component costs the size of its component signature,[^shrincs-cost-bound]
> which is what remains of *sig* after the hash type byte and the other components' signatures.

When *sig* is shorter than the hash type byte plus the fixed-size components, nothing remains, and "the size" is not defined by this sentence.
The footnote speaks of a cost that is "zero or negative":

> A signature whose SHRINCS part is shorter than any valid SHRINCS signature fails in step 3 of the signature opcodes [...], even where the cost of that part is zero or negative.

- Reading A: the cost is the signed difference, len(*sig*) − 1 − (sum of the fixed signature sizes). The total cost of the check can be negative and then raises the budget.
- Reading B: the cost of the part is at least 0.

The script fails in step 3 under both readings, so validity is the same; the failing rule and the recorded cost differ.
In `key_data_43_short_nonempty_sig` (key type `0x43`, 1-byte signature, 157-byte witness) reading A gives cost −14 and failure on the *key_data* size, reading B gives cost 181 and failure on the budget.
This implementation uses reading A.
Stating the formula in step 2 would remove the question.

### 2. "witness elements of up to 6,000 bytes" (BIP-Wayscript abstract, wording)

> and allows witness elements of up to 6,000 bytes to fit SHRINCS signatures.

The rule is narrower:

> An element of the initial stack larger than 6,000 bytes fails the script, in place of the 520-byte limit of BIP342.

- Reading A (the rule): only elements of the initial stack are limited. The script, the control block and the annex are witness elements without this limit, as in BIP342.
- Reading B (the abstract alone): every witness element is limited to 6,000 bytes.

They differ for `annex_7001_bytes`, which is valid under A, and for a script longer than 6,000 bytes.
This implementation uses reading A.

### 3. Leaf version `0x50` (BIP-Waystone)

> It still cannot be 0x50, which would be ambiguous with the annex.

This sentence is in the rationale. The Specification does not reject a control block whose first byte is `0x50`:

> If there are at least two witness elements, and the first byte of the top witness stack element is 0x50, this top element is called *annex* *a* and is removed from the witness stack.

- Reading A (the Specification as written): an output can commit to a leaf with version `0x50`. With the witness `<script> <control block>`, the control block is taken as the annex and the spend fails (`leaf_version_50`). With `<script> <control block> <annex>`, only the last element is removed, `0x50` is an undefined leaf version, and the spend succeeds (`leaf_version_50_with_annex`).
- Reading B (the sentence as a rule): a control byte `0x50` is invalid, and both spends fail.

The readings differ on `leaf_version_50_with_annex`.
This implementation uses reading A.
If the sentence is meant as a constraint on leaf versions that later soft forks define, saying so would remove the question.

[BIP-Waystone]: https://github.com/BitcoinWaystone/bips
[BIP-Wayscript]: https://github.com/BitcoinWaystone/bips
