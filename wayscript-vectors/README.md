# Wayscript reference implementation and test vectors

License: CC0-1.0

A Python reference implementation of P2MR spend validation ([BIP-Waystone]) and of the Wayscript script rules for leaf version `0xc2` ([BIP-Wayscript]), test vectors, and a second implementation that cross-checks them.
Both drafts list their reference implementation and test vectors as to be done; this directory is a proposal for them.

It is written against these versions of the drafts:

| Document | Repository | Commit |
|---|---|---|
| `bip-wayscript.md` | https://github.com/BitcoinWaystone/bips (pull request 1) | `411ae09456b249a0410ce0a06d2600cd4137f228` |
| `bip-waystone.md` | https://github.com/BitcoinWaystone/bips (pull request 2) | `e656aaba7c9838165a531de302e754f3c4307cac` |
| `bip-schnorr-secp521r1.md`, `reference.py` | https://github.com/BitcoinWaystone/bips (pull request 3) | `32ad551193791e36c4aad572d3f42951129798d9` |
| `bip-0363.md`, `impl/shrincs.py` | https://github.com/bitcoin/bips (pull request 2407) | `19e39029f73ff8a1b096ec67798d8d9675955406` |
| `bip-0340/test-vectors.csv` | https://github.com/bitcoin/bips (master) | `c050b5afcd11571f65e0d3b7cf6a6e5b735c6d79` |

Pull request 1 has since moved to `4e627ca`. The diff from `411ae09` changes rationale text only, no rule.

## Files

- `wayscript_ref.py`: the implementation. Python 3, standard library only. BIP340 and RIPEMD-160 are implemented in the file; secp521r1 Schnorr and SHRINCS are the unmodified upstream reference implementations in `upstream/` (see `upstream/README.md`).
- `gen_vectors.py`: generates and checks the vectors.
- `test-vectors.json`: 556 vectors (255 valid, 301 invalid).
- `second-implementation/way2.py`: a second implementation of the same rules with a different structure (tables for the schemes, the message fields and the opcodes). Standard library only; it loads the same two upstream verifiers from `upstream/`.
- `second-implementation/crosscheck.py`: runs every vector through `way2.py` and compares.
- `second-implementation/mutants.py`: mutation analysis of the vectors (see [Mutation analysis](#mutation-analysis)).
- `second-implementation/coverage.py`: counts of what the vectors contain (inputs, output types, opcodes, key types, hash types).

Both implementations are for demonstration only. They are slow and not constant time.

## Running

```
python3 wayscript_ref.py                      # self-tests: RIPEMD-160 and the three signature schemes (about 30 s)
python3 gen_vectors.py --check                # re-verify test-vectors.json against wayscript_ref.py (about 4 s)
python3 gen_vectors.py --check --cross        # the same, then the second implementation (about 7 s)
python3 second-implementation/crosscheck.py   # the second implementation alone (about 3 s)
python3 second-implementation/way2.py         # self-tests of the second implementation
python3 second-implementation/mutants.py      # mutation analysis (about 1 min)
python3 gen_vectors.py --mutate               # one-byte mutation tests on three valid vectors
python3 gen_vectors.py --regen                # regenerate in memory, compare byte for byte (about 35 s)
python3 gen_vectors.py                        # rewrite test-vectors.json
```

Each command exits with status 0 on success.

`--check` does the following for every vector:
parses the transaction and requires that it serializes back to the same bytes;
validates the input and compares the result, the failure reason and all intermediate values with the file;
recomputes every signature message *m* with a second routine (`independent_m` in `gen_vectors.py`) that does not use `signature_message_fields`;
and checks the stated relations between messages of different vectors.

`crosscheck.py` validates every vector with `way2.py` and compares:
validity and the failure reason;
`annex_present`, leaf version, leaf hash, Merkle root and the start of the budget;
and for every signature check the opcode and its position, the public key, key type, cost and budget, hash type, *msg*, *m*,
and for every component its scheme, key, position in the signature, *m<sub>i</sub>* and result.
Any difference, including one in the failure reason alone, gives exit status 1.

`--mutate` takes the vectors `full_01`, `full_03` and `full_43` and changes one byte at a time in:
the annex of the other P2MR input, the input's own annex, the Merkle path, the key type byte in the script, an output script, an output amount, a spent amount, an nSequence and nLockTime.
Each change must make validation fail.
A changed Merkle path or key type byte already fails the Merkle proof, so for these two the test also requires that *m* changes and that the original first component signature does not verify on the changed *m*.

## Scope of the implementations

`validate_p2mr_input(tx, spent_outputs, index)` follows the Specification of BIP-Waystone step by step, and for leaf version `0xc2` applies BIP342 from opcode decoding on with the changes of BIP-Wayscript:
key types, costs and the signature operation budget, sequential combining of hybrid signatures, the signature message, and the large-element rules.

Every opcode of BIP342 is implemented in both: each of the 256 byte values is a push, an `OP_SUCCESSx` or an implemented opcode.
An input that does not spend a P2MR output raises `NotImplementedError`.

BIP342 defines script execution as that of P2WSH with modifications, and neither BIP342 nor BIP-Wayscript restates the P2WSH rules.
Where the texts are silent, both implementations follow the behaviour of the Bitcoin Core interpreter for tapscript:

- the 520-byte push limit applies to every push opcode, also in a branch that is not executed (`cond_unexecuted_push_521`; see observation 4);
- `OP_VERIF` and `OP_VERNOTIF` fail the script even in a branch that is not executed (`cond_unexecuted_op_verif`), opcode `0xff` only when executed (`cond_unexecuted_invalid_opcode`);
- `OP_ELSE` may occur more than once and inverts the branch each time (`cond_two_else_*`);
- arithmetic operands have at most 4 bytes, results may have 5 (`num_add_5_byte_result`); the operands of `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` have at most 5 bytes (BIP65, BIP112);
- `OP_NOP1` and `OP_NOP4` to `OP_NOP10` do nothing.

Choices that do not affect validity:

- Only consensus rules are implemented. Numeric operands and pushes need not be minimally encoded, as in BIP342 without the MINIMALDATA policy rule.
- Checks are made in the order of the specification, and the first one that fails gives the failure reason. The large-element rule is checked before the opcode's own checks. An implementation that orders checks differently reports other reasons for some vectors; the reasons are informative, the validity is not.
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
- `relations`: statements that *m* of one signature check of this vector equals (`same_m`) or differs from (`different_m`) *m* of a signature check of another vector. *m* is the message the verifier computes, so a vector whose signature was made for another message is `same_m` with the valid vector for the same transaction.

Failure reasons: `SCRIPTSIG_NOT_EMPTY`, `WITNESS_TOO_FEW_ELEMENTS`, `CONTROL_BLOCK_SIZE`, `MERKLE_ROOT_MISMATCH` (BIP-Waystone);
`BAD_OPCODE`, `STACK_SIZE`, `INITIAL_STACK_ELEMENT_SIZE`, `PUSH_SIZE`, `LARGE_ELEMENT`, `STACK_UNDERFLOW`, `NUM_OVERFLOW`, `UNBALANCED_CONDITIONAL`, `MINIMALIF`, `VERIFY`, `EQUALVERIFY`, `NUMEQUALVERIFY`, `CHECKSIGVERIFY`, `OP_RETURN`, `DISABLED_OPCODE`, `NEGATIVE_LOCKTIME`, `UNSATISFIED_LOCKTIME`, `CLEANSTACK`, `EVAL_FALSE` (script);
`PUBKEY_EMPTY`, `SIGOPS_BUDGET`, `KEY_DATA_SIZE`, `HASH_TYPE`, `SIGHASH_SINGLE_NO_OUTPUT`, `SIG_BODY_SIZE`, `SIG_VERIFY` (signature opcodes, in the order of the specification).

## Coverage

A `*` in a vector id stands for any suffix.

### "Test vectors must include" (BIP-Wayscript)

| Item | Vectors |
|---|---|
| undefined key types such as `0x00`, `0x04`, `0x05` succeed as unknown key types | `unknown_key_type_00`, `_04`, `_05`, `_44`, `_80`, `_ff`, `unknown_key_type_04_type_byte_only`, `unknown_key_type_04_sig_00`, `unknown_key_type_05_hash_type_00`, `bare_bip340_key_unknown_type`, `budget_unknown_key_type`, `large_pubkey_unknown_type`, `large_signature_unknown_type` |
| key type `0x01`, signature without hash type byte or made for the BIP342 message with `key_version` `0x00`: fail | `no_hash_type_byte`, `no_hash_type_byte_last_byte_allowed`, `bip342_message_explicit_hash_type`, `bip342_message_default_hash_type` |
| one input checks two hybrid keys of the same type that share their first component key; a signature made for one fails for the other | `hybrid_shared_first_component`, `hybrid_shared_first_component_reused`, `hybrid_shared_first_component_spliced` |
| hybrid component keys or signatures in another order: fail | `hybrid_03_keys_and_sigs_swapped`, `hybrid_03_keys_swapped`, `hybrid_03_sigs_swapped`, `hybrid_03_signed_in_reverse_order`, `hybrid_03_components_sign_same_message`, `hybrid_43_reverse_order` |
| a leaf at two depths; a signature made with one Merkle path fails with the other | `same_leaf_two_depths_depth1`, `_depth2`, `_depth2_sig_for_depth1`, `_depth1_sig_for_depth2` |
| annex added to, removed from or changed on another P2MR input: invalid without `SIGHASH_ANYONECANPAY`, valid with it | `annex_other_01_*` (6), `annex_other_81_*` (6), `annex_other_undefined_leaf_version_*` (3), `annex_other_single_element_50`, `annex_other_two_element_witness*` (2) |
| a P2MR input whose annex is the single byte `0x50`: the message differs from that without annex | `annex_own_01_no_annex`, `annex_own_01_annex_50` (relation `different_m`), `annex_own_01_annex_added`, `annex_own_01_annex_removed`, and the same with `81` |
| inputs spending P2TR, P2A and other outputs whose last witness element starts with `0x50` do not change the message | `non_p2mr_inputs`, `non_p2mr_inputs_last_element_50` (relation `same_m`): P2TR, P2A, P2WSH, P2WPKH, witness version 2 with a 20-byte program, witness version 3 with a 32-byte program, P2SH, P2PKH |

### Other rules

| Rule | Vectors |
|---|---|
| **BIP-Waystone** | |
| annex removal, at least two elements left | `witness_*`, `leaf_version_50`, `leaf_version_50_with_annex`, `end_annex_like_not_last` |
| control block length 1 + 32*m*, 0 ≤ *m* ≤ 128 | `control_block_*` |
| leaf hash and Merkle root, both branch orders | `merkle_path_modified`, `leaf_version_modified`, `control_block_65_wrong_root`, `same_leaf_two_depths_*`, `full_*` |
| undefined leaf versions succeed without execution | `leaf_version_c0`, `_c1`, `_c3`, `_00`, `_ff`, `leaf_version_c0_no_script_rules` |
| empty scriptSig (BIP141) | `scriptsig_not_empty` |
| **BIP-Wayscript, key types and signature opcodes** | |
| the seven defined key types; SHRINCS stateful, stateless, smallest (548 bytes) and largest signature (5973 bytes in all) | `keytype_*` |
| step 1, empty public key | `pubkey_empty_*` |
| step 2, cost and budget: exactly sufficient, one short, reused signatures, unknown key types cost 0, annex bytes count, only executed opcodes are charged | `budget_*`, `cond_unexecuted_checksig_not_charged`; cost of a too-short SHRINCS part: `sig_body_41_short`, `sig_40_hash_type_only`, `key_data_43_short_nonempty_sig` |
| step 3, *key_data* size, only with a non-empty signature | `key_data_*`, `bare_bip340_key_defined_type`, `large_pubkey_defined_type` |
| step 3, hash type: six allowed values, rejected values, `SIGHASH_SINGLE` without matching output | `hash_type_*`, `keytype_42_anyonecanpay_none`, `keytype_43_anyonecanpay_single` |
| step 3, size and split of *sig_body* | `sig_body_*`, `cond_select_key_if` |
| step 3, sequential combining | `hybrid_*` (per-component results in `hybrid_shared_first_component_spliced`, `hybrid_03_components_sign_same_message`, `hybrid_41_first_component_replaced`) |
| step 3, verification failures other than a wrong message: SHRINCS context, BIP340 key not on the curve or not below *p*, *r* = *p*, *s* = *n*, secp521r1 key that is not a point | `sig_40_empty_context`, `sig_40_other_context`, `key_01_not_on_curve`, `key_01_x_exceeds_p`, `sig_01_r_equals_p`, `sig_01_s_equals_n`, `key_02_not_a_point` |
| steps 4 and 5: empty signature is a failed check for every key type; non-empty invalid signature fails the script | `unknown_key_type_04_empty_sig*` (3), `key_data_01_*_empty_sig*`, `key_01_not_on_curve_empty_sig_checksigadd`, `checksig_drop_*`, `checksigadd_2of3_*` |
| `OP_CHECKSIGADD` counter: 4-byte limit | `checksigadd_count_5_bytes`, `large_checksigadd_count` |
| **BIP-Wayscript, large elements** | |
| 6,000-byte cap on initial stack elements, not on the annex, not before `OP_SUCCESSx` or for an undefined leaf version | `initial_stack_element_*`, `annex_7001_bytes`, `script_op_success_large_initial_element`, `leaf_version_c0_no_script_rules` |
| 520-byte limit on pushes | `script_push_520`, `script_push_521`, `script_pushdata4_521`, `cond_unexecuted_push_520`, `cond_unexecuted_push_521` |
| boundary 520/521 bytes of the large-element rule | `op_dup_520`, `op_dup_521`, `large_element_op_<hash>_520` and `_521` for the five hash opcodes |
| table row "none": `OP_DROP`, `OP_2DROP`, `OP_NIP`, `OP_SWAP`, `OP_2SWAP`, `OP_ROT`, `OP_2ROT`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_DEPTH`, with the large element in every operand position | `large_element_op_drop`, `_op_2drop`, `_op_nip`, `_op_nip_top`, `_op_swap`, `_op_swap_top`, `_op_2swap_0` to `_3`, `_op_rot`, `_op_rot_top`, `_op_rot_second`, `_op_2rot_0` to `_5`, `_op_toaltstack`, `_op_depth`, `large_signature_altstack` |
| `OP_TUCK` (top), `OP_OVER` (second), `OP_2OVER` (third and fourth): fail in these positions, succeed in the others | `large_element_op_tuck_top`, `_op_tuck_second`, `_op_over_second`, `_op_over_top`, `_op_2over_0` to `_3` |
| `OP_PICK` (*n* and the copied element), `OP_ROLL` (*n*) | `large_element_op_pick_copies`, `_op_pick_other`, `_op_pick_n`, `_op_roll_n`, `_op_roll_moves`, `_op_roll_moves_from_depth_2`, `_op_roll_shifts` |
| "any other: any operand", where the script would succeed without the rule: `OP_DUP`, `OP_2DUP`, `OP_3DUP`, `OP_IFDUP`, `OP_VERIFY`, `OP_EQUAL`, `OP_EQUALVERIFY`, the five hash opcodes | `large_element_op_dup`, `_op_2dup_0`, `_1`, `_op_3dup_0` to `_2`, `_op_ifdup_true`, `_op_ifdup_false`, `_op_verify`, `_op_equal`, `_op_equal_large_second`, `_op_equal_large_top`, `_op_equalverify_equal_elements`, `_op_<hash>_521`, `large_signature_op_dup` |
| "any other: any operand", where the script fails without the rule as well (see observation 5): `OP_IF`, `OP_NOTIF`, every numeric opcode in every operand position, `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY` | `large_element_op_if`, `_op_notif`, `_op_1add` ... `_op_within_2`, `_op_numequal`, `_op_numequal_large_top`, `_op_checklocktimeverify`, `_op_checksequenceverify` |
| `OP_SIZE` and the signature opcodes are exempt; the final check may read a large element; opcodes without operands | `large_element_op_size`, `large_signature_op_size_*`, `large_signature_unknown_type`, `large_pubkey_*`, `large_element_final_check*`, `large_element_no_operand_opcodes` |
| the rule applies to executed opcodes only | `cond_unexecuted_large_element_dup`, `cond_executed_large_element_dup` |
| Miniscript wrappers named in the rationale: `j:` with a SHRINCS signature and with an empty one, `s:` with a SHRINCS signature | `miniscript_j_wrapper_*` (3), `miniscript_s_wrapper`, `large_signature_op_swap` |
| **BIP-Wayscript, signature message** | |
| epoch, *leaf_path_hash*, whole *pubkey* | `bip342_message_*`, `same_leaf_two_depths_*`, `hybrid_shared_first_component*`; `--mutate` on `full_*` |
| fields by hash type; nVersion, nLockTime, three outputs, `SIGHASH_SINGLE` commits to one output | `hash_type_*`, `fields_*`, `full_*` |
| *sha_sequences* over all inputs | `sequences_differ*` |
| *sha_annexes*, *sha_annex*, *spend_type* | `annex_own_*`, `annex_other_*`, `non_p2mr_inputs*` |
| *codesep_pos*: none, one, the last of two, not set when unexecuted, counts unexecuted opcodes, a push is one opcode | `codeseparator`, `codeseparator_swapped`, `codeseparator_twice*`, `budget_exact`, `cond_unexecuted_codeseparator*`, `cond_codesep_pos_*`, `cond_executed_codeseparator` |
| **BIP342 rules that Wayscript keeps** | |
| `OP_SUCCESSx`: both ends of each of the eight ranges, the 14 opcodes next to them, precedence over decoding failures and limits | `op_success_*` (14), `not_op_success_*` (14), `script_op_success*`, `script_truncated_push_containing_op_success`, `cond_unexecuted_op_success` |
| push decoding | `script_truncated_*`, `script_nonminimal_pushes`, `script_small_number_opcodes` |
| 1000 elements on stack and alternate stack, initially and after every opcode | `script_stack_1000`, `script_stack_1001`, `script_stack_1000_altstack`, `script_stack_999_altstack`, `script_stack_1001_after_push` |
| end of execution | `end_*`, `trivial_script` |
| disabled `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY` | `script_checkmultisig`, `op_checkmultisigverify`, `cond_unexecuted_checkmultisig` |
| conditionals and MINIMALIF | `cond_if_*`, `cond_notif_*`, `cond_minimalif_*` (8), `cond_nested_*`, `cond_two_else_*`, `cond_missing_endif*`, `cond_else_without_if`, `cond_endif_*`, `cond_unexecuted_*`, `cond_select_key_*` |
| numbers: sign, negative zero, non-minimal encodings, 4-byte operands, 5-byte results | `num_*`, `op_not_nonminimal_zero`, `op_0notequal_nonminimal_zero` |
| every stack opcode, with the exact resulting stack | `op_dup`, `op_2dup`, `op_3dup`, `op_over`, `op_2over`, `op_tuck`, `op_swap`, `op_2swap`, `op_rot`, `op_2rot`, `op_nip`, `op_drop`, `op_2drop`, `op_pick_*`, `op_roll_*`, `op_ifdup_*`, `op_depth*`, `op_size*`, `op_altstack*`, `op_verify*`, `op_equal*`, `op_nops`, `op_return`, `op_verif`, `op_vernotif` |
| every numeric opcode, with operands and results listed in the description | `op_1add`, `op_1sub`, `op_negate`, `op_abs`, `op_not`, `op_0notequal`, `op_add`, `op_sub`, `op_booland`, `op_boolor`, `op_numequal`, `op_numequalverify*`, `op_numnotequal`, `op_lessthan`, `op_greaterthan`, `op_lessthanorequal`, `op_greaterthanorequal`, `op_min`, `op_max`, `op_within` |
| hash opcodes | `op_ripemd160`, `op_sha1`, `op_sha256`, `op_hash160`, `op_hash256`, and the `_520` vectors above |
| `OP_CHECKLOCKTIMEVERIFY` (BIP65) | `cltv_*` (11) |
| `OP_CHECKSEQUENCEVERIFY` (BIP112) | `csv_*` (14) |
| every opcode with operands, with one element too few | `underflow_*` (53) |

Vectors whose outcome is easy to get wrong:

- `no_hash_type_byte` and `no_hash_type_byte_last_byte_allowed`: a 64-byte signature fails on its hash type, unless its last byte happens to be an allowed hash type, in which case it fails on the size of *sig_body*.
- `bare_bip340_key_defined_type`: a ported 32-byte key whose first byte is `0x01` is a defined key type with 31 bytes of *key_data*.
- `leaf_version_50` and `leaf_version_50_with_annex`: see observation 3 below.
- `script_op_success_large_initial_element`, `leaf_version_c0_no_script_rules`: `OP_SUCCESSx` and undefined leaf versions succeed before the 6000-byte limit is applied.
- `large_element_final_check`: an empty script with one non-zero 6000-byte element succeeds; the final check reads a large element.
- `annex_7001_bytes`: the annex is not limited to 6000 bytes.
- `annex_other_single_element_50`, `annex_other_two_element_witness`: a P2MR input whose witness is the single element `0x50` has no annex; one whose witness is `0x01 0x50aa` has the annex `0x50aa`, although it is not a valid spend.
- `hybrid_shared_first_component_spliced`, `hybrid_41_first_component_replaced`: the per-component results show which component fails.
- `large_element_op_ifdup_false`: `OP_IFDUP` on 521 zero bytes copies nothing and still fails, because it reads the element.
- `large_element_op_2over_2` and `_3`: `OP_2OVER` succeeds with a large element on top or second.
- `script_stack_1000_altstack`: the alternate stack counts towards the 1000 elements.
- `unknown_key_type_04_empty_sig_checksigadd`: an empty signature for an unknown key type is a failed check, not a failure.
- `cond_unexecuted_push_521`, `cond_unexecuted_op_verif`: fail although the opcode is not executed; `cond_unexecuted_invalid_opcode` does not.
- `cltv_equal`, `csv_equal`: the operand stays on the stack and is the result of the script.
- `csv_disable_flag_operand`: an operand with bit 31 set needs 5 bytes and makes the opcode do nothing.

## Validation

- RIPEMD-160: the vectors of its publication pass in both implementations, which build the function in different ways (five written-out tables in one, the round permutation and the shift table in the other).
- BIP340: the 19 official vectors pass in both implementations (key generation, signing and verification in the first, verification in the second).
- secp521r1: the upstream self-test passes (103 signature vectors, 13 point vectors); the 91 vectors that have a verification case give the expected result through the wrapper used here.
- SHRINCS: BIP363 has no test vectors yet. 53 checks pass: the size constants, and for a balanced and an unbalanced key, with two stateful signatures and a stateless one each, acceptance of the signature and rejection under another key, message, length, context or with one bit changed.
- `gen_vectors.py --check`: 556 of 556 vectors reproduced, 235 signature checks, 164 messages recomputed independently, 19 relations.
- `second-implementation/crosscheck.py`: 556 of 556 vectors agree in validity and failure reason; 235 signature checks, 164 messages *m* and 202 component messages *m<sub>i</sub>* are equal.
- `gen_vectors.py --mutate`: 27 of 27 mutations rejected.
- `gen_vectors.py --regen`: output identical.
- The expected result of every vector is written by hand in `gen_vectors.py` and compared with the first implementation at generation time, as are the relations.

History of the cross-check:

- The first 220 vectors were written with the first implementation. The second implementation was then written from the specification texts, without reading the first one or the generator, and agreed with all 220 on its first complete run.
- Its mutation analysis showed which rules those 220 vectors did not distinguish. 336 vectors were added for these, and for the opcodes that neither implementation had (conditionals, `OP_2SWAP`, `OP_2ROT`, `OP_2OVER`, `OP_2DUP`, `OP_3DUP`, `OP_IFDUP`, arithmetic, hash opcodes, `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_RETURN`, the `OP_NOP`s).
- For the 336 added vectors both implementations agreed with every hand-written expected result on the first run. `--check` found two hand-written relations that were wrong (`different_m` where the verifier computes the same *m*, in `annex_other_two_element_witness_sig_without_annex` and `sequences_differ_sig_for_equal_sequences`); they were corrected to `same_m`, and relations are now checked at generation time. The second mutation run found two added vectors that were too weak (`OP_TUCK` on a two-element stack, `OP_DEPTH` with an empty alternate stack); they were strengthened.

Limits of this validation:

- Both implementations use the same upstream secp521r1 and SHRINCS verifiers, so these two verifiers are not cross-checked here. A second verifier for each scheme is needed for that. The vectors with these key types depend on `reference.py` and `shrincs.py` at the commits above and change if the schemes change.
- The opcodes added after the first cross-check were written for both implementations at the same time, in different structures but not without knowledge of each other. For these the agreement of the two implementations is weaker evidence than for the first 220 vectors; the expected results written by hand before either was run, and the RIPEMD-160, BIP65 and BIP112 texts, are the independent reference.
- Rules that BIP342 takes over from P2WSH without restating them were implemented from the behaviour of Bitcoin Core (list under [Scope](#scope-of-the-implementations)), not from a specification text.
- Neither implementation has been compared with a full-node implementation of the drafts; none exists yet.

Numbers stated in BIP-Wayscript that the code confirms:
the smallest SHRINCS signature is 548 bytes;
the largest signature of a defined key type is 5973 bytes (`keytype_43_stateless`);
the largest defined key is 147 bytes and the largest signature without a SHRINCS component 196 bytes;
the cost of a check never exceeds the size of its signature.

## Mutation analysis

`mutants.py` changes one rule at a time in `way2.py` and runs all vectors against the changed implementation.
A change is caught if for at least one vector the validity or a recorded value (cost, budget, *m*, *m<sub>i</sub>*, ...) differs from the file.
A difference in the failure reason alone does not count.

| List | Rule changes | Caught with the first 220 vectors | Caught with all 556 |
|---|---|---|---|
| first list (written for the first 220 vectors) | 162 | 123 | 158 |
| added list (rules of the added opcodes and vectors) | 90 | | 83 |
| total | 252 | | 241 |

The 11 rule changes that are not caught, and why:

| Rule change | Class |
|---|---|
| decoding continues after an `OP_SUCCESSx` and succeeds at the end of the script or at the first push that fails to decode, instead of succeeding at once | equivalent: the result is success in both cases |
| the budget check is skipped for unknown key types | equivalent: their cost is 0, so the budget cannot fall below zero at that point |
| `OP_PICK`: large *n* allowed; `OP_ROLL`: large *n* allowed (2 changes) | equivalent: a large *n* has more than 4 bytes and fails as a number; only the failure reason differs |
| `OP_IF`/`OP_NOTIF` allowed on a large element | equivalent: a large argument fails MINIMALIF; only the failure reason differs |
| `OP_ADD`, `OP_WITHIN`, `OP_NOT` allowed on a large element (3 changes, standing for all numeric opcodes) | equivalent: a large operand has more than 4 bytes; only the failure reason differs |
| BIP340: *r* ≥ *p*, *s* ≥ *n* or a key *x* ≥ *p* accepted after reduction (3 changes) | no vector can be built: a signature that is valid after reduction needs *r* < 2<sup>256</sup> − *p*, *s* < 2<sup>256</sup> − *n* or the secret key of the point with *x* = 1. The BIP340 test vectors 12 to 14 have the same limit. The vectors `sig_01_r_equals_p`, `sig_01_s_equals_n` and `key_01_x_exceeds_p` show only that such input is rejected and does not raise an error. |

No rule change that a constructible vector could distinguish is left uncaught.
The analysis covers the 252 listed changes only; a rule with no listed change is not measured by it.

## Spec observations

Made by both implementers and merged. Each was checked again against the text and footnotes of the commits above.
Observations 1, 5 and 6 cannot change validity. Observations 2 and 3 concern sentences outside the rules that, read as rules, would give different results. Observation 4 concerns a rule that the texts take over without stating it.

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
Both implementations use reading A.
Stating the formula in step 2 would remove the question.

### 2. "witness elements of up to 6,000 bytes" (BIP-Wayscript abstract, wording)

> and allows witness elements of up to 6,000 bytes to fit SHRINCS signatures.

The rule is narrower:

> An element of the initial stack larger than 6,000 bytes fails the script, in place of the 520-byte limit of BIP342.

- Reading A (the rule): only elements of the initial stack are limited. The script, the control block and the annex are witness elements without this limit, as in BIP342.
- Reading B (the abstract alone): every witness element is limited to 6,000 bytes.

They differ for `annex_7001_bytes`, which is valid under A, and for a script longer than 6,000 bytes.
Both implementations use reading A.

### 3. Leaf version `0x50` (BIP-Waystone)

> It still cannot be 0x50, which would be ambiguous with the annex.

This sentence is in the rationale. The Specification does not reject a control block whose first byte is `0x50`:

> If there are at least two witness elements, and the first byte of the top witness stack element is 0x50, this top element is called *annex* *a* and is removed from the witness stack.

- Reading A (the Specification as written): an output can commit to a leaf with version `0x50`. With the witness `<script> <control block>`, the control block is taken as the annex and the spend fails (`leaf_version_50`). With `<script> <control block> <annex>`, only the last element is removed, `0x50` is an undefined leaf version, and the spend succeeds (`leaf_version_50_with_annex`).
- Reading B (the sentence as a rule): a control byte `0x50` is invalid, and both spends fail.

The readings differ on `leaf_version_50_with_annex`.
Both implementations use reading A.
If the sentence is meant as a constraint on leaf versions that later soft forks define, saying so would remove the question.

### 4. Pushes of more than 520 bytes in a branch that is not executed (BIP-Wayscript and BIP342, validity can differ)

> The 520-byte limit on pushes in the script is unchanged,
> so large elements only come from the witness.

BIP342 has:

> The existing limit of maximum 520 bytes per stack element remains, both in the initial stack and in push opcodes.

Neither text says whether a push opcode in a branch that is not executed counts.

- Reading A: the limit applies to every push opcode that is decoded. This is what the Bitcoin Core interpreter does for P2WSH and tapscript, and "remains" refers to that existing limit.
- Reading B: the limit applies to executed pushes, because only those produce a stack element.

The readings differ for `cond_unexecuted_push_521` (`OP_0 OP_IF <521 bytes> OP_ENDIF OP_1`), invalid under A and valid under B.
Both implementations use reading A.
The same holds for the other rules listed under [Scope](#scope-of-the-implementations) that BIP342 takes over from P2WSH without restating them; a sentence in BIP-Wayscript, or vectors such as these in the final set, would fix them.

### 5. Rows of the large-element table that cannot change validity (BIP-Wayscript, no effect on validity)

> | `OP_PICK` | the top element (*n*) and the element it copies |
> | `OP_ROLL` | the top element (*n*) |
> | any other | any operand |

A large *n* has more than 4 bytes and fails as a number without the rule.
The same holds for every operand of the numeric opcodes, for `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` (at most 5 bytes), and for `OP_IF` and `OP_NOTIF` (MINIMALIF).

- Reading A: the large-element rule is checked first, and these scripts fail by it.
- Reading B: the number or MINIMALIF check comes first.

Validity is the same; the failure reason differs.
An implementer looking for a case where these rows decide validity will find none.
Among the opcodes of BIP342 the rule decides validity for `OP_DUP`, `OP_2DUP`, `OP_3DUP`, `OP_IFDUP`, `OP_OVER`, `OP_2OVER`, `OP_TUCK`, `OP_PICK` (the copied element), `OP_VERIFY`, `OP_EQUAL`, `OP_EQUALVERIFY` and the five hash opcodes.
The table could say so, or list the numeric opcodes as "fails by the 4-byte limit".

### 6. Order of computing *m* and checking the size of *sig_body* (BIP-Wayscript, no effect on validity)

> - Let *m* be the [signature message](#signature-message) for *pubkey* and *hash_type*.
> - Let *n* be the number of components of *t*.
>   If *sig_body* is shorter than the sum of the fixed-size components' signature sizes,
>   or longer than that sum when *t* has no SHRINCS component,
>   fail.

- Reading A: *m* is computed before the size check, as written.
- Reading B: an implementation checks the size first and computes *m* only if it passes.

Validity is the same. Only the recorded intermediate values differ: the vectors record *m* for `SIG_BODY_SIZE` failures (`sig_body_*`, `no_hash_type_byte_last_byte_allowed`, `cond_select_key_if`), which an implementation of reading B does not have.

### Observations dropped after checking the text again

- Position of the 6,000-byte check relative to `OP_SUCCESSx`. The rule says the limit is "in place of the 520-byte limit of BIP342", which BIP342 applies in its step 3, after `OP_SUCCESSx`, with the note "this check can be bypassed using `OP_SUCCESSx`". The footnote on the value of the cap confirms it: a scheme with larger signatures "needs an opcode defined from an `OP_SUCCESSx`, which [BIP342] allows to raise the limit". Settled; `script_op_success_large_initial_element` is valid.
- The final check on a large element. The rule covers "an executed opcode", and the final check is not an opcode. The footnote states it: each large element is read only "by the signature opcode that consumes it, or by [BIP342]'s final check if it is the script's result". Settled; `large_element_final_check` is valid.
- An input can have an annex without being a valid spend. The definition ("at least two elements, the last of which starts with `0x50`") is unambiguous. It is covered by `annex_other_two_element_witness`.

[BIP-Waystone]: https://github.com/BitcoinWaystone/bips
[BIP-Wayscript]: https://github.com/BitcoinWaystone/bips
