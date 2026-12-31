# SPDX-License-Identifier: CC0-1.0
"""Mutation analysis of vector files against tapc2_ref.py.

Each mutant is tapc2_ref.py with one rule changed (one text replacement). A
vector kills a mutant if the mutant's validity result for it differs from the
file's ("success" or "failure"). A mutant that only ever differs in the error
string is counted as "error only". Mutants marked equivalent cannot be killed
by any vector; the reason is given.

Usage: python3 mutants.py [-j N] [--list] FILE.json [FILE.json ...]
"""

import json
import multiprocessing
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = open(os.path.join(HERE, "tapc2_ref.py")).read()

COVER_ASSERT = ("assert set(range(OP_PUSHDATA4 + 1)) | set(range(OP_1, OP_16 + 1)) | OP_SUCCESS | set(OPCODE_NAMES)"
                " == set(range(256))\n")
DISJOINT_ASSERT = "assert not OP_SUCCESS & set(OPCODE_NAMES)\n"

# (name, old text, new text[, reason why the mutant is equivalent])
# A reason that starts with "validity:" marks a mutant that can differ in the error string but never in validity.
MUTANTS = [
    # Charges.
    ("cost_secp256k1_49", "COST_SECP256K1 = 50", "COST_SECP256K1 = 49"),
    ("cost_secp256k1_51", "COST_SECP256K1 = 50", "COST_SECP256K1 = 51"),
    ("cost_stateful_249", "COST_SHRINCS_STATEFUL = 250", "COST_SHRINCS_STATEFUL = 249"),
    ("cost_stateful_251", "COST_SHRINCS_STATEFUL = 250", "COST_SHRINCS_STATEFUL = 251"),
    ("cost_stateless_999", "COST_SHRINCS_STATELESS = 1000", "COST_SHRINCS_STATELESS = 999"),
    ("cost_stateless_1001", "COST_SHRINCS_STATELESS = 1000", "COST_SHRINCS_STATELESS = 1001"),
    ("cost_p521_200", "COST_P521 = 201", "COST_P521 = 200"),
    ("cost_p521_202", "COST_P521 = 201", "COST_P521 = 202"),
    ("cost_unknown_49", "COST_UNKNOWN = 50", "COST_UNKNOWN = 49"),
    ("cost_unknown_51", "COST_UNKNOWN = 50", "COST_UNKNOWN = 51"),
    ("cost_c0_49", "        self.charge(50, entry)", "        self.charge(49, entry)"),
    ("cost_c0_51", "        self.charge(50, entry)", "        self.charge(51, entry)"),
    ("cost_shrincs_always_stateful",
     "cost = COST_SHRINCS_STATELESS if sig[0] == SHRINCS_STATELESS_INDICATOR else COST_SHRINCS_STATEFUL",
     "cost = COST_SHRINCS_STATEFUL"),
    ("cost_shrincs_always_stateless",
     "cost = COST_SHRINCS_STATELESS if sig[0] == SHRINCS_STATELESS_INDICATOR else COST_SHRINCS_STATEFUL",
     "cost = COST_SHRINCS_STATELESS"),
    ("cost_shrincs_by_size",
     "cost = COST_SHRINCS_STATELESS if sig[0] == SHRINCS_STATELESS_INDICATOR else COST_SHRINCS_STATEFUL",
     "cost = COST_SHRINCS_STATELESS if len(sig) >= SHRINCS_STATELESS_SIZE else COST_SHRINCS_STATEFUL",
     "validity: the charges differ only where the size and the indicator disagree, and then the size check fails"),
    ("cost_unknown_free",
     "        self.charge(cost, entry)\n        # 4.",
     "        if kind != \"unknown\":\n            self.charge(cost, entry)\n        # 4."),
    ("cost_after_size_check",
     "        self.charge(cost, entry)\n        # 4. If pk is of unknown type, return satisfied.\n"
     "        if kind == \"unknown\":\n            return True\n",
     "        if kind == \"unknown\":\n            self.charge(cost, entry)\n            return True\n"),
    ("budget_fail_at_zero", "        if self.budget < 0:", "        if self.budget <= 0:"),
    ("budget_fail_below_minus_one", "        if self.budget < 0:", "        if self.budget < -1:"),
    ("budget_base_49", "budget = 50 + len(ser_witness(witness))", "budget = 49 + len(ser_witness(witness))"),
    ("budget_base_51", "budget = 50 + len(ser_witness(witness))", "budget = 51 + len(ser_witness(witness))"),
    ("budget_without_annex", "budget = 50 + len(ser_witness(witness))",
     "budget = 50 + len(ser_witness(witness if annex is None else witness[:-1])) "),
    ("budget_without_count", "budget = 50 + len(ser_witness(witness))",
     "budget = 50 + len(ser_witness(witness)) - len(compact_size(len(witness)))"),
    ("budget_without_script_and_control", "budget = 50 + len(ser_witness(witness))",
     "budget = 50 + len(ser_witness(stack))"),
    ("empty_sig_charged_c2",
     "        # 2. If sig is the empty vector, return unsatisfied.\n        if len(sig) == 0:\n            return False\n",
     "        if len(sig) == 0:\n            self.charge(50, entry)\n            return False\n"),
    # Empty and unknown keys.
    ("empty_pk_after_empty_sig_c2",
     "        # 1. If pk is the empty vector, the script fails.\n        if len(pk) == 0:\n"
     "            raise ScriptFailure(E_EMPTY_PUBKEY)\n"
     "        # 2. If sig is the empty vector, return unsatisfied.\n        if len(sig) == 0:\n            return False\n",
     "        if len(sig) == 0:\n            return False\n        if len(pk) == 0:\n"
     "            raise ScriptFailure(E_EMPTY_PUBKEY)\n"),
    ("empty_pk_is_unknown_c2",
     "        # 1. If pk is the empty vector, the script fails.\n        if len(pk) == 0:\n"
     "            raise ScriptFailure(E_EMPTY_PUBKEY)\n",
     ""),
    ("unknown_key_unsatisfied", "        if kind == \"unknown\":\n            return True",
     "        if kind == \"unknown\":\n            return False"),
    ("unknown_key_fails", "        if kind == \"unknown\":\n            return True",
     "        if kind == \"unknown\":\n            raise ScriptFailure(E_SCHNORR_SIG)"),
    ("key_33_is_secp256k1", "        if len(pk) == 32:\n            kind, cost = \"secp256k1\"",
     "        if len(pk) in (32, 33):\n            pk = pk[-32:]\n            kind, cost = \"secp256k1\""),
    ("key_49_is_shrincs", "        elif len(pk) == 48:", "        elif len(pk) in (48, 49):\n            pk = pk[:48]"),
    ("key_47_is_shrincs", "        elif len(pk) == 48:", "        elif len(pk) in (47, 48):"),
    ("key_67_is_p521", "        elif len(pk) == 66:\n            kind, cost = \"p521\"",
     "        elif len(pk) in (66, 67):\n            pk = pk[-66:]\n            kind, cost = \"p521\""),
    ("key_65_is_p521", "        elif len(pk) == 66:\n            kind, cost = \"p521\"",
     "        elif len(pk) in (65, 66):\n            kind, cost = \"p521\""),
    ("key_64_is_unknown_fail", "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN",
     "        elif len(pk) == 64:\n            raise ScriptFailure(E_SCHNORR_SIG)\n"
     "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN"),
    ("key_1_fails", "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN",
     "        elif len(pk) == 1:\n            raise ScriptFailure(E_SCHNORR_SIG)\n"
     "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN"),
    ("key_over_520_fails", "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN",
     "        elif len(pk) > 520:\n            raise ScriptFailure(E_SCHNORR_SIG)\n"
     "        else:\n            kind, cost = \"unknown\", COST_UNKNOWN"),
    ("c0_key_66_is_p521", "            if self.c2:\n                ok = self.signature_check_c2",
     "            if self.c2 or len(pk) == 66:\n                ok = self.signature_check_c2"),
    ("c0_key_48_is_shrincs", "            if self.c2:\n                ok = self.signature_check_c2",
     "            if self.c2 or len(pk) == 48:\n                ok = self.signature_check_c2"),
    # key_version and context.
    ("key_version_secp256k1_1", "KEY_VERSION_SECP256K1 = 0x00", "KEY_VERSION_SECP256K1 = 0x01"),
    ("key_version_shrincs_0", "KEY_VERSION_SHRINCS = 0x03", "KEY_VERSION_SHRINCS = 0x00"),
    ("key_version_shrincs_2", "KEY_VERSION_SHRINCS = 0x03", "KEY_VERSION_SHRINCS = 0x02"),
    ("key_version_shrincs_4", "KEY_VERSION_SHRINCS = 0x03", "KEY_VERSION_SHRINCS = 0x04"),
    ("key_version_p521_0", "KEY_VERSION_P521 = 0x04", "KEY_VERSION_P521 = 0x00"),
    ("key_version_p521_3", "KEY_VERSION_P521 = 0x04", "KEY_VERSION_P521 = 0x03"),
    ("key_version_p521_1", "KEY_VERSION_P521 = 0x04", "KEY_VERSION_P521 = 0x01"),
    ("shrincs_ctx_empty", "SHRINCS_CTX = b\"bitcoin/tapscript\"\nassert len(SHRINCS_CTX) == 17", "SHRINCS_CTX = b\"\""),
    ("shrincs_ctx_other", "SHRINCS_CTX = b\"bitcoin/tapscript\"", "SHRINCS_CTX = b\"bitcoin/tapscripT\""),
    # Signature sizes and hash types.
    ("size_secp256k1_c2_65", "size, key_version, verify = 64, KEY_VERSION_SECP256K1",
     "size, key_version, verify = 65, KEY_VERSION_SECP256K1"),
    ("size_p521_133", "size, key_version, verify = 132, KEY_VERSION_P521",
     "size, key_version, verify = 133, KEY_VERSION_P521"),
    ("size_stateless_5776", "SHRINCS_STATELESS_SIZE = 5777", "SHRINCS_STATELESS_SIZE = 5776"),
    ("size_stateless_5778", "SHRINCS_STATELESS_SIZE = 5777", "SHRINCS_STATELESS_SIZE = 5778"),
    ("size_stateful_index_cap_24", "(min(depth, 32) + 7) // 8", "(min(depth, 24) + 7) // 8"),
    ("size_stateful_index_cap_40", "(min(depth, 32) + 7) // 8", "(min(depth, 40) + 7) // 8"),
    ("size_stateful_index_4_bytes", "(min(depth, 32) + 7) // 8", "4"),
    ("size_stateful_index_floor", "(min(depth, 32) + 7) // 8", "(min(depth, 32) // 8 + 1)"),
    ("size_stateful_depth_0_ok",
     "    depth = 255 - indicator\n", "    depth = max(255 - indicator, 1)\n",
     "the indicator of depth 0 is 255, which is the stateless indicator and returns earlier"),
    ("size_plus_2_accepted", "        elif len(sig) == size + 1:\n            hash_type = sig[size]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)",
     "        elif len(sig) in (size + 1, size + 2):\n            hash_type = sig[size]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)"),
    ("size_any_longer_accepted", "        if len(sig) == size:\n            hash_type = SIGHASH_DEFAULT\n"
     "        elif len(sig) == size + 1:\n            hash_type = sig[size]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)",
     "        if len(sig) == size:\n            hash_type = SIGHASH_DEFAULT\n"
     "        elif len(sig) > size:\n            hash_type = sig[-1]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)"),
    ("hash_type_last_byte", "        elif len(sig) == size + 1:\n            hash_type = sig[size]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)",
     "        elif len(sig) == size + 1:\n            hash_type = sig[0] if False else sig[-1]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)",
     "sig[S] is the last byte when len(sig) = S + 1"),
    ("explicit_hash_type_0_accepted_c2", "            hash_type = sig[size]\n"
     "            if hash_type == SIGHASH_DEFAULT:\n                raise ScriptFailure(e_hash_type)",
     "            hash_type = sig[size]"),
    ("explicit_hash_type_1_is_default_msg", "        msg = self.message(hash_type, key_version)",
     "        msg = self.message(SIGHASH_DEFAULT if hash_type == SIGHASH_ALL else hash_type, key_version)"),
    ("hash_type_0x80_valid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x80, 0x81, 0x82, 0x83)"),
    ("hash_type_0x04_valid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x04, 0x81, 0x82, 0x83)"),
    ("hash_type_0x84_valid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x84)"),
    ("hash_type_0x41_valid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x41, 0x81, 0x82, 0x83)"),
    ("hash_type_0x83_invalid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82)"),
    ("hash_type_0x02_invalid", "VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)",
     "VALID_HASH_TYPES = (0x00, 0x01, 0x03, 0x81, 0x82, 0x83)"),
    ("single_without_output_signs_zeros", "        if index >= len(tx.vout):\n            return None\n"
     "        m += sha256(tx.vout[index].serialize())",
     "        m += sha256(tx.vout[index].serialize()) if index < len(tx.vout) else bytes(32)"),
    ("invalid_sig_unsatisfied", "        if not verify(pk, msg, sig[:size]):\n            raise ScriptFailure(e_sig)",
     "        if not verify(pk, msg, sig[:size]):\n            return False"),
    ("invalid_sig_satisfied_secp256k1_c2", "        if not verify(pk, msg, sig[:size]):",
     "        if kind != \"secp256k1\" and not verify(pk, msg, sig[:size]):"),
    ("invalid_sig_satisfied_p521", "        if not verify(pk, msg, sig[:size]):",
     "        if kind != \"p521\" and not verify(pk, msg, sig[:size]):"),
    ("invalid_sig_satisfied_shrincs", "        if not verify(pk, msg, sig[:size]):",
     "        if kind != \"shrincs\" and not verify(pk, msg, sig[:size]):"),
    ("invalid_sig_satisfied_stateless", "        if not verify(pk, msg, sig[:size]):",
     "        if not (kind == \"shrincs\" and sig[0] == 255) and not verify(pk, msg, sig[:size]):"),
    # Signature message.
    ("msg_leaf_version_c0", "annex, tapleaf_hash(leaf_version, script), budget, c2, flags, trace)",
     "annex, tapleaf_hash(0xc0, script), budget, c2, flags, trace)"),
    ("msg_no_key_version", "ext = self.leaf_hash + bytes([key_version]) + self.codesep_pos.to_bytes(4, \"little\")",
     "ext = self.leaf_hash + self.codesep_pos.to_bytes(4, \"little\")"),
    ("msg_codesep_ignored", "ext = self.leaf_hash + bytes([key_version]) + self.codesep_pos.to_bytes(4, \"little\")",
     "ext = self.leaf_hash + bytes([key_version]) + b\"\\xff\\xff\\xff\\xff\""),
    ("msg_codesep_byte_position", "                self.codesep_pos = pos\n",
     "                self.codesep_pos = sum(1 + (0 if d is None else len(push_data(d)) - 1) for _, d in ops[:pos])\n"),
    ("msg_codesep_first_not_last", "                self.codesep_pos = pos\n",
     "                self.codesep_pos = pos if self.codesep_pos == 0xffffffff else self.codesep_pos\n"),
    ("msg_codesep_plus_one", "                self.codesep_pos = pos\n", "                self.codesep_pos = pos + 1\n"),
    ("msg_codesep_unexecuted_counts", "            if op in (OP_VERIF, OP_VERNOTIF):\n",
     "            if op == OP_CODESEPARATOR:\n                self.codesep_pos = pos\n"
     "            if op in (OP_VERIF, OP_VERNOTIF):\n"),
    ("msg_annex_ignored", "    if annex is not None:\n        m += sha256(ser_string(annex))\n", ""),
    ("msg_annex_flag_ignored", "(1 if annex is not None else 0)])", "0])"),
    ("msg_annex_without_length", "        m += sha256(ser_string(annex))", "        m += sha256(annex)"),
    ("msg_ext_flag_0", "    m += bytes([(2 if ext is not None else 0) +", "    m += bytes([(0 if ext is not None else 0) +"),
    ("msg_no_amounts", "        m += sha256(b\"\".join(o.amount.to_bytes(8, \"little\") for o in prevouts))\n", ""),
    ("msg_no_scriptpubkeys", "        m += sha256(b\"\".join(ser_string(o.script_pubkey) for o in prevouts))\n", ""),
    ("msg_acp_no_sequence",
     "m += tx.vin[index].outpoint() + prevouts[index].serialize() + tx.vin[index].sequence.to_bytes(4, \"little\")",
     "m += tx.vin[index].outpoint() + prevouts[index].serialize()"),
    ("msg_none_commits_outputs", "    if out_type == SIGHASH_ALL:\n        m += sha256(b\"\".join(o.serialize() for o in tx.vout))",
     "    if out_type in (SIGHASH_ALL, SIGHASH_NONE):\n        m += sha256(b\"\".join(o.serialize() for o in tx.vout))"),
    ("msg_input_index_zero", "        m += index.to_bytes(4, \"little\")", "        m += (0).to_bytes(4, \"little\")"),
    # Limits.
    ("element_c2_5999", "MAX_ELEMENT_SIZE_C2 = 6000", "MAX_ELEMENT_SIZE_C2 = 5999"),
    ("element_c2_6001", "MAX_ELEMENT_SIZE_C2 = 6000", "MAX_ELEMENT_SIZE_C2 = 6001"),
    ("element_c0_519", "MAX_ELEMENT_SIZE_BIP342 = 520", "MAX_ELEMENT_SIZE_BIP342 = 519"),
    ("element_c0_521", "MAX_ELEMENT_SIZE_BIP342 = 520", "MAX_ELEMENT_SIZE_BIP342 = 521"),
    ("element_c0_6000", "        self.max_element = MAX_ELEMENT_SIZE_C2 if c2 else MAX_ELEMENT_SIZE_BIP342",
     "        self.max_element = MAX_ELEMENT_SIZE_C2"),
    ("element_initial_c0_6000", "    max_element = MAX_ELEMENT_SIZE_C2 if c2 else MAX_ELEMENT_SIZE_BIP342",
     "    max_element = MAX_ELEMENT_SIZE_C2"),
    ("push_c2_limit_520", "        self.max_element = MAX_ELEMENT_SIZE_C2 if c2 else MAX_ELEMENT_SIZE_BIP342",
     "        self.max_element = MAX_ELEMENT_SIZE_BIP342"),
    ("push_limit_only_executed", "            if data is not None and len(data) > self.max_element:",
     "            if executed and data is not None and len(data) > self.max_element:"),
    ("push_limit_none", "            if data is not None and len(data) > self.max_element:",
     "            if data is not None and len(data) > 10 ** 9:"),
    ("initial_element_limit_none", "    if any(len(e) > max_element for e in stack):\n        raise ScriptFailure(E_PUSH_SIZE)\n", ""),
    ("initial_element_limit_all_but_first", "    if any(len(e) > max_element for e in stack):",
     "    if any(len(e) > max_element for e in stack[1:]):"),
    ("initial_stack_999", "    if len(stack) > MAX_STACK_SIZE:", "    if len(stack) > MAX_STACK_SIZE - 1:"),
    ("initial_stack_1001", "    if len(stack) > MAX_STACK_SIZE:", "    if len(stack) > MAX_STACK_SIZE + 1:"),
    ("initial_stack_limit_none", "    if len(stack) > MAX_STACK_SIZE:\n        raise ScriptFailure(E_STACK_SIZE)\n", ""),
    ("stack_999", "            if len(st) + len(self.alt) > MAX_STACK_SIZE:", "            if len(st) + len(self.alt) > MAX_STACK_SIZE - 1:"),
    ("stack_1001", "            if len(st) + len(self.alt) > MAX_STACK_SIZE:", "            if len(st) + len(self.alt) > MAX_STACK_SIZE + 1:"),
    ("stack_without_altstack", "            if len(st) + len(self.alt) > MAX_STACK_SIZE:", "            if len(st) > MAX_STACK_SIZE:"),
    ("large_hash_fails", "                st.append(HASH_OPCODES[op](st.pop()))",
     "                if len(st[-1]) > 520:\n                    raise ScriptFailure(E_PUSH_SIZE)\n"
     "                st.append(HASH_OPCODES[op](st.pop()))"),
    ("large_equal_fails", "                b = st.pop()\n                a = st.pop()\n                if op == OP_EQUAL:",
     "                b = st.pop()\n                a = st.pop()\n                if max(len(a), len(b)) > 520:\n"
     "                    raise ScriptFailure(E_PUSH_SIZE)\n                if op == OP_EQUAL:"),
    ("large_dup_fails", "            elif op == OP_DUP:\n                self.need(1)\n",
     "            elif op == OP_DUP:\n                self.need(1)\n                if len(st[-1]) > 520:\n"
     "                    raise ScriptFailure(E_PUSH_SIZE)\n"),
    ("large_bool_true", "def cast_to_bool(b: bytes) -> bool:\n", "def cast_to_bool(b: bytes) -> bool:\n    if len(b) > 520:\n        return True\n"),
    ("negative_zero_true", "            return not (i == len(b) - 1 and c == 0x80)", "            return True"),
    ("large_sig_fails_c2", "        # 3. Decrement the sigops budget, and fail the script if it falls below zero.\n",
     "        if len(sig) > 5778:\n            raise ScriptFailure(E_PUSH_SIZE)\n"),
    ("num_operand_5_bytes", "def scriptnum_decode(b: bytes, max_size: int = 4) -> int:", "def scriptnum_decode(b: bytes, max_size: int = 5) -> int:"),
    ("locktime_operand_4_bytes", "                    lock_time = scriptnum_decode(st[-1], 5)", "                    lock_time = scriptnum_decode(st[-1], 4)"),
    ("sequence_operand_4_bytes", "                    sequence = scriptnum_decode(st[-1], 5)", "                    sequence = scriptnum_decode(st[-1], 4)"),
    # OP_SUCCESSx and decoding.
    ("success_without_80", "OP_SUCCESS = ({80, 98} |", "OP_SUCCESS = ({98} |"),
    ("success_without_98", "OP_SUCCESS = ({80, 98} |", "OP_SUCCESS = ({80} |"),
    ("success_without_126", "set(range(126, 130))", "set(range(127, 130))"),
    ("success_without_134", "set(range(131, 135))", "set(range(131, 134))"),
    ("success_without_137_138", "| {137, 138, 141, 142} |", "| {141, 142} |"),
    ("success_without_153", "set(range(149, 154))", "set(range(149, 153))"),
    ("success_without_187", "set(range(187, 255)))", "set(range(188, 255)))"),
    ("success_without_254", "set(range(187, 255)))", "set(range(187, 254)))"),
    ("success_with_255", "set(range(187, 255)))", "set(range(187, 256)))"),
    ("success_with_186", "set(range(187, 255)))", "set(range(186, 255)))"),
    ("success_with_130", "set(range(126, 130))", "set(range(126, 131))"),
    ("success_with_135", "set(range(131, 135))", "set(range(131, 136))"),
    ("success_with_101", "OP_SUCCESS = ({80, 98} |", "OP_SUCCESS = ({80, 98, 101} |"),
    ("success_after_truncated_push_only_if_decodable",
     "    ops = decode_script(script)\n",
     "    try:\n        ops = decode_script(script)\n    except _Success:\n"
     "        pos = 0\n        while pos < len(script):\n            op = script[pos]\n            pos += 1\n"
     "            if op <= OP_PUSHDATA4:\n                w = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}.get(op, 0)\n"
     "                n = op if op < OP_PUSHDATA1 else int.from_bytes(script[pos:pos + w], \"little\")\n"
     "                pos += w + n\n        if pos > len(script):\n            raise ScriptFailure(E_BAD_OPCODE)\n        raise\n"),
    ("success_after_stack_limits",
     "    ops = decode_script(script)\n    # 3. Initial stack limits.\n    if len(stack) > MAX_STACK_SIZE:\n"
     "        raise ScriptFailure(E_STACK_SIZE)\n    if any(len(e) > max_element for e in stack):\n"
     "        raise ScriptFailure(E_PUSH_SIZE)\n",
     "    if len(stack) > MAX_STACK_SIZE:\n"
     "        raise ScriptFailure(E_STACK_SIZE)\n    if any(len(e) > max_element for e in stack):\n"
     "        raise ScriptFailure(E_PUSH_SIZE)\n    ops = decode_script(script)\n"),
    ("truncated_push_ok_unexecuted", "            if pos + n > len(script):\n                raise ScriptFailure(E_BAD_OPCODE)\n",
     "            if pos + n > len(script):\n                n = len(script) - pos\n"),
    ("verif_ok_unexecuted", "            if op in (OP_VERIF, OP_VERNOTIF):\n                raise ScriptFailure(E_BAD_OPCODE)\n",
     "            if executed and op in (OP_VERIF, OP_VERNOTIF):\n                raise ScriptFailure(E_BAD_OPCODE)\n"),
    # Other BIP342 rules.
    ("cleanstack_none", "    if len(interp.stack) != 1:\n        raise ScriptFailure(E_CLEANSTACK)\n",
     "    if len(interp.stack) < 1:\n        raise ScriptFailure(E_CLEANSTACK)\n"),
    ("final_uses_bottom", "    if not cast_to_bool(interp.stack[0]):", "    if not cast_to_bool(interp.stack[-1]):",
     "the stack has exactly one element at that point"),
    ("minimalif_none", "                    if st[-1] not in (b\"\", b\"\\x01\"):\n                        raise ScriptFailure(E_MINIMALIF)\n"
     "                    selected = (st.pop() == b\"\\x01\") == (op == OP_IF)",
     "                    selected = cast_to_bool(st.pop()) == (op == OP_IF)"),
    ("checkmultisig_nop", "            elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):\n                raise ScriptFailure(E_CHECKMULTISIG)",
     "            elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):\n                pass"),
    ("checksigverify_unsatisfied_ok", "                    if not satisfied:\n                        raise ScriptFailure(E_CHECKSIGVERIFY)",
     "                    if False:\n                        raise ScriptFailure(E_CHECKSIGVERIFY)"),
    ("checksig_needs_1", "            elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):\n                self.need(2)",
     "            elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):\n                self.need(1)\n"
     "                if len(st) < 2:\n                    st.insert(0, b\"\")"),
    ("checksigadd_needs_2", "            elif op == OP_CHECKSIGADD:\n                self.need(3)",
     "            elif op == OP_CHECKSIGADD:\n                self.need(2)\n"
     "                if len(st) < 3:\n                    st.insert(0, b\"\")"),
    ("checksigadd_n_5_bytes", "                n = scriptnum_decode(st[-2])\n                pk = st.pop()",
     "                n = scriptnum_decode(st[-2], 5)\n                pk = st.pop()"),
    ("checksigadd_n_after_check", "                n = scriptnum_decode(st[-2])\n                pk = st.pop()\n                st.pop()\n"
     "                sig = st.pop()\n                satisfied = self.signature_check(name, pos, pk, sig)\n",
     "                n_raw = st[-2]\n                pk = st.pop()\n                st.pop()\n"
     "                sig = st.pop()\n                satisfied = self.signature_check(name, pos, pk, sig)\n"
     "                n = scriptnum_decode(n_raw)\n",
     "validity: the script fails with either order; only the error can differ"),
    ("checksigadd_adds_2", "st.append(scriptnum_encode(n + 1 if satisfied else n))", "st.append(scriptnum_encode(n + 2 if satisfied else n))"),
    ("checksigadd_unsatisfied_subtracts", "st.append(scriptnum_encode(n + 1 if satisfied else n))",
     "st.append(scriptnum_encode(n + 1 if satisfied else n - 1))"),
    ("checksigadd_sig_n_swapped", "                pk = st.pop()\n                st.pop()\n                sig = st.pop()\n",
     "                pk = st.pop()\n                sig = st.pop()\n                n = scriptnum_decode(st.pop())\n"),
    ("checksig_pk_sig_swapped", "                self.need(2)\n                pk = st.pop()\n                sig = st.pop()\n",
     "                self.need(2)\n                sig = st.pop()\n                pk = st.pop()\n"),
    # BIP341 and BIP360.
    ("p2tr_parity_ignored", "    if taproot_output_key(control[1:33], root) != (program, control[0] & 1):",
     "    if (taproot_output_key(control[1:33], root) or (None,))[0] != program:"),
    ("p2tr_leaf_version_unmasked_dispatch",
     "        raise ScriptFailure(E_MISMATCH)\n    _run_leaf(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)\n\n\ndef _verify_p2mr",
     "        raise ScriptFailure(E_MISMATCH)\n    _run_leaf(tx, prevouts, index, script, control[0], stack, annex, witness, flags, trace)\n\n\ndef _verify_p2mr"),
    ("p2tr_path_127", "(len(control) - 33) // 32 > MAX_MERKLE_PATH:", "(len(control) - 33) // 32 > MAX_MERKLE_PATH - 1:"),
    ("p2tr_path_129", "(len(control) - 33) // 32 > MAX_MERKLE_PATH:", "(len(control) - 33) // 32 > MAX_MERKLE_PATH + 1:"),
    ("p2tr_annex_alone", "    if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG:",
     "    if len(stack) >= 1 and len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG:"),
    ("annex_tag_0x51", "ANNEX_TAG = 0x50", "ANNEX_TAG = 0x51"),
    ("p2mr_bit_ignored", "    if control[0] & 1 != 1:\n        raise ScriptFailure(E_P2MR_BIT)\n", ""),
    ("p2mr_bit_must_be_0", "    if control[0] & 1 != 1:", "    if control[0] & 1 != 0:"),
    ("p2mr_leaf_version_unmasked_dispatch",
     "        raise ScriptFailure(E_MISMATCH)\n    _run_leaf(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)\n\n\ndef verify_input",
     "        raise ScriptFailure(E_MISMATCH)\n    _run_leaf(tx, prevouts, index, script, control[0], stack, annex, witness, flags, trace)\n\n\ndef verify_input"),
    ("p2mr_path_127", "(len(control) - 1) // 32 > MAX_MERKLE_PATH:", "(len(control) - 1) // 32 > MAX_MERKLE_PATH - 1:"),
    ("p2mr_path_129", "(len(control) - 1) // 32 > MAX_MERKLE_PATH:", "(len(control) - 1) // 32 > MAX_MERKLE_PATH + 1:"),
    ("p2mr_control_with_internal_key", "    if merkle_root(tapleaf_hash(leaf_version, script), control[1:]) != program:",
     "    if merkle_root(tapleaf_hash(leaf_version, script), control[1:] if len(control) % 32 == 1 else control[33:]) != program:",
     "a control block of another length has already failed"),
    ("p2mr_two_elements_annex_ok", "    if len(stack) == 2 and last_is_annex:\n        raise ScriptFailure(E_MISMATCH)\n", "",
     "validity: the last element is then the control block, and one starting with 0x50 has its lowest bit unset"),
    ("p2mr_annex_with_two_elements", "    if len(stack) >= 3 and last_is_annex:", "    if len(stack) >= 2 and last_is_annex:",
     "two elements with an annex have already failed; without that rule, one element would be left and fail"),
    ("p2mr_annex_not_removed", "    if len(stack) >= 3 and last_is_annex:\n        annex = stack.pop()", "    if False:\n        annex = stack.pop()"),
    ("p2mr_c2_rules_inactive", "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags:",
     "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags and trace.get(\"output\") != \"P2MR\":"),
    ("p2tr_c2_rules_inactive", "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags:",
     "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags and trace.get(\"output\") != \"P2TR\":"),
    ("c2_without_flag", "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags:",
     "    elif leaf_version == LEAF_TAPSCRIPT_C2:"),
    ("c2_without_flag_is_c0", "    # Any other leaf version: valid without execution.",
     "    elif leaf_version == LEAF_TAPSCRIPT_C2:\n"
     "        execute_tapscript(tx, prevouts, index, script, 0xc0, stack, annex, witness, flags, trace)"),
    ("c4_is_c2", "    elif leaf_version == LEAF_TAPSCRIPT_C2 and \"TAPSCRIPT_C2\" in flags:",
     "    elif leaf_version in (LEAF_TAPSCRIPT_C2, 0xc4) and \"TAPSCRIPT_C2\" in flags:"),
    ("c0_is_c2", "    c2 = leaf_version == LEAF_TAPSCRIPT_C2\n", "    c2 = True\n"),
    ("p2mr_without_flag", "            elif spk[0] == OP_1 + 1 and \"P2MR\" in flags:", "            elif spk[0] == OP_1 + 1:"),
    ("p2mr_needs_c2_flag", "            elif spk[0] == OP_1 + 1 and \"P2MR\" in flags:",
     "            elif spk[0] == OP_1 + 1 and \"P2MR\" in flags and \"TAPSCRIPT_C2\" in flags:"),
    ("script_sig_allowed", "            if script_sig:\n                raise ScriptFailure(E_MALLEATED)\n", ""),
]


def build(name, old, new):
    assert SOURCE.count(old) == 1, "%s: the text to replace occurs %d times" % (name, SOURCE.count(old))
    assert old != new
    mod = types.ModuleType("mutant_" + name)
    mod.__file__ = os.path.join(HERE, "tapc2_ref.py")
    src = SOURCE.replace(old, new)
    # The self-checks on the opcode table do not hold for mutants of the OP_SUCCESSx set.
    for line in (COVER_ASSERT, DISJOINT_ASSERT):
        assert src.count(line) == 1
        src = src.replace(line, "")
    exec(compile(src, "mutant_" + name, "exec"), mod.__dict__)
    return mod


_VECTORS = None
_CACHE = {}


def _init(paths):
    global _VECTORS
    _VECTORS = []
    for p in paths:
        with open(p) as f:
            _VECTORS.extend((os.path.basename(p), n, v) for n, v in enumerate(json.load(f)))


def run_mutant(m):
    name, old, new = m[0], m[1], m[2]
    mod = build(name, old, new)
    mod.VERIFY_CACHE = _CACHE
    error_only = None
    for fname, n, vec in _VECTORS:
        want_ok = "success" in vec
        try:
            res = mod.verify_vector(vec)
            ok, err = res.ok, res.err
        except Exception as e:      # a mutant may crash; that is a difference
            ok, err = None, "exception: %r" % (e,)
        if ok != want_ok:
            return name, "killed", "%s #%d %s" % (fname, n, vec.get("comment", ""))
        if not ok and err != vec.get("error", err) and error_only is None:
            error_only = "%s #%d %s" % (fname, n, vec.get("comment", ""))
    if error_only:
        return name, "error only", error_only
    return name, "survived", ""


def main(argv):
    jobs = 3
    if "-j" in argv:
        i = argv.index("-j")
        jobs = int(argv[i + 1])
        del argv[i:i + 2]
    if "--list" in argv:
        for m in MUTANTS:
            build(m[0], m[1], m[2])
            print(m[0] + ("  (equivalent: %s)" % m[3] if len(m) > 3 and m[3] else ""))
        return 0
    paths = argv or [os.path.join(HERE, "upstream/bip-tapscript-c2/test-vectors.json")]
    names = [m[0] for m in MUTANTS]
    assert len(set(names)) == len(names)
    equivalent = {m[0]: m[3] for m in MUTANTS if len(m) > 3 and m[3]}
    with multiprocessing.Pool(jobs, _init, (paths,)) as pool:
        results = pool.map(run_mutant, MUTANTS, chunksize=1)
    counts = {"killed": 0, "error only": 0, "survived": 0, "equivalent": 0}
    for name, status, where in results:
        if status == "survived" and name in equivalent and equivalent[name].startswith("validity:"):
            status = "error only"     # no vector shows the difference in the error either
        elif status == "error only" and name in equivalent and equivalent[name].startswith("validity:"):
            pass
        elif status != "killed" and name in equivalent:
            status = "equivalent"
        elif name in equivalent:
            status = "killed"      # declared equivalent but killed: report it
            where += "  (DECLARED EQUIVALENT)"
        counts[status] += 1
        print("%-12s %-44s %s" % (status, name, where))
    total = len(results)
    print("mutants: %d; killed %d; survived %d; differ in the error string only %d; equivalent %d" % (
        total, counts["killed"], counts["survived"], counts["error only"], counts["equivalent"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
