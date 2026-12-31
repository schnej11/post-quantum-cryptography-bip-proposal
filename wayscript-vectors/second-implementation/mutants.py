#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Mutation analysis of the test vectors: apply one deliberate rule change at a
time to way2.py and report the changes that no vector notices.  A change is
caught if for at least one vector the validity or a recorded value (cost,
budget, m, m_i, ...) differs; a difference in the failure reason alone is
reported separately and does not count.

Usage: mutants.py [test-vectors.json]     (default: ../test-vectors.json)"""
import json, sys, types, os
import crosscheck
HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "way2.py")) as _f: SRC = _f.read()
PRIMITIVES_END = SRC.index("# Key types (BIP-Wayscript")
M = [  # (label, old text, new text)
 ("sha_scriptpubkeys without length prefixes", 'over_inputs(lambda c, i: lp(c.prev[i].spk))', 'over_inputs(lambda c, i: c.prev[i].spk)'),
 ("scriptPubKey (ACP) without length prefix", '("scriptPubKey", 35, ACP, lambda c: lp(c.prev[c.idx].spk))', '("scriptPubKey", None, ACP, lambda c: c.prev[c.idx].spk)'),
 ("Merkle branch never sorted", 'k + e if k < e else e + k', 'k + e'),
 ("Merkle branch sorted the other way", 'k + e if k < e else e + k', 'e + k if k < e else k + e'),
 ("control block: 129 hashes allowed", '// 32 > 128', '// 32 > 129'),
 ("control block: 128 hashes rejected", '// 32 > 128', '// 32 > 127'),
 ("SIGHASH_SINGLE: index == number of outputs accepted", 'idx >= len(tx.vout)', 'idx > len(tx.vout)'),
 ("spend_type ignores annex", 'bytes([2 + (c.annex is not None)])', 'bytes([2])'),
 ("spend_type base 0 (no ext_flag)", 'bytes([2 + (c.annex is not None)])', 'bytes([0 + (c.annex is not None)])'),
 ("sha_annex never included", 'lambda c: ACP(c) and c.annex is not None, lambda', 'lambda c: False, lambda'),
 ("sha_annex also without ACP", 'lambda c: ACP(c) and c.annex is not None, lambda', 'lambda c: c.annex is not None, lambda'),
 ("sha_annex without length prefix", 'lambda c: sha(lp(c.annex))', 'lambda c: sha(c.annex)'),
 ("sha_annexes: any input with 0x50 last element counts", 'if is_p2mr(prevout.spk) and len(w) >= 2', 'if len(w) >= 2'),
 ("sha_annexes: P2TR inputs count too", 'if is_p2mr(prevout.spk) and len(w) >= 2', 'if (is_p2mr(prevout.spk) or (len(prevout.spk)==34 and prevout.spk[0]==0x51)) and len(w) >= 2'),
 ("sha_annexes: witness v2 program of any length counts", 'if is_p2mr(prevout.spk) and len(w) >= 2', 'if prevout.spk[:1]==b"\\x52" and len(w) >= 2'),
 ("sha_annexes: single-element 0x50 witness counts", 'and len(w) >= 2 and w[-1][:1] == b"\\x50":\n        return', 'and len(w) >= 1 and w[-1][:1] == b"\\x50":\n        return'),
 ("sha_annexes: annex needs >= 3 witness elements", 'and len(w) >= 2 and w[-1][:1] == b"\\x50":\n        return', 'and len(w) >= 3 and w[-1][:1] == b"\\x50":\n        return'),
 ("sha_annexes: no-annex input contributes nothing", 'lp(annex_of(c.tx.vin[i], c.prev[i]) or b"")', '(lambda a: lp(a) if a else b"")(annex_of(c.tx.vin[i], c.prev[i]))'),
 ("sha_annexes: annexes without length prefix", 'lp(annex_of(c.tx.vin[i], c.prev[i]) or b"")', '(annex_of(c.tx.vin[i], c.prev[i]) or b"\\x00")'),
 ("sha_annexes placed before sha_sequences", None, "swap:sha_sequences:sha_annexes"),
 ("sha_annexes: only inputs other than this one", 'lp(annex_of(c.tx.vin[i], c.prev[i]) or b"")', 'lp((annex_of(c.tx.vin[i], c.prev[i]) if i != c.idx else None) or b"")'),
 ("budget starts 50 higher", 'budget = [len(ser_witness(txin.witness))]', 'budget = [50 + len(ser_witness(txin.witness))]'),
 ("budget excludes the annex", 'budget = [len(ser_witness(txin.witness))]', 'budget = [len(ser_witness(w + [script, cb]))]'),
 ("budget counts elements without the count prefix", 'budget = [len(ser_witness(txin.witness))]', 'budget = [len(ser_witness(txin.witness)) - len(csz(len(txin.witness)))]'),
 ("budget fails at zero", 'if budget[0] < 0:', 'if budget[0] <= 0:'),
 ("unknown key type costs 50", 'if comps is None: return 0\n', 'if comps is None: return 50\n'),
 ("SHRINCS cost is the whole sig length", 'else sig_len - 1 - fixed_sig', 'else sig_len'),
 ("SHRINCS cost includes hash type byte", 'else sig_len - 1 - fixed_sig', 'else sig_len - fixed_sig'),
 ("SHRINCS cost zero", 'else sig_len - 1 - fixed_sig', 'else 0'),
 ("SHRINCS cost not below zero", 'else sig_len - 1 - fixed_sig', 'else max(0, sig_len - 1 - fixed_sig)'),
 ("secp521r1 cost 50", 'Scheme("secp521r1", 0x02, 66, 131, 131,', 'Scheme("secp521r1", 0x02, 66, 131, 50,'),
 ("empty sig still charged", 'if not sig: return False                                       # step 5, failed check\n        cost', 'cost'),
 ("key_data size checked with empty sig too", 'if not sig: return False                                       # step 5, failed check', 'if not sig:\n            if comps is not None and len(key_data) != sum(s.keylen for s in comps): raise Fail("KEY_DATA_SIZE")\n            return False'),
 ("empty pubkey allowed with empty sig", 'if not pubkey: raise Fail("PUBKEY_EMPTY")', 'if not pubkey and sig: raise Fail("PUBKEY_EMPTY")\n        if not pubkey: return False'),
 ("codesep_pos is a byte offset", None, "codesep_bytes"),
 ("codesep_pos is position + 1", 'def _codesep(m): m.codesep = m.pos', 'def _codesep(m): m.codesep = m.pos + 1'),
 ("codesep: first executed kept, not last", 'def _codesep(m): m.codesep = m.pos', 'def _codesep(m): m.codesep = m.pos if m.codesep == 0xffffffff else m.codesep'),
 ("stack limit 1001", 'STACK_MAX = 1000', 'STACK_MAX = 1001'),
 ("stack limit 999", 'STACK_MAX = 1000', 'STACK_MAX = 999'),
 ("stack limit ignores altstack", 'len(m.st) + len(m.alt) > STACK_MAX', 'len(m.st) > STACK_MAX'),
 ("initial stack count not limited", 'if len(w) > STACK_MAX: raise Fail("STACK_SIZE")', 'pass'),
 ("initial cap 6001", 'INIT_CAP = 6000', 'INIT_CAP = 6001'),
 ("initial cap 5999", 'INIT_CAP = 6000', 'INIT_CAP = 5999'),
 ("cap applies to script/control block/annex", 'if any(len(e) > INIT_CAP for e in w)', 'if any(len(e) > INIT_CAP for e in txin.witness)'),
 ("large threshold 521", 'LARGE = 520', 'LARGE = 521'),
 ("large threshold 519", 'LARGE = 520', 'LARGE = 519'),
 ("push limit 521", 'if len(data) > LARGE: raise Fail("PUSH_SIZE")', 'if len(data) > 521: raise Fail("PUSH_SIZE")'),
 ("push limit 6000", 'if len(data) > LARGE: raise Fail("PUSH_SIZE")', 'if len(data) > 6000: raise Fail("PUSH_SIZE")'),
 ("OP_SIZE fails on large", '0x82: (1, (), _size)', '0x82: (1, (1,), _size)'),
 ("final check fails on large", 'if not truthy(m.st[0]): raise', 'm.small(1)\n    if not truthy(m.st[0]): raise'),
 ("signature opcodes fail on large sig", 'sig = m.st.pop()\n', 'm.small(1); sig = m.st.pop()\n'),
 ("signature opcodes fail on large pubkey", 'pubkey = m.st.pop()\n', 'm.small(1); pubkey = m.st.pop()\n'),
 ("CHECKSIGADD count may be 5 bytes", 'count = num_dec(m.st.pop())', 'count = num_dec(m.st.pop(), 5)'),
 ("CHECKSIGADD pops sig above count", 'count = num_dec(m.st.pop())\n        sig = m.st.pop()', 'sig = m.st.pop(); count = num_dec(m.st.pop())'),
 ("CHECKSIGADD pushes count on success", 'num_enc(count + (1 if ok else 0))', 'num_enc(count)'),
 ("combiner hashes m, not m_i", 'mi = th("TapCombine", mi + cs_)', 'mi = th("TapCombine", m + cs_)'),
 ("combiner hashes sig only", 'mi = th("TapCombine", mi + cs_)', 'mi = th("TapCombine", cs_)'),
 ("combiner: sig || m", 'mi = th("TapCombine", mi + cs_)', 'mi = th("TapCombine", cs_ + mi)'),
 ("all components verify m", 'ok = s.verify(pk, mi, cs_)', 'ok = s.verify(pk, m, cs_)'),
 ("only last component verified", 'ok = s.verify(pk, mi, cs_)', 'ok = n < len(comps) - 1 or s.verify(pk, mi, cs_)'),
 ("only first component verified", 'ok = s.verify(pk, mi, cs_)', 'ok = n > 0 or s.verify(pk, mi, cs_)'),
 ("any one valid component suffices", 'all_ok &= ok', 'all_ok = (n == 0 and ok) or (n > 0 and (all_ok or ok)) if n else ok'),
 ("hash type 0x00 allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0x00, 0x01,'),
 ("hash type 0x80 allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0x80, 0x01,'),
 ("hash type 0x41 allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0x41, 0x01,'),
 ("hash type 0x04 allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0x04, 0x01,'),
 ("hash type 0x84 allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0x84, 0x01,'),
 ("hash type 0xff allowed", 'HASH_TYPES = (0x01,', 'HASH_TYPES = (0xff, 0x01,'),
 ("sha_outputs also for NONE", 'c.ht & 3 not in (2, 3)', 'c.ht & 3 != 3'),
 ("sha_outputs also for SINGLE", 'c.ht & 3 not in (2, 3)', 'c.ht & 3 != 2'),
 ("sha_single_output is output 0", 'sha(ser_txout(c.tx.vout[c.idx]))', 'sha(ser_txout(c.tx.vout[0]))'),
 ("input_index also with ACP", '("input_index", 4, NOT_ACP,', '("input_index", 4, ALWAYS,'),
 ("sha_prevouts also with ACP", '("sha_prevouts", 32, NOT_ACP,', '("sha_prevouts", 32, ALWAYS,'),
 ("sha_sequences dropped for NONE/SINGLE (BIP143 style)", '("sha_sequences", 32, NOT_ACP,', '("sha_sequences", 32, lambda c: NOT_ACP(c) and c.ht & 3 == 1,'),
 ("pubkey field: key_data only", '("pubkey", None, ALWAYS, lambda c: c.pubkey)', '("pubkey", None, ALWAYS, lambda c: c.pubkey[1:])'),
 ("pubkey field: key type only", '("pubkey", None, ALWAYS, lambda c: c.pubkey)', '("pubkey", None, ALWAYS, lambda c: c.pubkey[:1])'),
 ("pubkey field length-prefixed", '("pubkey", None, ALWAYS, lambda c: c.pubkey)', '("pubkey", None, ALWAYS, lambda c: lp(c.pubkey))'),
 ("leaf_path_hash: leaf hash only (BIP342)", 'lambda c: th("TapLeafPath", c.leaf_hash + c.merkle_path)', 'lambda c: c.leaf_hash'),
 ("leaf_path_hash: includes leaf version byte", 'cb[1:], ht, pubkey, codesep', 'cb, ht, pubkey, codesep'),
 ("epoch 0x00", 'th("TapSighash", b"\\x01" + msg)', 'th("TapSighash", b"\\x00" + msg)'),
 ("SHRINCS empty context", 'b"bitcoin0"', 'b""'),
 ("sig_body longer than fixed allowed without SHRINCS", 'or (len(body) > fixed and not has_var)', ''),
 ("sig_body shorter than fixed allowed", 'if len(body) < fixed or (', 'if ('),
 ("SHRINCS component key first", None, "shrincs_first"),
 ("unknown key type: bit 0x80 ignored", 't & ~DEFINED_MASK', 't & ~DEFINED_MASK & 0x7f'),
 ("unknown key type: bits 0x04-0x20 ignored", 't & ~DEFINED_MASK', 't & ~DEFINED_MASK & 0xc3'),
 ("key type 0x00 fails", 'if not pubkey: raise Fail("PUBKEY_EMPTY")', 'if not pubkey or pubkey[0] == 0: raise Fail("PUBKEY_EMPTY")'),
 ("OP_SUCCESS checked after initial stack limits", None, "success_late"),
 ("push decode failure beats later OP_SUCCESS only", 'if op in OP_SUCCESS: return "SUCCESS"', 'if op in OP_SUCCESS: saw = True'),
 ("undefined leaf version applies size cap", 'if v != 0xc2: return "UNDEFINED_LEAF_VERSION"', 'if v != 0xc2:\n        if any(len(e) > INIT_CAP for e in w): raise Fail("INITIAL_STACK_ELEMENT_SIZE")\n        return "UNDEFINED_LEAF_VERSION"'),
 ("leaf version 0xc0 runs as Wayscript", 'if v != 0xc2: return', 'if v not in (0xc0, 0xc2): return'),
 ("leaf version 0xc3 runs as Wayscript (parity ignored)", 'if v != 0xc2: return', 'if v & 0xfe != 0xc2: return'),
 ("leaf hash uses masked leaf version", 'th("TapLeaf", bytes([v]) + lp(script))', 'th("TapLeaf", bytes([v & 0xfe]) + lp(script))'),
 ("control byte 0x50 rejected", 'v = cb[0]\n', 'v = cb[0]\n    if v == 0x50: raise Fail("CONTROL_BLOCK_SIZE")\n'),
 ("annex needs 3 elements on the validated input", 'if len(w) >= 2 and w[-1][:1] == b"\\x50":\n        annex = w.pop()', 'if len(w) >= 3 and w[-1][:1] == b"\\x50":\n        annex = w.pop()'),
 ("non-empty scriptSig accepted", 'if txin.script_sig: raise Fail("SCRIPTSIG_NOT_EMPTY")', 'pass'),
 ("negative zero is true", 'b[-1] not in (0, 0x80)', 'b[-1] != 0'),
 ("numbers may be 5 bytes", 'def num_dec(b, maxlen=4)', 'def num_dec(b, maxlen=5)'),
 ("exactly-one-element end rule dropped", 'if len(m.st) != 1: raise Fail("CLEANSTACK")', 'if len(m.st) < 1: raise Fail("CLEANSTACK")'),
]
for op, name, reads in ((0x69, "OP_VERIFY", "(1,)"), (0x76, "OP_DUP", "(1,)"), (0x78, "OP_OVER", "(2,)"), (0x7d, "OP_TUCK", "(1,)")):
    M.append(("%s allowed on a large element" % name, "0x%02x: (%s, %s," % (op, {0x78: 2, 0x7d: 2}.get(op, 1), reads), "0x%02x: (%s, ()," % (op, {0x78: 2, 0x7d: 2}.get(op, 1))))
M += [
 ("OP_PICK: large n allowed", '0x79: (2, (1,), _pickroll(False))', '0x79: (2, (), _pickroll(False))'),
 ("OP_PICK: copying a large element allowed", 'm.small(n + 1)   ', 'pass  '),
 ("OP_ROLL: large n allowed", '0x7a: (2, (1,), _pickroll(True))', '0x7a: (2, (), _pickroll(True))'),
 ("OP_ROLL: moving a large element fails", 'if roll: m.st.append(m.st.pop(-1 - n))', 'if roll: m.small(n + 1); m.st.append(m.st.pop(-1 - n))'),
 ("OP_OVER: large top element fails", '0x78: (2, (2,), _over)', '0x78: (2, (1, 2), _over)'),
 ("OP_TUCK: large second element fails", '0x7d: (2, (1,), _tuck)', '0x7d: (2, (1, 2), _tuck)'),
 ("OP_EQUAL: only top checked", '0x87: (2, (1, 2), _equal(False))', '0x87: (2, (1,), _equal(False))'),
 ("OP_EQUAL: only second checked", '0x87: (2, (1, 2), _equal(False))', '0x87: (2, (2,), _equal(False))'),
 ("OP_EQUALVERIFY allowed on large", '0x88: (2, (1, 2), _equal(True))', '0x88: (2, (), _equal(True))'),
]
for op, name, need, d in ((0x6b, "OP_TOALTSTACK", 1, 1), (0x6d, "OP_2DROP", 2, 1), (0x6d, "OP_2DROP (second)", 2, 2), (0x75, "OP_DROP", 1, 1),
                          (0x77, "OP_NIP", 2, 2), (0x77, "OP_NIP (top)", 2, 1), (0x7b, "OP_ROT", 3, 3), (0x7b, "OP_ROT (top)", 3, 1), (0x7b, "OP_ROT (second)", 3, 2),
                          (0x7c, "OP_SWAP", 2, 1), (0x7c, "OP_SWAP (second)", 2, 2)):
    M.append(("%s fails on a large element" % name, "0x%02x: (%d, ()," % (op, need), "0x%02x: (%d, (%d,)," % (op, need, d)))
M += [
 ("OP_FROMALTSTACK fails on a large element", 'm.st.append(m.alt.pop())', 'm.st.append(m.alt.pop()); m.small(1)'),
 ("OP_DEPTH fails when a large element is on the stack", 'def _depth(m): m.st.append', 'def _depth(m):\n    if any(len(e) > LARGE for e in m.st): raise Fail("LARGE_ELEMENT")\n    m.st.append'),
 ("OP_CODESEPARATOR/OP_NOP fail when top is large", '0x61: (0, (), lambda m: None)', '0x61: (0, (), lambda m: m.st and m.small(1))'),
]
for b in (80, 98, 126, 129, 131, 134, 137, 138, 141, 142, 149, 153, 187, 254):
    M.append(("opcode %d is not OP_SUCCESS" % b, "OP_SUCCESS = _ranges(", "OP_SUCCESS = _ranges((0,-1), exclude=%d, *(" % b))
for b in (79, 97, 99, 125, 130, 135, 136, 139, 140, 143, 148, 154, 186, 255):
    M.append(("opcode %d is OP_SUCCESS" % b, "(187, 254))", "(187, 254), (%d,))" % b))

M += [
 ("OP_SUCCESS byte inside push data counts", 'ops = decode(script)\n', 'ops = "SUCCESS" if any(b in OP_SUCCESS for b in script) else decode(script)\n'),
 ("script numbers are unsigned", 'return -(v & (top - 1)) if v & top else v', 'return v'),
 ("OP_PICK/OP_ROLL: n == depth allowed (off by one)", 'if n < 0 or n >= len(m.st)', 'if n < 0 or n > len(m.st)'),
 ("sha_amounts covers this input only", 'over_inputs(lambda c, i: u64(c.prev[i].amount))', 'over_inputs(lambda c, i: u64(c.prev[c.idx].amount))'),
 ("sha_sequences covers this input only", 'over_inputs(lambda c, i: u32(c.tx.vin[i].sequence))', 'over_inputs(lambda c, i: u32(c.tx.vin[c.idx].sequence))'),
 ("unknown key type with empty sig fails", 'if not sig: return False                                       # step 5, failed check', 'if not sig:\n            if comps is None: raise Fail("X")\n            return False'),
 ("hash type checked for unknown key types", 'if comps is None: return True                                  # step 4', 'if comps is None:\n            if sig[-1] not in HASH_TYPES: raise Fail("HASH_TYPE")\n            return True'),
 ("budget check skipped for unknown key types", 'if budget[0] < 0: raise Fail("SIGOPS_BUDGET")', 'if budget[0] < 0 and comps is not None: raise Fail("SIGOPS_BUDGET")'),
]


N_FIRST = len(M)     # the list above is the one used before the vectors were extended

# Rule changes for the opcodes and rules that the extended vectors cover.
IFARG = 'if m.st[-1] not in (b"", b"\\x01"): raise Fail("MINIMALIF")   # BIP342'
SKIP = 'elif m.off_at: pass                        # not executed'
M += [
 ("MINIMALIF not enforced", IFARG, 'pass'),
 ("MINIMALIF: any one-byte argument allowed", IFARG, 'if len(m.st[-1]) > 1: raise Fail("MINIMALIF")'),
 ("OP_IF in an unexecuted branch pops an element", 'm.open += 1\n        if m.off_at: return', 'm.open += 1\n        if m.off_at:\n            if m.st: m.st.pop()\n            return'),
 ("OP_ELSE never resumes execution", 'elif m.off_at == m.open: m.off_at = 0\ndef _endif', 'elif False: pass\ndef _endif'),
 ("OP_ELSE resumes execution of an enclosing unexecuted branch", 'elif m.off_at == m.open: m.off_at = 0\ndef _endif', 'else: m.off_at = 0\ndef _endif'),
 ("missing OP_ENDIF accepted", 'if m.open: raise Fail("UNBALANCED_CONDITIONAL")', 'pass'),
 ("OP_VERIF/OP_VERNOTIF ignored in an unexecuted branch", 'ALWAYS_BAD = {0x65, 0x66}', 'ALWAYS_BAD = set(); OPS[0x65] = OPS[0x66] = OPS[0xff]'),
 ("opcode 0xff fails in an unexecuted branch", 'ALWAYS_BAD = {0x65, 0x66}', 'ALWAYS_BAD = {0x65, 0x66, 0xff}'),
 ("OP_RETURN fails in an unexecuted branch", 'ALWAYS_BAD = {0x65, 0x66}', 'ALWAYS_BAD = {0x65, 0x66, 0x6a}'),
 ("OP_CHECKMULTISIG fails in an unexecuted branch", 'ALWAYS_BAD = {0x65, 0x66}', 'ALWAYS_BAD = {0x65, 0x66, 0xae}'),
 ("push limit only for executed pushes", 'if data is not None:                       # the push limit', 'if data is not None and not m.off_at:       # the push limit'),
 ("OP_CODESEPARATOR in an unexecuted branch sets codesep_pos", SKIP, 'elif m.off_at:\n            if op == 0xab: m.codesep = pos'),
 ("large-element rule applied in unexecuted branches", SKIP, 'elif m.off_at:\n            if op == 0x76 and m.st and len(m.st[-1]) > LARGE: raise Fail("LARGE_ELEMENT")'),
 ("OP_IF/OP_NOTIF allowed on a large element", 'm.small(1)                              # "any other": any operand', 'pass'),
 ("OP_2OVER: large fourth element allowed", '0x70: (4, (3, 4),', '0x70: (4, (3,),'),
 ("OP_2OVER: large third element allowed", '0x70: (4, (3, 4),', '0x70: (4, (4,),'),
 ("OP_2OVER: large top element fails", '0x70: (4, (3, 4),', '0x70: (4, (1, 3, 4),'),
 ("OP_2OVER: large second element fails", '0x70: (4, (3, 4),', '0x70: (4, (2, 3, 4),'),
 ("OP_2DUP: large second element allowed", '0x6e: (2, (1, 2),', '0x6e: (2, (1,),'),
 ("OP_2DUP: large top element allowed", '0x6e: (2, (1, 2),', '0x6e: (2, (2,),'),
 ("OP_3DUP: large third element allowed", '0x6f: (3, (1, 2, 3),', '0x6f: (3, (1, 2),'),
 ("OP_3DUP: large second element allowed", '0x6f: (3, (1, 2, 3),', '0x6f: (3, (1, 3),'),
 ("OP_3DUP: large top element allowed", '0x6f: (3, (1, 2, 3),', '0x6f: (3, (2, 3),'),
 ("OP_IFDUP allowed on a large element", '0x73: (1, (1,), _ifdup)', '0x73: (1, (), _ifdup)'),
 ("OP_IFDUP: large element fails only if it is copied", '0x73: (1, (1,), _ifdup)', '0x73: (1, (), lambda m: truthy(m.st[-1]) and (m.small(1), m.st.append(m.st[-1])))'),
 ("OP_2OVER copies the top two elements", '_restack(4, (0, 1, 2, 3, 0, 1))', '_restack(4, (0, 1, 2, 3, 2, 3))'),
 ("OP_2ROT rotates the other way", '_restack(6, (2, 3, 4, 5, 0, 1))', '_restack(6, (4, 5, 0, 1, 2, 3))'),
 ("OP_2SWAP swaps within the pairs", '_restack(4, (2, 3, 0, 1))', '_restack(4, (1, 0, 3, 2))'),
 ("OP_3DUP copies two elements", '_restack(3, (0, 1, 2, 0, 1, 2))', '_restack(3, (0, 1, 2, 1, 2))'),
 ("OP_ROT rotates the other way", 'def _rot(m): m.st.append(m.st.pop(-3))', 'def _rot(m): m.st.insert(-2, m.st.pop())'),
 ("OP_TUCK inserts below the third element", 'def _tuck(m): m.st.insert(-2, m.st[-1])', 'def _tuck(m): m.st.insert(-3, m.st[-1])'),
 ("OP_OVER copies the top element", 'def _over(m): m.st.append(m.st[-2])', 'def _over(m): m.st.append(m.st[-1])'),
 ("OP_NIP removes the top element", 'def _nip(m): del m.st[-2]', 'def _nip(m): del m.st[-1]'),
 ("OP_DEPTH counts the alternate stack too", 'def _depth(m): m.st.append(num_enc(len(m.st)))', 'def _depth(m): m.st.append(num_enc(len(m.st) + len(m.alt)))'),
 ("OP_SIZE pops its operand", 'def _size(m): m.st.append(num_enc(len(m.st[-1])))', 'def _size(m): m.st.append(num_enc(len(m.st.pop())))'),
 ("OP_PICK/OP_ROLL: negative index accepted", 'if n < 0 or n >= len(m.st)', 'if n >= len(m.st)'),
 ("OP_RIPEMD160 allowed on a large element", '0xa6: (1, (1,),', '0xa6: (1, (),'),
 ("OP_SHA1 allowed on a large element", '0xa7: (1, (1,),', '0xa7: (1, (),'),
 ("OP_SHA256 allowed on a large element", '0xa8: (1, (1,),', '0xa8: (1, (),'),
 ("OP_HASH160 allowed on a large element", '0xa9: (1, (1,),', '0xa9: (1, (),'),
 ("OP_HASH256 allowed on a large element", '0xaa: (1, (1,),', '0xaa: (1, (),'),
 ("OP_HASH160 is SHA256(RIPEMD160(x))", '_digest(lambda b: rmd160(sha(b)))', '_digest(lambda b: sha(rmd160(b)))'),
 ("OP_HASH256 is a single SHA256", '_digest(lambda b: sha(sha(b)))', '_digest(lambda b: sha(b))'),
 ("OP_SHA1 is SHA256", '_digest(lambda b: hashlib.sha1(b).digest())', '_digest(lambda b: hashlib.sha256(b).digest())'),
 ("OP_ADD allowed on a large element", '0x93: (2, (1, 2),', '0x93: (2, (),'),
 ("OP_WITHIN allowed on a large element", '0xa5: (3, (1, 2, 3),', '0xa5: (3, (),'),
 ("OP_NOT allowed on a large element", '0x91: (1, (1,),', '0x91: (1, (),'),
 ("OP_SUB subtracts the other way", 'lambda a, b: a - b', 'lambda a, b: b - a'),
 ("OP_1ADD adds 2", 'lambda a: a + 1', 'lambda a: a + 2'),
 ("OP_NEGATE is the identity", '_num(1, lambda a: -a)', '_num(1, lambda a: a)'),
 ("OP_ABS is the identity", '_num(1, abs)', '_num(1, lambda a: a)'),
 ("OP_NOT is true for every value but 1", '_num(1, lambda a: not a)', '_num(1, lambda a: a != 1)'),
 ("OP_0NOTEQUAL is the identity", '_num(1, bool)', '_num(1, lambda a: a)'),
 ("OP_BOOLAND is OR", 'lambda a, b: bool(a) and bool(b)', 'lambda a, b: bool(a) or bool(b) '),
 ("OP_BOOLOR is AND", 'lambda a, b: bool(a) or bool(b))),', 'lambda a, b: bool(a) and bool(b))),'),
 ("OP_NUMNOTEQUAL is equality", 'lambda a, b: a != b', 'lambda a, b: a == b'),
 ("OP_LESSTHAN includes equality", 'lambda a, b: a < b', 'lambda a, b: a <= b '),
 ("OP_GREATERTHAN includes equality", 'lambda a, b: a > b', 'lambda a, b: a >= b '),
 ("OP_LESSTHANOREQUAL excludes equality", 'lambda a, b: a <= b)', 'lambda a, b: a < b )'),
 ("OP_GREATERTHANOREQUAL excludes equality", 'lambda a, b: a >= b)', 'lambda a, b: a > b )'),
 ("OP_MIN is the maximum", '_num(2, min)', '_num(2, max) '),
 ("OP_MAX is the minimum", '_num(2, max)),', '_num(2, min)),'),
 ("OP_WITHIN includes the upper bound", 'lo <= x < hi', 'lo <= x <= hi'),
 ("OP_WITHIN excludes the lower bound", 'lo <= x < hi', 'lo < x < hi'),
 ("OP_WITHIN takes the value from the top", 'lambda x, lo, hi: lo <= x < hi', 'lambda lo, hi, x: lo <= x < hi'),
 ("numeric results of 5 bytes fail", 'm.st.append(num_enc(int(fn(*args))))', 'r = num_enc(int(fn(*args)))\n        if len(r) > 4: raise Fail("NUM_OVERFLOW")\n        m.st.append(r)'),
 ("minimal number encoding required", '    if not b: return 0\n', '    if not b: return 0\n    if b[-1] & 0x7f == 0 and (len(b) == 1 or not b[-2] & 0x80): raise Fail("MINIMALDATA")\n'),
 ("OP_NOP1 is not a no-op", 'for _op in (0xb0, 0xb3,', 'OPS[0xb0] = OPS[0xff]\nfor _op in (0xb3,'),
 ("OP_NOP10 is not a no-op", '0xb7, 0xb8, 0xb9): OPS', '0xb7, 0xb8): OPS[_op] = OPS[0x61]\nfor _op in (0xb9,): OPS[_op] = OPS[0xff]\nfor _op in (): OPS'),
 ("CLTV pops its operand", 'n <= lock and m.tx.vin[m.idx].sequence != 0xffffffff):\n        raise Fail("UNSATISFIED_LOCKTIME")', 'n <= lock and m.tx.vin[m.idx].sequence != 0xffffffff):\n        raise Fail("UNSATISFIED_LOCKTIME")\n    m.st.pop()'),
 ("CLTV: operand of at most 4 bytes", 'n = num_dec(m.st[-1], 5)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    lock', 'n = num_dec(m.st[-1], 4)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    lock'),
 ("CLTV: negative operand accepted", 'n = num_dec(m.st[-1], 5)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    lock', 'n = num_dec(m.st[-1], 5)\n    lock'),
 ("CLTV: height and time not told apart", '(n < 500000000) == (lock < 500000000) and ', ''),
 ("CLTV: threshold 500000001", '(n < 500000000) == (lock < 500000000)', '(n < 500000001) == (lock < 500000001)'),
 ("CLTV: threshold 499999999", '(n < 500000000) == (lock < 500000000)', '(n < 499999999) == (lock < 499999999)'),
 ("CLTV: operand must be below nLockTime", 'n <= lock and', 'n < lock and'),
 ("CLTV: final nSequence accepted", ' and m.tx.vin[m.idx].sequence != 0xffffffff', ''),
 ("CSV pops its operand", 'n & VALUE <= seq & VALUE):\n        raise Fail("UNSATISFIED_LOCKTIME")', 'n & VALUE <= seq & VALUE):\n        raise Fail("UNSATISFIED_LOCKTIME")\n    m.st.pop()'),
 ("CSV: operand of at most 4 bytes", 'n = num_dec(m.st[-1], 5)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    if n >> 31', 'n = num_dec(m.st[-1], 4)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    if n >> 31'),
 ("CSV: negative operand accepted", 'n = num_dec(m.st[-1], 5)\n    if n < 0: raise Fail("NEGATIVE_LOCKTIME")\n    if n >> 31', 'n = num_dec(m.st[-1], 5)\n    if n >> 31'),
 ("CSV: disable flag of the operand ignored", 'if n >> 31 & 1: return  ', 'pass  '),
 ("CSV: nVersion not checked", 'm.tx.version >= 2 and ', ''),
 ("CSV: disable flag of nSequence ignored", 'not seq >> 31 & 1 and ', ''),
 ("CSV: type flag not compared", 'n & TYPE == seq & TYPE and ', ''),
 ("CSV: all 32 bits compared", 'TYPE, VALUE = 1 << 22, 0xffff', 'TYPE, VALUE = 1 << 22, 0xffffffff'),
 ("CSV: operand must be below nSequence", 'n & VALUE <= seq & VALUE', 'n & VALUE < seq & VALUE'),
 ("unknown key type with empty sig charged 50", 'if not sig: return False                                       # step 5, failed check', 'if not sig:\n            if comps is None:\n                budget[0] -= 50\n                if budget[0] < 0: raise Fail("SIGOPS_BUDGET")\n            return False'),
 ("BIP340: r >= p accepted (reduced)", 'if r >= _P or s >= _N: return False', 'if s >= _N: return False\n    r %= _P'),
 ("BIP340: s >= n accepted (reduced)", 'if r >= _P or s >= _N: return False', 'if r >= _P: return False\n    s %= _N'),
 ("BIP340: key x >= p accepted (reduced)", '    if x >= _P: return False\n', '    x %= _P\n'),
]

def build(label, old, new):
    src = SRC
    if old is None:
        if new.startswith("swap:"):
            a, b = new.split(":")[1:]
            la = [l for l in src.split("\n") if l.startswith('    ("%s"' % a)][0]
            lb = [l for l in src.split("\n") if l.startswith('    ("%s"' % b)][0]
            src = src.replace(la, "@@").replace(lb, la).replace("@@", lb)
        elif new == "codesep_bytes":
            src = src.replace("ops.append((op, data))", "ops.append((op, data, start))").replace("        op = r.u(1)\n", "        start = r.o\n        op = r.u(1)\n")
            src = src.replace("for pos, (op, data) in enumerate(ops):", "for pos, (op, data, start) in enumerate(ops):").replace("        m.pos = pos\n", "        m.pos = pos; m.bytepos = start\n")
            src = src.replace("def _codesep(m): m.codesep = m.pos", "def _codesep(m): m.codesep = m.bytepos").replace("for op, _ in ops", "for op, _, _ in ops")
        elif new == "shrincs_first":
            src = src.replace("pk = key_data[ko:ko + s.keylen]; ko += s.keylen",
                "order = sorted(comps, key=lambda q: q.siglen is not None); o2 = 0\n            for q in order:\n                if q is s: pk = key_data[o2:o2 + q.keylen]\n                o2 += q.keylen")
        elif new == "success_late":
            src = src.replace('    ops = decode(script)\n    if ops == "SUCCESS": return "OP_SUCCESS"\n    if len(w) > STACK_MAX: raise Fail("STACK_SIZE")\n    if any(len(e) > INIT_CAP for e in w): raise Fail("INITIAL_STACK_ELEMENT_SIZE")\n',
                '    if len(w) > STACK_MAX: raise Fail("STACK_SIZE")\n    if any(len(e) > INIT_CAP for e in w): raise Fail("INITIAL_STACK_ELEMENT_SIZE")\n    ops = decode(script)\n    if ops == "SUCCESS": return "OP_SUCCESS"\n')
    elif "exclude=" in new:
        b = int(new.split("exclude=")[1].split(",")[0])
        src = src.replace("(187, 254))\n", "(187, 254)) - {%d}\n" % b)
    elif label.startswith("push decode failure"):
        src = src.replace("    ops, r = [], Rd(script)\n", "    ops, r = [], Rd(script); saw = False\n").replace(old, new)
        src = src.replace("                raise Fail(\"BAD_OPCODE\")\n", "                if saw: return 'SUCCESS'\n                raise Fail(\"BAD_OPCODE\")\n").replace("        ops.append((op, data))\n    return ops", "        ops.append((op, data))\n    return 'SUCCESS' if saw else ops")
    else:
        assert src.count(old) == 1, (label, src.count(old))
        src = src.replace(old, new)
    assert src != SRC, label
    return load(src)

_VERIFY_CACHE = {}

def cached(name, fn):
    def g(pk, msg, sig):
        k = (name, pk, msg, sig)
        if k not in _VERIFY_CACHE: _VERIFY_CACHE[k] = fn(pk, msg, sig)
        return _VERIFY_CACHE[k]
    return g

def load(src):
    mod = types.ModuleType("way2m"); mod.__file__ = os.path.join(HERE, "way2.py")
    exec(compile(src, "way2m", "exec"), mod.__dict__)
    # Signature verification results are shared between mutants that leave the verifiers unchanged.
    if src[:PRIMITIVES_END] == SRC[:PRIMITIVES_END]:
        mod.SCHEMES = tuple(s._replace(verify=cached(s.name, s.verify)) for s in mod.SCHEMES)
    return mod

def run(mod, vectors):
    crosscheck.way2 = mod
    hard = softn = 0; ids = []
    for v in vectors:
        try: h, s = crosscheck.compare(v)
        except Exception as e: h, s = ["exception %r" % e], []
        if h: hard += 1; ids.append(v["id"])
        elif s: softn += 1
    return hard, softn, ids

def main(path):
    with open(path) as f: vectors = json.load(f)["vectors"]
    assert run(load(SRC), vectors)[:2] == (0, 0), "the unchanged implementation must agree with every vector"
    survivors = []; caught = [0, 0]
    for i, (label, old, new) in enumerate(M):
        hard, softn, ids = run(build(label, old, new), vectors)
        if hard: caught[i >= N_FIRST] += 1
        else: survivors.append((i, label, softn))
        print("%-62s caught by %3d%s  %s" % (label, hard, " (reason only: %d)" % softn if softn else "", ", ".join(ids[:3])), flush=True)
    print("\nfirst list: %d of %d rule changes caught; added list: %d of %d caught" % (
        caught[0], N_FIRST, caught[1], len(M) - N_FIRST))
    print("NOT CAUGHT (%d of %d rule changes):" % (len(survivors), len(M)))
    for i, label, softn in survivors:
        print("  - [%s] %s%s" % ("first" if i < N_FIRST else "added", label,
                                 "  [failure reason differs in %d]" % softn if softn else ""))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else crosscheck.DEFAULT))
