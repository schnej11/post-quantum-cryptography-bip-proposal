#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Generate and check test vectors for BIP-Wayscript and BIP-Waystone.

  python3 gen_vectors.py            write test-vectors.json
  python3 gen_vectors.py --check    re-verify test-vectors.json against wayscript_ref.py
  python3 gen_vectors.py --regen    regenerate in memory and compare with test-vectors.json
  python3 gen_vectors.py --mutate   one-byte mutation tests on valid vectors

Everything is deterministic: keys, auxiliary randomness and SHRINCS state
counters are derived from fixed labels.
"""

import copy
import hashlib
import json
import os
import sys

import wayscript_ref as W
from wayscript_ref import (
    OP_0, OP_1, OP_NOP, OP_VERIFY, OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_DEPTH,
    OP_DROP, OP_DUP, OP_NIP, OP_OVER, OP_PICK, OP_ROLL, OP_ROT, OP_SWAP, OP_TUCK, OP_SIZE, OP_EQUAL,
    OP_EQUALVERIFY, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY,
    OP_CHECKMULTISIG, OP_CHECKSIGADD)

HERE = os.path.dirname(os.path.abspath(__file__))
JSON_PATH = os.path.join(HERE, "test-vectors.json")
NOCS = 0xffffffff
ALL, NONE, SINGLE, ACP = 0x01, 0x02, 0x03, 0x80


def seed(label: str, n: int = 32) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(("wayscript-vectors/%s/%d" % (label, i)).encode()).digest()
        i += 1
    return out[:n]


#
# Keys.
#

class K256:
    scheme = "secp256k1"

    def __init__(self, label):
        self.label = label
        self.seckey = seed("secp256k1/" + label)
        self.pubkey = W.bip340_pubkey_gen(self.seckey)

    def sign(self, m, aux, **kw):
        return W.bip340_sign(m, self.seckey, aux)

    def secret(self):
        return {"seckey": self.seckey.hex()}


class K521:
    scheme = "secp521r1"

    def __init__(self, label):
        self.label = label
        d = int.from_bytes(seed("secp521r1/" + label, 66), "big") % (W.secp521r1.n - 1) + 1
        self.seckey = W.secp521r1.scalar_to_bytes(d)
        self.pubkey = W.secp521r1.schnorr_pubkey_gen(self.seckey)

    def sign(self, m, aux, **kw):
        return W.secp521r1.schnorr_sign(m, self.seckey, aux)

    def secret(self):
        return {"seckey": self.seckey.hex()}


class KShrincs:
    scheme = "SHRINCS"

    def __init__(self, label, structure=(W.shrincs.FXMSS_SHAPE_BALANCED, 6)):
        self.label = label
        self.seed = seed("shrincs/" + label, 48)
        self.structure = bytes(structure)
        self.seckey, self.pubkey = W.shrincs.shrincs_keygen(self.seed, self.structure)
        self.counter = 0

    def sign(self, m, aux, stateless=False, ctx=W.SHRINCS_CTX, **kw):
        if stateless:
            state_ctr = None
        else:
            # Every stateful signature uses a fresh state counter.
            state_ctr = self.counter
            self.counter += 1
            if W.shrincs.shrincs_sf_leaf_select(self.structure, state_ctr) is None:
                raise RuntimeError("SHRINCS key %s has no stateful leaves left" % self.label)
        sig = W.shrincs.shrincs_sign(m, ctx, self.seckey, state_ctr, None)
        assert isinstance(sig, bytes)
        return sig

    def secret(self):
        return {"seed": self.seed.hex(), "sf_structure": self.structure.hex(), "seckey": self.seckey.hex()}


_COMPONENT_KEYS = {}


def component_key(cls, label, **kw):
    k = (cls.scheme, label)
    if k not in _COMPONENT_KEYS:
        _COMPONENT_KEYS[k] = cls(label, **kw)
    return _COMPONENT_KEYS[k]


class Key:
    """A Wayscript key: key type t and its component keys in component order."""

    def __init__(self, t, label, labels=None, shrincs_structure=None):
        self.t = t
        self.parts = []
        labels = labels or {}
        for bit, name, *_ in W.components(t):
            lab = labels.get(name, label)
            if name == "secp256k1":
                self.parts.append(component_key(K256, lab))
            elif name == "secp521r1":
                self.parts.append(component_key(K521, lab))
            else:
                kw = {"structure": shrincs_structure} if shrincs_structure else {}
                self.parts.append(component_key(KShrincs, lab, **kw))
        self.pubkey = bytes([t]) + b"".join(p.pubkey for p in self.parts)

    def sign_body(self, m, aux_label, parts=None, **kw):
        """Sequential combining: component i signs m_i, and
        m_{i+1} = hash_TapCombine(m_i || sig_i). Returns the component signatures."""
        sigs = []
        m_i = m
        for n, part in enumerate(parts or self.parts):
            sig_i = part.sign(m_i, seed("aux/%s/%d" % (aux_label, n)), **kw)
            sigs.append(sig_i)
            m_i = W.combine(m_i, sig_i)
        return sigs


#
# Scripts and trees.
#

def disasm(scr: bytes) -> str:
    out = []
    for op, data in W.decode_script(scr):
        if data is not None and op != OP_0:
            out.append("<%s>" % (data.hex() if len(data) <= 4 else "%d bytes" % len(data)))
        elif OP_1 <= op <= OP_1 + 15:
            out.append("OP_%d" % (op - OP_1 + 1))
        else:
            out.append(W.OPCODE_NAMES[op])
    return " ".join(out)


def script(*items) -> bytes:
    """ints are opcodes, bytes are pushed, Keys push their public key."""
    out = b""
    for it in items:
        if isinstance(it, int):
            out += bytes([it])
        elif isinstance(it, Key):
            out += W.push_data(it.pubkey)
        else:
            out += W.push_data(it)
    return out


def tree_info(tree):
    """(scriptPubKey, [(leaf_version, script, merkle_path)]) of a script tree."""
    info, _ = W.taproot_tree_helper(tree)
    return (W.p2mr_output_script(tree), [(v, s, path) for (v, s), path in info])


def deep_leaf(leaf_version, scr, depth, label):
    """A leaf at the given depth with pseudo-random siblings."""
    path = b"".join(seed("sibling/%s/%d" % (label, j)) for j in range(depth))
    root = W.merkle_root(W.tapleaf_hash(leaf_version, scr), path)
    return (b"\x52\x20" + root, [(leaf_version, scr, path)])


TRIVIAL = (0xc2, bytes([OP_1]))           # leaf that checks no signature
P2TR_SPK = b"\x51\x20" + seed("spk/p2tr")
P2A_SPK = bytes.fromhex("51024e73")
P2WSH_SPK = b"\x00\x20" + seed("spk/p2wsh")
P2WPKH_SPK = b"\x00\x14" + seed("spk/p2wpkh", 20)
P2PKH_SPK = b"\x76\xa9\x14" + seed("spk/p2pkh", 20) + b"\x88\xac"
P2SH_SPK = b"\xa9\x14" + seed("spk/p2sh", 20) + b"\x87"
V2_20_SPK = b"\x52\x14" + seed("spk/v2-20", 20)       # version 2, 20-byte program: not P2MR
V3_32_SPK = b"\x53\x20" + seed("spk/v3-32")            # version 3, 32-byte program


class Case:
    """A transaction under construction together with its spent outputs."""

    def __init__(self, family, version=2, locktime=0):
        self.family = family
        self.version = version
        self.locktime = locktime
        self.inputs = []
        self.outputs = []
        self.nsig = 0

    def copy(self):
        return copy.deepcopy(self)

    def p2mr(self, tree, leaf=0, annex=None, stack=(), amount=None, sequence=0xfffffffd):
        spk, leaves = tree if isinstance(tree[0], bytes) else tree_info(tree)
        n = len(self.inputs)
        self.inputs.append({
            "spk": spk, "leaves": leaves, "leaf": leaf, "annex": annex, "stack": list(stack),
            "amount": amount if amount is not None else 100000 + 1000 * n, "sequence": sequence,
            "raw_witness": None, "script_sig": b""})
        return n

    def other(self, spk, witness=(), script_sig=b"", amount=None, sequence=0xfffffffd):
        n = len(self.inputs)
        self.inputs.append({
            "spk": spk, "raw_witness": list(witness), "script_sig": script_sig,
            "amount": amount if amount is not None else 100000 + 1000 * n, "sequence": sequence})
        return n

    def out(self, amount=None, spk=None):
        n = len(self.outputs)
        self.outputs.append(W.TxOut(amount if amount is not None else 50000 + 1000 * n,
                                    spk if spk is not None else b"\x52\x20" + seed("out/%d" % n)))
        return self

    def leaf_of(self, idx):
        i = self.inputs[idx]
        return i["leaves"][i["leaf"]]

    def control(self, idx):
        v, _, path = self.leaf_of(idx)
        return bytes([v]) + path

    def witness(self, idx):
        i = self.inputs[idx]
        if i["raw_witness"] is not None:
            return list(i["raw_witness"])
        w = list(i["stack"]) + [self.leaf_of(idx)[1], self.control(idx)]
        if i["annex"] is not None:
            w.append(i["annex"])
        return w

    def tx(self):
        tx = W.Tx(self.version, locktime=self.locktime)
        for n, i in enumerate(self.inputs):
            txid = seed("prevout/%s/%d" % (self.family, n))
            tx.vin.append(W.TxIn(txid, n, i["sequence"], i["script_sig"], self.witness(n)))
        tx.vout = list(self.outputs)
        return tx

    def spent(self):
        return [W.TxOut(i["amount"], i["spk"]) for i in self.inputs]

    def m(self, idx, pubkey, hash_type=ALL, codesep=NOCS):
        v, scr, path = self.leaf_of(idx)
        fields = W.signature_message_fields(
            self.tx(), self.spent(), idx, hash_type, W.tapleaf_hash(v, scr), path, pubkey, codesep)
        return W.signature_message(fields)

    def aux_label(self, tag=""):
        self.nsig += 1
        return "%s/%s/%d" % (self.family, tag, self.nsig)

    def sign(self, idx, key, hash_type=ALL, codesep=NOCS, tag="", **kw):
        """A signature by key for input idx of the transaction as it is now."""
        m = self.m(idx, key.pubkey, hash_type, codesep)
        return b"".join(key.sign_body(m, self.aux_label(tag), **kw)) + bytes([hash_type])


#
# Independent computation of the signature message, used by --check.
#

def independent_m(tx, spent, idx, hash_type, pubkey, codesep):
    """m computed directly from the field list of the specification, without
    wayscript_ref.signature_message_fields."""
    h = lambda b: hashlib.sha256(b).digest()
    le = lambda n, size: n.to_bytes(size, "little")
    vs = W.ser_string

    def annex_of(n):
        w = tx.vin[n].witness
        spk = spent[n].script_pubkey
        if len(spk) == 34 and spk[:2] == b"\x52\x20" and len(w) >= 2 and w[-1][:1] == b"\x50":
            return w[-1]
        return None

    w = list(tx.vin[idx].witness)
    annex = annex_of(idx)
    if annex is not None:
        w.pop()
    control, scr = w[-1], w[-2]
    msg = bytes([hash_type]) + le(tx.version, 4) + le(tx.locktime, 4)
    if not hash_type & 0x80:
        msg += h(b"".join(i.txid + le(i.vout, 4) for i in tx.vin))
        msg += h(b"".join(le(o.amount, 8) for o in spent))
        msg += h(b"".join(vs(o.script_pubkey) for o in spent))
        msg += h(b"".join(le(i.sequence, 4) for i in tx.vin))
        msg += h(b"".join(vs(annex_of(n) or b"") for n in range(len(tx.vin))))
    if hash_type & 3 == 1:
        msg += h(b"".join(le(o.amount, 8) + vs(o.script_pubkey) for o in tx.vout))
    msg += bytes([2 + (annex is not None)])
    if hash_type & 0x80:
        i = tx.vin[idx]
        msg += i.txid + le(i.vout, 4) + le(spent[idx].amount, 8) + vs(spent[idx].script_pubkey) + le(i.sequence, 4)
        if annex is not None:
            msg += h(vs(annex))
    else:
        msg += le(idx, 4)
    if hash_type & 3 == 3:
        o = tx.vout[idx]
        msg += h(le(o.amount, 8) + vs(o.script_pubkey))
    k0 = W.tagged_hash("TapLeaf", control[:1] + vs(scr))
    msg += W.tagged_hash("TapLeafPath", k0 + control[1:]) + pubkey + le(codesep, 4)
    return W.tagged_hash("TapSighash", b"\x01" + msg)


def bip342_m(tx, spent, idx, hash_type, codesep=NOCS):
    """The BIP342 message hash_TapSighash(0x00 || SigMsg(hash_type, 1) || ext)
    with key_version 0x00, for a transaction without annex on input idx."""
    h = lambda b: hashlib.sha256(b).digest()
    le = lambda n, size: n.to_bytes(size, "little")
    assert hash_type in (0x00, 0x01)
    control, scr = tx.vin[idx].witness[-1], tx.vin[idx].witness[-2]
    msg = bytes([hash_type]) + le(tx.version, 4) + le(tx.locktime, 4)
    msg += h(b"".join(i.outpoint() for i in tx.vin))
    msg += h(b"".join(le(o.amount, 8) for o in spent))
    msg += h(b"".join(W.ser_string(o.script_pubkey) for o in spent))
    msg += h(b"".join(le(i.sequence, 4) for i in tx.vin))
    msg += h(b"".join(o.serialize() for o in tx.vout))
    msg += b"\x02" + le(idx, 4)
    msg += W.tapleaf_hash(control[0], scr) + b"\x00" + le(codesep, 4)
    return W.tagged_hash("TapSighash", b"\x00" + msg)


#
# Vector collection.
#

VECTORS = []
MISMATCHES = []


def emit(vid, description, case, idx, valid, reason, relations=()):
    """Record a vector. valid and reason are the expectation written by hand;
    the reference implementation must agree."""
    assert all(v["id"] != vid for v in VECTORS), vid
    tx, spent = case.tx(), case.spent()
    res = W.validate_p2mr_input(tx, spent, idx)
    if (res["valid"], res["reason"]) != (valid, reason):
        MISMATCHES.append((vid, (valid, reason), (res["valid"], res["reason"])))
    VECTORS.append({
        "id": vid,
        "description": description,
        "tx": tx.serialize().hex(),
        "prevouts": [{"amount": o.amount, "scriptPubKey": o.script_pubkey.hex()} for o in spent],
        "input_index": idx,
        "expected": {"valid": valid, "reason": reason},
        "intermediate": res["trace"],
        "relations": [dict(r) for r in relations],
    })
    return res


def same_m(vid, check=0, other_check=0):
    return {"type": "same_m", "vector": vid, "sig_check": check, "other_sig_check": other_check}


def different_m(vid, check=0, other_check=0):
    return {"type": "different_m", "vector": vid, "sig_check": check, "other_sig_check": other_check}


def single(family, scr, leaf_version=0xc2, n_out=1, **kw):
    """A one-input transaction spending a single-leaf P2MR output."""
    c = Case(family)
    c.p2mr((leaf_version, scr), **kw)
    for _ in range(n_out):
        c.out()
    return c


def flip(b: bytes, pos: int, mask: int = 0x01) -> bytes:
    return b[:pos] + bytes([b[pos] ^ mask]) + b[pos + 1:]


#
# Vector definitions.
#

def gen_key_types():
    for t in (0x01, 0x02, 0x03, 0x40, 0x41, 0x42, 0x43):
        key = Key(t, "kt")
        c = single("kt_%02x" % t, script(key, OP_CHECKSIG))
        sig = c.sign(0, key)
        c.inputs[0]["stack"] = [sig]
        what = "SHRINCS component stateful, " if t & 0x40 else ""
        emit("keytype_%02x" % t,
             "Key type 0x%02x, <pubkey> OP_CHECKSIG, %sSIGHASH_ALL, signature of %d bytes." % (t, what, len(sig)),
             c, 0, True, "SCRIPT")
    for t in (0x40, 0x43):
        key = Key(t, "kt")
        c = single("kt_%02x_stateless" % t, script(key, OP_CHECKSIG))
        sig = c.sign(0, key, stateless=True)
        assert len(sig) == {0x40: 5778, 0x43: 5973}[t]
        c.inputs[0]["stack"] = [sig]
        emit("keytype_%02x_stateless" % t,
             "Key type 0x%02x with a stateless SHRINCS signature; the whole signature is %d bytes." % (t, len(sig)),
             c, 0, True, "SCRIPT")
    # Smallest SHRINCS signature: unbalanced tree, first leaf.
    key = Key(0x40, "kt-unbalanced", shrincs_structure=(W.shrincs.FXMSS_SHAPE_UNBALANCED, 8))
    c = single("kt_40_min", script(key, OP_CHECKSIG))
    sig = c.sign(0, key)
    assert len(sig) == 549
    c.inputs[0]["stack"] = [sig]
    emit("keytype_40_min_size", "Key type 0x40 with a stateful SHRINCS signature of the minimum size, 548 bytes.",
         c, 0, True, "SCRIPT")
    # Hybrid with a non-default hash type and an annex.
    key = Key(0x43, "kt")
    c = single("kt_43_acp_single", script(key, OP_CHECKSIG), annex=b"\x50\x01\x02")
    c.inputs[0]["stack"] = [c.sign(0, key, SINGLE | ACP)]
    emit("keytype_43_anyonecanpay_single", "Key type 0x43, SIGHASH_SINGLE|SIGHASH_ANYONECANPAY, input has an annex.",
         c, 0, True, "SCRIPT")


def gen_unknown_key_types():
    body = seed("unknown-key-data")
    for suffix, t, key_data, sig, note in (
            ("", 0x00, body, b"\x01", "key type 0x00"),
            ("", 0x04, body, b"\x01", "key type 0x04 (an undefined bit)"),
            ("", 0x05, body, b"\x01", "key type 0x05 (the secp256k1 bit with an undefined bit)"),
            ("", 0x44, body, b"\x01", "key type 0x44 (the SHRINCS bit with an undefined bit)"),
            ("", 0x80, body, b"\x01", "key type 0x80"),
            ("", 0xff, body, b"\x01", "key type 0xff"),
            ("_type_byte_only", 0x04, b"", b"\x01", "a 1-byte public key 0x04"),
            ("_sig_00", 0x04, body, b"\x00", "key type 0x04 with the 1-byte signature 0x00"),
            ("_hash_type_00", 0x05, body, seed("unknown-sig", 64) + b"\x00",
             "key type 0x05 with a 65-byte signature ending in 0x00")):
        c = single("unk", script(bytes([t]) + key_data, OP_CHECKSIG), stack=[sig])
        emit("unknown_key_type_%02x%s" % (t, suffix),
             "Unknown key type: %s. Any non-empty signature is a successful check." % note,
             c, 0, True, "SCRIPT")
    c = single("unk", script(b"\x04" + body, OP_CHECKSIG), stack=[b""])
    emit("unknown_key_type_04_empty_sig", "Unknown key type 0x04 with an empty signature: a failed check, OP_CHECKSIG pushes an empty vector.",
         c, 0, False, "EVAL_FALSE")
    c = single("unk", script(b"\x04" + body, OP_CHECKSIGVERIFY, OP_1), stack=[b""])
    emit("unknown_key_type_04_empty_sig_checksigverify", "Unknown key type 0x04 with an empty signature in OP_CHECKSIGVERIFY.",
         c, 0, False, "CHECKSIGVERIFY")
    # BIP340 keys without the key type byte.
    n = 0
    while True:
        k = K256("bare/%d" % n)
        if not W.is_defined_key_type(k.pubkey[0]):
            break
        n += 1
    c = single("unk", script(k.pubkey, OP_CHECKSIG), stack=[b"\x01"])
    emit("bare_bip340_key_unknown_type",
         "A 32-byte BIP340 key without key type byte. Its first byte 0x%02x is an unknown key type, so any non-empty signature passes." % k.pubkey[0],
         c, 0, True, "SCRIPT")
    n = 0
    while True:
        k = K256("bare-defined/%d" % n)
        if k.pubkey[0] == 0x01:
            break
        n += 1
    c = single("unk", script(k.pubkey, OP_CHECKSIG), stack=[bytes(64) + b"\x01"])
    emit("bare_bip340_key_defined_type",
         "A 32-byte BIP340 key without key type byte whose first byte is 0x01, a defined key type, with a 65-byte signature: "
         "key_data has 31 bytes.",
         c, 0, False, "KEY_DATA_SIZE")


def gen_hash_types():
    key = Key(0x01, "ht")

    def base(n_out=2):
        c = Case("ht")
        c.p2mr(TRIVIAL)
        c.p2mr((0xc2, script(key, OP_CHECKSIG)))
        for _ in range(n_out):
            c.out()
        return c

    for ht in W.ALLOWED_HASH_TYPES:
        c = base()
        c.inputs[1]["stack"] = [c.sign(1, key, ht)]
        emit("hash_type_%02x" % ht, "Hash type 0x%02x, key type 0x01, input 1 of 2, two outputs." % ht, c, 1, True, "SCRIPT")
    for ht in (0x00, 0x04, 0x80, 0x41, 0x84, 0xff):
        c = base()
        c.inputs[1]["stack"] = [c.sign(1, key, ALL)[:-1] + bytes([ht])]
        emit("hash_type_%02x_rejected" % ht,
             "Hash type 0x%02x is not allowed. The signature body is valid for hash type 0x01." % ht, c, 1, False, "HASH_TYPE")
    for ht in (SINGLE, SINGLE | ACP):
        c = base()
        sig = c.sign(1, key, ht)
        c.outputs.pop()
        c.inputs[1]["stack"] = [sig]
        emit("hash_type_%02x_no_matching_output" % ht,
             "Hash type 0x%02x on input 1 of a transaction with one output." % ht, c, 1, False, "SIGHASH_SINGLE_NO_OUTPUT")


def gen_sig_forms():
    key = Key(0x01, "sf")
    scr = script(key, OP_CHECKSIG)

    # No hash type byte: the last byte of the 64-byte signature is read as hash_type.
    for want_allowed in (False, True):
        c = single("sf", scr)
        m = c.m(0, key.pubkey, ALL)
        n = 0
        while True:
            sig = key.parts[0].sign(m, seed("aux/sf/grind/%d/%d" % (want_allowed, n)))
            if (sig[-1] in W.ALLOWED_HASH_TYPES) == want_allowed:
                break
            n += 1
        c.inputs[0]["stack"] = [sig]
        if want_allowed:
            emit("no_hash_type_byte_last_byte_allowed",
                 "Key type 0x01, 64-byte BIP340 signature on the SIGHASH_ALL message without hash type byte. "
                 "Its last byte 0x%02x is an allowed hash type, so sig_body has 63 bytes." % sig[-1],
                 c, 0, False, "SIG_BODY_SIZE")
        else:
            emit("no_hash_type_byte",
                 "Key type 0x01, 64-byte BIP340 signature on the SIGHASH_ALL message without hash type byte. "
                 "Its last byte 0x%02x is not an allowed hash type." % sig[-1],
                 c, 0, False, "HASH_TYPE")

    c = single("sf", scr)
    sig = key.parts[0].sign(bip342_m(c.tx(), c.spent(), 0, 0x01), seed("aux/sf/bip342-65"))
    c.inputs[0]["stack"] = [sig + b"\x01"]
    emit("bip342_message_explicit_hash_type",
         "Key type 0x01, 65-byte signature on the BIP342 message (epoch 0x00, tapleaf_hash, key_version 0x00) with hash type 0x01.",
         c, 0, False, "SIG_VERIFY")

    c = single("sf", scr)
    m = bip342_m(c.tx(), c.spent(), 0, 0x00)
    n = 0
    while True:
        sig = key.parts[0].sign(m, seed("aux/sf/bip342-64/%d" % n))
        if sig[-1] not in W.ALLOWED_HASH_TYPES:
            break
        n += 1
    c.inputs[0]["stack"] = [sig]
    emit("bip342_message_default_hash_type",
         "Key type 0x01, 64-byte signature on the BIP342 SIGHASH_DEFAULT message. Its last byte 0x%02x is read as hash_type." % sig[-1],
         c, 0, False, "HASH_TYPE")

    # Body size, fixed-size key types.
    for t in (0x01, 0x02, 0x03):
        k = Key(t, "sf")
        size = W.fixed_sig_size(t)
        for delta in (-1, 1):
            c = single("sf_%02x" % t, script(k, OP_CHECKSIG))
            sig = c.sign(0, k)
            body = sig[:-2] if delta < 0 else sig[:-1] + b"\x00"
            c.inputs[0]["stack"] = [body + b"\x01"]
            emit("sig_body_%02x_%s" % (t, "short" if delta < 0 else "long"),
                 "Key type 0x%02x, sig_body of %d bytes instead of %d (valid signature %s)." % (
                     t, size + delta, size, "with its last byte removed" if delta < 0 else "followed by 0x00"),
                 c, 0, False, "SIG_BODY_SIZE")

    # Body size, key types with a SHRINCS component.
    k = Key(0x41, "sf")
    c = single("sf_41", script(k, OP_CHECKSIG))
    sig = c.sign(0, k)
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sig[:63] + b"\x01"]
    res = emit("sig_body_41_short", "Key type 0x41, sig_body of 63 bytes, shorter than the secp256k1 component. "
               "The cost of the check is 50 + (64 - 1 - 64) = 49.", c2, 0, False, "SIG_BODY_SIZE")
    assert res["trace"]["sig_checks"][0]["cost"] == 49
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sig[:64] + b"\x01"]
    emit("sig_body_41_empty_shrincs", "Key type 0x41, sig_body of 64 bytes: valid secp256k1 component, empty SHRINCS component.",
         c2, 0, False, "SIG_VERIFY")
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sig[:-2] + b"\x01"]
    emit("sig_body_41_shrincs_truncated", "Key type 0x41, SHRINCS component with its last byte removed.", c2, 0, False, "SIG_VERIFY")
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sig[:-1] + b"\x00\x01"]
    emit("sig_body_41_shrincs_extended", "Key type 0x41, SHRINCS component followed by 0x00.", c2, 0, False, "SIG_VERIFY")

    k = Key(0x40, "sf")
    c = single("sf_40", script(k, OP_CHECKSIG), stack=[b"\x01"])
    res = emit("sig_40_hash_type_only", "Key type 0x40, signature consisting of the hash type byte only. The cost of the check is 0.",
               c, 0, False, "SIG_VERIFY")
    assert res["trace"]["sig_checks"][0]["cost"] == 0
    c = single("sf_40", script(k, OP_CHECKSIG))
    sig = b"".join(k.sign_body(c.m(0, k.pubkey), c.aux_label(), ctx=b"")) + b"\x01"
    c.inputs[0]["stack"] = [sig]
    emit("sig_40_empty_context", "Key type 0x40, SHRINCS signature made with the empty context instead of \"bitcoin0\".",
         c, 0, False, "SIG_VERIFY")
    c = single("sf_40", script(k, OP_CHECKSIG))
    sig = b"".join(k.sign_body(c.m(0, k.pubkey), c.aux_label(), ctx=b"bitcoin1")) + b"\x01"
    c.inputs[0]["stack"] = [sig]
    emit("sig_40_other_context", "Key type 0x40, SHRINCS signature made with the context \"bitcoin1\".", c, 0, False, "SIG_VERIFY")

    # Invalid BIP340 key.
    x = 0
    while W._lift_x(int.from_bytes(seed("not-on-curve/%d" % x), "big")) is not None:
        x += 1
    c = single("sf", script(b"\x01" + seed("not-on-curve/%d" % x), OP_CHECKSIG), stack=[bytes(64) + b"\x01"])
    emit("key_01_not_on_curve", "Key type 0x01 whose key_data is not a valid x coordinate, non-empty signature.",
         c, 0, False, "SIG_VERIFY")


def gen_key_data():
    key = Key(0x01, "kd")
    tail = (OP_CHECKSIG, OP_DROP, OP_1)
    for name, pk in (("short", key.pubkey[:-1]), ("long", key.pubkey + b"\x00"), ("type_byte_only", b"\x01")):
        size = len(pk) - 1
        c = single("kd", script(pk, *tail), stack=[b""])
        emit("key_data_01_%s_empty_sig" % name,
             "Key type 0x01 with key_data of %d bytes and an empty signature: a failed check, the script continues. "
             "Script: <pubkey> OP_CHECKSIG OP_DROP OP_1." % size, c, 0, True, "SCRIPT")
        c = single("kd", script(pk, *tail), stack=[bytes(64) + b"\x01"])
        emit("key_data_01_%s_nonempty_sig" % name,
             "Key type 0x01 with key_data of %d bytes and a non-empty signature." % size, c, 0, False, "KEY_DATA_SIZE")
    k43 = Key(0x43, "kd")
    c = single("kd", script(k43.pubkey[:-1], *tail), stack=[b"\x01"])
    res = emit("key_data_43_short_nonempty_sig",
               "Key type 0x43 with key_data of 145 bytes instead of 146, 1-byte signature. "
               "The cost of the check is 50 + 131 + (1 - 1 - 195) = -14.", c, 0, False, "KEY_DATA_SIZE")
    assert res["trace"]["sig_checks"][0]["cost"] == -14
    k2 = Key(0x02, "kd")
    c = single("kd", script(b"\x02" + k2.pubkey[1:] + b"\x00", *tail), stack=[bytes(131) + b"\x01"])
    emit("key_data_02_long_nonempty_sig", "Key type 0x02 with key_data of 67 bytes.", c, 0, False, "KEY_DATA_SIZE")
    # Empty public key.
    for name, sig in (("empty_sig", b""), ("nonempty_sig", b"\x01")):
        c = single("kd", script(OP_0, *tail), stack=[sig])
        emit("pubkey_empty_%s" % name, "Empty public key in OP_CHECKSIG, %s." % name.replace("_", " "), c, 0, False, "PUBKEY_EMPTY")
    c = single("kd", script(OP_0, OP_0, OP_CHECKSIGADD, OP_DROP, OP_1), stack=[b""])
    emit("pubkey_empty_checksigadd", "Empty public key in OP_CHECKSIGADD, empty signature.", c, 0, False, "PUBKEY_EMPTY")
    # OP_CHECKSIGADD with a key of the wrong size and an empty signature.
    c = single("kd", script(OP_0, key.pubkey[:-1], OP_CHECKSIGADD, OP_0, OP_NUMEQUAL), stack=[b""])
    emit("key_data_01_short_empty_sig_checksigadd",
         "OP_0 <pubkey> OP_CHECKSIGADD OP_0 OP_NUMEQUAL with key type 0x01, key_data of 31 bytes and an empty signature: the count stays 0.",
         c, 0, True, "SCRIPT")


def gen_budget():
    key = Key(0x01, "budget")

    def reuse(n, codesep):
        items = [OP_CODESEPARATOR] if codesep else []
        for _ in range(n - 1):
            items += [OP_DUP, key, OP_CHECKSIGVERIFY]
        items += [key, OP_CHECKSIG]
        c = single("budget", script(*items))
        c.inputs[0]["stack"] = [c.sign(0, key, codesep=0 if codesep else NOCS)]
        return c

    # Witness: 1 (count) + 66 (signature) + 1 + 179 (script) + 2 (control block) = 249 bytes.
    res = emit("budget_one_short",
               "One 65-byte signature for key type 0x01 checked five times. Witness of 249 bytes, total cost 250: the fifth check fails.",
               reuse(5, False), 0, False, "SIGOPS_BUDGET")
    assert res["trace"]["budget_start"] == 249 and res["trace"]["sig_checks"][-1]["budget_after"] == -1
    res = emit("budget_exact",
               "As budget_one_short with OP_CODESEPARATOR prepended to the script. Witness of 250 bytes, total cost 250: the budget ends at 0.",
               reuse(5, True), 0, True, "SCRIPT")
    assert res["trace"]["budget_start"] == 250 and res["trace"]["sig_checks"][-1]["budget_after"] == 0
    res = emit("budget_reuse_4", "One signature for key type 0x01 checked four times. Witness of 213 bytes, total cost 200.",
               reuse(4, False), 0, True, "SCRIPT")
    assert res["trace"]["budget_start"] == 213

    k2 = Key(0x02, "budget")
    for n, valid in ((2, True), (3, False)):
        items = []
        for _ in range(n - 1):
            items += [OP_DUP, k2, OP_CHECKSIGVERIFY]
        items += [k2, OP_CHECKSIG]
        c = single("budget_02", script(*items))
        c.inputs[0]["stack"] = [c.sign(0, k2)]
        res = emit("budget_02_reuse_%d" % n,
                   "One 132-byte signature for key type 0x02 checked %d times, cost 131 each. Witness of %d bytes." % (
                       n, len(W.ser_witness(c.witness(0)))),
                   c, 0, valid, "SCRIPT" if valid else "SIGOPS_BUDGET")
    assert res["trace"]["budget_start"] == 1 + 133 + 1 + (70 * 2 + 69) + 2

    # Unknown key types cost 0.
    unk = b"\x04" + seed("budget-unknown")
    items = []
    for _ in range(20):
        items += [OP_DUP, unk, OP_CHECKSIGVERIFY]
    c = single("budget", script(*items), stack=[b"\x01"])
    emit("budget_unknown_key_type", "A 1-byte signature checked 20 times against unknown key type 0x04, which costs 0. "
         "Script: 20 times (OP_DUP <pubkey> OP_CHECKSIGVERIFY).", c, 0, True, "SCRIPT")

    # The annex counts towards the budget.
    items = []
    for _ in range(5):
        items += [OP_DUP, key, OP_CHECKSIGVERIFY]
    items += [key, OP_CHECKSIG]
    c = single("budget", script(*items))
    c.inputs[0]["stack"] = [c.sign(0, key)]
    emit("budget_six_checks_no_annex", "One signature for key type 0x01 checked six times. Witness of 285 bytes, total cost 300.",
         c, 0, False, "SIGOPS_BUDGET")
    c = single("budget", script(*items), annex=b"\x50" + bytes(13))
    c.inputs[0]["stack"] = [c.sign(0, key)]
    res = emit("budget_six_checks_annex", "As budget_six_checks_no_annex with a 14-byte annex, which adds 15 bytes to the witness.",
               c, 0, True, "SCRIPT")
    assert res["trace"]["budget_start"] == 300


def gen_checksig_semantics():
    key = Key(0x01, "cs")
    scr = script(key, OP_CHECKSIG, OP_DROP, OP_1)
    c = single("cs", scr)
    good = c.sign(0, key)
    for name, sig, valid, reason, text in (
            ("valid_sig", good, True, "SCRIPT", "a valid signature"),
            ("empty_sig", b"", True, "SCRIPT", "an empty signature (failed check, the result is dropped)"),
            ("invalid_sig", flip(good, 40), False, "SIG_VERIFY", "a non-empty invalid signature, which fails the script")):
        c2 = c.copy()
        c2.inputs[0]["stack"] = [sig]
        emit("checksig_drop_%s" % name, "<pubkey> OP_CHECKSIG OP_DROP OP_1 with %s." % text, c2, 0, valid, reason)

    # 2-of-3 with OP_CHECKSIGADD over three key types.
    a, b, d = Key(0x01, "cs-a"), Key(0x02, "cs-b"), Key(0x40, "cs-c")
    scr = script(a, OP_CHECKSIG, b, OP_CHECKSIGADD, d, OP_CHECKSIGADD, OP_1 + 1, OP_NUMEQUAL)
    c = single("cs_multi", scr)
    sa, sb, sd = c.sign(0, a), c.sign(0, b), c.sign(0, d)
    for name, stack, valid, reason, text in (
            ("a_b", [b"", sb, sa], True, "SCRIPT", "signatures for the first and second key"),
            ("a_c", [sd, b"", sa], True, "SCRIPT", "signatures for the first and third key"),
            ("b_c", [sd, sb, b""], True, "SCRIPT", "signatures for the second and third key"),
            ("all", [sd, sb, sa], False, "EVAL_FALSE", "three signatures (count 3)"),
            ("one", [b"", b"", sa], False, "EVAL_FALSE", "one signature (count 1)"),
            ("invalid", [sd, flip(sb, 100), b""], False, "SIG_VERIFY", "an invalid second signature")):
        c2 = c.copy()
        c2.inputs[0]["stack"] = stack
        emit("checksigadd_2of3_%s" % name,
             "<A> OP_CHECKSIG <B> OP_CHECKSIGADD <C> OP_CHECKSIGADD OP_2 OP_NUMEQUAL with key types 0x01, 0x02, 0x40 and %s." % text,
             c2, 0, valid, reason)

    # OP_CODESEPARATOR.
    scr = script(key, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, key, OP_CHECKSIG)
    c = single("cs_codesep", scr)
    s1, s2 = c.sign(0, key, codesep=NOCS), c.sign(0, key, codesep=2)
    c2 = c.copy()
    c2.inputs[0]["stack"] = [s2, s1]
    emit("codeseparator", "<A> OP_CHECKSIGVERIFY OP_CODESEPARATOR <A> OP_CHECKSIG. The first check uses codesep_pos 0xffffffff, the second 2.",
         c2, 0, True, "SCRIPT", [different_m("codeseparator", 0, 1)])
    c2 = c.copy()
    c2.inputs[0]["stack"] = [s1, s2]
    emit("codeseparator_swapped", "As codeseparator with the two signatures exchanged.", c2, 0, False, "SIG_VERIFY")


def gen_hybrid():
    # Two hybrid keys of the same type that share their first component key.
    a = Key(0x03, "hy-a", labels={"secp256k1": "hy-shared"})
    b = Key(0x03, "hy-b", labels={"secp256k1": "hy-shared"})
    assert a.pubkey[1:33] == b.pubkey[1:33] and a.pubkey != b.pubkey
    scr = script(a, OP_CHECKSIGVERIFY, b, OP_CHECKSIG)
    c = single("hy_shared", scr)
    m_b = c.m(0, b.pubkey)
    sa, sb = c.sign(0, a), c.sign(0, b)
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sb, sa]
    emit("hybrid_shared_first_component",
         "<A> OP_CHECKSIGVERIFY <B> OP_CHECKSIG with two keys of type 0x03 that share their secp256k1 component key. "
         "Each signature is made for its own key; the two checks have different messages.",
         c2, 0, True, "SCRIPT", [different_m("hybrid_shared_first_component", 0, 1)])
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sa, sa]
    emit("hybrid_shared_first_component_reused",
         "As hybrid_shared_first_component, with the signature made for A also given for B.", c2, 0, False, "SIG_VERIFY")
    # The first component signature made for A, followed by a correct second
    # component signature by B's secp521r1 key over hash_TapCombine(m_B || sig_1).
    sig1 = sa[:64]
    sig2 = b.parts[1].sign(W.combine(m_b, sig1), seed("aux/hy_shared/splice"))
    c2 = c.copy()
    c2.inputs[0]["stack"] = [sig1 + sig2 + b"\x01", sa]
    res = emit("hybrid_shared_first_component_spliced",
               "As hybrid_shared_first_component, but the signature for B consists of the secp256k1 component signature made for A "
               "and a secp521r1 component signature by B over hash_TapCombine(m_B || sig_1). The first component fails.",
               c2, 0, False, "SIG_VERIFY")
    comps = res["trace"]["sig_checks"][1]["components"]
    assert [x["valid"] for x in comps] == [False, True]

    # Component order.
    k = Key(0x03, "hy-order")
    k256, k521 = k.parts
    swapped_pubkey = b"\x03" + k521.pubkey + k256.pubkey
    c = single("hy_order", script(swapped_pubkey, OP_CHECKSIG))
    m = c.m(0, swapped_pubkey)
    s521 = k521.sign(m, seed("aux/hy_order/1"))
    s256 = k256.sign(W.combine(m, s521), seed("aux/hy_order/2"))
    c.inputs[0]["stack"] = [s521 + s256 + b"\x01"]
    emit("hybrid_03_keys_and_sigs_swapped",
         "Key type 0x03 with key_data secp521r1 key || secp256k1 key, and a signature made in that order (secp521r1 first).",
         c, 0, False, "SIG_VERIFY")
    c = single("hy_order", script(swapped_pubkey, OP_CHECKSIG))
    m = c.m(0, swapped_pubkey)
    s256 = k256.sign(m, seed("aux/hy_order/3"))
    s521 = k521.sign(W.combine(m, s256), seed("aux/hy_order/4"))
    c.inputs[0]["stack"] = [s256 + s521 + b"\x01"]
    emit("hybrid_03_keys_swapped",
         "Key type 0x03 with key_data secp521r1 key || secp256k1 key, and component signatures in component order.",
         c, 0, False, "SIG_VERIFY")
    c = single("hy_order", script(k, OP_CHECKSIG))
    sig = c.sign(0, k)
    c.inputs[0]["stack"] = [sig[64:195] + sig[:64] + b"\x01"]
    emit("hybrid_03_sigs_swapped",
         "Key type 0x03, valid signature with its component signatures exchanged (secp521r1 || secp256k1).", c, 0, False, "SIG_VERIFY")
    c = single("hy_order", script(k, OP_CHECKSIG))
    m = c.m(0, k.pubkey)
    s521 = k521.sign(m, seed("aux/hy_order/5"))
    s256 = k256.sign(W.combine(m, s521), seed("aux/hy_order/6"))
    c.inputs[0]["stack"] = [s256 + s521 + b"\x01"]
    emit("hybrid_03_signed_in_reverse_order",
         "Key type 0x03, key_data in component order, signed secp521r1 first (on m) then secp256k1 (on the combined message), "
         "component signatures placed in component order.", c, 0, False, "SIG_VERIFY")
    c = single("hy_order", script(k, OP_CHECKSIG))
    m = c.m(0, k.pubkey)
    c.inputs[0]["stack"] = [k256.sign(m, seed("aux/hy_order/7")) + k521.sign(m, seed("aux/hy_order/8")) + b"\x01"]
    res = emit("hybrid_03_components_sign_same_message",
               "Key type 0x03 where both components sign m, without combining. The second component fails.", c, 0, False, "SIG_VERIFY")
    assert [x["valid"] for x in res["trace"]["sig_checks"][0]["components"]] == [True, False]

    k = Key(0x43, "hy-order")
    k256, k521, kshr = k.parts
    swapped_pubkey = b"\x43" + kshr.pubkey + k521.pubkey + k256.pubkey
    c = single("hy_order_43", script(swapped_pubkey, OP_CHECKSIG))
    m = c.m(0, swapped_pubkey)
    s3 = kshr.sign(m, None)
    s2 = k521.sign(W.combine(m, s3), seed("aux/hy_order_43/1"))
    s1 = k256.sign(W.combine(W.combine(m, s3), s2), seed("aux/hy_order_43/2"))
    c.inputs[0]["stack"] = [s3 + s2 + s1 + b"\x01"]
    emit("hybrid_43_reverse_order",
         "Key type 0x43 with keys and signatures in the order SHRINCS, secp521r1, secp256k1.", c, 0, False, "SIG_VERIFY")

    # A change to an earlier component invalidates the later ones.
    k = Key(0x41, "hy-mall")
    c = single("hy_mall", script(k, OP_CHECKSIG))
    m = c.m(0, k.pubkey)
    s1 = k.parts[0].sign(m, seed("aux/hy_mall/1"))
    s1b = k.parts[0].sign(m, seed("aux/hy_mall/2"))
    assert s1 != s1b
    s2 = k.parts[1].sign(W.combine(m, s1), None)
    c.inputs[0]["stack"] = [s1 + s2 + b"\x01"]
    emit("hybrid_41_valid", "Key type 0x41, valid signature.", c, 0, True, "SCRIPT")
    c2 = c.copy()
    c2.inputs[0]["stack"] = [s1b + s2 + b"\x01"]
    res = emit("hybrid_41_first_component_replaced",
               "As hybrid_41_valid with the secp256k1 component signature replaced by another valid BIP340 signature "
               "on the same message (different nonce). The SHRINCS component then fails.", c2, 0, False, "SIG_VERIFY")
    assert [x["valid"] for x in res["trace"]["sig_checks"][0]["components"]] == [True, False]


def gen_merkle():
    key = Key(0x01, "mk")
    leaf = (0xc2, script(key, OP_CHECKSIG))
    other = (0xc2, script(OP_1, OP_1, OP_EQUAL))
    tree = [leaf, [leaf, other]]
    spk, leaves = tree_info(tree)
    assert len(leaves[0][2]) == 32 and len(leaves[1][2]) == 64 and leaves[0][1] == leaves[1][1]

    def at(n):
        c = Case("mk")
        c.p2mr((spk, leaves), leaf=n)
        c.out()
        return c

    shallow, deep = at(0), at(1)
    s_shallow, s_deep = shallow.sign(0, key), deep.sign(0, key)
    for name, c, sig, valid, reason, text, rel in (
            ("depth1", shallow, s_shallow, True, "SCRIPT", "spent at depth 1 with a signature made for that path", ()),
            ("depth2", deep, s_deep, True, "SCRIPT", "spent at depth 2 with a signature made for that path",
             [different_m("same_leaf_two_depths_depth1")]),
            ("depth2_sig_for_depth1", deep, s_shallow, False, "SIG_VERIFY", "spent at depth 2 with the signature made for the depth 1 path", ()),
            ("depth1_sig_for_depth2", shallow, s_deep, False, "SIG_VERIFY", "spent at depth 1 with the signature made for the depth 2 path", ())):
        c2 = c.copy()
        c2.inputs[0]["stack"] = [sig]
        emit("same_leaf_two_depths_%s" % name, "A leaf that appears at depths 1 and 2 of the tree, %s." % text, c2, 0, valid, reason, rel)

    # Control block lengths.
    scr = script(key, OP_CHECKSIG)
    for depth in (0, 1, 128):
        c = Case("cb")
        c.p2mr(deep_leaf(0xc2, scr, depth, "cb%d" % depth))
        c.out()
        c.inputs[0]["stack"] = [c.sign(0, key)]
        emit("control_block_%d" % (1 + 32 * depth), "Control block of %d bytes (Merkle path of %d hashes)." % (1 + 32 * depth, depth),
             c, 0, True, "SCRIPT")
    c = Case("cb")
    c.p2mr(deep_leaf(0xc2, scr, 1, "cb1"))
    c.out()
    sig = c.sign(0, key)
    ctl = c.control(0)
    for name, bad in (("0", b""), ("2", ctl[:2]), ("32", ctl[:32]), ("34", ctl + b"\x00"), ("65_wrong_root", ctl + bytes(32))):
        c2 = c.copy()
        c2.inputs[0]["raw_witness"] = [sig, scr, bad]
        if name == "65_wrong_root":
            emit("control_block_65_wrong_root", "Control block with one extra path element: valid length, wrong root.",
                 c2, 0, False, "MERKLE_ROOT_MISMATCH")
        else:
            emit("control_block_%s" % name, "Control block of %s bytes." % name, c2, 0, False, "CONTROL_BLOCK_SIZE")
    c = Case("cb")
    c.p2mr(deep_leaf(0xc2, scr, 129, "cb129"))
    c.out()
    c.inputs[0]["stack"] = [b"\x01"]
    emit("control_block_4129", "Control block of 1 + 32*129 bytes whose Merkle path leads to the witness program.",
         c, 0, False, "CONTROL_BLOCK_SIZE")
    c = Case("cb")
    c.p2mr(deep_leaf(0xc2, scr, 1, "cb1"))
    c.out()
    c.inputs[0]["stack"] = [sig]
    c.inputs[0]["leaves"] = [(0xc2, scr, flip(c.leaf_of(0)[2], 5))]
    emit("merkle_path_modified", "Merkle path with one bit changed.", c, 0, False, "MERKLE_ROOT_MISMATCH")
    c = Case("cb")
    c.p2mr(deep_leaf(0xc2, scr, 1, "cb1"))
    c.out()
    c.inputs[0]["stack"] = [sig]
    c.inputs[0]["leaves"] = [(0xc0, scr, c.leaf_of(0)[2])]
    emit("leaf_version_modified", "Control byte 0xc0 for a leaf committed with leaf version 0xc2.", c, 0, False, "MERKLE_ROOT_MISMATCH")

    # Undefined leaf versions succeed without executing the script.
    for v in (0xc0, 0xc1, 0xc3, 0x00, 0xff):
        c = single("lv", script(OP_0), leaf_version=v)
        emit("leaf_version_%02x" % v,
             "Leaf version 0x%02x is undefined: the spend succeeds without executing the script (OP_0) and with an empty initial stack." % v,
             c, 0, True, "UNDEFINED_LEAF_VERSION")
    c = single("lv", bytes([0x4c]), leaf_version=0xc0, stack=[bytes(6001)] * 2)
    emit("leaf_version_c0_no_script_rules",
         "Leaf version 0xc0 with an undecodable script (truncated OP_PUSHDATA1) and two initial stack elements of 6001 bytes.",
         c, 0, True, "UNDEFINED_LEAF_VERSION")


def gen_witness_shape():
    scr = script(OP_1)
    c = single("ws", scr)
    emit("trivial_script", "Script OP_1, empty initial stack.", c, 0, True, "SCRIPT")
    for name, wit, text in (
            ("empty", [], "Empty witness"),
            ("one_element", [c.control(0)], "Witness with one element (the control block)"),
            ("one_element_script", [scr], "Witness with one element (the script)"),
            ("one_element_annex_like", [b"\x50"], "Witness with the single element 0x50, which is not an annex"),
            ("two_elements_annex", [c.control(0), b"\x50"], "Witness of two elements whose last starts with 0x50: after removing the annex one element remains"),
            ("script_missing_with_annex", [scr, b"\x50\x00"], "Witness <script> <annex>")):
        c2 = c.copy()
        c2.inputs[0]["raw_witness"] = wit
        emit("witness_%s" % name, text + ".", c2, 0, False, "WITNESS_TOO_FEW_ELEMENTS")
    c2 = c.copy()
    c2.inputs[0]["script_sig"] = b"\x00"
    emit("scriptsig_not_empty", "Valid witness with a non-empty scriptSig (BIP141).", c2, 0, False, "SCRIPTSIG_NOT_EMPTY")

    # Leaf version 0x50.
    c = single("ws50", scr, leaf_version=0x50)
    emit("leaf_version_50", "Leaf version 0x50, witness <script> <control block>: the control block is taken as the annex.",
         c, 0, False, "WITNESS_TOO_FEW_ELEMENTS")
    c = single("ws50", scr, leaf_version=0x50, annex=b"\x50")
    emit("leaf_version_50_with_annex",
         "Leaf version 0x50, witness <script> <control block> <annex>: only the last element is the annex, and leaf version 0x50 is undefined.",
         c, 0, True, "UNDEFINED_LEAF_VERSION")

    # End conditions.
    for name, s, stack, valid, reason, text in (
            ("empty_script_true", b"", [b"\x01"], True, "SCRIPT", "Empty script, initial stack 0x01"),
            ("empty_script_empty_stack", b"", [], False, "CLEANSTACK", "Empty script, empty initial stack"),
            ("two_elements", script(OP_1, OP_1), [], False, "CLEANSTACK", "Script OP_1 OP_1"),
            ("false", script(OP_0), [], False, "EVAL_FALSE", "Script OP_0"),
            ("negative_zero", b"", [b"\x00\x80"], False, "EVAL_FALSE", "Empty script, initial stack 0x0080 (negative zero)"),
            ("altstack_ignored", script(OP_1, OP_1, OP_TOALTSTACK), [], True, "SCRIPT", "Script OP_1 OP_1 OP_TOALTSTACK"),
            ("annex_like_not_last", script(OP_DROP, OP_1), [b"\x50\x50"], True, "SCRIPT",
             "Initial stack element starting with 0x50 that is not the last witness element, script OP_DROP OP_1")):
        c = single("end", s, stack=stack)
        emit("end_%s" % name, text + ".", c, 0, valid, reason)

    # Decoding and OP_SUCCESSx.
    for name, s, stack, valid, reason, text in (
            ("truncated_push", bytes([OP_1, 0x02, 0x00]), [], False, "BAD_OPCODE", "Script with a push that extends past its end"),
            ("op_success", bytes([OP_0, 0x50]), [], True, "OP_SUCCESS", "Script OP_0 OP_SUCCESS80"),
            ("op_success_then_truncated_push", bytes([0xbb, 0x4c]), [], True, "OP_SUCCESS", "OP_SUCCESS187 followed by a truncated OP_PUSHDATA1"),
            ("truncated_push_containing_op_success", bytes([0x02, 0xbb]), [], False, "BAD_OPCODE",
             "A truncated 2-byte push whose data byte is 0xbb"),
            ("op_success_large_initial_element", bytes([0xfe]), [bytes(6001)], True, "OP_SUCCESS",
             "OP_SUCCESS254 with an initial stack element of 6001 bytes"),
            ("checkmultisig", script(OP_0, OP_0, OP_0, OP_CHECKMULTISIG), [], False, "DISABLED_OPCODE", "OP_0 OP_0 OP_0 OP_CHECKMULTISIG"),
            ("push_520", script(bytes(520), OP_DROP, OP_1), [], True, "SCRIPT", "Script push of 520 bytes, OP_DROP OP_1"),
            ("push_521", script(bytes(521), OP_DROP, OP_1), [], False, "PUSH_SIZE", "Script push of 521 bytes, OP_DROP OP_1"),
            ("stack_1000", bytes([OP_2DROP] * 499 + [OP_DROP]), [b"\x01"] * 1000, True, "SCRIPT",
             "Initial stack of 1000 elements, script 499 times OP_2DROP then OP_DROP"),
            ("stack_1001", bytes([OP_2DROP] * 500), [b"\x01"] * 1001, False, "STACK_SIZE",
             "Initial stack of 1001 elements, script 500 times OP_2DROP")):
        c = single("dec", s, stack=stack)
        emit("script_%s" % name, text + ".", c, 0, valid, reason)


def gen_annex_own():
    key = Key(0x01, "ax")
    scr = script(key, OP_CHECKSIG)
    for ht in (ALL, ALL | ACP):
        tag = "%02x" % ht
        base = single("ax_own", scr)
        with50 = single("ax_own", scr, annex=b"\x50")
        other = single("ax_own", scr, annex=b"\x50\x00")
        s_none, s_50, s_other = base.sign(0, key, ht), with50.sign(0, key, ht), other.sign(0, key, ht)
        for name, c, sig, valid, text, rel in (
                ("no_annex", base, s_none, True, "no annex", ()),
                ("annex_50", with50, s_50, True, "the annex 0x50", [different_m("annex_own_%s_no_annex" % tag)]),
                ("annex_5000", other, s_other, True, "the annex 0x5000", [different_m("annex_own_%s_annex_50" % tag)]),
                ("annex_added", with50, s_none, False, "the annex 0x50 and a signature made without annex", ()),
                ("annex_removed", base, s_50, False, "no annex and a signature made with the annex 0x50", ()),
                ("annex_changed", other, s_50, False, "the annex 0x5000 and a signature made with the annex 0x50", ())):
            c2 = c.copy()
            c2.inputs[0]["stack"] = [sig]
            emit("annex_own_%s_%s" % (tag, name), "Hash type 0x%s, single P2MR input with %s." % (tag, text),
                 c2, 0, valid, "SCRIPT" if valid else "SIG_VERIFY", rel)
    c = single("ax_own", scr, annex=b"\x50" + seed("big-annex", 7000))
    c.inputs[0]["stack"] = [c.sign(0, key)]
    emit("annex_7001_bytes", "Annex of 7001 bytes. The 6000-byte limit applies to the initial stack only.", c, 0, True, "SCRIPT")


def gen_annex_other_inputs():
    key = Key(0x03, "axo")
    signed = (0xc2, script(key, OP_CHECKSIG))

    def base(other_annex, other_tree=TRIVIAL):
        c = Case("axo")
        c.p2mr(signed)
        c.p2mr(other_tree, annex=other_annex)
        c.out().out()
        return c

    variants = (("none", None, "no annex"), ("50", b"\x50", "the annex 0x50"), ("5001", b"\x50\x01", "the annex 0x5001"))
    for ht in (ALL, ALL | ACP):
        tag = "%02x" % ht
        sigs = {name: base(annex).sign(0, key, ht) for name, annex, _ in variants}
        for made, _, made_text in variants[:2]:
            for name, annex, text in variants:
                c = base(annex)
                c.inputs[0]["stack"] = [sigs[made]]
                valid = made == name or bool(ht & ACP)
                first = "annex_other_%s_sig_for_%s_other_%s" % (tag, made, made)
                vid = "annex_other_%s_sig_for_%s_other_%s" % (tag, made, name)
                rel = []
                if valid and vid != first:
                    rel = [same_m(first)]
                elif made == "50" and name == "50" and not ht & ACP:
                    rel = [different_m("annex_other_%s_sig_for_none_other_none" % tag)]
                emit(vid,
                     "Hash type 0x%s, key type 0x03. Input 0 is signed for a transaction in which P2MR input 1 has %s; "
                     "here input 1 has %s." % (tag, made_text, text),
                     c, 0, valid, "SCRIPT" if valid else "SIG_VERIFY", rel)

    # Another P2MR input with an undefined leaf version contributes its annex.
    und = (0xc0, script(OP_0))
    s_none = base(None, und).sign(0, key)
    s_50 = base(b"\x50", und).sign(0, key)
    for name, annex, sig, valid in (("annex", b"\x50", s_50, True), ("annex_added", b"\x50", s_none, False),
                                    ("annex_removed", None, s_50, False)):
        c = base(annex, und)
        c.inputs[0]["stack"] = [sig]
        emit("annex_other_undefined_leaf_version_%s" % name,
             "P2MR input 1 has leaf version 0xc0 and %s; the signature of input 0 (SIGHASH_ALL) was made %s an annex on input 1." % (
                 "an annex" if annex else "no annex", "with" if sig is s_50 else "without"),
             c, 0, valid, "SCRIPT" if valid else "SIG_VERIFY")

    # A P2MR input whose witness is the single element 0x50 has no annex.
    c = base(None)
    sig = c.sign(0, key)
    c.inputs[0]["stack"] = [sig]
    c.inputs[1]["raw_witness"] = [b"\x50"]
    emit("annex_other_single_element_50",
         "P2MR input 1 has the one-element witness 0x50, which is not an annex (input 1 is itself invalid). "
         "The message of input 0 equals that with input 1 having no annex.",
         c, 0, True, "SCRIPT", [same_m("annex_other_01_sig_for_none_other_none")])


def gen_non_p2mr_inputs():
    key = Key(0x01, "np")
    signed = (0xc2, script(key, OP_CHECKSIG))
    others = (
        ("P2TR", P2TR_SPK, [seed("np/p2tr-sig", 64)], b""),
        ("P2A", P2A_SPK, [], b""),
        ("P2WSH", P2WSH_SPK, [b"\x01", bytes([OP_1])], b""),
        ("P2WPKH", P2WPKH_SPK, [seed("np/sig", 71), b"\x02" + seed("np/pk")], b""),
        ("witness version 2 with a 20-byte program", V2_20_SPK, [bytes([OP_1]), b"\xc2"], b""),
        ("witness version 3 with a 32-byte program", V3_32_SPK, [bytes([OP_1]), b"\xc2"], b""),
        ("P2SH", P2SH_SPK, [bytes([OP_1]), b"\xc2"], b"\x22\x52\x20" + seed("np/p2sh-p2mr")),
        ("P2PKH", P2PKH_SPK, [], b"\x00"),
    )

    def build(with_50):
        c = Case("np")
        c.p2mr(signed)
        for name, spk, wit, script_sig in others:
            if with_50 and name != "P2PKH":
                wit = wit + [b"\x50" + seed("np/annex/" + name, 4)]
            c.other(spk, wit, script_sig)
        c.out()
        return c

    plain, with_50 = build(False), build(True)
    sig = plain.sign(0, key)
    plain.inputs[0]["stack"] = [sig]
    with_50.inputs[0]["stack"] = [sig]
    names = ", ".join(n for n, *_ in others)
    res = emit("non_p2mr_inputs", "Input 0 (P2MR, key type 0x01, SIGHASH_ALL) with inputs spending: %s." % names,
               plain, 0, True, "SCRIPT")
    zeros = hashlib.sha256(bytes(1 + len(others))).hexdigest()
    assert res["trace"]["sig_checks"][0]["msg_fields"]["sha_annexes"] == zeros
    emit("non_p2mr_inputs_last_element_50",
         "As non_p2mr_inputs with an element starting with 0x50 appended to the witness of every other input that has a witness "
         "(for P2A it is the only element). The same signature is valid: sha_annexes is the SHA256 of %d zero bytes in both." % (1 + len(others)),
         with_50, 0, True, "SCRIPT", [same_m("non_p2mr_inputs")])


def gen_large_elements():
    one = b"\x01"
    big = lambda n, label="big": (seed("large/" + label, n - 1) + b"\x01")

    # Initial stack element size.
    for n, valid in ((6000, True), (6001, False)):
        c = single("le", script(OP_DROP, OP_1), stack=[big(n)])
        emit("initial_stack_element_%d" % n, "Initial stack element of %d bytes, script OP_DROP OP_1." % n,
             c, 0, valid, "SCRIPT" if valid else "INITIAL_STACK_ELEMENT_SIZE")
    c = single("le", b"", stack=[big(6000)])
    emit("large_element_final_check", "Empty script, initial stack of one non-zero element of 6000 bytes: the final check reads it.",
         c, 0, True, "SCRIPT")
    c = single("le", b"", stack=[bytes(6000)])
    emit("large_element_final_check_false", "Empty script, initial stack of one element of 6000 zero bytes.", c, 0, False, "EVAL_FALSE")
    c = single("le", script(OP_1), stack=[big(6001)])
    emit("initial_stack_element_6001_unused", "Initial stack element of 6001 bytes below a script that never touches it.",
         c, 0, False, "INITIAL_STACK_ELEMENT_SIZE")

    # Boundary at 520/521 bytes.
    for n, valid in ((520, True), (521, False)):
        c = single("le", script(OP_DUP, OP_EQUAL), stack=[big(n)])
        emit("op_dup_%d" % n, "OP_DUP OP_EQUAL on an initial stack element of %d bytes." % n,
             c, 0, valid, "SCRIPT" if valid else "LARGE_ELEMENT")

    # Opcodes on a large element X (600 bytes) with a small element where needed.
    x = big(600)
    for name, s, stack, valid, reason in (
            ("op_drop", script(OP_DROP, OP_1), [x], True, "SCRIPT"),
            ("op_2drop", script(OP_2DROP, OP_1), [x, x], True, "SCRIPT"),
            ("op_nip", script(OP_NIP), [x, one], True, "SCRIPT"),
            ("op_swap", script(OP_SWAP, OP_DROP), [x, one], True, "SCRIPT"),
            ("op_rot", script(OP_ROT, OP_2DROP), [x, one, one], True, "SCRIPT"),
            ("op_toaltstack", script(OP_TOALTSTACK, OP_1, OP_FROMALTSTACK, OP_DROP), [x], True, "SCRIPT"),
            ("op_depth", script(OP_DEPTH, OP_NIP), [x], True, "SCRIPT"),
            ("op_size", script(OP_SIZE, W.scriptnum_encode(600), OP_EQUALVERIFY, OP_DROP, OP_1), [x], True, "SCRIPT"),
            ("op_roll_moves", script(OP_1, OP_ROLL, OP_DROP), [x, one], True, "SCRIPT"),
            ("op_tuck_second", script(OP_TUCK, OP_2DROP, OP_DROP, OP_1), [x, one], True, "SCRIPT"),
            ("op_over_top", script(OP_OVER, OP_2DROP, OP_DROP, OP_1), [one, x], True, "SCRIPT"),
            ("op_pick_other", script(OP_1, OP_PICK, OP_NIP, OP_NIP), [one, x], True, "SCRIPT"),
            ("op_dup", script(OP_DUP, OP_2DROP, OP_1), [x], False, "LARGE_ELEMENT"),
            ("op_verify", script(OP_VERIFY, OP_1), [x], False, "LARGE_ELEMENT"),
            ("op_equal", script(OP_EQUAL), [x, x], False, "LARGE_ELEMENT"),
            ("op_equal_one_operand", script(OP_1, OP_EQUAL), [x], False, "LARGE_ELEMENT"),
            ("op_equalverify", script(OP_1, OP_EQUALVERIFY, OP_1), [x], False, "LARGE_ELEMENT"),
            ("op_numequal", script(OP_1, OP_NUMEQUAL), [x], False, "LARGE_ELEMENT"),
            ("op_tuck_top", script(OP_TUCK, OP_2DROP, OP_DROP, OP_1), [one, x], False, "LARGE_ELEMENT"),
            ("op_over_second", script(OP_OVER, OP_2DROP, OP_DROP, OP_1), [x, one], False, "LARGE_ELEMENT"),
            ("op_pick_copies", script(OP_0, OP_PICK, OP_2DROP, OP_1), [x], False, "LARGE_ELEMENT"),
            ("op_pick_n", script(OP_PICK), [one, x], False, "LARGE_ELEMENT"),
            ("op_roll_n", script(OP_ROLL), [one, x], False, "LARGE_ELEMENT")):
        c = single("le", s, stack=stack)
        emit("large_element_%s" % name,
             "Initial stack (bottom first): %s. Script: %s. X is a 600-byte element." % (
                 " ".join("X" if e is x else "0x01" for e in stack), disasm(s)),
             c, 0, valid, reason)

    # Signatures as large elements.
    key = Key(0x40, "le")
    c = single("le_sig", script(OP_DUP, key, OP_CHECKSIGVERIFY, key, OP_CHECKSIG))
    c.inputs[0]["stack"] = [c.sign(0, key)]
    emit("large_signature_op_dup", "OP_DUP <A> OP_CHECKSIGVERIFY <A> OP_CHECKSIG with a valid signature for key type 0x40: "
         "OP_DUP copies a large element.", c, 0, False, "LARGE_ELEMENT")
    c = single("le_sig", script(OP_SIZE, W.scriptnum_encode(5778), OP_EQUALVERIFY, key, OP_CHECKSIG))
    stateful = c.sign(0, key)
    c2 = c.copy()
    c2.inputs[0]["stack"] = [c.sign(0, key, stateless=True)]
    emit("large_signature_op_size_stateless",
         "OP_SIZE <5778> OP_EQUALVERIFY <A> OP_CHECKSIG with a stateless signature for key type 0x40.", c2, 0, True, "SCRIPT")
    c2 = c.copy()
    c2.inputs[0]["stack"] = [stateful]
    emit("large_signature_op_size_stateful",
         "OP_SIZE <5778> OP_EQUALVERIFY <A> OP_CHECKSIG with a valid stateful signature for key type 0x40.", c2, 0, False, "EQUALVERIFY")
    k1 = Key(0x01, "le")
    c = single("le_sig", script(k1, OP_CHECKSIG, OP_SWAP, key, OP_CHECKSIGVERIFY))
    c.inputs[0]["stack"] = [c.sign(0, key), c.sign(0, k1)]
    emit("large_signature_op_swap", "<A> OP_CHECKSIG OP_SWAP <B> OP_CHECKSIGVERIFY with key types 0x01 and 0x40: "
         "OP_SWAP moves the large signature above the first result.", c, 0, True, "SCRIPT")
    c = single("le_sig", script(OP_TOALTSTACK, OP_DROP, OP_FROMALTSTACK, key, OP_CHECKSIG))
    c.inputs[0]["stack"] = [big(6000), c.sign(0, key)]
    emit("large_signature_altstack", "OP_TOALTSTACK OP_DROP OP_FROMALTSTACK <A> OP_CHECKSIG with a 6000-byte element below the signature.",
         c, 0, True, "SCRIPT")

    # Large public keys and counters given in the witness.
    c = single("le_pk", script(OP_CHECKSIG), stack=[one, b"\x04" + bytes(599)])
    emit("large_pubkey_unknown_type", "OP_CHECKSIG with a 600-byte public key of unknown key type 0x04 from the witness.", c, 0, True, "SCRIPT")
    c = single("le_pk", script(OP_CHECKSIG), stack=[one, b"\x01" + bytes(599)])
    emit("large_pubkey_defined_type", "OP_CHECKSIG with a 600-byte public key of key type 0x01 from the witness.", c, 0, False, "KEY_DATA_SIZE")
    c = single("le_pk", script(b"\x04" + bytes(32), OP_CHECKSIG), stack=[big(6000)])
    emit("large_signature_unknown_type", "A 6000-byte signature for unknown key type 0x04.", c, 0, True, "SCRIPT")
    c = single("le_pk", script(b"\x04" + bytes(32), OP_CHECKSIGADD, OP_DROP, OP_1), stack=[one, big(600)])
    emit("large_checksigadd_count", "OP_CHECKSIGADD whose counter is a 600-byte element.", c, 0, False, "NUM_OVERFLOW")
    c = single("le_pk", script(b"\x04" + bytes(32), OP_CHECKSIGADD, OP_DROP, OP_1), stack=[one, bytes(5)])
    emit("checksigadd_count_5_bytes", "OP_CHECKSIGADD whose counter is a 5-byte element.", c, 0, False, "NUM_OVERFLOW")


def gen_mutation_bases():
    """Valid vectors that commit to every field class: own annex, another
    P2MR input with an annex, a Merkle path, and two outputs."""
    for t in (0x01, 0x03, 0x43):
        key = Key(t, "full")
        leaf = (0xc2, script(key, OP_CHECKSIG))
        c = Case("full_%02x" % t, locktime=500000)
        c.p2mr([[leaf, TRIVIAL], (0xc2, script(OP_1, OP_1, OP_EQUAL))], leaf=0, annex=b"\x50\xaa\xbb")
        c.p2mr(TRIVIAL, annex=b"\x50\xcc\xdd\xee")
        c.out().out()
        c.inputs[0]["stack"] = [c.sign(0, key)]
        emit("full_%02x" % t,
             "Key type 0x%02x, SIGHASH_ALL. Input 0: leaf at depth 2, annex 0x50aabb. Input 1: P2MR, annex 0x50ccddee. "
             "Two outputs, nLockTime 500000." % t, c, 0, True, "SCRIPT")


def generate():
    VECTORS.clear()
    MISMATCHES.clear()
    _COMPONENT_KEYS.clear()
    gen_key_types()
    gen_unknown_key_types()
    gen_hash_types()
    gen_sig_forms()
    gen_key_data()
    gen_budget()
    gen_checksig_semantics()
    gen_hybrid()
    gen_merkle()
    gen_witness_shape()
    gen_annex_own()
    gen_annex_other_inputs()
    gen_non_p2mr_inputs()
    gen_large_elements()
    gen_mutation_bases()
    if MISMATCHES:
        for vid, want, got in MISMATCHES:
            sys.stderr.write("MISMATCH %s: expected %s, implementation gives %s\n" % (vid, want, got))
        raise SystemExit(1)
    keys = []
    for (scheme, label), k in sorted(_COMPONENT_KEYS.items()):
        entry = {"scheme": scheme, "label": label, "pubkey": k.pubkey.hex()}
        entry.update(k.secret())
        keys.append(entry)
    return {
        "description": "Test vectors for BIP-Wayscript and BIP-Waystone. See README.md for the format.",
        "component_keys": keys,
        "vectors": VECTORS,
    }


def dump(doc) -> str:
    return json.dumps(doc, indent=1) + "\n"


#
# Checking.
#

def load():
    with open(JSON_PATH) as f:
        return json.load(f)


def vector_tx(v):
    tx = W.Tx.deserialize(bytes.fromhex(v["tx"]))
    spent = [W.TxOut(p["amount"], bytes.fromhex(p["scriptPubKey"])) for p in v["prevouts"]]
    return tx, spent


def check() -> int:
    doc = load()
    by_id = {v["id"]: v for v in doc["vectors"]}
    assert len(by_id) == len(doc["vectors"]), "duplicate vector ids"
    failures = 0
    n_sig = n_m = n_rel = 0
    for v in doc["vectors"]:
        errs = []
        tx, spent = vector_tx(v)
        if tx.serialize().hex() != v["tx"]:
            errs.append("transaction does not round-trip")
        res = W.validate_p2mr_input(tx, spent, v["input_index"])
        if res["valid"] != v["expected"]["valid"] or res["reason"] != v["expected"]["reason"]:
            errs.append("result %s/%s, expected %s/%s" % (
                res["valid"], res["reason"], v["expected"]["valid"], v["expected"]["reason"]))
        # JSON round trip so that the comparison is on JSON types.
        if json.loads(json.dumps(res["trace"])) != v["intermediate"]:
            errs.append("intermediate values differ")
        for chk in v["intermediate"].get("sig_checks", []):
            n_sig += 1
            if "m" not in chk:
                continue
            n_m += 1
            f = chk["msg_fields"]
            m2 = independent_m(tx, spent, v["input_index"], int(chk["hash_type"], 16), bytes.fromhex(chk["pubkey"]),
                               int.from_bytes(bytes.fromhex(f["codesep_pos"]), "little"))
            if m2.hex() != chk["m"]:
                errs.append("independent computation of m differs")
            if "".join(f.values()) != chk["msg"]:
                errs.append("msg is not the concatenation of msg_fields")
        for r in v["relations"]:
            n_rel += 1
            a = v["intermediate"]["sig_checks"][r["sig_check"]]["m"]
            b = by_id[r["vector"]]["intermediate"]["sig_checks"][r["other_sig_check"]]["m"]
            if (a == b) != (r["type"] == "same_m"):
                errs.append("relation %s with %s does not hold" % (r["type"], r["vector"]))
        for e in errs:
            print("FAIL %s: %s" % (v["id"], e))
        failures += bool(errs)
    n_valid = sum(v["expected"]["valid"] for v in doc["vectors"])
    print("%d vectors (%d valid, %d invalid), %d signature checks, %d messages recomputed independently, %d relations: %s" % (
        len(doc["vectors"]), n_valid, len(doc["vectors"]) - n_valid, n_sig, n_m, n_rel,
        "all passed" if not failures else "%d FAILED" % failures))
    return 1 if failures else 0


def mutate() -> int:
    """For each base vector, change one byte in each class of signed data and
    require that validation fails. For the Merkle path and the key type byte,
    where the Merkle proof fails before any signature is checked, also require
    that m itself changes and that the original component signature does not
    verify on the changed m."""
    doc = load()
    by_id = {v["id"]: v for v in doc["vectors"]}
    total = failed = 0
    for vid in ("full_01", "full_03", "full_43"):
        v = by_id[vid]
        tx0, spent0 = vector_tx(v)
        assert W.validate_p2mr_input(tx0, spent0, 0)["valid"]
        chk = v["intermediate"]["sig_checks"][0]
        pubkey = bytes.fromhex(chk["pubkey"])
        sig = tx0.vin[0].witness[0]
        scr, control = tx0.vin[0].witness[1], tx0.vin[0].witness[2]
        k0 = W.tapleaf_hash(control[0], scr)

        def m_of(tx, spent, path=control[1:], pk=pubkey):
            return W.signature_message(W.signature_message_fields(tx, spent, 0, 0x01, k0, path, pk, NOCS))

        def first_component_valid(m):
            comp = chk["components"][0]
            pk_i = bytes.fromhex(comp["pubkey"])
            sig_i = sig[comp["sig_offset"]:comp["sig_offset"] + comp["sig_size"]]
            return W._VERIFY[comp["scheme"]](pk_i, m, sig_i)

        assert m_of(tx0, spent0).hex() == chk["m"] and first_component_valid(m_of(tx0, spent0))

        def annex_other(tx, spent):
            tx.vin[1].witness[-1] = flip(tx.vin[1].witness[-1], 2)

        def annex_own(tx, spent):
            tx.vin[0].witness[-1] = flip(tx.vin[0].witness[-1], 1)

        def merkle_path(tx, spent):
            tx.vin[0].witness[2] = flip(tx.vin[0].witness[2], 40)

        def key_type_byte(tx, spent):
            # The key type byte follows the push opcode(s) of the script.
            s = tx.vin[0].witness[1]
            pos = s.index(pubkey)
            tx.vin[0].witness[1] = flip(s, pos, 0x04)

        def output(tx, spent):
            tx.vout[1].script_pubkey = flip(tx.vout[1].script_pubkey, 10)

        def output_amount(tx, spent):
            tx.vout[0].amount ^= 1

        def prevout_amount(tx, spent):
            spent[1].amount ^= 1

        def sequence(tx, spent):
            tx.vin[1].sequence ^= 1

        def locktime(tx, spent):
            tx.locktime ^= 1

        for mut in (annex_other, annex_own, merkle_path, key_type_byte, output, output_amount, prevout_amount, sequence, locktime):
            tx, spent = vector_tx(v)
            mut(tx, spent)
            res = W.validate_p2mr_input(tx, spent, 0)
            ok = not res["valid"]
            detail = res["reason"]
            if mut is merkle_path:
                m2 = m_of(tx0, spent0, path=tx.vin[0].witness[2][1:])
                ok = ok and m2.hex() != chk["m"] and not first_component_valid(m2)
                detail += ", m changes, component 1 fails on the changed m"
            elif mut is key_type_byte:
                m2 = m_of(tx0, spent0, pk=flip(pubkey, 0, 0x04))
                ok = ok and m2.hex() != chk["m"] and not first_component_valid(m2)
                detail += ", m changes, component 1 fails on the changed m"
            total += 1
            failed += not ok
            print("%s %-8s %-15s %s" % ("ok  " if ok else "FAIL", vid, mut.__name__, detail))
    print("%d mutations, %d rejected as required" % (total, total - failed))
    return 1 if failed else 0


def main():
    args = sys.argv[1:]
    if args == ["--check"]:
        sys.exit(check())
    if args == ["--mutate"]:
        sys.exit(mutate())
    if args == ["--regen"]:
        with open(JSON_PATH) as f:
            same = f.read() == dump(generate())
        print("regenerated output is %s" % ("identical" if same else "DIFFERENT"))
        sys.exit(0 if same else 1)
    if args:
        sys.exit(__doc__)
    with open(JSON_PATH, "w") as f:
        f.write(dump(generate()))
    print("wrote %s (%d vectors)" % (JSON_PATH, len(VECTORS)))


if __name__ == "__main__":
    main()
