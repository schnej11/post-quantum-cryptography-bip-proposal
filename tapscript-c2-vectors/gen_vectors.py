# SPDX-License-Identifier: CC0-1.0
"""Generates new-vectors.json: spends of P2TR and P2MR outputs with leaves of
version 0xc2, in the format of bip-tapscript-c2/test-vectors.json.

Every entry states its expected result (valid, or the script error Bitcoin
Core is expected to report), decided from the text of bip-tapscript-c2, BIP342,
BIP341 and BIP360. The generator then requires tapc2_ref.py to give the same
result. Nothing here depends on the Bitcoin Core branch.

Everything is deterministic: keys and nonces are derived from labels, SHRINCS
signing is deterministic, and no randomness is used.

The signature message is computed here by sigmsg(), a routine separate from
tapc2_ref.sig_msg(), which also lets a vector sign a deliberately wrong message.

Usage:
  python3 gen_vectors.py            write new-vectors.json
  python3 gen_vectors.py --check    regenerate in memory and compare with the file

The SHRINCS secret keys sign more than one message with the same one-time
leaf. That is harmless for test vectors and must never be done with real keys.
"""

import hashlib
import json
import os
import sys

import tapc2_ref as T
from tapc2_ref import (OP_0, OP_1, OP_16, OP_1NEGATE, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
                       OP_NOP, OP_IF, OP_NOTIF, OP_VERIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN,
                       OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_2DUP, OP_3DUP, OP_DROP, OP_DUP,
                       OP_PICK, OP_ROLL, OP_SWAP, OP_SIZE, OP_EQUAL, OP_EQUALVERIFY, OP_1ADD,
                       OP_NOT, OP_ADD, OP_NUMEQUAL, OP_WITHIN, OP_SHA256, OP_CODESEPARATOR,
                       OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY,
                       OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIGADD, OP_INVALIDOPCODE,
                       OP_DEPTH, OP_IFDUP, push_data, scriptnum_encode, sha256, tagged_hash, ser_string,
                       compact_size, ser_witness)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "new-vectors.json")

OP_2 = OP_1 + 1
OP_3 = OP_1 + 2
OP_5 = OP_1 + 4
OP_VERNOTIF = 0x66

BASE_FLAGS = "P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY,TAPROOT"
FULL = BASE_FLAGS + ",P2MR,TAPSCRIPT_C2"
NO_C2 = BASE_FLAGS + ",P2MR"
NO_P2MR = BASE_FLAGS + ",TAPSCRIPT_C2"
NEITHER = BASE_FLAGS

P521 = T.p521
SHR = T.shrincs

# Optional accelerator: signatures and verification results are kept in .cache/ between runs.
# Signing is deterministic, so the output does not depend on it. Delete the directory to start afresh.
CACHE_FILE = os.path.join(HERE, ".cache", "gen_vectors.pickle")
_cache = {}


def cache_load():
    import pickle
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "rb") as f:
            sigs, verify = pickle.load(f)
        _cache.update(sigs)
        T.VERIFY_CACHE.update(verify)


def cache_save():
    import pickle
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    with open(CACHE_FILE, "wb") as f:
        pickle.dump((_cache, T.VERIFY_CACHE), f)


def cached(key_, fn):
    if key_ not in _cache:
        _cache[key_] = fn()
    return _cache[key_]


def h(label: str, n: int = 32) -> bytes:
    """n bytes derived from a label."""
    out = b""
    i = 0
    while len(out) < n:
        out += sha256(("tapscript-c2-vectors/%s/%d" % (label, i)).encode())
        i += 1
    return out[:n]


def filler(label: str, n: int) -> bytes:
    """n bytes of filler whose first byte is neither 0x00 nor the annex tag."""
    return (b"\x77" + h("filler/" + label, max(n - 1, 0)))[:n]


#
# Keys.
#

class Secp:
    def __init__(self, label):
        self.sk = h("secp256k1/" + label)
        self.pk = T.bip340_pubkey_gen(self.sk)

    def sign(self, msg):
        return T.bip340_sign(msg, self.sk, bytes(32))


class P521Key:
    def __init__(self, label):
        self.d = int.from_bytes(h("p521/" + label, 66), "big") % (P521.N - 1) + 1
        self.sk = P521.bytes_from_int(self.d)
        self.pk = P521.pubkey_gen(self.sk)

    def sign(self, msg, aux=bytes(32)):
        return cached(("p521", self.sk, msg, aux), lambda: P521.sign(msg, self.sk, aux))

    def sign_raw(self, msg, label="raw", pk=None, r_mod=None):
        """A signature with a nonce derived from label. pk, if given, replaces
        the public key in the challenge; r_mod, if given, maps the encoding of
        R to the bytes used in the signature and in the challenge."""
        k = int.from_bytes(h("p521-nonce/" + label, 66) + msg, "big") % (P521.N - 1) + 1
        r = P521.encode_point(P521.point_mul(P521.G, k))
        if r_mod:
            r = r_mod(r)
        e = P521.challenge(r, self.pk if pk is None else pk, msg)
        return r + P521.bytes_from_int((k + e * self.d) % P521.N)


class Shrincs:
    def __init__(self, label, shape, depth):
        self.structure = bytes([shape, depth])
        seed = h("shrincs/" + label, 48)
        self.sk, self.pk = cached(("shrincs-keygen", seed, self.structure), lambda: SHR.shrincs_keygen(seed, self.structure))

    def sign(self, msg, ctr, ctx=T.SHRINCS_CTX):
        """ctr: the state counter, or None for a stateless signature."""
        sig = cached(("shrincs", self.sk, msg, ctr, ctx), lambda: SHR.shrincs_sign(msg, ctx, self.sk, ctr, None))
        assert isinstance(sig, bytes)
        return sig

    def size(self, ctr):
        if ctr is None:
            return 5777
        _, height = SHR.shrincs_sf_leaf_select(self.structure, ctr)
        return T.shrincs_signature_size(height)


_keys = {}


def key(kind, label="a", *args):
    k = (kind, label) + args
    if k not in _keys:
        _keys[k] = {"secp": Secp, "p521": P521Key, "shrincs": Shrincs}[kind](label, *args)
    return _keys[k]


def K():
    return key("secp")


def K2():
    return key("secp", "b")


def Q():
    return key("p521")


def Q2():
    return key("p521", "b")


def U():
    """SHRINCS key with an unbalanced tree of depth 255: counter c < 255 signs
    at depth c + 1 with leaf index 1, counter 255 at depth 255 with leaf index 0."""
    return key("shrincs", "unbalanced", SHR.FXMSS_SHAPE_UNBALANCED, 255)


def B():
    """SHRINCS key with a balanced tree of depth 5: counter c < 32 signs at depth 5 with leaf index c."""
    return key("shrincs", "balanced", SHR.FXMSS_SHAPE_BALANCED, 5)


def U2():
    return key("shrincs", "unbalanced-2", SHR.FXMSS_SHAPE_UNBALANCED, 3)


#
# Signature message (BIP341 "Common signature message", BIP342 extension).
#

def sigmsg(tx, prevouts, index, hash_type, annex, leaf_hash, key_version, codesep=0xffffffff,
           single_zeros=False, spend_type=None, outputs_if_all_only=False, ext=True):
    """The message for any hash_type byte: the output and input rules are
    taken from hash_type & 3 and hash_type & 0x80 without checking that the
    value is one BIP341 defines. For an undefined value with hash_type & 3 = 0,
    sha_outputs is included as BIP341 words it ("does not equal SIGHASH_NONE or
    SIGHASH_SINGLE"), or left out if outputs_if_all_only (included only for
    SIGHASH_ALL). single_zeros: with SIGHASH_SINGLE and no corresponding
    output, commit to 32 zero bytes. ext: False for a key path spend."""
    le4 = lambda v: v.to_bytes(4, "little")
    out = 1 if hash_type == 0 else hash_type & 3
    m = bytes([0, hash_type]) + le4(tx.version) + le4(tx.locktime)
    if not hash_type & 0x80:
        m += sha256(b"".join(i.txid + le4(i.vout) for i in tx.vin))
        m += sha256(b"".join(o.amount.to_bytes(8, "little") for o in prevouts))
        m += sha256(b"".join(ser_string(o.script_pubkey) for o in prevouts))
        m += sha256(b"".join(le4(i.sequence) for i in tx.vin))
    if out == 1 or (out == 0 and not outputs_if_all_only):
        m += sha256(b"".join(o.amount.to_bytes(8, "little") + ser_string(o.script_pubkey) for o in tx.vout))
    m += bytes([2 * ext + (annex is not None) if spend_type is None else spend_type])
    if hash_type & 0x80:
        i = tx.vin[index]
        o = prevouts[index]
        m += i.txid + le4(i.vout) + o.amount.to_bytes(8, "little") + ser_string(o.script_pubkey) + le4(i.sequence)
    else:
        m += le4(index)
    if annex is not None:
        m += sha256(compact_size(len(annex)) + annex)
    if out == 3:
        if index < len(tx.vout):
            o = tx.vout[index]
            m += sha256(o.amount.to_bytes(8, "little") + ser_string(o.script_pubkey))
        else:
            assert single_zeros
            m += bytes(32)
    if ext:
        m += leaf_hash + bytes([key_version]) + le4(codesep)
    return tagged_hash("TapSighash", m)


#
# Building a spend.
#

INTERNAL = None


def internal_key():
    global INTERNAL
    if INTERNAL is None:
        INTERNAL = T.bip340_pubkey_gen(h("internal"))
    return INTERNAL


class Signer:
    """Signs for the spend being built. dry: return zero bytes of the right
    length (used to size the witness before the annex is fixed)."""

    def __init__(self, tx, prevouts, index, annex, script, leaf_version, dry=False):
        self.tx, self.prevouts, self.index, self.annex = tx, prevouts, index, annex
        self.script, self.leaf_version, self.dry = script, leaf_version, dry

    def msg(self, key_version, ht=0, **o):
        leaf_hash = T.tapleaf_hash(o.pop("leaf_version", self.leaf_version), o.pop("script", self.script))
        annex = o.pop("annex", self.annex)
        index = o.pop("index", self.index)
        prevouts = o.pop("prevouts", self.prevouts)
        return sigmsg(self.tx, prevouts, index, o.pop("msg_ht", ht), annex, leaf_hash, key_version, **o)

    @staticmethod
    def _ht(sig, ht, explicit):
        return sig + (bytes([ht]) if ht or explicit else b"")

    def secp(self, k=None, ht=0, kv=0x00, explicit=False, **o):
        k = k or K()
        if self.dry:
            return self._ht(bytes(64), ht, explicit)
        return self._ht(k.sign(self.msg(kv, ht, **o)), ht, explicit)

    def p521(self, k=None, ht=0, kv=0x04, explicit=False, raw=None, **o):
        k = k or Q()
        if self.dry:
            return self._ht(bytes(132), ht, explicit)
        m = self.msg(kv, ht, **o)
        return self._ht(k.sign_raw(m, **raw) if raw is not None else k.sign(m), ht, explicit)

    def shrincs(self, k=None, ctr=0, ht=0, kv=0x03, explicit=False, ctx=T.SHRINCS_CTX, **o):
        k = k or U()
        if self.dry:
            return self._ht(bytes([255 if ctr is None else 0]) + bytes(k.size(ctr) - 1), ht, explicit)
        return self._ht(k.sign(self.msg(kv, ht, **o), ctr, ctx), ht, explicit)


VECTORS = []
_comments = set()


def spend(comment, script, stack, expect=None, out="p2tr", leaf=0xc2, annex=None, path=b"", flags=FULL,
          budget=None, control=None, n_in=1, index=0, n_out=1, sequence=0, locktime=0, version=2,
          script_sig=b"", witness=None, commit_leaf=None, internal=None):
    """Add a vector.

    script: the leaf script. stack: the initial stack, a list or a function of
    a Signer. expect: None if the spend is valid, else the expected error.
    out: "p2tr" or "p2mr". leaf: leaf version. path: Merkle path (multiple of
    32 bytes). budget: if given, an annex is added whose size makes the sigops
    budget exactly this value. control: function mapping the correct control
    block to the one used. witness: function mapping the correct witness to the
    one used. commit_leaf: (leaf version, script) committed to by the output,
    if different from the leaf revealed."""
    assert comment not in _comments, comment
    _comments.add(comment)
    script = bytes(script)
    c_leaf, c_script = commit_leaf or (leaf, script)
    root = T.merkle_root(T.tapleaf_hash(c_leaf, c_script), path)
    if out == "p2tr":
        ik = internal or internal_key()
        qx, parity = T.taproot_output_key(ik, root)
        spk = bytes([OP_1, 32]) + qx
        ctrl = bytes([leaf | parity]) + ik + path
    else:
        spk = bytes([OP_2, 32]) + root
        ctrl = bytes([leaf | 1]) + path
    if control:
        ctrl = control(ctrl)
    tx = T.Tx(version=version, locktime=locktime)
    prevouts = []
    for i in range(n_in):
        tx.vin.append(T.TxIn(h("txid/%s/%d" % (comment, i)), 1, sequence))
        prevouts.append(T.TxOut(100000, spk if i == index else bytes([OP_1, 32]) + h("other-output/%d" % i)))
    for i in range(n_out):
        tx.vout.append(T.TxOut(90000 // n_out, bytes([OP_1, 32]) + h("destination/%d" % i)))

    def wit(annex_, dry):
        st = stack(Signer(tx, prevouts, index, annex_, script, leaf, dry)) if callable(stack) else list(stack)
        w = [bytes(e) for e in st] + [script, ctrl] + ([annex_] if annex_ is not None else [])
        return witness(w) if witness else w

    if budget is not None:
        assert annex is None
        found = None
        for n in range(1, 70000):
            b = 50 + len(ser_witness(wit(b"\x50" + bytes(n - 1), True)))
            if b >= budget:
                found = n if b == budget else None
                break
        assert found, "%s: no annex gives a budget of %d" % (comment, budget)
        annex = (b"\x50" + h("annex/" + comment, found - 1))[:found]
    w = wit(annex, False)
    vec = {
        "tx": tx.serialize().hex(),
        "prevouts": [o.serialize().hex() for o in prevouts],
        "index": index,
        "flags": flags,
        "comment": comment,
        "requires": ["P2MR", "TAPSCRIPT_C2"] if out == "p2mr" else ["TAPSCRIPT_C2"],
    }
    spend_ = {"scriptSig": script_sig.hex(), "witness": [e.hex() for e in w]}
    if expect is None:
        vec["success"] = spend_
    else:
        vec["failure"] = spend_
        vec["error"] = expect
    res = T.verify_vector(vec)
    want = T.E_OK if expect is None else expect
    assert res.err == want, "%s: expected %r, tapc2_ref.py gives %r" % (comment, want, res.err)
    if budget is not None:
        assert res.trace["budget"] == budget
    VECTORS.append(vec)
    return res


def cat(*parts):
    out = b""
    for p in parts:
        out += bytes([p]) if isinstance(p, int) else bytes(p)
    return out


def P(data):
    return push_data(bytes(data))


def repeat_checks(pk, n):
    """<pk> (OP_2DUP OP_CHECKSIGVERIFY) * (n - 1) OP_CHECKSIG: n checks of one signature."""
    return cat(P(pk), bytes([OP_2DUP, OP_CHECKSIGVERIFY]) * (n - 1), OP_CHECKSIG)


#
# The vectors.
#

def gen_budget():
    g = "budget/"
    # Exact budgets for each key type: n checks of one signature, an annex sized
    # so that the budget is exactly n times the charge, or one less.
    cases = [
        ("secp256k1 key", lambda: K().pk, lambda s: s.secp(), 50, 6),
        ("unknown key of 33 bytes", lambda: b"\x02" + K().pk, lambda s: b"\x01", 50, 4),
        ("unknown key of 1 byte", lambda: b"\x01", lambda s: b"\x01", 50, 3),
        ("P-521 key", lambda: Q().pk, lambda s: s.p521(), 201, 2),
        ("SHRINCS key, stateful signature at depth 1", lambda: U().pk, lambda s: s.shrincs(ctr=0), 250, 4),
        ("SHRINCS key, stateful signature at depth 255", lambda: U().pk, lambda s: s.shrincs(ctr=255), 250, 20),
        ("SHRINCS key, stateless signature", lambda: U().pk, lambda s: s.shrincs(ctr=None), 1000, 6),
    ]
    for name, pk, sig, cost, n in cases:
        for out in ("p2tr", "p2mr"):
            if out == "p2mr" and "depth 255" in name:
                continue
            script = repeat_checks(pk(), n)
            total = n * cost
            spend("%s%s: %d checks of a %s: budget of exactly %d suffices" % (g, out, n, name, total),
                  script, lambda s: [sig(s)], out=out, budget=total)
            spend("%s%s: %d checks of a %s: budget of %d does not" % (g, out, n, name, total - 1),
                  script, lambda s: [sig(s)], T.E_WEIGHT, out=out, budget=total - 1)
    # With the budget at exactly 0, a check with an empty signature costs nothing, for each key type.
    for name, pk in (("secp256k1", K().pk), ("SHRINCS", U().pk), ("P-521", Q().pk), ("unknown (33 bytes)", b"\x02" + K().pk)):
        script = cat(P(K().pk), bytes([OP_2DUP, OP_CHECKSIGVERIFY]) * 5, OP_CHECKSIGVERIFY, P(pk), OP_CHECKSIG, OP_NOT)
        spend("%sbudget of exactly 0 left, then an empty signature for a %s key: no charge" % (g, name),
              script, lambda s: [b"", s.secp()], budget=300)
    # Signature check, steps 1 and 3: an empty key fails the script before anything is charged. The script
    # fails either way; only the reported error tells the order.
    spend(g + "budget of exactly 0 left, then an empty key with a non-empty signature",
          cat(P(K().pk), bytes([OP_2DUP, OP_CHECKSIGVERIFY]) * 5, OP_CHECKSIGVERIFY, OP_0, OP_CHECKSIG, OP_NOT),
          lambda s: [b"\x01", s.secp()], T.E_EMPTY_PUBKEY, budget=300)
    # One of each, then repeated stateless checks, to an exact total.
    script = cat(P(K().pk), OP_CHECKSIGVERIFY, P(Q().pk), OP_CHECKSIGVERIFY, P(b"\x02" + K().pk), OP_CHECKSIGVERIFY,
                 P(U().pk), OP_CHECKSIGVERIFY, repeat_checks(U().pk, 7))
    st = lambda s: [s.shrincs(ctr=None), s.shrincs(ctr=0), b"\x01", s.p521(), s.secp()]
    total = 50 + 201 + 50 + 250 + 7 * 1000
    spend(g + "one check of each key type and 7 stateless checks: budget of exactly %d suffices" % total, script, st, budget=total)
    spend(g + "one check of each key type and 7 stateless checks: budget of %d does not" % (total - 1), script, st, T.E_WEIGHT,
          budget=total - 1)
    # The charge is taken before the signature is examined, and is selected by sig[0] alone.
    spend(g + "SHRINCS key, 2-byte signature ff 01: charged 1000 with a budget below 1000",
          cat(P(U().pk), OP_CHECKSIG), [b"\xff\x01"], T.E_WEIGHT)
    spend(g + "SHRINCS key, 2-byte signature ff 01: budget of exactly 1000, then the size fails",
          cat(P(U().pk), OP_CHECKSIG), [b"\xff\x01"], T.E_SHRINCS_SIZE, budget=1000)
    spend(g + "SHRINCS key, 2-byte signature ff 01: budget of 999",
          cat(P(U().pk), OP_CHECKSIG), [b"\xff\x01"], T.E_WEIGHT, budget=999)
    spend(g + "SHRINCS key, 1-byte signature 00: budget of exactly 250, then the size fails",
          cat(P(U().pk), OP_CHECKSIG), [b"\x00"], T.E_SHRINCS_SIZE, budget=250)
    spend(g + "SHRINCS key, 1-byte signature 00: budget of 249",
          cat(P(U().pk), OP_CHECKSIG), [b"\x00"], T.E_WEIGHT, budget=249)
    spend(g + "SHRINCS key, 5777 bytes with indicator fe: charged 250, then the size fails",
          cat(P(U().pk), OP_CHECKSIG), [b"\xfe" + filler("sig", 5776)], T.E_SHRINCS_SIZE)
    spend(g + "P-521 key, 1-byte signature: budget of exactly 201, then the size fails",
          cat(P(Q().pk), OP_CHECKSIG), [b"\x01"], T.E_P521_SIZE, budget=201)
    spend(g + "P-521 key, 1-byte signature: budget of 200",
          cat(P(Q().pk), OP_CHECKSIG), [b"\x01"], T.E_WEIGHT, budget=200)
    # In leaf version 0xc0 every key costs 50.
    for name, pk, n in (("48-byte", U().pk, 3), ("66-byte", Q().pk, 4)):
        script = repeat_checks(pk, n)
        spend("%sleaf version 0xc0: %d checks of a %s key (unknown type): budget of exactly %d suffices" % (g, n, name, 50 * n),
              script, [b"\x01"], leaf=0xc0, budget=50 * n)
        spend("%sleaf version 0xc0: %d checks of a %s key (unknown type): budget of %d does not" % (g, n, name, 50 * n - 1),
              script, [b"\x01"], T.E_WEIGHT, leaf=0xc0, budget=50 * n - 1)
    script = repeat_checks(K().pk, 5)
    spend(g + "leaf version 0xc0: 5 checks of a secp256k1 key: budget of exactly 250 suffices", script,
          lambda s: [s.secp()], leaf=0xc0, budget=250)
    spend(g + "leaf version 0xc0: 5 checks of a secp256k1 key: budget of 249 does not", script,
          lambda s: [s.secp()], T.E_WEIGHT, leaf=0xc0, budget=249)


def gen_shrincs():
    g = "shrincs/"
    pk = U().pk
    one = cat(P(pk), OP_CHECKSIG)
    # Stateful signature lengths. Counter c signs at depth c + 1.
    for depth in (1, 2, 8, 9, 16, 17, 31, 64, 254):
        size = T.shrincs_signature_size(255 - depth)
        spend("%sstateful signature at depth %d (%d bytes)" % (g, depth, size), one, lambda s: [s.shrincs(ctr=depth - 1)])
    for depth in (1, 9, 17, 255):
        size = T.shrincs_signature_size(255 - depth)
        ctr = depth - 1 if depth < 255 else 255
        spend("%sdepth %d: S - 1 bytes (%d)" % (g, depth, size - 1), one, lambda s: [s.shrincs(ctr=ctr)[:-1]], T.E_SHRINCS_SIZE)
        spend("%sdepth %d: S + 1 bytes, hash type 0x01, signed for it" % (g, depth), one, lambda s: [s.shrincs(ctr=ctr, ht=1)])
        spend("%sdepth %d: S + 1 bytes, explicit hash type 0x00" % (g, depth), one,
              lambda s: [s.shrincs(ctr=ctr, explicit=True)], T.E_SHRINCS_HASHTYPE)
        spend("%sdepth %d: S + 2 bytes, valid signature for hash type 0x01 followed by 01 01" % (g, depth), one,
              lambda s: [s.shrincs(ctr=ctr, ht=1) + b"\x01"], T.E_SHRINCS_SIZE)
        spend("%sdepth %d: S + 2 bytes, valid signature for SIGHASH_DEFAULT followed by 01 01" % (g, depth), one,
              lambda s: [s.shrincs(ctr=ctr) + b"\x01\x01"], T.E_SHRINCS_SIZE)
    # A signature whose length is right for a neighbouring depth.
    spend(g + "depth 9 signature with the indicator of depth 8", one,
          lambda s: [bytes([255 - 8]) + s.shrincs(ctr=8)[1:]], T.E_SHRINCS_SIZE)
    spend(g + "depth 8 signature with the indicator of depth 9, one byte appended (length of depth 8 + hash type)", one,
          lambda s: [bytes([255 - 9]) + s.shrincs(ctr=7)[1:] + b"\x01"], T.E_SHRINCS_SIZE)
    spend(g + "depth 1 signature with indicator ff (stateless), budget raised to 1000", one,
          lambda s: [b"\xff" + s.shrincs(ctr=0)[1:]], T.E_SHRINCS_SIZE, budget=1000)
    # Stateless lengths.
    spend(g + "stateless: 5776 bytes", one, lambda s: [s.shrincs(ctr=None)[:-1]], T.E_SHRINCS_SIZE)
    spend(g + "stateless: 5778 bytes, hash type 0x83, signed for it", one, lambda s: [s.shrincs(ctr=None, ht=0x83)])
    spend(g + "stateless: 5778 bytes, explicit hash type 0x00", one, lambda s: [s.shrincs(ctr=None, explicit=True)],
          T.E_SHRINCS_HASHTYPE)
    spend(g + "stateless: 5779 bytes, valid signature for hash type 0x01 followed by 01 01", one,
          lambda s: [s.shrincs(ctr=None, ht=1) + b"\x01"], T.E_SHRINCS_SIZE)
    spend(g + "stateless signature with indicator fe (depth 1)", one,
          lambda s: [b"\xfe" + s.shrincs(ctr=None)[1:]], T.E_SHRINCS_SIZE)
    spend(g + "stateless signature with its last byte altered", one,
          lambda s: [(lambda x: x[:-1] + bytes([x[-1] ^ 1]))(s.shrincs(ctr=None))], T.E_SHRINCS_SIG)
    spend(g + "stateless signature by another key", one, lambda s: [s.shrincs(U2(), ctr=None)], T.E_SHRINCS_SIG)
    spend(g + "stateless signature with an empty context", one, lambda s: [s.shrincs(ctr=None, ctx=b"")], T.E_SHRINCS_SIG)
    spend(g + "stateless signature, OP_CHECKSIGVERIFY", cat(P(pk), OP_CHECKSIGVERIFY, OP_1), lambda s: [s.shrincs(ctr=None)])
    spend(g + "stateless signature, OP_CHECKSIGADD", cat(OP_0, P(pk), OP_CHECKSIGADD), lambda s: [s.shrincs(ctr=None)])
    # Leaf index range (BIP363: an index of 2^depth or more is invalid below depth 32).
    bone = cat(P(B().pk), OP_CHECKSIG)
    spend(g + "balanced tree of depth 5: leaf index 31", bone, lambda s: [s.shrincs(B(), ctr=31)])
    spend(g + "balanced tree of depth 5: leaf index 0", bone, lambda s: [s.shrincs(B(), ctr=0)])

    def bump_index(sig, off, bit):
        b = bytearray(sig)
        b[off] ^= bit
        return bytes(b)

    spend(g + "depth 5: valid signature for leaf index 31 with index byte 31 + 32", bone,
          lambda s: [bump_index(s.shrincs(B(), ctr=31), 17, 0x20)], T.E_SHRINCS_SIG)
    spend(g + "depth 5: valid signature for leaf index 0 with index byte 0x80", bone,
          lambda s: [bump_index(s.shrincs(B(), ctr=0), 17, 0x80)], T.E_SHRINCS_SIG)
    spend(g + "depth 9: valid signature for leaf index 1 with index 1 + 512 (2 index bytes)", one,
          lambda s: [bump_index(s.shrincs(ctr=8), 17, 0x02)], T.E_SHRINCS_SIG)
    spend(g + "depth 33: valid signature for leaf index 1 with the top bit of the 4-byte index set", one,
          lambda s: [bump_index(s.shrincs(ctr=32), 17, 0x80)], T.E_SHRINCS_SIG)
    spend(g + "depth 1: valid signature for leaf index 1 with index 3", one,
          lambda s: [bump_index(s.shrincs(ctr=0), 17, 0x02)], T.E_SHRINCS_SIG)
    # key_version and context.
    for kv in (0x01, 0x02, 0x04):
        spend("%sstateful signature over key_version 0x%02x" % (g, kv), one, lambda s: [s.shrincs(ctr=0, kv=kv)], T.E_SHRINCS_SIG)
    spend(g + "stateful signature with context bitcoin/tapscripT", one,
          lambda s: [s.shrincs(ctr=0, ctx=b"bitcoin/tapscripT")], T.E_SHRINCS_SIG)
    spend(g + "stateful signature with the context of 16 bytes bitcoin/tapscrip", one,
          lambda s: [s.shrincs(ctr=0, ctx=b"bitcoin/tapscrip")], T.E_SHRINCS_SIG)
    spend(g + "stateful signature over leaf version 0xc0 in the tapleaf hash", one,
          lambda s: [s.shrincs(ctr=0, leaf_version=0xc0)], T.E_SHRINCS_SIG)
    # Keys.
    spend(g + "47-byte key (a SHRINCS key without its last byte): unknown type, a SHRINCS signature passes",
          cat(P(pk[:47]), OP_CHECKSIG), lambda s: [s.shrincs(ctr=0)])
    spend(g + "47-byte key: unknown type, a 1-byte signature passes", cat(P(pk[:47]), OP_CHECKSIG), [b"\x01"])
    spend(g + "48 zero bytes as key, well-formed stateful signature by another key", cat(P(bytes(48)), OP_CHECKSIG),
          lambda s: [s.shrincs(ctr=0)], T.E_SHRINCS_SIG)
    spend(g + "48-byte key that is a secp256k1 key followed by 16 zero bytes, BIP340 signature: charged 250 with a budget of 201",
          cat(P(K().pk + bytes(16)), OP_CHECKSIG), lambda s: [s.secp()], T.E_WEIGHT)
    spend(g + "48-byte key that is a secp256k1 key followed by 16 zero bytes, BIP340 signature, budget of 250",
          cat(P(K().pk + bytes(16)), OP_CHECKSIG), lambda s: [s.secp()], T.E_SHRINCS_SIZE, budget=250)
    # Hash types.
    for ht in (0x01, 0x03):
        spend("%sstateful signature, hash type 0x%02x, two inputs and outputs, input 1" % (g, ht), one,
              lambda s: [s.shrincs(ctr=0, ht=ht)], n_in=2, n_out=2, index=1)
    for ht in (0x04, 0x41, 0x7f, 0x80, 0x84, 0xc1, 0xff):
        spend("%sstateful signature over the message that hash type 0x%02x would give" % (g, ht), one,
              lambda s: [s.shrincs(ctr=0, ht=ht)], T.E_SHRINCS_HASHTYPE, n_out=2)
    for ht in (0x04, 0x80, 0x84):
        spend("%sstateful signature over the message that hash type 0x%02x would give, without sha_outputs" % (g, ht), one,
              lambda s: [s.shrincs(ctr=0, ht=ht, outputs_if_all_only=True)], T.E_SHRINCS_HASHTYPE, n_out=2)
    spend(g + "SIGHASH_SINGLE without an output at its index, signed with 32 zero bytes in its place", one,
          lambda s: [s.shrincs(ctr=0, ht=3, single_zeros=True)], T.E_SHRINCS_HASHTYPE, n_in=2, index=1)
    spend(g + "S + 1 bytes, hash type 0x01, signed for SIGHASH_DEFAULT", one,
          lambda s: [s.shrincs(ctr=0, ht=1, msg_ht=0)], T.E_SHRINCS_SIG)
    spend(g + "signature for input 0 used for input 1", one, lambda s: [s.shrincs(ctr=0, index=0)], T.E_SHRINCS_SIG,
          n_in=2, index=1)
    # Annex.
    spend(g + "with an annex, signed over it", one, lambda s: [s.shrincs(ctr=0)], annex=b"\x50annex")
    spend(g + "with an annex, signed as if none", one, lambda s: [s.shrincs(ctr=0, annex=None)], T.E_SHRINCS_SIG, annex=b"\x50annex")
    spend(g + "signed over an annex the witness does not carry", one, lambda s: [s.shrincs(ctr=0, annex=b"\x50annex")], T.E_SHRINCS_SIG)
    spend(g + "with an annex, signed with spend_type 3 but without sha_annex", one,
          lambda s: [s.shrincs(ctr=0, annex=None, spend_type=3)], T.E_SHRINCS_SIG, annex=b"\x50annex")
    # A non-empty invalid signature fails the script in each opcode.
    for name, script in (("OP_CHECKSIG, OP_NOT", cat(P(pk), OP_CHECKSIG, OP_NOT)),
                         ("OP_CHECKSIGADD, OP_NOT", cat(OP_0, P(pk), OP_CHECKSIGADD, OP_NOT))):
        spend("%swell-formed stateful signature for another message, %s" % (g, name), script,
              lambda s: [s.shrincs(ctr=0, kv=0)], T.E_SHRINCS_SIG)
        spend("%swell-formed stateless signature for another message, %s" % (g, name), script,
              lambda s: [s.shrincs(ctr=None, kv=0)], T.E_SHRINCS_SIG)


def gen_p521():
    g = "p521/"
    q = Q()
    one = cat(P(q.pk), OP_CHECKSIG)
    # Valid signatures with each parity bit of P and of R. The parity of R is known only once the
    # message is; nonces are tried in order and one vector is kept for each parity.
    by_parity = {}
    for label in "abcdefgh":
        by_parity.setdefault(key("p521", label).pk[0] >> 7, key("p521", label))
    for p_par in (0, 1):
        k = by_parity[p_par]
        done = set()
        for nonce in range(16):
            box = {}

            def st(s):
                sig = s.p521(k, raw={"label": "n%d" % nonce})
                box["r"] = sig[0] >> 7
                return [sig]
            name = "%svalid signature, public key parity bit %d, nonce %d" % (g, p_par, nonce)
            spend(name, cat(P(k.pk), OP_CHECKSIG), st)
            _comments.discard(name)
            if box["r"] in done:
                VECTORS.pop()
            else:
                done.add(box["r"])
                VECTORS[-1]["comment"] = "%svalid signature, public key parity bit %d, R parity bit %d" % (g, p_par, box["r"])
                _comments.add(VECTORS[-1]["comment"])
            if len(done) == 2:
                break
        assert len(done) == 2

    def setbit(b, bit):
        return bytes([b[0] | bit]) + b[1:]

    # Encodings: reserved bits 6..1 of byte 0 of the public key and of R.
    for i in range(1, 7):
        pk_mod = setbit(q.pk, 1 << i)
        spend("%spublic key with reserved bit %d set, signature valid for the key without it, challenge over the key as given" % (g, i),
              cat(P(pk_mod), OP_CHECKSIG), lambda s: [s.p521(raw={"pk": pk_mod})], T.E_P521_SIG)
    for i in range(1, 7):
        spend("%sR with reserved bit %d set, challenge over R as given" % (g, i), one,
              lambda s: [s.p521(raw={"r_mod": lambda r: setbit(r, 1 << i)})], T.E_P521_SIG)
    for i in range(1, 7):
        spend("%sR with reserved bit %d set after signing" % (g, i), one,
              lambda s: [(lambda x: setbit(x, 1 << i))(s.p521())], T.E_P521_SIG)
    # s out of range.
    for e in range(521, 528):
        def st(s, e=e):
            sig = s.p521()
            v = int.from_bytes(sig[66:132], "big") + (1 << e)
            return [sig[:66] + v.to_bytes(66, "big") + sig[132:]]
        spend("%ss + 2^%d" % (g, e), one, st, T.E_P521_SIG)

    def s_plus(delta):
        def st(s):
            sig = s.p521()
            v = int.from_bytes(sig[66:132], "big") + delta
            return [sig[:66] + v.to_bytes(66, "big") + sig[132:]]
        return st
    spend(g + "s + n", one, s_plus(P521.N), T.E_P521_SIG)
    spend(g + "s replaced by n", one, lambda s: [s.p521()[:66] + P521.bytes_from_int(P521.N)], T.E_P521_SIG)
    spend(g + "s replaced by 0", one, lambda s: [s.p521()[:66] + bytes(66)], T.E_P521_SIG)
    spend(g + "s replaced by n - s", one,
          lambda s: [(lambda x: x[:66] + P521.bytes_from_int((P521.N - int.from_bytes(x[66:], "big")) % P521.N))(s.p521())], T.E_P521_SIG)
    for par in (0, 1):
        spend("%sR with x = p, parity bit %d" % (g, par), one,
              lambda s: [bytes([0x01 | (par << 7)]) + b"\xff" * 65 + s.p521()[66:]], T.E_P521_SIG)
    spend(g + "R with its parity bit flipped", one, lambda s: [(lambda x: bytes([x[0] ^ 0x80]) + x[1:])(s.p521())], T.E_P521_SIG)
    spend(g + "R replaced by 66 zero bytes (x = 0, a curve point)", one, lambda s: [bytes(66) + s.p521()[66:]], T.E_P521_SIG)
    spend(g + "public key of 66 zero bytes (x = 0, a curve point), signature by another key", cat(P(bytes(66)), OP_CHECKSIG),
          lambda s: [s.p521()], T.E_P521_SIG)
    spend(g + "public key 0x80 then 65 zero bytes, signature by another key", cat(P(b"\x80" + bytes(65)), OP_CHECKSIG),
          lambda s: [s.p521()], T.E_P521_SIG)
    spend(g + "public key 0x02 then 65 zero bytes (reserved bit 1 alone)", cat(P(b"\x02" + bytes(65)), OP_CHECKSIG),
          lambda s: [s.p521()], T.E_P521_SIG)
    # Keys of neighbouring lengths are of unknown type.
    spend(g + "65-byte key (a P-521 key without its first byte): unknown type, any signature passes",
          cat(P(q.pk[1:]), OP_CHECKSIG), [b"\x01"])
    spend(g + "65-byte key (a P-521 key without its last byte): unknown type, an invalid 132-byte signature passes",
          cat(P(q.pk[:65]), OP_CHECKSIG), [filler("sig", 132)])
    spend(g + "64-byte key: unknown type, any signature passes", cat(P(K().pk + K2().pk), OP_CHECKSIG), [b"\x01"])
    # key_version, leaf version, hash types.
    for kv in (0x02, 0x03):
        spend("%ssignature over key_version 0x%02x" % (g, kv), one, lambda s: [s.p521(kv=kv)], T.E_P521_SIG)
    spend(g + "signature over leaf version 0xc0 in the tapleaf hash", one, lambda s: [s.p521(leaf_version=0xc0)], T.E_P521_SIG)
    spend(g + "signature over leaf version 0xc3 in the tapleaf hash, P2MR", one, lambda s: [s.p521(leaf_version=0xc3)], T.E_P521_SIG,
          out="p2mr")
    for ht in (0x41, 0x7f, 0x84, 0xc1):
        spend("%ssignature over the message that hash type 0x%02x would give" % (g, ht), one,
              lambda s: [s.p521(ht=ht)], T.E_P521_HASHTYPE, n_out=2)
    for ht in (0x04, 0x80, 0x84):
        spend("%ssignature over the message that hash type 0x%02x would give, without sha_outputs" % (g, ht), one,
              lambda s: [s.p521(ht=ht, outputs_if_all_only=True)], T.E_P521_HASHTYPE, n_out=2)
    spend(g + "SIGHASH_SINGLE without an output at its index, signed with 32 zero bytes in its place", one,
          lambda s: [s.p521(ht=3, single_zeros=True)], T.E_P521_HASHTYPE, n_in=2, index=1)
    spend(g + "134 bytes: valid signature for hash type 0x01 followed by 01 01", one,
          lambda s: [s.p521(ht=1) + b"\x01"], T.E_P521_SIZE)
    spend(g + "133 bytes, hash type 0x01, signed for SIGHASH_DEFAULT", one, lambda s: [s.p521(ht=1, msg_ht=0)], T.E_P521_SIG)
    spend(g + "hash type 0x83, two inputs and outputs, input 1", one, lambda s: [s.p521(ht=0x83)], n_in=2, n_out=2, index=1)
    spend(g + "signature for input 0 used for input 1", one, lambda s: [s.p521(index=0)], T.E_P521_SIG, n_in=2, index=1)
    spend(g + "signature by another P-521 key", one, lambda s: [s.p521(Q2())], T.E_P521_SIG)
    spend(g + "OP_CHECKSIGADD, invalid 132-byte signature, OP_NOT", cat(OP_0, P(q.pk), OP_CHECKSIGADD, OP_NOT),
          [filler("sig", 132)], T.E_P521_SIG)


def gen_secp():
    g = "secp256k1/"
    k = K()
    one = cat(P(k.pk), OP_CHECKSIG)
    for out in ("p2tr", "p2mr"):
        for ht in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
            spend("%s%s: 32-byte key in leaf version 0xc2, hash type 0x%02x" % (g, out, ht), one,
                  lambda s: [s.secp(ht=ht)], out=out, n_in=2, n_out=2, index=1)
    spend(g + "signature over key_version 0x03", one, lambda s: [s.secp(kv=3)], T.E_SCHNORR_SIG)
    spend(g + "signature over key_version 0x04", one, lambda s: [s.secp(kv=4)], T.E_SCHNORR_SIG)
    spend(g + "signature over leaf version 0xc0 in the tapleaf hash", one, lambda s: [s.secp(leaf_version=0xc0)], T.E_SCHNORR_SIG)
    spend(g + "65 bytes, explicit hash type 0x00", one, lambda s: [s.secp(explicit=True)], T.E_SCHNORR_HASHTYPE)
    spend(g + "66 bytes: valid signature for hash type 0x01 followed by 01 01", one, lambda s: [s.secp(ht=1) + b"\x01"], T.E_SCHNORR_SIZE)
    spend(g + "63 bytes", one, lambda s: [s.secp()[:63]], T.E_SCHNORR_SIZE)
    for ht in (0x04, 0x80, 0x84):
        spend("%ssignature over the message that hash type 0x%02x would give" % (g, ht), one,
              lambda s: [s.secp(ht=ht)], T.E_SCHNORR_HASHTYPE, n_out=2)
        spend("%ssignature over the message that hash type 0x%02x would give, without sha_outputs" % (g, ht), one,
              lambda s: [s.secp(ht=ht, outputs_if_all_only=True)], T.E_SCHNORR_HASHTYPE, n_out=2)
    spend(g + "invalid 64-byte signature, OP_CHECKSIG, OP_NOT", cat(P(k.pk), OP_CHECKSIG, OP_NOT), [filler("sig", 64)], T.E_SCHNORR_SIG)
    spend(g + "invalid 64-byte signature, OP_CHECKSIGADD, OP_NOT", cat(OP_0, P(k.pk), OP_CHECKSIGADD, OP_NOT), [filler("sig", 64)],
          T.E_SCHNORR_SIG)
    spend(g + "32-byte key that is not an x coordinate, 64-byte signature", cat(P(bytes(31) + b"\x05"), OP_CHECKSIG),
          [filler("sig", 64)], T.E_SCHNORR_SIG)
    spend(g + "with an annex, signed over it", one, lambda s: [s.secp()], annex=b"\x50")
    spend(g + "with an annex, signed as if none", one, lambda s: [s.secp(annex=None)], T.E_SCHNORR_SIG, annex=b"\x50")
    spend(g + "P2TR key path spend, invalid signature", cat(OP_1), [], witness=lambda w: [h("not a signature", 64)],
          expect=T.E_SCHNORR_SIG)
    # Key path spends of an output that commits to a 0xc2 leaf. The output secret key is the
    # internal secret key (negated if its point has odd y) plus the tweak.
    leaf_script = cat(P(Q().pk), OP_CHECKSIG)
    root = T.tapleaf_hash(0xc2, leaf_script)
    d = int.from_bytes(h("internal"), "big")
    if T._mul(T._G, d)[1] & 1:
        d = T._N - d
    dq = ((d + int.from_bytes(tagged_hash("TapTweak", internal_key() + root), "big")) % T._N).to_bytes(32, "big")

    def key_path(aux_ok, annex=None, ht=0):
        def st(s):
            m = sigmsg(s.tx, s.prevouts, s.index, ht, annex, None, None, ext=False)
            for i in range(100000):
                sig = T.bip340_sign(m, dq, i.to_bytes(32, "big"))
                if aux_ok(sig):
                    return [sig + (bytes([ht]) if ht else b"")]
        return st
    spend(g + "P2TR key path spend of an output with a 0xc2 leaf", leaf_script, key_path(lambda sig: True), witness=lambda w: [w[0]])
    spend(g + "P2TR key path spend, signature starting with 0x50: a single element is not an annex", leaf_script,
          key_path(lambda sig: sig[0] == 0x50), witness=lambda w: [w[0]])
    spend(g + "P2TR key path spend with an annex, hash type 0x83", leaf_script, key_path(lambda sig: True, b"\x50\x00", 0x83),
          witness=lambda w: [w[0], b"\x50\x00"])
    spend(g + "P2TR key path spend with a P-521 signature by the leaf's key", leaf_script, lambda s: [s.p521()], T.E_SCHNORR_SIZE,
          witness=lambda w: [w[0]])
    spend(g + "P2TR key path spend, TAPSCRIPT_C2 and P2MR not active", leaf_script, key_path(lambda sig: True), witness=lambda w: [w[0]],
          flags=NEITHER)
    # The same leaf under P2TR and P2MR: a signature commits to the output script.
    spend(g + "P2MR: signature made for the same leaf in a P2TR output", one,
          lambda s: [s.secp(prevouts=[T.TxOut(100000, bytes([OP_1, 32]) + T.taproot_output_key(
              internal_key(), T.tapleaf_hash(0xc2, one))[0])])], T.E_SCHNORR_SIG, out="p2mr")
    spend(g + "P2MR: signature with hash type 0x81 made for the same leaf in a P2TR output", one,
          lambda s: [s.secp(ht=0x81, prevouts=[T.TxOut(100000, bytes([OP_1, 32]) + T.taproot_output_key(
              internal_key(), T.tapleaf_hash(0xc2, one))[0])])], T.E_SCHNORR_SIG, out="p2mr")


def gen_keys():
    g = "keys/"
    k = K()
    # Empty public key: the script fails whatever the signature, in each opcode.
    for name, script in (("OP_CHECKSIG, OP_NOT", cat(OP_0, OP_CHECKSIG, OP_NOT)),
                         ("OP_CHECKSIGVERIFY", cat(OP_0, OP_CHECKSIGVERIFY, OP_1)),
                         ("OP_CHECKSIGADD, OP_NOT", cat(OP_0, OP_0, OP_CHECKSIGADD, OP_NOT))):
        for out in ("p2tr", "p2mr"):
            spend("%s%s: empty key, empty signature, %s" % (g, out, name), script, [b""], T.E_EMPTY_PUBKEY, out=out)
            spend("%s%s: empty key, 1-byte signature, %s" % (g, out, name), script, [b"\x01"], T.E_EMPTY_PUBKEY, out=out)
    spend(g + "empty key in an unexecuted branch", cat(OP_0, OP_IF, OP_0, OP_CHECKSIG, OP_ENDIF, OP_1), [])
    # Unknown key types of many lengths: a non-empty signature satisfies, an empty one does not.
    for n in (1, 2, 31, 33, 34, 49, 50, 68, 132, 520, 521, 5999, 6000):
        pk = filler("key", n)
        spend("%s%d-byte key: unknown type, 1-byte signature passes" % (g, n), cat(P(pk), OP_CHECKSIG), [b"\x00"])
    spend(g + "6000-byte key and 6000-byte signature: unknown type, passes", cat(P(filler("key", 6000)), OP_CHECKSIG), [filler("sig", 6000)])
    spend(g + "P2MR: 6000-byte key and 6000-byte signature: unknown type, passes", cat(P(filler("key", 6000)), OP_CHECKSIG),
          [filler("sig", 6000)], out="p2mr")
    spend(g + "33-byte key, empty signature, OP_CHECKSIG: false", cat(P(filler("key", 33)), OP_CHECKSIG), [b""], T.E_EVAL_FALSE)
    spend(g + "33-byte key, empty signature, OP_CHECKSIGVERIFY", cat(P(filler("key", 33)), OP_CHECKSIGVERIFY, OP_1), [b""], T.E_CHECKSIGVERIFY)
    spend(g + "33-byte key, 1-byte signature, OP_CHECKSIGVERIFY", cat(P(filler("key", 33)), OP_CHECKSIGVERIFY, OP_1), [b"\x00"])
    spend(g + "33-byte key, OP_CHECKSIGADD with 1-byte signature: adds 1", cat(OP_5, P(filler("key", 33)), OP_CHECKSIGADD, OP_5 + 1, OP_EQUAL), [b"\x00"])
    spend(g + "33-byte key, OP_CHECKSIGADD with empty signature: adds 0", cat(OP_5, P(filler("key", 33)), OP_CHECKSIGADD, OP_5, OP_EQUAL), [b""])
    # Each defined key type with an empty signature, in each opcode.
    for name, pk in (("secp256k1", k.pk), ("SHRINCS", U().pk), ("P-521", Q().pk)):
        spend("%s%s key, empty signature, OP_CHECKSIG, OP_NOT" % (g, name), cat(P(pk), OP_CHECKSIG, OP_NOT), [b""])
        spend("%s%s key, empty signature, OP_CHECKSIGVERIFY" % (g, name), cat(P(pk), OP_CHECKSIGVERIFY, OP_1), [b""], T.E_CHECKSIGVERIFY)
        spend("%s%s key, empty signature, OP_CHECKSIGADD leaves n" % (g, name), cat(OP_3, P(pk), OP_CHECKSIGADD, OP_3, OP_EQUAL), [b""])
    # Stack underflow.
    spend(g + "OP_CHECKSIG with only the key on the stack, OP_NOT", cat(P(k.pk), OP_CHECKSIG, OP_NOT), [], T.E_STACK_OP)
    spend(g + "OP_CHECKSIGADD with only n and the key on the stack, OP_NOT", cat(OP_0, P(k.pk), OP_CHECKSIGADD, OP_NOT), [], T.E_STACK_OP)
    spend(g + "OP_CHECKSIGVERIFY with only the key on the stack", cat(P(k.pk), OP_CHECKSIGVERIFY, OP_1), [], T.E_STACK_OP)


def gen_checksigadd():
    g = "checksigadd/"
    k, q, u = K(), Q(), U()
    three = cat(P(k.pk), OP_CHECKSIG, P(q.pk), OP_CHECKSIGADD, P(u.pk), OP_CHECKSIGADD, OP_3, OP_NUMEQUAL)
    for out in ("p2tr", "p2mr"):
        spend("%s%s: 3-of-3 of secp256k1, P-521 and SHRINCS keys (stateful)" % (g, out), three,
              lambda s: [s.shrincs(ctr=0), s.p521(), s.secp()], out=out)
    spend(g + "3-of-3 of secp256k1, P-521 and SHRINCS keys (stateless)", three, lambda s: [s.shrincs(ctr=None), s.p521(), s.secp()])
    spend(g + "3-of-3: the P-521 and SHRINCS signatures swapped", three, lambda s: [s.p521(), s.shrincs(ctr=0), s.secp()], T.E_P521_SIZE)
    spend(g + "3-of-3: the secp256k1 signature where the P-521 one belongs and the reverse", three,
          lambda s: [s.shrincs(ctr=0), s.secp(), s.p521()], T.E_SCHNORR_SIZE)
    spend(g + "3-of-3: valid secp256k1 and SHRINCS signatures, invalid non-empty P-521 signature", three,
          lambda s: [s.shrincs(ctr=0), filler("sig", 132), s.secp()], T.E_P521_SIG)
    spend(g + "3-of-3: empty signatures: count 0", three, [b"", b"", b""], T.E_EVAL_FALSE)
    # Four key types with OP_CHECKSIGADD from 0, unknown included.
    four = cat(OP_0, P(k.pk), OP_CHECKSIGADD, P(q.pk), OP_CHECKSIGADD, P(u.pk), OP_CHECKSIGADD, P(filler("key", 33)), OP_CHECKSIGADD)
    spend(g + "four key types, all satisfied: 4", cat(four, OP_1 + 3, OP_EQUAL), lambda s: [b"\x01", s.shrincs(ctr=0), s.p521(), s.secp()])
    spend(g + "four key types, only the unknown key satisfied: 1", cat(four, OP_1, OP_EQUAL), [b"\x01", b"", b"", b""])
    spend(g + "four key types, only the SHRINCS key satisfied: 1", cat(four, OP_1, OP_EQUAL), lambda s: [b"", s.shrincs(ctr=0), b"", b""])
    # The number.
    add = cat(P(k.pk), OP_CHECKSIGADD)
    spend(g + "n = 2^31 - 1, satisfied: pushes the 5-byte number 2^31",
          cat(add, OP_SIZE, OP_5, OP_EQUALVERIFY, P(bytes.fromhex("0000008000")), OP_EQUAL),
          lambda s: [s.secp(), bytes.fromhex("ffffff7f")])
    spend(g + "n = -1, satisfied: pushes 0 (the empty vector)", cat(add, OP_SIZE, OP_0, OP_EQUALVERIFY, OP_0, OP_EQUAL),
          lambda s: [s.secp(), b"\x81"])
    spend(g + "n = -(2^31 - 1), unsatisfied: pushes n unchanged", cat(add, P(bytes.fromhex("ffffffff")), OP_EQUAL),
          [b"", bytes.fromhex("ffffffff")])
    spend(g + "n = 01 00 (non-minimal 1), satisfied: pushes 2 minimally", cat(add, OP_2, OP_EQUAL), lambda s: [s.secp(), b"\x01\x00"])
    spend(g + "n = 00 (non-minimal 0), unsatisfied: pushes 0 minimally", cat(add, OP_0, OP_EQUAL), [b"", b"\x00"])
    spend(g + "n = 80 (negative zero), satisfied: pushes 1", cat(add, OP_1, OP_EQUAL), lambda s: [s.secp(), b"\x80"])
    spend(g + "5-byte n with a valid signature", cat(add, OP_DROP, OP_1), lambda s: [s.secp(), bytes.fromhex("0100000000")], T.E_SCRIPTNUM)
    spend(g + "5-byte n with an empty signature", cat(add, OP_DROP, OP_1), [b"", bytes.fromhex("0100000000")], T.E_SCRIPTNUM)
    spend(g + "5-byte n with an invalid signature: fails on the number, before the check", cat(add, OP_DROP, OP_1),
          [filler("sig", 64), bytes.fromhex("0100000000")], T.E_SCRIPTNUM)
    spend(g + "5-byte n with an empty key: fails on the number, before the check", cat(OP_0, OP_CHECKSIGADD, OP_DROP, OP_1),
          [b"\x01", bytes.fromhex("0100000000")], T.E_SCRIPTNUM)
    spend(g + "6000-byte n with an empty signature", cat(add, OP_DROP, OP_1), [b"", filler("n", 6000)], T.E_SCRIPTNUM)
    # Operand order: sig n pk.
    spend(g + "operands in the order n sig pk", cat(P(k.pk), OP_CHECKSIGADD, OP_DROP, OP_1), lambda s: [b"\x02", s.secp()], T.E_SCRIPTNUM)
    spend(g + "operands sig n pk with sig and n of one byte each: the lower one is the signature",
          cat(P(filler("key", 33)), OP_CHECKSIGADD, OP_3, OP_EQUAL), [b"\x07", b"\x02"])


def gen_codesep():
    g = "codesep/"
    k, q, u = K(), Q(), U()
    signers = (("secp256k1", k.pk, lambda s, **o: s.secp(**o), T.E_SCHNORR_SIG),
               ("P-521", q.pk, lambda s, **o: s.p521(**o), T.E_P521_SIG),
               ("SHRINCS", u.pk, lambda s, **o: s.shrincs(ctr=0, **o), T.E_SHRINCS_SIG))
    for name, pk, sg, err in signers:
        big = cat(P(filler("data", 600)), OP_DROP, P(pk), OP_CODESEPARATOR, OP_CHECKSIG)
        spend("%s%s: after a 600-byte push, signed with the opcode position 3" % (g, name), big, lambda s: [sg(s, codesep=3)])
        spend("%s%s: after a 600-byte push, signed with the byte position" % (g, name), big,
              lambda s: [sg(s, codesep=len(big) - 2)], err)
        two = cat(OP_CODESEPARATOR, P(pk), OP_CODESEPARATOR, OP_CHECKSIG)
        spend("%s%s: two OP_CODESEPARATOR, signed with the position of the last (2)" % (g, name), two, lambda s: [sg(s, codesep=2)])
        spend("%s%s: two OP_CODESEPARATOR, signed with the position of the first (0)" % (g, name), two, lambda s: [sg(s, codesep=0)], err)
        unexec = cat(OP_0, OP_IF, OP_CODESEPARATOR, OP_ENDIF, P(pk), OP_CHECKSIG)
        spend("%s%s: OP_CODESEPARATOR in an unexecuted branch, signed with 0xffffffff" % (g, name), unexec, lambda s: [sg(s)])
        spend("%s%s: OP_CODESEPARATOR in an unexecuted branch, signed with its position 2" % (g, name), unexec,
              lambda s: [sg(s, codesep=2)], err)
    exe = cat(OP_1, OP_IF, OP_CODESEPARATOR, OP_ENDIF, P(q.pk), OP_CHECKSIG)
    spend(g + "P-521: OP_CODESEPARATOR in an executed branch, signed with its position 2", exe, lambda s: [s.p521(codesep=2)])
    after = cat(P(u.pk), OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_1)
    spend(g + "SHRINCS: OP_CODESEPARATOR after the check, signed with 0xffffffff", after, lambda s: [s.shrincs(ctr=0)])
    spend(g + "SHRINCS: OP_CODESEPARATOR after the check, signed with its position 2", after, lambda s: [s.shrincs(ctr=0, codesep=2)],
          T.E_SHRINCS_SIG)
    mixed = cat(P(k.pk), OP_CHECKSIGVERIFY, OP_CODESEPARATOR, P(q.pk), OP_CHECKSIGVERIFY, OP_CODESEPARATOR, P(u.pk), OP_CHECKSIG)
    spend(g + "three key types around two OP_CODESEPARATOR: positions 0xffffffff, 2 and 5", mixed,
          lambda s: [s.shrincs(ctr=0, codesep=5), s.p521(codesep=2), s.secp()])
    spend(g + "three key types around two OP_CODESEPARATOR: the SHRINCS signature with position 2", mixed,
          lambda s: [s.shrincs(ctr=0, codesep=2), s.p521(codesep=2), s.secp()], T.E_SHRINCS_SIG)
    spend(g + "P2MR: three key types around two OP_CODESEPARATOR: positions 0xffffffff, 2 and 5", mixed,
          lambda s: [s.shrincs(ctr=0, codesep=5), s.p521(codesep=2), s.secp()], out="p2mr")


def gen_limits():
    g = "limits/"
    big = filler("element", 6000)
    over = filler("element", 6001)
    for out in ("p2tr", "p2mr"):
        t = g + out + ": "
        # Pushes.
        spend(t + "6001-byte push by OP_PUSHDATA4", cat(OP_PUSHDATA4, (6001).to_bytes(4, "little"), over, OP_DROP, OP_1), [], T.E_PUSH_SIZE, out=out)
        spend(t + "6001-byte push after OP_RETURN in an unexecuted branch", cat(OP_0, OP_IF, OP_RETURN, P(over), OP_ENDIF, OP_1), [],
              T.E_PUSH_SIZE, out=out)
        # No limit on the script, on the number of opcodes, or on the annex.
        spend(t + "script of 20001 bytes, 20000 of them OP_NOP", cat(bytes([OP_NOP]) * 20000, OP_1), [], out=out)
        spend(t + "script of 60041 bytes: 10 6000-byte pushes, each dropped", cat(cat(P(big), OP_DROP) * 10, OP_1), [], out=out)
        spend(t + "annex of 7000 bytes: not an element of the initial stack", cat(OP_1), [], annex=b"\x50" + filler("annex", 6999), out=out)
        spend(t + "annex of 7000 bytes and a 6000-byte element", cat(OP_DROP, OP_1), [big], annex=b"\x50" + filler("annex", 6999), out=out)
        # Leaf version 0xc0 keeps 520.
        spend(t + "leaf version 0xc0: 520-byte element", cat(OP_DROP, OP_1), [filler("e", 520)], leaf=0xc0, out=out)
        spend(t + "leaf version 0xc0: 521-byte element", cat(OP_DROP, OP_1), [filler("e", 521)], T.E_PUSH_SIZE, leaf=0xc0, out=out)
        spend(t + "leaf version 0xc0: 521-byte push", cat(P(filler("e", 521)), OP_DROP, OP_1), [], T.E_PUSH_SIZE, leaf=0xc0, out=out)
        spend(t + "leaf version 0xc0: 520-byte push", cat(P(filler("e", 520)), OP_DROP, OP_1), [], leaf=0xc0, out=out)
        spend(t + "leaf version 0xc0: annex of 521 bytes", cat(OP_1), [], annex=b"\x50" + filler("annex", 520), leaf=0xc0, out=out)
    t = g
    spend(t + "6001-byte element under 999 others", cat(bytes([OP_2DROP]) * 499, OP_DROP, OP_1), [over] + [b""] * 999, T.E_PUSH_SIZE)
    spend(t + "6001-byte signature for an unknown key", cat(P(filler("key", 33)), OP_CHECKSIG), [over], T.E_PUSH_SIZE)
    spend(t + "6001-byte key pushed for OP_CHECKSIG", cat(P(over), OP_CHECKSIG), [b"\x01"], T.E_PUSH_SIZE)
    # Numbers and booleans from large elements.
    spend(t + "OP_SIZE of a 6000-byte element is 6000 (70 17)", cat(OP_SIZE, P(bytes.fromhex("7017")), OP_EQUALVERIFY, OP_DROP, OP_1), [big])
    spend(t + "OP_SIZE of a 5999-byte element is not 6000", cat(OP_SIZE, P(bytes.fromhex("7017")), OP_EQUALVERIFY, OP_DROP, OP_1), [big[:5999]],
          T.E_EQUALVERIFY)
    spend(t + "OP_1ADD on a 6000-byte element", cat(OP_1ADD, OP_DROP, OP_1), [big], T.E_SCRIPTNUM)
    spend(t + "OP_1ADD on a 5-byte element", cat(OP_1ADD, OP_DROP, OP_1), [bytes(5)], T.E_SCRIPTNUM)
    spend(t + "OP_ADD with a 6000-byte second operand", cat(OP_1, OP_ADD, OP_DROP, OP_1), [big], T.E_SCRIPTNUM)
    spend(t + "OP_NOT on 6000 zero bytes", cat(OP_NOT), [bytes(6000)], T.E_SCRIPTNUM)
    spend(t + "OP_WITHIN with a 6000-byte first operand", cat(OP_0, OP_1, OP_WITHIN, OP_DROP, OP_1), [bytes(6000)], T.E_SCRIPTNUM)
    spend(t + "OP_PICK with a 5-byte index", cat(OP_PICK, OP_DROP, OP_DROP, OP_1), [b"", bytes(5)], T.E_SCRIPTNUM)
    spend(t + "OP_ROLL with a 6000-byte index", cat(OP_ROLL, OP_DROP, OP_1), [b"", bytes(6000)], T.E_SCRIPTNUM)
    spend(t + "OP_IF on a 6000-byte element", cat(OP_IF, OP_ENDIF, OP_1), [big], T.E_MINIMALIF)
    spend(t + "OP_IF on 6000 zero bytes", cat(OP_IF, OP_ENDIF, OP_1), [bytes(6000)], T.E_MINIMALIF)
    spend(t + "OP_NOTIF on 01 00", cat(OP_NOTIF, OP_ENDIF, OP_1), [b"\x01\x00"], T.E_MINIMALIF)
    spend(t + "OP_IF on 02", cat(OP_IF, OP_ENDIF, OP_1), [b"\x02"], T.E_MINIMALIF)
    spend(t + "OP_IF on 01 and OP_NOTIF on the empty vector", cat(OP_IF, OP_NOTIF, OP_1, OP_ENDIF, OP_ENDIF), [b"", b"\x01"])
    spend(t + "OP_CHECKLOCKTIMEVERIFY with a 5-byte operand", cat(OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1), [bytes.fromhex("0000008000")],
          locktime=0xffffffff, sequence=0)
    spend(t + "OP_CHECKLOCKTIMEVERIFY with a 6-byte operand", cat(OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1), [bytes.fromhex("000000800000")],
          T.E_SCRIPTNUM, locktime=0xffffffff, sequence=0)
    spend(t + "OP_CHECKLOCKTIMEVERIFY with a 6000-byte operand", cat(OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1), [bytes(6000)],
          T.E_SCRIPTNUM, locktime=0xffffffff, sequence=0)
    spend(t + "OP_CHECKSEQUENCEVERIFY with a 5-byte operand that sets the disable flag", cat(OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_1),
          [bytes.fromhex("0000008000")])
    spend(t + "OP_CHECKSEQUENCEVERIFY with a 6-byte operand", cat(OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_1), [bytes.fromhex("000000800000")],
          T.E_SCRIPTNUM)
    spend(t + "6000-byte elements on the altstack and back", cat(OP_TOALTSTACK, OP_TOALTSTACK, OP_FROMALTSTACK, OP_FROMALTSTACK, OP_EQUAL),
          [big, big])
    spend(t + "OP_SHA256 of 6000 bytes, compared", cat(OP_SHA256, P(sha256(big)), OP_EQUAL), [big])
    # Number of elements.
    drop1000 = cat(bytes([OP_2DROP]) * 499, OP_DROP)
    for out in ("p2tr", "p2mr"):
        t = g + out + ": "
        spend(t + "1000 initial elements", drop1000, [b"\x01"] * 1000, out=out)
        spend(t + "1001 initial elements", cat(OP_DROP, drop1000), [b"\x01"] * 1001, T.E_STACK_SIZE, out=out)
        spend(t + "1000 initial elements, then a push that is dropped at once", cat(OP_1, OP_DROP, drop1000), [b"\x01"] * 1000, T.E_STACK_SIZE, out=out)
        spend(t + "999 initial elements, then a push", cat(OP_1, drop1000), [b"\x01"] * 999, out=out)
    t = g
    spend(t + "999 elements with one moved to the altstack, then a push: 1000 together",
          cat(OP_TOALTSTACK, OP_1, OP_DROP, OP_FROMALTSTACK, bytes([OP_2DROP]) * 499), [b"\x01"] * 999)
    spend(t + "1000 elements with one moved to the altstack, then a push: 1001 together",
          cat(OP_TOALTSTACK, OP_1, OP_DROP, OP_FROMALTSTACK, drop1000), [b"\x01"] * 1000, T.E_STACK_SIZE)
    spend(t + "997 elements, OP_3DUP: 1000", cat(OP_3DUP, drop1000), [b"\x01"] * 997)
    spend(t + "998 elements, OP_3DUP: 1001", cat(OP_3DUP, OP_DROP, drop1000), [b"\x01"] * 998, T.E_STACK_SIZE)
    spend(t + "1000 elements, OP_DEPTH", cat(OP_DEPTH, OP_DROP, drop1000), [b"\x01"] * 1000, T.E_STACK_SIZE)
    spend(t + "1000 elements, OP_IFDUP on a true element", cat(OP_IFDUP, OP_DROP, drop1000), [b"\x01"] * 1000, T.E_STACK_SIZE)
    spend(t + "1000 elements, OP_IFDUP on a false element", cat(OP_IFDUP, OP_DROP, bytes([OP_2DROP]) * 499), [b"\x01"] * 999 + [b""])
    spend(t + "1000 elements with a signature on top: OP_CHECKSIG with a pushed key exceeds 1000",
          cat(P(K().pk), OP_CHECKSIG, drop1000), lambda s: [b"\x01"] * 999 + [s.secp()], T.E_STACK_SIZE)
    spend(t + "999 elements with a signature on top: OP_CHECKSIG with a pushed key",
          cat(P(K().pk), OP_CHECKSIGVERIFY, bytes([OP_2DROP]) * 498, OP_DROP), lambda s: [b"\x01"] * 998 + [s.secp()])
    spend(t + "OP_SUCCESS80 with 1001 initial elements", cat(0x50), [b"\x01"] * 1001)
    # Final stack.
    spend(t + "two true elements left", cat(OP_1), [b"\x01"], T.E_CLEANSTACK)
    spend(t + "no element left", cat(OP_DROP), [b"\x01"], T.E_CLEANSTACK)
    spend(t + "empty script, empty stack", b"", [], T.E_CLEANSTACK)
    spend(t + "empty script, one true element", b"", [b"\x01"])
    spend(t + "empty script, one 6000-byte element 00..00 80 00", b"", [bytes(5998) + b"\x80\x00"])
    spend(t + "an element on the altstack at the end does not count", cat(OP_1, OP_TOALTSTACK), [b"\x01"])


def gen_success():
    g = "success/"
    success = T.OP_SUCCESS
    # Each opcode value from 0x4f after an OP_RETURN: valid if and only if it is an OP_SUCCESSx.
    for op in range(0x4f, 0x100):
        script = cat(OP_RETURN, op)
        if op in success:
            spend("%s0x%02x after OP_RETURN: OP_SUCCESS%d" % (g, op, op), script, [])
        else:
            spend("%s0x%02x after OP_RETURN: not an OP_SUCCESSx" % (g, op), script, [], T.E_OP_RETURN)
    for op in (0x4f, 0x50, 0x51, 0x61, 0x62, 0x63, 0x7d, 0x7e, 0x81, 0x82, 0x83, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
               0x8c, 0x8d, 0x8e, 0x8f, 0x94, 0x95, 0x99, 0x9a, 0xba, 0xbb, 0xfe, 0xff):
        script = cat(OP_RETURN, op)
        if op in success:
            spend("%sP2MR: 0x%02x after OP_RETURN: OP_SUCCESS%d" % (g, op, op), script, [], out="p2mr")
        else:
            spend("%sP2MR: 0x%02x after OP_RETURN: not an OP_SUCCESSx" % (g, op), script, [], T.E_OP_RETURN, out="p2mr")
    over = filler("element", 6001)
    for out in ("p2tr", "p2mr"):
        t = g + out + ": "
        spend(t + "OP_SUCCESS80 in an unexecuted branch", cat(OP_0, OP_IF, 0x50, OP_ENDIF, OP_0), [], out=out)
        spend(t + "OP_SUCCESS80, then a push that extends past the end", cat(0x50, OP_PUSHDATA1, 5, 1), [], out=out)
        spend(t + "a push that extends past the end, containing 0x50", cat(OP_PUSHDATA1, 5, 0x50), [], T.E_BAD_OPCODE, out=out)
        spend(t + "a truncated OP_PUSHDATA2 length, then nothing", cat(OP_1, OP_PUSHDATA2, 0x50), [], T.E_BAD_OPCODE, out=out)
        spend(t + "a truncated push in an unexecuted branch", cat(OP_1, OP_0, OP_IF, 0x05, 1, 2), [], T.E_BAD_OPCODE, out=out)
        spend(t + "0x50 as push data, then OP_RETURN", cat(0x01, 0x50, OP_RETURN), [], T.E_OP_RETURN, out=out)
        spend(t + "OP_SUCCESS254 after a 6001-byte push", cat(P(over), 0xfe), [], out=out)
        spend(t + "OP_SUCCESS254 with a 6001-byte element, 1001 elements and an unbalanced OP_IF", cat(OP_IF, 0xfe), [over] + [b""] * 1000, out=out)
        spend(t + "OP_SUCCESS80 with an annex", cat(0x50), [], annex=b"\x50", out=out)
        spend(t + "OP_SUCCESS80 does not excuse a wrong Merkle path", cat(0x50), [], T.E_MISMATCH, path=h("sibling"),
              control=lambda c: c[:-32] + h("other sibling"), out=out)
        spend(t + "leaf version 0xc0: OP_SUCCESS80 with a 6001-byte element", cat(0x50), [over], leaf=0xc0, out=out)
        spend(t + "OP_VERIF in an unexecuted branch", cat(OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_1), [], T.E_BAD_OPCODE, out=out)
        spend(t + "0xff in an unexecuted branch", cat(OP_0, OP_IF, 0xff, OP_ENDIF, OP_1), [], out=out)
        spend(t + "0xff executed", cat(OP_1, 0xff), [], T.E_BAD_OPCODE, out=out)
        spend(t + "OP_CHECKMULTISIG executed", cat(OP_1, OP_CHECKMULTISIG), [], T.E_CHECKMULTISIG, out=out)
        spend(t + "OP_CHECKMULTISIGVERIFY executed", cat(OP_1, OP_CHECKMULTISIGVERIFY), [], T.E_CHECKMULTISIG, out=out)
        spend(t + "OP_CHECKMULTISIG in an unexecuted branch", cat(OP_0, OP_IF, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_ENDIF, OP_1), [], out=out)


def gen_structure():
    g = "structure/"
    k = K()
    one = cat(P(k.pk), OP_CHECKSIG)
    ok = lambda s: [s.secp()]
    path128 = h("path", 32 * 128)
    path129 = h("path", 32 * 129)
    # P2TR control blocks.
    t = g + "p2tr: "
    spend(t + "Merkle path of 1 node", one, ok, path=path128[:32])
    spend(t + "Merkle path of 128 nodes", one, ok, path=path128)
    spend(t + "Merkle path of 129 nodes", one, ok, T.E_CONTROL_SIZE, path=path129)
    spend(t + "control block of 32 bytes", one, ok, T.E_CONTROL_SIZE, control=lambda c: c[:32])
    spend(t + "control block of 34 bytes", one, ok, T.E_CONTROL_SIZE, control=lambda c: c + b"\x00")
    spend(t + "control block of 64 bytes", one, ok, T.E_CONTROL_SIZE, path=path128[:32], control=lambda c: c[:64])
    spend(t + "control block of 1 byte (the P2MR form)", one, ok, T.E_CONTROL_SIZE, control=lambda c: c[:1])
    spend(t + "wrong Merkle path", one, ok, T.E_MISMATCH, path=path128[:32], control=lambda c: c[:-1] + bytes([c[-1] ^ 1]))
    spend(t + "leaf revealed as 0xc0, committed as 0xc2: garbage signature", one, [filler("sig", 64)], T.E_MISMATCH,
          leaf=0xc0, commit_leaf=(0xc2, one))
    spend(t + "leaf revealed as 0xc4, committed as 0xc2: no signature", one, [], T.E_MISMATCH, leaf=0xc4, commit_leaf=(0xc2, one))
    spend(t + "one witness element that is not a signature (key path)", one, [], T.E_SCHNORR_SIZE, witness=lambda w: [b"\x01"])
    spend(t + "empty witness", one, [], T.E_WITNESS_EMPTY, witness=lambda w: [])
    spend(t + "non-empty scriptSig", one, ok, T.E_MALLEATED, script_sig=b"\x00")
    # P2MR control blocks.
    t = g + "p2mr: "
    spend(t + "Merkle path of 1 node", one, ok, out="p2mr", path=path128[:32])
    spend(t + "Merkle path of 128 nodes", one, ok, out="p2mr", path=path128)
    spend(t + "Merkle path of 129 nodes", one, ok, T.E_CONTROL_SIZE, out="p2mr", path=path129)
    spend(t + "empty control block", one, ok, T.E_CONTROL_SIZE, out="p2mr", control=lambda c: b"")
    spend(t + "control block of 2 bytes", one, ok, T.E_CONTROL_SIZE, out="p2mr", control=lambda c: c + b"\x00")
    spend(t + "control block of 32 bytes", one, ok, T.E_CONTROL_SIZE, out="p2mr", path=path128[:32], control=lambda c: c[:32])
    spend(t + "control block of 34 bytes", one, ok, T.E_CONTROL_SIZE, out="p2mr", path=path128[:32], control=lambda c: c + b"\x00")
    spend(t + "control block with a Taproot internal key (33 bytes, tree of one leaf)", one, ok, T.E_MISMATCH, out="p2mr",
          control=lambda c: c + internal_key())
    spend(t + "wrong Merkle path", one, ok, T.E_MISMATCH, out="p2mr", path=path128[:32], control=lambda c: c[:-1] + bytes([c[-1] ^ 1]))
    spend(t + "control byte 0xc2 (lowest bit unset)", one, ok, T.E_P2MR_BIT, out="p2mr", control=lambda c: b"\xc2" + c[1:])
    spend(t + "control byte 0xc2 (lowest bit unset), script OP_1", cat(OP_1), [], T.E_P2MR_BIT, out="p2mr", control=lambda c: b"\xc2" + c[1:])
    spend(t + "control byte 0xc2 (lowest bit unset), OP_SUCCESS80", cat(0x50), [], T.E_P2MR_BIT, out="p2mr", control=lambda c: b"\xc2" + c[1:])
    spend(t + "control byte 0xc0 (lowest bit unset), leaf version 0xc0", cat(OP_1), [], T.E_P2MR_BIT, out="p2mr", leaf=0xc0,
          control=lambda c: b"\xc0" + c[1:])
    spend(t + "control byte 0xc4 (lowest bit unset), undefined leaf version", cat(OP_1), [], T.E_P2MR_BIT, out="p2mr", leaf=0xc4,
          control=lambda c: b"\xc4" + c[1:])
    spend(t + "control byte 0xc5, undefined leaf version 0xc4: valid unexecuted", cat(OP_RETURN), [filler("e", 6001)], out="p2mr", leaf=0xc4)
    spend(t + "leaf revealed as 0xc0, committed as 0xc2: garbage signature", one, [filler("sig", 64)], T.E_MISMATCH, out="p2mr",
          leaf=0xc0, commit_leaf=(0xc2, one))
    spend(t + "leaf revealed as 0xc4, committed as 0xc2: no signature", one, [], T.E_MISMATCH, out="p2mr", leaf=0xc4, commit_leaf=(0xc2, one))
    spend(t + "empty witness", one, [], T.E_WITNESS_EMPTY, out="p2mr", witness=lambda w: [])
    spend(t + "one witness element (the control block)", cat(OP_1), [], T.E_MISMATCH, out="p2mr", witness=lambda w: w[-1:])
    spend(t + "one witness element (a 64-byte string): there is no key path", cat(OP_1), [], T.E_MISMATCH, out="p2mr",
          witness=lambda w: [filler("sig", 64)])
    spend(t + "non-empty scriptSig", one, ok, T.E_MALLEATED, out="p2mr", script_sig=b"\x00")
    # P2MR annex.
    spend(t + "script and control block, then an annex: three elements", cat(OP_1), [], out="p2mr", annex=b"\x50")
    spend(t + "script and an annex in place of the control block: two elements", cat(OP_1), [], T.E_MISMATCH, out="p2mr",
          witness=lambda w: [w[0], b"\x50"])
    spend(t + "control block and an annex, no script: two elements", cat(OP_1), [], T.E_MISMATCH, out="p2mr",
          witness=lambda w: [w[1], b"\x50"])
    spend(t + "last element empty: not an annex, and not a control block", cat(OP_1), [], T.E_CONTROL_SIZE, out="p2mr",
          witness=lambda w: w + [b""])
    spend(t + "two annexes: only the last is removed, and the first (50) is taken as the control block", cat(OP_1), [], T.E_P2MR_BIT,
          out="p2mr", annex=b"\x50", witness=lambda w: w + [b"\x50\x01"])
    spend(t + "an element starting with 0x50 below the script is an ordinary element", cat(P(b"\x50\x01"), OP_EQUAL), [b"\x50\x01"], out="p2mr")
    spend(t + "secp256k1 key, annex signed over", one, ok, out="p2mr", annex=b"\x50\xaa")
    spend(t + "secp256k1 key, annex not signed over", one, lambda s: [s.secp(annex=None)], T.E_SCHNORR_SIG, out="p2mr", annex=b"\x50\xaa")
    spend(t + "P-521 key, annex signed over", cat(P(Q().pk), OP_CHECKSIG), lambda s: [s.p521()], out="p2mr", annex=b"\x50\xaa")
    spend(t + "SHRINCS key, annex not signed over", cat(P(U().pk), OP_CHECKSIG), lambda s: [s.shrincs(ctr=0, annex=None)], T.E_SHRINCS_SIG,
          out="p2mr", annex=b"\x50\xaa")
    # P2TR annex.
    t = g + "p2tr: "
    spend(t + "last element empty: not an annex, and not a control block", cat(OP_1), [], T.E_CONTROL_SIZE, witness=lambda w: w + [b""])
    spend(t + "two annexes: only the last is removed", cat(OP_1), [], T.E_CONTROL_SIZE, annex=b"\x50", witness=lambda w: w + [b"\x50\x01"])
    # Leaf versions.
    for lv in (0x00, 0x02, 0x66, 0x7e, 0x80, 0x84, 0x96, 0x98, 0xba, 0xbc, 0xbe, 0xc4, 0xc6, 0xfe):
        for out in ("p2tr", "p2mr"):
            spend("%s%s: leaf version 0x%02x: valid unexecuted" % (g, out, lv), cat(OP_RETURN), [filler("e", 6001)], out=out, leaf=lv)
    # P2TR with an odd and with an even output key, and a failing 0xc2 leaf.
    seen = set()
    for i in range(64):
        script = cat(P(scriptnum_encode(i + 17)), OP_DROP, P(U().pk), OP_CHECKSIG)
        parity = T.taproot_output_key(internal_key(), T.tapleaf_hash(0xc2, script))[1]
        if parity not in seen:
            seen.add(parity)
            spend("%s%s output key (control byte 0x%02x), invalid SHRINCS signature" % (t, ("even", "odd")[parity], 0xc2 | parity),
                  script, lambda s: [s.shrincs(ctr=0, kv=0)], T.E_SHRINCS_SIG)
            spend("%s%s output key (control byte 0x%02x), valid SHRINCS signature" % (t, ("even", "odd")[parity], 0xc2 | parity),
                  script, lambda s: [s.shrincs(ctr=0)])
    assert seen == {0, 1}
    # The same checks with one deployment or none.
    t = g + "flags: "
    bad = lambda s: [filler("sig", 64)]
    spend(t + "P2MR without TAPSCRIPT_C2: 0xc2 leaf is valid unexecuted", one, bad, out="p2mr", flags=NO_C2)
    spend(t + "P2MR without TAPSCRIPT_C2: control byte 0xc2 (lowest bit unset)", one, bad, T.E_P2MR_BIT, out="p2mr", flags=NO_C2,
          control=lambda c: b"\xc2" + c[1:])
    spend(t + "P2MR without TAPSCRIPT_C2: wrong Merkle path", one, bad, T.E_MISMATCH, out="p2mr", flags=NO_C2, path=path128[:32],
          control=lambda c: c[:-1] + bytes([c[-1] ^ 1]))
    spend(t + "P2MR without TAPSCRIPT_C2: 0xc0 leaf, invalid signature", one, bad, T.E_SCHNORR_SIG, out="p2mr", flags=NO_C2, leaf=0xc0)
    spend(t + "P2MR without TAPSCRIPT_C2: 0xc0 leaf, valid signature", one, ok, out="p2mr", flags=NO_C2, leaf=0xc0)
    spend(t + "P2MR without TAPSCRIPT_C2: 0xc0 leaf, 521-byte element", cat(OP_DROP, OP_1), [filler("e", 521)], T.E_PUSH_SIZE, out="p2mr",
          flags=NO_C2, leaf=0xc0)
    spend(t + "TAPSCRIPT_C2 without P2MR: any P2MR spend is valid, here with an invalid signature", one, bad, out="p2mr", flags=NO_P2MR)
    spend(t + "TAPSCRIPT_C2 without P2MR: P2MR with an empty witness", one, bad, out="p2mr", flags=NO_P2MR, witness=lambda w: [])
    spend(t + "TAPSCRIPT_C2 without P2MR: P2TR 0xc2 leaf, invalid signature", one, bad, T.E_SCHNORR_SIG, flags=NO_P2MR)
    spend(t + "TAPSCRIPT_C2 without P2MR: P2TR 0xc2 leaf, valid P-521 signature", cat(P(Q().pk), OP_CHECKSIG), lambda s: [s.p521()], flags=NO_P2MR)
    spend(t + "neither: P2TR 0xc2 leaf, invalid P-521 signature", cat(P(Q().pk), OP_CHECKSIG), [filler("sig", 132)], flags=NEITHER)
    spend(t + "neither: P2TR 0xc0 leaf with a 66-byte key, invalid signature: unknown type", cat(P(Q().pk), OP_CHECKSIG), [filler("sig", 132)],
          flags=NEITHER, leaf=0xc0)
    spend(t + "neither: P2MR with control byte 0xc2", one, bad, out="p2mr", flags=NEITHER, control=lambda c: b"\xc2" + c[1:])
    # Leaf version 0xc0 with the new key lengths, both deployments active.
    t = g + "c0: "
    for out in ("p2tr", "p2mr"):
        spend("%s%s: 48-byte key, 1-byte signature: unknown type" % (t, out), cat(P(U().pk), OP_CHECKSIG), [b"\x01"], leaf=0xc0, out=out)
        spend("%s%s: 66-byte key, 1-byte signature: unknown type" % (t, out), cat(P(Q().pk), OP_CHECKSIG), [b"\x01"], leaf=0xc0, out=out)
        spend("%s%s: 32-byte key, signature over key_version 0 and leaf version 0xc0" % (t, out), one, ok, leaf=0xc0, out=out)
        spend("%s%s: 32-byte key, signature over leaf version 0xc2 in the tapleaf hash" % (t, out), one, lambda s: [s.secp(leaf_version=0xc2)],
              T.E_SCHNORR_SIG, leaf=0xc0, out=out)


def gen_shared():
    """Large elements: results that an implementation may keep per element (hashes, truth value)."""
    g = "large/"
    import hashlib as hl
    hashes = ((0xa6, T.ripemd160), (0xa7, lambda b: hl.sha1(b).digest()), (0xa8, sha256),
              (0xa9, lambda b: T.ripemd160(sha256(b))), (0xaa, lambda b: sha256(sha256(b))))
    for n in (520, 521, 6000):
        e = filler("shared", n)
        for name, order in (("in opcode order, twice", hashes + hashes), ("in reverse opcode order, twice", hashes[::-1] * 2)):
            script = cat(*[cat(OP_DUP, op, P(fn(e)), OP_EQUALVERIFY) for op, fn in order], OP_DROP, OP_1)
            for out in ("p2tr", "p2mr"):
                spend("%s%s: %d-byte element: each hash opcode on copies, %s" % (g, out, n, name), script, [e], out=out)
        for op, fn in hashes:
            other = [f for o, f in hashes if o != op]
            script = cat(OP_DUP, OP_SHA256, OP_DROP, OP_DUP, 0xa6, OP_DROP, OP_DUP, 0xa7, OP_DROP, op, P(other[0](e)[:len(fn(e))].ljust(len(fn(e)), b"\x00")),
                         OP_EQUAL)
            if n == 521:
                spend("%s521-byte element: opcode 0x%02x after the other hashes, compared with another hash of it" % (g, op), script, [e],
                      T.E_EVAL_FALSE)
    for n in (520, 521):
        zeros, negzero, true_end, true_start = bytes(n), bytes(n - 1) + b"\x80", bytes(n - 1) + b"\x01", b"\x80" + bytes(n - 1)
        for name, e, truth in (("zero bytes", zeros, False), ("zero bytes ending in 0x80", negzero, False),
                               ("zero bytes ending in 0x01", true_end, True), ("0x80 then zero bytes", true_start, True)):
            t = "%s%d %s: " % (g, n, name)
            spend(t + "left as the result", b"", [e], None if truth else T.E_EVAL_FALSE)
            spend(t + "OP_DUP OP_VERIFY OP_VERIFY", cat(OP_DUP, OP_VERIFY, OP_VERIFY, OP_1), [e], None if truth else T.E_VERIFY)
            spend(t + "OP_IFDUP twice, depth %d" % (3 if truth else 1),
                  cat(OP_IFDUP, OP_IFDUP, OP_DEPTH, OP_3 if truth else OP_1, OP_EQUALVERIFY, bytes([OP_DROP]) * (2 if truth else 0)), [e],
                  None if truth else T.E_EVAL_FALSE)
    for n in (521, 6000):
        e = filler("equal", n)
        spend("%s%d-byte witness element equals the same bytes pushed by the script" % (g, n), cat(P(e), OP_EQUAL), [e])
        spend("%s%d-byte witness element and a push that differs in the last byte" % (g, n), cat(P(e[:-1] + bytes([e[-1] ^ 1])), OP_EQUAL), [e],
              T.E_EVAL_FALSE)
        spend("%s%d-byte element equals its copy, after hashing one of them" % (g, n), cat(OP_DUP, OP_DUP, OP_SHA256, OP_DROP, OP_EQUAL), [e])
        spend("%s%d-byte element and one a byte shorter" % (g, n), cat(P(e[:-1]), OP_EQUAL), [e], T.E_EVAL_FALSE)


GROUPS = [gen_shared, gen_budget, gen_shrincs, gen_p521, gen_secp, gen_keys, gen_checksigadd, gen_codesep, gen_limits, gen_success,
          gen_structure]


def generate():
    del VECTORS[:]
    _comments.clear()
    for fn in GROUPS:
        n = len(VECTORS)
        fn()
        sys.stderr.write("%s: %d vectors\n" % (fn.__name__, len(VECTORS) - n))
    return VECTORS


def dump(vectors) -> str:
    return "[\n" + ",\n".join(json.dumps(v) for v in vectors) + "\n]\n"


if __name__ == "__main__":
    if "--no-cache" not in sys.argv:
        cache_load()
    try:
        text = dump(generate())
    finally:
        if "--no-cache" not in sys.argv:
            cache_save()
    if "--check" in sys.argv:
        ok = open(OUT).read() == text
        print("new-vectors.json %s the generator's output" % ("matches" if ok else "DIFFERS FROM"))
        sys.exit(0 if ok else 1)
    with open(OUT, "w") as f:
        f.write(text)
    n_ok = sum("success" in v for v in VECTORS)
    print("%d vectors (%d valid, %d invalid) written to %s" % (len(VECTORS), n_ok, len(VECTORS) - n_ok, OUT))
