# SPDX-License-Identifier: CC0-1.0
"""Reference implementation of P2MR spend validation (BIP-Waystone) and of
Wayscript, the script rules for leaf version 0xc2 (BIP-Wayscript).

WARNING: This implementation is for demonstration purposes only and must not
be used in production. It is slow and not constant time.

It follows the "Specification" sections of the two documents step by step.
Every opcode of BIP342 is implemented.

The secp521r1 and SHRINCS schemes are the unmodified upstream reference
implementations in upstream/. BIP340 is implemented here.
"""

import hashlib
import importlib.util
import os

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, relpath))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


secp521r1 = _load("upstream_secp521r1", "upstream/bip-schnorr-secp521r1/reference.py")
shrincs = _load("upstream_shrincs", "upstream/bip-0363/impl/shrincs.py")


#
# Hashing and serialization.
#

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + msg)


# RIPEMD-160, for OP_RIPEMD160 and OP_HASH160. hashlib provides it only if the
# underlying library does, so it is implemented here.
_RMD_WORD_L = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RMD_WORD_R = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_RMD_ROT_L = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_RMD_ROT_R = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_RMD_K_L = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]
_RMD_K_R = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000]


def _rmd_f(rnd: int, x: int, y: int, z: int) -> int:
    if rnd == 0:
        return x ^ y ^ z
    if rnd == 1:
        return (x & y) | (~x & z)
    if rnd == 2:
        return (x | ~y) ^ z
    if rnd == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol32(x: int, n: int) -> int:
    x &= 0xffffffff
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def ripemd160(b: bytes) -> bytes:
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    padded = b + b"\x80" + bytes((55 - len(b)) % 64) + (8 * len(b)).to_bytes(8, "little")
    for off in range(0, len(padded), 64):
        x = [int.from_bytes(padded[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j // 16
            t = _rol32(al + _rmd_f(rnd, bl, cl, dl) + x[_RMD_WORD_L[j]] + _RMD_K_L[rnd], _RMD_ROT_L[j]) + el
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t & 0xffffffff
            t = _rol32(ar + _rmd_f(4 - rnd, br, cr, dr) + x[_RMD_WORD_R[j]] + _RMD_K_R[rnd], _RMD_ROT_R[j]) + er
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t & 0xffffffff
        h = [(h[1] + cl + dr) & 0xffffffff, (h[2] + dl + er) & 0xffffffff, (h[3] + el + ar) & 0xffffffff,
             (h[4] + al + br) & 0xffffffff, (h[0] + bl + cr) & 0xffffffff]
    return b"".join(v.to_bytes(4, "little") for v in h)


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_string(b: bytes) -> bytes:
    return compact_size(len(b)) + b


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def compact(self) -> int:
        n = self.read(1)[0]
        if n < 253:
            return n
        return int.from_bytes(self.read({253: 2, 254: 4, 255: 8}[n]), "little")

    def string(self) -> bytes:
        return self.read(self.compact())


#
# Transactions.
#

class TxIn:
    def __init__(self, txid: bytes, vout: int, sequence: int = 0xffffffff,
                 script_sig: bytes = b"", witness=None):
        assert len(txid) == 32
        self.txid = txid            # as serialized in the transaction
        self.vout = vout
        self.sequence = sequence
        self.script_sig = script_sig
        self.witness = list(witness) if witness else []

    def outpoint(self) -> bytes:
        return self.txid + self.vout.to_bytes(4, "little")


class TxOut:
    def __init__(self, amount: int, script_pubkey: bytes):
        self.amount = amount
        self.script_pubkey = script_pubkey

    def serialize(self) -> bytes:
        return self.amount.to_bytes(8, "little") + ser_string(self.script_pubkey)


class Tx:
    def __init__(self, version: int = 2, vin=None, vout=None, locktime: int = 0):
        self.version = version
        self.vin = list(vin) if vin else []
        self.vout = list(vout) if vout else []
        self.locktime = locktime

    def serialize(self) -> bytes:
        has_witness = any(i.witness for i in self.vin)
        out = self.version.to_bytes(4, "little")
        if has_witness:
            out += b"\x00\x01"
        out += compact_size(len(self.vin))
        for i in self.vin:
            out += i.outpoint() + ser_string(i.script_sig) + i.sequence.to_bytes(4, "little")
        out += compact_size(len(self.vout))
        for o in self.vout:
            out += o.serialize()
        if has_witness:
            for i in self.vin:
                out += ser_witness(i.witness)
        out += self.locktime.to_bytes(4, "little")
        return out

    @staticmethod
    def deserialize(data: bytes) -> "Tx":
        r = _Reader(data)
        tx = Tx(version=r.u32())
        n_in = r.compact()
        has_witness = False
        if n_in == 0:
            if r.read(1) != b"\x01":
                raise ValueError("bad segwit flag")
            has_witness = True
            n_in = r.compact()
        for _ in range(n_in):
            txid = r.read(32)
            vout = r.u32()
            script_sig = r.string()
            tx.vin.append(TxIn(txid, vout, r.u32(), script_sig))
        for _ in range(r.compact()):
            amount = r.u64()
            tx.vout.append(TxOut(amount, r.string()))
        if has_witness:
            for i in tx.vin:
                i.witness = [r.string() for _ in range(r.compact())]
        tx.locktime = r.u32()
        if r.pos != len(data):
            raise ValueError("trailing data")
        return tx


def ser_witness(witness) -> bytes:
    """The serialized witness of one input: the CompactSize number of its
    elements, followed by each element as its CompactSize length and bytes."""
    return compact_size(len(witness)) + b"".join(ser_string(e) for e in witness)


#
# BIP340.
#

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % _P == 0:
            return None
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x3 = (lam * lam - a[0] - b[0]) % _P
    return (x3, (lam * (a[0] - x3) - a[1]) % _P)


def _mul(pt, k):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        k >>= 1
    return acc


def _lift_x(x):
    if x >= _P:
        return None
    c = (pow(x, 3, _P) + 7) % _P
    y = pow(c, (_P + 1) // 4, _P)
    if y * y % _P != c:
        return None
    return (x, y if y % 2 == 0 else _P - y)


def bip340_pubkey_gen(seckey: bytes) -> bytes:
    d = int.from_bytes(seckey, "big")
    if not 1 <= d < _N:
        raise ValueError("secret key out of range")
    return _mul(_G, d)[0].to_bytes(32, "big")


def bip340_sign(msg: bytes, seckey: bytes, aux_rand: bytes) -> bytes:
    d0 = int.from_bytes(seckey, "big")
    if not 1 <= d0 < _N:
        raise ValueError("secret key out of range")
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    pt = _mul(_G, d0)
    d = d0 if pt[1] % 2 == 0 else _N - d0
    pk = pt[0].to_bytes(32, "big")
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_rand), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + pk + msg), "big") % _N
    if k0 == 0:
        raise RuntimeError("zero nonce")
    r = _mul(_G, k0)
    k = k0 if r[1] % 2 == 0 else _N - k0
    rx = r[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pk + msg), "big") % _N
    sig = rx + ((k + e * d) % _N).to_bytes(32, "big")
    if not bip340_verify(pk, msg, sig):
        raise RuntimeError("created signature does not verify")
    return sig


def bip340_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify(pk, m, sig) of BIP340."""
    if len(pubkey) != 32 or len(sig) != 64:
        raise ValueError("bad pubkey or signature length")
    pt = _lift_x(int.from_bytes(pubkey, "big"))
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if pt is None or r >= _P or s >= _N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _N
    rr = _add(_mul(_G, s), _mul(pt, _N - e))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


#
# Wrappers for the upstream schemes, in the argument order used by Wayscript.
#

def secp521r1_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify(pk, m, sig) of BIP-Schnorr-secp521r1."""
    return secp521r1.schnorr_verify(msg, pubkey, sig)


SHRINCS_CTX = b"bitcoin0"


def shrincs_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """shrincs_verify(m, sig, ctx, pk) of BIP363 with ctx = "bitcoin0"."""
    return shrincs.shrincs_verify(msg, sig, SHRINCS_CTX, pubkey)


#
# Key types.
#

# (bit mask, name, key size, signature size or None if variable, fixed cost or None)
SCHEMES = [
    (0x01, "secp256k1", 32, 64, 50),
    (0x02, "secp521r1", 66, 131, 131),
    (0x40, "SHRINCS", 48, None, None),
]
_VERIFY = {"secp256k1": bip340_verify, "secp521r1": secp521r1_verify, "SHRINCS": shrincs_verify}
DEFINED_BITS = 0x43


def is_defined_key_type(t: int) -> bool:
    """t is a defined key type if it is not 0x00 and every bit set in it is
    one of the three scheme bits."""
    return t != 0 and (t & ~DEFINED_BITS) == 0


def components(t: int):
    """The schemes of a defined key type in component order."""
    assert is_defined_key_type(t)
    return [s for s in SCHEMES if t & s[0]]


def expected_key_data_size(t: int) -> int:
    return sum(s[2] for s in components(t))


def fixed_sig_size(t: int) -> int:
    return sum(s[3] for s in components(t) if s[3] is not None)


def has_shrincs(t: int) -> bool:
    return bool(t & 0x40)


def key_type_cost(t: int, sig_size: int) -> int:
    """Cost of a check of a non-empty signature of sig_size bytes (including
    its hash type byte) against a key of type t. Unknown key types cost 0.
    The SHRINCS component costs what remains of sig after the hash type byte
    and the other components' signatures; this is not clamped at zero."""
    if not is_defined_key_type(t):
        return 0
    cost = sum(s[4] for s in components(t) if s[4] is not None)
    if has_shrincs(t):
        cost += sig_size - 1 - fixed_sig_size(t)
    return cost


#
# P2MR (BIP-Waystone).
#

WAYSCRIPT_LEAF_VERSION = 0xc2
DEFINED_LEAF_VERSIONS = {WAYSCRIPT_LEAF_VERSION}


def is_p2mr(script_pubkey: bytes) -> bool:
    """Native segwit output with version 2 and a 32-byte witness program."""
    return len(script_pubkey) == 34 and script_pubkey[0] == 0x52 and script_pubkey[1] == 0x20


def input_annex(tx: Tx, spent_outputs, index: int):
    """The annex of an input, or None. An input has an annex if it spends a
    P2MR output and its witness has at least two elements, the last of which
    starts with 0x50."""
    witness = tx.vin[index].witness
    if is_p2mr(spent_outputs[index].script_pubkey) and len(witness) >= 2 and witness[-1][:1] == b"\x50":
        return witness[-1]
    return None


def tapleaf_hash(leaf_version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_string(script))


def merkle_root(k0: bytes, merkle_path: bytes) -> bytes:
    k = k0
    for j in range(len(merkle_path) // 32):
        e = merkle_path[32 * j:32 * j + 32]
        k = tagged_hash("TapBranch", k + e) if k < e else tagged_hash("TapBranch", e + k)
    return k


def taproot_tree_helper(script_tree):
    """As in BIP-Waystone. script_tree is a (leaf_version, script) tuple or a
    list of two script trees. Returns ([((leaf_version, script), path)], root)."""
    if isinstance(script_tree, tuple):
        leaf_version, script = script_tree
        return ([((leaf_version, script), bytes())], tapleaf_hash(leaf_version, script))
    left, left_h = taproot_tree_helper(script_tree[0])
    right, right_h = taproot_tree_helper(script_tree[1])
    ret = [(l, c + right_h) for l, c in left] + [(l, c + left_h) for l, c in right]
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return (ret, tagged_hash("TapBranch", left_h + right_h))


def p2mr_output_script(script_tree) -> bytes:
    info, h = taproot_tree_helper(script_tree)
    if any(len(path) > 32 * 128 for _, path in info):
        raise ValueError("Merkle path exceeds 128 levels")
    return bytes([0x52, 0x20]) + h


#
# Signature message (BIP-Wayscript).
#

SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80
ALLOWED_HASH_TYPES = (0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def leaf_path_hash(k0: bytes, merkle_path: bytes) -> bytes:
    return tagged_hash("TapLeafPath", k0 + merkle_path)


def sha_annexes(tx: Tx, spent_outputs) -> bytes:
    data = b""
    for i in range(len(tx.vin)):
        a = input_annex(tx, spent_outputs, i)
        data += ser_string(a if a is not None else b"")
    return sha256(data)


def signature_message_fields(tx: Tx, spent_outputs, index: int, hash_type: int,
                             k0: bytes, merkle_path: bytes, pubkey: bytes, codesep_pos: int):
    """The fields of msg, in order, as a list of (name, bytes)."""
    assert hash_type in ALLOWED_HASH_TYPES
    assert len(spent_outputs) == len(tx.vin)
    anyonecanpay = (hash_type & 0x80) == SIGHASH_ANYONECANPAY
    out_type = hash_type & 3
    annex = input_annex(tx, spent_outputs, index)
    f = []
    # Control.
    f.append(("hash_type", bytes([hash_type])))
    # Transaction data.
    f.append(("nVersion", tx.version.to_bytes(4, "little")))
    f.append(("nLockTime", tx.locktime.to_bytes(4, "little")))
    if not anyonecanpay:
        f.append(("sha_prevouts", sha256(b"".join(i.outpoint() for i in tx.vin))))
        f.append(("sha_amounts", sha256(b"".join(o.amount.to_bytes(8, "little") for o in spent_outputs))))
        f.append(("sha_scriptpubkeys", sha256(b"".join(ser_string(o.script_pubkey) for o in spent_outputs))))
        f.append(("sha_sequences", sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))))
        f.append(("sha_annexes", sha_annexes(tx, spent_outputs)))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        f.append(("sha_outputs", sha256(b"".join(o.serialize() for o in tx.vout))))
    # Data about this input.
    f.append(("spend_type", bytes([2 + (1 if annex is not None else 0)])))
    if anyonecanpay:
        f.append(("outpoint", tx.vin[index].outpoint()))
        f.append(("amount", spent_outputs[index].amount.to_bytes(8, "little")))
        f.append(("scriptPubKey", ser_string(spent_outputs[index].script_pubkey)))
        f.append(("nSequence", tx.vin[index].sequence.to_bytes(4, "little")))
        if annex is not None:
            f.append(("sha_annex", sha256(ser_string(annex))))
    else:
        f.append(("input_index", index.to_bytes(4, "little")))
    # Data about this output.
    if out_type == SIGHASH_SINGLE:
        if index >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE without matching output")
        f.append(("sha_single_output", sha256(tx.vout[index].serialize())))
    # Extension.
    f.append(("leaf_path_hash", leaf_path_hash(k0, merkle_path)))
    f.append(("pubkey", pubkey))
    f.append(("codesep_pos", codesep_pos.to_bytes(4, "little")))
    return f


def signature_message(fields) -> bytes:
    """m = hash_TapSighash(0x01 || msg)."""
    return tagged_hash("TapSighash", b"\x01" + b"".join(v for _, v in fields))


def combine(m_i: bytes, sig_i: bytes) -> bytes:
    """m_{i+1} = hash_TapCombine(m_i || sig_i)."""
    return tagged_hash("TapCombine", m_i + sig_i)


#
# Script.
#

OP_0 = 0x00
OP_PUSHDATA1 = 0x4c
OP_PUSHDATA2 = 0x4d
OP_PUSHDATA4 = 0x4e
OP_1NEGATE = 0x4f
OP_1 = 0x51
OP_16 = 0x60
OP_NOP = 0x61
OP_IF = 0x63
OP_NOTIF = 0x64
OP_VERIF = 0x65
OP_VERNOTIF = 0x66
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_RETURN = 0x6a
OP_TOALTSTACK = 0x6b
OP_FROMALTSTACK = 0x6c
OP_2DROP = 0x6d
OP_2DUP = 0x6e
OP_3DUP = 0x6f
OP_2OVER = 0x70
OP_2ROT = 0x71
OP_2SWAP = 0x72
OP_IFDUP = 0x73
OP_DEPTH = 0x74
OP_DROP = 0x75
OP_DUP = 0x76
OP_NIP = 0x77
OP_OVER = 0x78
OP_PICK = 0x79
OP_ROLL = 0x7a
OP_ROT = 0x7b
OP_SWAP = 0x7c
OP_TUCK = 0x7d
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_1ADD = 0x8b
OP_1SUB = 0x8c
OP_NEGATE = 0x8f
OP_ABS = 0x90
OP_NOT = 0x91
OP_0NOTEQUAL = 0x92
OP_ADD = 0x93
OP_SUB = 0x94
OP_BOOLAND = 0x9a
OP_BOOLOR = 0x9b
OP_NUMEQUAL = 0x9c
OP_NUMEQUALVERIFY = 0x9d
OP_NUMNOTEQUAL = 0x9e
OP_LESSTHAN = 0x9f
OP_GREATERTHAN = 0xa0
OP_LESSTHANOREQUAL = 0xa1
OP_GREATERTHANOREQUAL = 0xa2
OP_MIN = 0xa3
OP_MAX = 0xa4
OP_WITHIN = 0xa5
OP_RIPEMD160 = 0xa6
OP_SHA1 = 0xa7
OP_SHA256 = 0xa8
OP_HASH160 = 0xa9
OP_HASH256 = 0xaa
OP_CODESEPARATOR = 0xab
OP_CHECKSIG = 0xac
OP_CHECKSIGVERIFY = 0xad
OP_CHECKMULTISIG = 0xae
OP_CHECKMULTISIGVERIFY = 0xaf
OP_NOP1 = 0xb0
OP_CHECKLOCKTIMEVERIFY = 0xb1
OP_CHECKSEQUENCEVERIFY = 0xb2
OP_NOP4 = 0xb3
OP_NOP5 = 0xb4
OP_NOP6 = 0xb5
OP_NOP7 = 0xb6
OP_NOP8 = 0xb7
OP_NOP9 = 0xb8
OP_NOP10 = 0xb9
OP_CHECKSIGADD = 0xba
OP_INVALIDOPCODE = 0xff

OPCODE_NAMES = {v: k for k, v in list(globals().items()) if k.startswith("OP_") and isinstance(v, int)}

# BIP342: 80, 98, 126-129, 131-134, 137-138, 141-142, 149-153, 187-254.
OP_SUCCESS = ({80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142} |
              set(range(149, 154)) | set(range(187, 255)))

MAX_PUSH_SIZE = 520           # also the threshold above which an element is a large element
MAX_INITIAL_ELEMENT_SIZE = 6000
MAX_STACK_SIZE = 1000

# Every byte value is a push, an OP_SUCCESSx or one of the named opcodes.
assert set(range(OP_PUSHDATA4 + 1)) | set(range(OP_1, OP_16 + 1)) | OP_SUCCESS | set(OPCODE_NAMES) == set(range(256))
assert not OP_SUCCESS & set(OPCODE_NAMES)

UNARY_NUMERIC = {
    OP_1ADD: lambda a: a + 1,
    OP_1SUB: lambda a: a - 1,
    OP_NEGATE: lambda a: -a,
    OP_ABS: lambda a: abs(a),
    OP_NOT: lambda a: int(a == 0),
    OP_0NOTEQUAL: lambda a: int(a != 0),
}
# a is the second element from the top, b the top element.
BINARY_NUMERIC = {
    OP_ADD: lambda a, b: a + b,
    OP_SUB: lambda a, b: a - b,
    OP_BOOLAND: lambda a, b: int(a != 0 and b != 0),
    OP_BOOLOR: lambda a, b: int(a != 0 or b != 0),
    OP_NUMEQUAL: lambda a, b: int(a == b),
    OP_NUMEQUALVERIFY: lambda a, b: int(a == b),
    OP_NUMNOTEQUAL: lambda a, b: int(a != b),
    OP_LESSTHAN: lambda a, b: int(a < b),
    OP_GREATERTHAN: lambda a, b: int(a > b),
    OP_LESSTHANOREQUAL: lambda a, b: int(a <= b),
    OP_GREATERTHANOREQUAL: lambda a, b: int(a >= b),
    OP_MIN: lambda a, b: min(a, b),
    OP_MAX: lambda a, b: max(a, b),
}
HASH_OPCODES = {
    OP_RIPEMD160: ripemd160,
    OP_SHA1: lambda b: hashlib.sha1(b).digest(),
    OP_SHA256: sha256,
    OP_HASH160: lambda b: ripemd160(sha256(b)),
    OP_HASH256: lambda b: sha256(sha256(b)),
}

LOCKTIME_THRESHOLD = 500000000              # BIP65
SEQUENCE_FINAL = 0xffffffff
SEQUENCE_LOCKTIME_DISABLE_FLAG = 1 << 31    # BIP68, BIP112
SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
SEQUENCE_LOCKTIME_MASK = 0x0000ffff


def push_data(data: bytes) -> bytes:
    """A push of data with the shortest direct push opcode (no OP_n)."""
    n = len(data)
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xff:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xffff:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    return bytes([OP_PUSHDATA4]) + n.to_bytes(4, "little") + data


def scriptnum_encode(n: int) -> bytes:
    if n == 0:
        return b""
    neg = n < 0
    a = abs(n)
    out = bytearray()
    while a:
        out.append(a & 0xff)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def scriptnum_decode(b: bytes, max_size: int = 4) -> int:
    """CScriptNum of at most max_size bytes. Minimal encoding is not required
    at consensus (MINIMALDATA is a policy rule)."""
    if len(b) > max_size:
        raise ScriptFailure("NUM_OVERFLOW")
    if not b:
        return 0
    n = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(n & ~(0x80 << (8 * (len(b) - 1))))
    return n


def cast_to_bool(b: bytes) -> bool:
    for i, c in enumerate(b):
        if c != 0:
            return not (i == len(b) - 1 and c == 0x80)
    return False


class ScriptFailure(Exception):
    """Validation of the input fails for the given reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Success(Exception):
    def __init__(self, reason: str):
        self.reason = reason


def decode_script(script: bytes):
    """Decode a script into a list of (opcode, pushed data or None).
    Raises _Success("OP_SUCCESS") when an OP_SUCCESSx is encountered and
    ScriptFailure when a push extends past the end of the script, whichever
    comes first."""
    ops = []
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        if op in OP_SUCCESS:
            raise _Success("OP_SUCCESS")
        data = None
        if op <= OP_PUSHDATA4:
            if op < OP_PUSHDATA1:
                n = op
            else:
                width = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}[op]
                if pos + width > len(script):
                    raise ScriptFailure("BAD_OPCODE")
                n = int.from_bytes(script[pos:pos + width], "little")
                pos += width
            if pos + n > len(script):
                raise ScriptFailure("BAD_OPCODE")
            data = script[pos:pos + n]
            pos += n
        ops.append((op, data))
    return ops


def _is_large(e: bytes) -> bool:
    return len(e) > MAX_PUSH_SIZE


class _Interpreter:
    def __init__(self, tx, spent_outputs, index, k0, merkle_path, budget, trace):
        self.tx = tx
        self.spent_outputs = spent_outputs
        self.index = index
        self.k0 = k0
        self.merkle_path = merkle_path
        self.budget = budget
        self.trace = trace
        self.codesep_pos = 0xffffffff
        self.stack = []
        self.alt = []

    def need(self, n):
        if len(self.stack) < n:
            raise ScriptFailure("STACK_UNDERFLOW")

    def no_large(self, *elements):
        """Large-element rule: the opcode reads or copies these elements."""
        if any(_is_large(e) for e in elements):
            raise ScriptFailure("LARGE_ELEMENT")

    def check_signature(self, opname, pos, pubkey, sig) -> bool:
        """Steps 1 to 4 of the signature opcodes. Returns whether the check
        is successful (sig is not empty); raises ScriptFailure on "fail"."""
        entry = {"opcode": opname, "opcode_pos": pos, "pubkey": pubkey.hex(), "sig_size": len(sig)}
        self.trace["sig_checks"].append(entry)
        try:
            # 1. If pubkey is empty, fail.
            if len(pubkey) == 0:
                raise ScriptFailure("PUBKEY_EMPTY")
            # 2. Budget.
            t = pubkey[0]
            key_data = pubkey[1:]
            defined = is_defined_key_type(t)
            entry["key_type"] = "0x%02x" % t
            entry["key_type_defined"] = defined
            if sig:
                cost = key_type_cost(t, len(sig))
                self.budget -= cost
                entry["cost"] = cost
                entry["budget_after"] = self.budget
                if self.budget < 0:
                    raise ScriptFailure("SIGOPS_BUDGET")
            # 3. Defined key type and non-empty signature.
            if defined and sig:
                if len(key_data) != expected_key_data_size(t):
                    raise ScriptFailure("KEY_DATA_SIZE")
                hash_type = sig[-1]
                sig_body = sig[:-1]
                entry["hash_type"] = "0x%02x" % hash_type
                if hash_type not in ALLOWED_HASH_TYPES:
                    raise ScriptFailure("HASH_TYPE")
                if hash_type & 3 == SIGHASH_SINGLE and self.index >= len(self.tx.vout):
                    raise ScriptFailure("SIGHASH_SINGLE_NO_OUTPUT")
                fields = signature_message_fields(
                    self.tx, self.spent_outputs, self.index, hash_type,
                    self.k0, self.merkle_path, pubkey, self.codesep_pos)
                m = signature_message(fields)
                entry["msg_fields"] = {name: value.hex() for name, value in fields}
                entry["msg"] = b"".join(v for _, v in fields).hex()
                entry["m"] = m.hex()
                comps = components(t)
                fixed = fixed_sig_size(t)
                if len(sig_body) < fixed or (not has_shrincs(t) and len(sig_body) > fixed):
                    raise ScriptFailure("SIG_BODY_SIZE")
                entry["components"] = []
                key_off = 0
                sig_off = 0
                m_i = m
                all_valid = True
                for n, (_, name, key_size, sig_size, _) in enumerate(comps):
                    pk_i = key_data[key_off:key_off + key_size]
                    key_off += key_size
                    if sig_size is None:
                        sig_size = len(sig_body) - sig_off   # SHRINCS is last: the remainder
                    sig_i = sig_body[sig_off:sig_off + sig_size]
                    valid = _VERIFY[name](pk_i, m_i, sig_i)
                    entry["components"].append({
                        "scheme": name, "pubkey": pk_i.hex(), "sig_offset": sig_off,
                        "sig_size": sig_size, "m_i": m_i.hex(), "valid": valid})
                    all_valid = all_valid and valid
                    sig_off += sig_size
                    if n + 1 < len(comps):
                        m_i = combine(m_i, sig_i)
                assert key_off == len(key_data) and sig_off == len(sig_body)
                if not all_valid:
                    raise ScriptFailure("SIG_VERIFY")
            # 4. Unknown key type and non-empty signature: treated as successful.
        except ScriptFailure as e:
            entry["result"] = "fail: " + e.reason
            raise
        # 5. An empty sig is a failed check, a non-empty sig a successful one.
        entry["result"] = "successful check" if sig else "failed check"
        return bool(sig)

    def check_lock_time(self, lock_time: int) -> bool:
        """BIP65."""
        tx_lock_time = self.tx.locktime
        if (tx_lock_time < LOCKTIME_THRESHOLD) != (lock_time < LOCKTIME_THRESHOLD):
            return False
        if lock_time > tx_lock_time:
            return False
        return self.tx.vin[self.index].sequence != SEQUENCE_FINAL

    def check_sequence(self, sequence: int) -> bool:
        """BIP112. sequence does not have the disable flag set."""
        tx_sequence = self.tx.vin[self.index].sequence
        if self.tx.version < 2:
            return False
        if tx_sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG:
            return False
        mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK
        if (tx_sequence & mask < SEQUENCE_LOCKTIME_TYPE_FLAG) != (sequence & mask < SEQUENCE_LOCKTIME_TYPE_FLAG):
            return False
        return sequence & mask <= tx_sequence & mask

    def run(self, ops):
        st = self.stack
        # One entry per open OP_IF/OP_NOTIF: whether its current branch is
        # selected. An opcode is executed if every entry is True.
        cond = []
        for pos, (op, data) in enumerate(ops):
            name = OPCODE_NAMES.get(op, "0x%02x" % op)
            executed = all(cond)
            # Rules that apply to every decoded opcode, executed or not.
            if data is not None and len(data) > MAX_PUSH_SIZE:
                raise ScriptFailure("PUSH_SIZE")
            if op in (OP_VERIF, OP_VERNOTIF):
                raise ScriptFailure("BAD_OPCODE")
            # Conditionals.
            if op in (OP_IF, OP_NOTIF):
                selected = False
                if executed:
                    if not st:
                        raise ScriptFailure("UNBALANCED_CONDITIONAL")
                    self.no_large(st[-1])
                    # BIP342: the argument must be exactly the empty vector or 0x01.
                    if st[-1] not in (b"", b"\x01"):
                        raise ScriptFailure("MINIMALIF")
                    selected = (st.pop() == b"\x01") == (op == OP_IF)
                cond.append(selected)
            elif op == OP_ELSE:
                if not cond:
                    raise ScriptFailure("UNBALANCED_CONDITIONAL")
                cond[-1] = not cond[-1]
            elif op == OP_ENDIF:
                if not cond:
                    raise ScriptFailure("UNBALANCED_CONDITIONAL")
                cond.pop()
            elif not executed:
                pass
            # Pushes.
            elif data is not None:
                st.append(data)
            elif op == OP_1NEGATE:
                st.append(scriptnum_encode(-1))
            elif OP_1 <= op <= OP_16:
                st.append(scriptnum_encode(op - OP_1 + 1))
            # Opcodes without operands.
            elif op in (OP_NOP, OP_NOP1, OP_NOP4, OP_NOP5, OP_NOP6, OP_NOP7, OP_NOP8, OP_NOP9, OP_NOP10):
                pass
            elif op == OP_RETURN:
                raise ScriptFailure("OP_RETURN")
            elif op == OP_INVALIDOPCODE:
                raise ScriptFailure("BAD_OPCODE")
            elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
                raise ScriptFailure("DISABLED_OPCODE")
            elif op == OP_CODESEPARATOR:
                self.codesep_pos = pos
            elif op == OP_DEPTH:
                st.append(scriptnum_encode(len(st)))
            # Stack opcodes. Large-element table: "none".
            elif op == OP_TOALTSTACK:
                self.need(1)
                self.alt.append(st.pop())
            elif op == OP_FROMALTSTACK:
                if not self.alt:
                    raise ScriptFailure("STACK_UNDERFLOW")
                st.append(self.alt.pop())
            elif op == OP_DROP:
                self.need(1)
                st.pop()
            elif op == OP_2DROP:
                self.need(2)
                st.pop()
                st.pop()
            elif op == OP_NIP:
                self.need(2)
                del st[-2]
            elif op == OP_SWAP:
                self.need(2)
                st[-1], st[-2] = st[-2], st[-1]
            elif op == OP_ROT:
                self.need(3)
                st.append(st.pop(-3))
            elif op == OP_2SWAP:
                # x1 x2 x3 x4 -> x3 x4 x1 x2
                self.need(4)
                st[-4:] = st[-2:] + st[-4:-2]
            elif op == OP_2ROT:
                # x1 x2 x3 x4 x5 x6 -> x3 x4 x5 x6 x1 x2
                self.need(6)
                st[-6:] = st[-4:] + st[-6:-4]
            # Stack opcodes that copy.
            elif op == OP_TUCK:
                self.need(2)
                self.no_large(st[-1])
                st.insert(-2, st[-1])
            elif op == OP_OVER:
                self.need(2)
                self.no_large(st[-2])
                st.append(st[-2])
            elif op == OP_2OVER:
                # x1 x2 x3 x4 -> x1 x2 x3 x4 x1 x2
                self.need(4)
                self.no_large(st[-3], st[-4])
                st.extend(st[-4:-2])
            elif op in (OP_PICK, OP_ROLL):
                self.need(2)
                self.no_large(st[-1])
                n = scriptnum_decode(st.pop())
                if n < 0 or n >= len(st):
                    raise ScriptFailure("STACK_UNDERFLOW")
                if op == OP_PICK:
                    self.no_large(st[-1 - n])
                    st.append(st[-1 - n])
                else:
                    st.append(st.pop(-1 - n))
            # Any other opcode: any operand.
            elif op == OP_DUP:
                self.need(1)
                self.no_large(st[-1])
                st.append(st[-1])
            elif op == OP_2DUP:
                self.need(2)
                self.no_large(st[-1], st[-2])
                st.extend(st[-2:])
            elif op == OP_3DUP:
                self.need(3)
                self.no_large(st[-1], st[-2], st[-3])
                st.extend(st[-3:])
            elif op == OP_IFDUP:
                self.need(1)
                self.no_large(st[-1])
                if cast_to_bool(st[-1]):
                    st.append(st[-1])
            elif op == OP_VERIFY:
                self.need(1)
                self.no_large(st[-1])
                if not cast_to_bool(st[-1]):
                    raise ScriptFailure("VERIFY")
                st.pop()
            elif op == OP_SIZE:
                # Exempt from the large-element rule.
                self.need(1)
                st.append(scriptnum_encode(len(st[-1])))
            elif op in (OP_EQUAL, OP_EQUALVERIFY):
                self.need(2)
                self.no_large(st[-1], st[-2])
                b = st.pop()
                a = st.pop()
                if op == OP_EQUAL:
                    st.append(b"\x01" if a == b else b"")
                elif a != b:
                    raise ScriptFailure("EQUALVERIFY")
            elif op in UNARY_NUMERIC:
                self.need(1)
                self.no_large(st[-1])
                a = scriptnum_decode(st[-1])
                st.pop()
                st.append(scriptnum_encode(UNARY_NUMERIC[op](a)))
            elif op in BINARY_NUMERIC:
                self.need(2)
                self.no_large(st[-1], st[-2])
                a = scriptnum_decode(st[-2])
                b = scriptnum_decode(st[-1])
                st.pop()
                st.pop()
                result = BINARY_NUMERIC[op](a, b)
                if op != OP_NUMEQUALVERIFY:
                    st.append(scriptnum_encode(result))
                elif not result:
                    raise ScriptFailure("NUMEQUALVERIFY")
            elif op == OP_WITHIN:
                # x min max -> min <= x < max
                self.need(3)
                self.no_large(st[-1], st[-2], st[-3])
                x = scriptnum_decode(st[-3])
                lo = scriptnum_decode(st[-2])
                hi = scriptnum_decode(st[-1])
                del st[-3:]
                st.append(b"\x01" if lo <= x < hi else b"")
            elif op in HASH_OPCODES:
                self.need(1)
                self.no_large(st[-1])
                st.append(HASH_OPCODES[op](st.pop()))
            elif op == OP_CHECKLOCKTIMEVERIFY:
                # BIP65: the operand is a number of up to 5 bytes and stays on the stack.
                self.need(1)
                self.no_large(st[-1])
                lock_time = scriptnum_decode(st[-1], 5)
                if lock_time < 0:
                    raise ScriptFailure("NEGATIVE_LOCKTIME")
                if not self.check_lock_time(lock_time):
                    raise ScriptFailure("UNSATISFIED_LOCKTIME")
            elif op == OP_CHECKSEQUENCEVERIFY:
                # BIP112: as above; an operand with the disable flag set makes the opcode a NOP.
                self.need(1)
                self.no_large(st[-1])
                sequence = scriptnum_decode(st[-1], 5)
                if sequence < 0:
                    raise ScriptFailure("NEGATIVE_LOCKTIME")
                if not sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG and not self.check_sequence(sequence):
                    raise ScriptFailure("UNSATISFIED_LOCKTIME")
            # Signature opcodes: exempt from the large-element rule.
            elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                self.need(2)
                pubkey = st.pop()
                sig = st.pop()
                success = self.check_signature(name, pos, pubkey, sig)
                if op == OP_CHECKSIGVERIFY:
                    if not success:
                        raise ScriptFailure("CHECKSIGVERIFY")
                else:
                    st.append(b"\x01" if success else b"")
            elif op == OP_CHECKSIGADD:
                self.need(3)
                count = scriptnum_decode(st[-2])
                pubkey = st.pop()
                st.pop()
                sig = st.pop()
                success = self.check_signature(name, pos, pubkey, sig)
                st.append(scriptnum_encode(count + 1 if success else count))
            else:
                raise AssertionError("unreachable")
            if len(st) + len(self.alt) > MAX_STACK_SIZE:
                raise ScriptFailure("STACK_SIZE")
        if cond:
            raise ScriptFailure("UNBALANCED_CONDITIONAL")


def execute_wayscript(tx, spent_outputs, index, script, k0, merkle_path, initial_stack, trace):
    """BIP342 from opcode decoding on, with the changes of BIP-Wayscript.
    Raises ScriptFailure on failure and _Success on OP_SUCCESSx."""
    # BIP342 step 2: decode; OP_SUCCESSx succeeds before any later rule.
    ops = decode_script(script)
    # BIP342 step 3, with 6000 bytes in place of the 520-byte element limit.
    if len(initial_stack) > MAX_STACK_SIZE:
        raise ScriptFailure("STACK_SIZE")
    if any(len(e) > MAX_INITIAL_ELEMENT_SIZE for e in initial_stack):
        raise ScriptFailure("INITIAL_STACK_ELEMENT_SIZE")
    # BIP342 step 4. The budget starts at the size of the serialized witness.
    budget = len(ser_witness(tx.vin[index].witness))
    trace["budget_start"] = budget
    trace["sig_checks"] = []
    interp = _Interpreter(tx, spent_outputs, index, k0, merkle_path, budget, trace)
    interp.stack = list(initial_stack)
    interp.run(ops)
    # BIP342 step 5.
    if len(interp.stack) != 1:
        raise ScriptFailure("CLEANSTACK")
    if not cast_to_bool(interp.stack[0]):
        raise ScriptFailure("EVAL_FALSE")


def validate_p2mr_input(tx: Tx, spent_outputs, index: int) -> dict:
    """Validate the spend of the P2MR output spent_outputs[index] by input
    index of tx. Returns {"valid": bool, "reason": str, "trace": dict}.

    reason is "SCRIPT", "UNDEFINED_LEAF_VERSION" or "OP_SUCCESS" for a valid
    spend, and the name of the failed rule otherwise."""
    if len(spent_outputs) != len(tx.vin):
        raise ValueError("one spent output is needed for every input")
    r = spent_outputs[index].script_pubkey
    if not is_p2mr(r):
        raise NotImplementedError("the spent output is not a P2MR output")
    if tx.vin[index].script_sig:
        # BIP141: the scriptSig of a native witness program spend must be empty.
        return {"valid": False, "reason": "SCRIPTSIG_NOT_EMPTY", "trace": {}}
    r = r[2:]
    trace = {}
    try:
        stack = list(tx.vin[index].witness)
        # If there are at least two witness elements, and the first byte of
        # the top element is 0x50, this element is the annex and is removed.
        annex = None
        if len(stack) >= 2 and stack[-1][:1] == b"\x50":
            annex = stack.pop()
        assert annex == input_annex(tx, spent_outputs, index)
        trace["annex_present"] = annex is not None
        # Fail if the witness stack is empty or has only 1 element.
        if len(stack) < 2:
            raise ScriptFailure("WITNESS_TOO_FEW_ELEMENTS")
        # The control block must have length 1 + 32m, 0 <= m <= 128.
        c = stack.pop()
        if len(c) % 32 != 1 or len(c) > 1 + 32 * 128:
            raise ScriptFailure("CONTROL_BLOCK_SIZE")
        s = stack.pop()
        v = c[0]
        k0 = tapleaf_hash(v, s)
        trace["leaf_version"] = "0x%02x" % v
        trace["leaf_hash"] = k0.hex()
        km = merkle_root(k0, c[1:])
        trace["merkle_root"] = km.hex()
        if km != r:
            raise ScriptFailure("MERKLE_ROOT_MISMATCH")
        # If the leaf version is undefined, succeed with no further execution.
        if v not in DEFINED_LEAF_VERSIONS:
            raise _Success("UNDEFINED_LEAF_VERSION")
        execute_wayscript(tx, spent_outputs, index, s, k0, c[1:], stack, trace)
    except ScriptFailure as e:
        return {"valid": False, "reason": e.reason, "trace": trace}
    except _Success as e:
        return {"valid": True, "reason": e.reason, "trace": trace}
    return {"valid": True, "reason": "SCRIPT", "trace": trace}


#
# Self-tests of the signature schemes.
#

def _selftest() -> bool:
    import contextlib
    import csv
    import io

    ok = True

    # RIPEMD-160: vectors of the RIPEMD-160 publication, and hashlib where it has the function.
    rmd = [(b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
           (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
           (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
           (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
           (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
           (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
           (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb")]
    good = all(ripemd160(msg).hex() == digest for msg, digest in rmd)
    try:
        for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 520):
            msg = bytes(i % 251 for i in range(n))
            good = good and hashlib.new("ripemd160", msg).digest() == ripemd160(msg)
        note = ", compared with hashlib"
    except ValueError:
        note = ""
    print("RIPEMD-160: %d vectors %s%s" % (len(rmd), "passed" if good else "FAILED", note))
    ok = ok and good

    # BIP340: official test vectors.
    n = 0
    with open(os.path.join(_HERE, "upstream/bip-0340/test-vectors.csv"), newline="") as f:
        rows = list(csv.reader(f))[1:]
    for index, seckey, pubkey, aux, msg, sig, result, _comment in rows:
        pubkey, msg, sig = bytes.fromhex(pubkey), bytes.fromhex(msg), bytes.fromhex(sig)
        good = True
        if seckey:
            good = good and bip340_pubkey_gen(bytes.fromhex(seckey)) == pubkey
            good = good and bip340_sign(msg, bytes.fromhex(seckey), bytes.fromhex(aux)) == sig
        good = good and bip340_verify(pubkey, msg, sig) == (result == "TRUE")
        if not good:
            print("BIP340 vector %s failed" % index)
            ok = False
        n += 1
    print("BIP340: %d vectors checked" % n)

    # secp521r1: upstream self-test, then the upstream vectors through the wrapper.
    base = os.path.join(_HERE, "upstream/bip-schnorr-secp521r1")
    with contextlib.redirect_stdout(io.StringIO()):
        up = secp521r1.test_vectors("Schnorr", os.path.join(base, "test-vectors.csv"), secp521r1.schnorr_pubkey_gen,
                                    secp521r1.schnorr_sign, secp521r1.schnorr_verify)
        up = secp521r1.test_point_vectors(os.path.join(base, "point-test-vectors.csv")) and up
    print("secp521r1: upstream self-test %s" % ("passed" if up else "FAILED"))
    ok = ok and up
    n = 0
    with open(os.path.join(base, "test-vectors.csv"), newline="") as f:
        rows = list(csv.reader(f))[1:]
    for index, _seckey, pubkey, _cxof, _aux, msg, sig, result, _comment in rows:
        if not pubkey:
            continue    # secret key validation vector, nothing to verify
        if secp521r1_verify(bytes.fromhex(pubkey), bytes.fromhex(msg), bytes.fromhex(sig)) != (result == "TRUE"):
            print("secp521r1 vector %s failed through the wrapper" % index)
            ok = False
        n += 1
    print("secp521r1: %d of %d vectors have a verification case, all checked through the wrapper" % (n, len(rows)))

    # SHRINCS: upstream has no test vectors; check sizes and round trips.
    S = shrincs
    checks = [
        S.SHRINCS_SF_SIGNATURE_SIZE_MIN == 548,
        S.SHRINCS_SL_SIGNATURE_SIZE == 5777,
        1 + sum(s[2] for s in SCHEMES) == 147,               # largest defined key
        1 + fixed_sig_size(0x03) == 196,                     # largest signature without SHRINCS
        1 + fixed_sig_size(0x43) + S.SHRINCS_SL_SIGNATURE_SIZE == 5973,
    ]
    msg = sha256(b"selftest")
    for structure in ((S.FXMSS_SHAPE_UNBALANCED, 3), (S.FXMSS_SHAPE_BALANCED, 3)):
        sk, pk = S.shrincs_keygen(sha256(b"k0") + sha256(b"k1")[:16], bytes(structure))
        sk2, pk2 = S.shrincs_keygen(sha256(b"k2") + sha256(b"k3")[:16], bytes(structure))
        for state_ctr in (0, 2, None):
            sig = S.shrincs_sign(msg, SHRINCS_CTX, sk, state_ctr, None)
            checks += [
                shrincs_verify(pk, msg, sig),
                not shrincs_verify(pk2, msg, sig),
                not shrincs_verify(pk, sha256(msg), sig),
                not shrincs_verify(pk, msg, sig[:-1]),
                not shrincs_verify(pk, msg, sig + b"\x00"),
                not shrincs_verify(pk, msg, sig[:20] + bytes([sig[20] ^ 1]) + sig[21:]),
                not S.shrincs_verify(msg, sig, b"", pk),
                (len(sig) == S.SHRINCS_SL_SIGNATURE_SIZE) == (state_ctr is None),
            ]
    print("SHRINCS: %d of %d checks passed" % (sum(checks), len(checks)))
    ok = ok and all(checks)
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)
