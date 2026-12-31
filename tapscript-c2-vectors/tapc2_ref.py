# SPDX-License-Identifier: CC0-1.0
"""Validation of one transaction input that spends a P2TR (BIP341) or P2MR
(BIP360) output, with the script rules of BIP342 for leaf version 0xc0 and of
bip-tapscript-c2 for leaf version 0xc2.

Written from the text of the documents, not from the Bitcoin Core branch that
bip-tapscript-c2 names as its reference implementation. Where the documents
are silent (rules inherited from BIP141 script execution), it follows the
behaviour of Bitcoin Core for tapscript; README.md lists these places.

WARNING: for demonstration only. Slow and not constant time.

SHRINCS and P-521 Schnorr verification are the unmodified reference
implementations in upstream/. BIP340 is implemented here.

verify_input() returns a Result: ok, err (the script error string Bitcoin
Core is expected to give, "No error" if ok), and a trace of signature checks.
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


p521 = _load("upstream_p521", "upstream/bip-p521-schnorr/reference.py")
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

MAX_ELEMENT_SIZE_BIP342 = 520
MAX_ELEMENT_SIZE_C2 = 6000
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


def cast_to_bool(b: bytes) -> bool:
    for i, c in enumerate(b):
        if c != 0:
            return not (i == len(b) - 1 and c == 0x80)
    return False



#
# Errors. The values are Bitcoin Core's script error strings.
#

E_OK = "No error"
E_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
E_VERIFY = "Script failed an OP_VERIFY operation"
E_EQUALVERIFY = "Script failed an OP_EQUALVERIFY operation"
E_CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation"
E_NUMEQUALVERIFY = "Script failed an OP_NUMEQUALVERIFY operation"
E_PUSH_SIZE = "Push value size limit exceeded"
E_STACK_SIZE = "Stack size limit exceeded"
E_BAD_OPCODE = "Opcode missing or not understood"
E_STACK_OP = "Operation not valid with the current stack size"
E_ALTSTACK_OP = "Operation not valid with the current altstack size"
E_OP_RETURN = "OP_RETURN was encountered"
E_UNBALANCED = "Invalid OP_IF construction"
E_NEG_LOCKTIME = "Negative locktime"
E_LOCKTIME = "Locktime requirement not satisfied"
E_CLEANSTACK = "Stack size must be exactly one after execution"
E_WITNESS_EMPTY = "Witness program was passed an empty witness"
E_MISMATCH = "Witness program hash mismatch"
E_MALLEATED = "Witness requires empty scriptSig"
E_SCHNORR_SIZE = "Invalid Schnorr signature size"
E_SCHNORR_HASHTYPE = "Invalid Schnorr signature hash type"
E_SCHNORR_SIG = "Invalid Schnorr signature"
E_SHRINCS_SIZE = "Invalid SHRINCS signature size"
E_SHRINCS_HASHTYPE = "Invalid SHRINCS signature hash type"
E_SHRINCS_SIG = "Invalid SHRINCS signature"
E_P521_SIZE = "Invalid P-521 signature size"
E_P521_HASHTYPE = "Invalid P-521 signature hash type"
E_P521_SIG = "Invalid P-521 signature"
E_CONTROL_SIZE = "Invalid Taproot control block size"
E_WEIGHT = "Too much signature validation relative to witness weight"
E_CHECKMULTISIG = "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
E_MINIMALIF = "OP_IF/NOTIF argument must be minimal in tapscript"
E_EMPTY_PUBKEY = "Empty public key in tapscript"
E_P2MR_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
E_SCRIPTNUM = "Script number overflowed or is non-minimally encoded"


class ScriptFailure(Exception):
    """Validation of the input fails."""

    def __init__(self, err: str):
        super().__init__(err)
        self.err = err


class _Success(Exception):
    """Validation of the input succeeds without (further) execution."""


class Result:
    def __init__(self, ok: bool, err: str, trace: dict):
        self.ok = ok
        self.err = err
        self.trace = trace

    def __repr__(self):
        return "Result(%r, %r)" % (self.ok, self.err)


def scriptnum_decode(b: bytes, max_size: int = 4) -> int:
    """CScriptNum of at most max_size bytes. Minimal encoding is not required
    at consensus (MINIMALDATA is a policy rule)."""
    if len(b) > max_size:
        raise ScriptFailure(E_SCRIPTNUM)
    if not b:
        return 0
    n = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(n & ~(0x80 << (8 * (len(b) - 1))))
    return n


#
# Signature schemes, in the argument order (pk, msg, sig).
#

SHRINCS_CTX = b"bitcoin/tapscript"
assert len(SHRINCS_CTX) == 17

# Results of signature verification, kept between calls: (scheme, pk, msg, sig) -> bool.
VERIFY_CACHE = {}


def _cached(scheme, fn, pk, msg, sig):
    key = (scheme, pk, msg, sig)
    if key not in VERIFY_CACHE:
        VERIFY_CACHE[key] = bool(fn(pk, msg, sig))
    return VERIFY_CACHE[key]


def verify_secp256k1(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return _cached("secp256k1", bip340_verify, pk, msg, sig)


def verify_p521(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """bip-p521-schnorr Verify. A pk that does not decode to a point fails."""
    return _cached("p521", lambda p, m, s: p521.verify(m, p, s), pk, msg, sig)


def verify_shrincs(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """shrincs_verify(msg, sig, ctx, pk) of BIP363."""
    return _cached("shrincs/" + SHRINCS_CTX.hex(), lambda p, m, s: shrincs.shrincs_verify(m, s, SHRINCS_CTX, p) is True,
                   pk, msg, sig)


#
# Public key types of bip-tapscript-c2.
#

KEY_VERSION_SECP256K1 = 0x00
KEY_VERSION_SHRINCS = 0x03
KEY_VERSION_P521 = 0x04

COST_SECP256K1 = 50
COST_SHRINCS_STATEFUL = 250
COST_SHRINCS_STATELESS = 1000
COST_P521 = 201
COST_UNKNOWN = 50

SHRINCS_STATELESS_INDICATOR = 255
SHRINCS_STATELESS_SIZE = 5777


def shrincs_signature_size(indicator: int) -> int:
    """S of step 5 of the signature check."""
    if indicator == SHRINCS_STATELESS_INDICATOR:
        return SHRINCS_STATELESS_SIZE
    depth = 255 - indicator
    return 1 + 16 + (min(depth, 32) + 7) // 8 + 2 + 512 + 16 * depth


#
# BIP341.
#

LEAF_TAPSCRIPT = 0xc0
LEAF_TAPSCRIPT_C2 = 0xc2
ANNEX_TAG = 0x50
MAX_MERKLE_PATH = 128

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80
VALID_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def tapleaf_hash(leaf_version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_string(script))


def merkle_root(k0: bytes, path: bytes) -> bytes:
    k = k0
    for j in range(len(path) // 32):
        e = path[32 * j:32 * j + 32]
        k = tagged_hash("TapBranch", k + e if k < e else e + k)
    return k


def taproot_output_key(internal_key: bytes, root: bytes):
    """(x coordinate, parity) of the output key Q = P + int(hash_TapTweak(p || root))G,
    or None if p is not a valid x coordinate or the tweak is out of range."""
    pt = _lift_x(int.from_bytes(internal_key, "big"))
    t = int.from_bytes(tagged_hash("TapTweak", internal_key + root), "big")
    if pt is None or t >= _N:
        return None
    q = _add(pt, _mul(_G, t))
    if q is None:
        return None
    return q[0].to_bytes(32, "big"), q[1] & 1


def sig_msg(tx, prevouts, index: int, hash_type: int, annex, ext: bytes):
    """hash_TapSighash(0x00 || SigMsg(hash_type, ext_flag) || ext) of BIP341, with
    ext_flag = 1 if ext is not None. Returns None where BIP341 fails the computation."""
    if hash_type not in VALID_HASH_TYPES:
        return None
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    acp = hash_type & SIGHASH_ANYONECANPAY
    m = bytes([hash_type]) + tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(i.outpoint() for i in tx.vin))
        m += sha256(b"".join(o.amount.to_bytes(8, "little") for o in prevouts))
        m += sha256(b"".join(ser_string(o.script_pubkey) for o in prevouts))
        m += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    if out_type == SIGHASH_ALL:
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    m += bytes([(2 if ext is not None else 0) + (1 if annex is not None else 0)])
    if acp:
        m += tx.vin[index].outpoint() + prevouts[index].serialize() + tx.vin[index].sequence.to_bytes(4, "little")
    else:
        m += index.to_bytes(4, "little")
    if annex is not None:
        m += sha256(ser_string(annex))
    if out_type == SIGHASH_SINGLE:
        if index >= len(tx.vout):
            return None
        m += sha256(tx.vout[index].serialize())
    if ext is not None:
        m += ext
    return tagged_hash("TapSighash", b"\x00" + m)


#
# Script execution: BIP342, and bip-tapscript-c2 if c2 is set.
#

def decode_script(script: bytes):
    """Decode a script into a list of (opcode, pushed data or None). Raises
    _Success when an OP_SUCCESSx is encountered and ScriptFailure when a push
    extends past the end of the script, whichever comes first."""
    ops = []
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        if op in OP_SUCCESS:
            raise _Success()
        data = None
        if op <= OP_PUSHDATA4:
            if op < OP_PUSHDATA1:
                n = op
            else:
                width = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}[op]
                if pos + width > len(script):
                    raise ScriptFailure(E_BAD_OPCODE)
                n = int.from_bytes(script[pos:pos + width], "little")
                pos += width
            if pos + n > len(script):
                raise ScriptFailure(E_BAD_OPCODE)
            data = script[pos:pos + n]
            pos += n
        ops.append((op, data))
    return ops


class _Interpreter:
    def __init__(self, tx, prevouts, index, annex, leaf_hash, budget, c2, flags, trace):
        self.tx = tx
        self.prevouts = prevouts
        self.index = index
        self.annex = annex
        self.leaf_hash = leaf_hash
        self.budget = budget
        self.c2 = c2
        self.flags = flags
        self.trace = trace
        self.max_element = MAX_ELEMENT_SIZE_C2 if c2 else MAX_ELEMENT_SIZE_BIP342
        self.codesep_pos = 0xffffffff
        self.stack = []
        self.alt = []

    def need(self, n):
        if len(self.stack) < n:
            raise ScriptFailure(E_STACK_OP)

    def message(self, hash_type: int, key_version: int):
        ext = self.leaf_hash + bytes([key_version]) + self.codesep_pos.to_bytes(4, "little")
        return sig_msg(self.tx, self.prevouts, self.index, hash_type, self.annex, ext)

    def charge(self, cost: int, entry: dict):
        self.budget -= cost
        entry["cost"] = cost
        entry["budget_after"] = self.budget
        if self.budget < 0:
            raise ScriptFailure(E_WEIGHT)

    def signature_check_bip342(self, pk: bytes, sig: bytes, entry: dict) -> bool:
        """BIP342, "Rules for signature opcodes"."""
        if len(pk) == 0:
            raise ScriptFailure(E_EMPTY_PUBKEY)
        if len(sig) == 0:
            return False
        self.charge(50, entry)
        if len(pk) != 32:
            return True
        if len(sig) == 64:
            hash_type = SIGHASH_DEFAULT
        elif len(sig) == 65:
            hash_type = sig[64]
            if hash_type == SIGHASH_DEFAULT:
                raise ScriptFailure(E_SCHNORR_HASHTYPE)
        else:
            raise ScriptFailure(E_SCHNORR_SIZE)
        msg = self.message(hash_type, KEY_VERSION_SECP256K1)
        if msg is None:
            raise ScriptFailure(E_SCHNORR_HASHTYPE)
        if not verify_secp256k1(pk, msg, sig[:64]):
            raise ScriptFailure(E_SCHNORR_SIG)
        return True

    def signature_check_c2(self, pk: bytes, sig: bytes, entry: dict) -> bool:
        """bip-tapscript-c2, "Signature check". Returns satisfied (True) or
        unsatisfied (False); raises ScriptFailure where the script fails."""
        # 1. If pk is the empty vector, the script fails.
        if len(pk) == 0:
            raise ScriptFailure(E_EMPTY_PUBKEY)
        # 2. If sig is the empty vector, return unsatisfied.
        if len(sig) == 0:
            return False
        # 3. Decrement the sigops budget, and fail the script if it falls below zero.
        if len(pk) == 32:
            kind, cost = "secp256k1", COST_SECP256K1
        elif len(pk) == 48:
            kind = "shrincs"
            cost = COST_SHRINCS_STATELESS if sig[0] == SHRINCS_STATELESS_INDICATOR else COST_SHRINCS_STATEFUL
        elif len(pk) == 66:
            kind, cost = "p521", COST_P521
        else:
            kind, cost = "unknown", COST_UNKNOWN
        entry["key_type"] = kind
        self.charge(cost, entry)
        # 4. If pk is of unknown type, return satisfied.
        if kind == "unknown":
            return True
        # 5. Determine the signature length S.
        if kind == "secp256k1":
            size, key_version, verify = 64, KEY_VERSION_SECP256K1, verify_secp256k1
            e_size, e_hash_type, e_sig = E_SCHNORR_SIZE, E_SCHNORR_HASHTYPE, E_SCHNORR_SIG
        elif kind == "p521":
            size, key_version, verify = 132, KEY_VERSION_P521, verify_p521
            e_size, e_hash_type, e_sig = E_P521_SIZE, E_P521_HASHTYPE, E_P521_SIG
        else:
            size, key_version, verify = shrincs_signature_size(sig[0]), KEY_VERSION_SHRINCS, verify_shrincs
            e_size, e_hash_type, e_sig = E_SHRINCS_SIZE, E_SHRINCS_HASHTYPE, E_SHRINCS_SIG
        # 6. Split the signature.
        if len(sig) == size:
            hash_type = SIGHASH_DEFAULT
        elif len(sig) == size + 1:
            hash_type = sig[size]
            if hash_type == SIGHASH_DEFAULT:
                raise ScriptFailure(e_hash_type)
        else:
            raise ScriptFailure(e_size)
        entry["hash_type"] = hash_type
        # 7. Compute the signature message. If it is not defined, the script fails.
        msg = self.message(hash_type, key_version)
        if msg is None:
            raise ScriptFailure(e_hash_type)
        entry["msg"] = msg.hex()
        # 8. Verify sig' over msg. If verification fails, the script fails.
        if not verify(pk, msg, sig[:size]):
            raise ScriptFailure(e_sig)
        # 9. Return satisfied.
        return True

    def signature_check(self, name, pos, pk, sig) -> bool:
        entry = {"opcode": name, "pos": pos, "pk_size": len(pk), "sig_size": len(sig)}
        self.trace["sig_checks"].append(entry)
        try:
            if self.c2:
                ok = self.signature_check_c2(pk, sig, entry)
            else:
                ok = self.signature_check_bip342(pk, sig, entry)
        except ScriptFailure as e:
            entry["result"] = "fail: " + e.err
            raise
        entry["result"] = "satisfied" if ok else "unsatisfied"
        return ok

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
            if data is not None and len(data) > self.max_element:
                raise ScriptFailure(E_PUSH_SIZE)
            if op in (OP_VERIF, OP_VERNOTIF):
                raise ScriptFailure(E_BAD_OPCODE)
            # Conditionals.
            if op in (OP_IF, OP_NOTIF):
                selected = False
                if executed:
                    if not st:
                        raise ScriptFailure(E_UNBALANCED)
                    # BIP342: the argument must be exactly the empty vector or 0x01.
                    if st[-1] not in (b"", b"\x01"):
                        raise ScriptFailure(E_MINIMALIF)
                    selected = (st.pop() == b"\x01") == (op == OP_IF)
                cond.append(selected)
            elif op == OP_ELSE:
                if not cond:
                    raise ScriptFailure(E_UNBALANCED)
                cond[-1] = not cond[-1]
            elif op == OP_ENDIF:
                if not cond:
                    raise ScriptFailure(E_UNBALANCED)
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
                raise ScriptFailure(E_OP_RETURN)
            elif op == OP_INVALIDOPCODE:
                raise ScriptFailure(E_BAD_OPCODE)
            elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
                raise ScriptFailure(E_CHECKMULTISIG)
            elif op == OP_CODESEPARATOR:
                self.codesep_pos = pos
            elif op == OP_DEPTH:
                st.append(scriptnum_encode(len(st)))
            # Stack opcodes.
            elif op == OP_TOALTSTACK:
                self.need(1)
                self.alt.append(st.pop())
            elif op == OP_FROMALTSTACK:
                if not self.alt:
                    raise ScriptFailure(E_ALTSTACK_OP)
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
            elif op == OP_TUCK:
                self.need(2)
                st.insert(-2, st[-1])
            elif op == OP_OVER:
                self.need(2)
                st.append(st[-2])
            elif op == OP_2OVER:
                # x1 x2 x3 x4 -> x1 x2 x3 x4 x1 x2
                self.need(4)
                st.extend(st[-4:-2])
            elif op in (OP_PICK, OP_ROLL):
                self.need(2)
                n = scriptnum_decode(st[-1])
                st.pop()
                if n < 0 or n >= len(st):
                    raise ScriptFailure(E_STACK_OP)
                if op == OP_PICK:
                    st.append(st[-1 - n])
                else:
                    st.append(st.pop(-1 - n))
            elif op == OP_DUP:
                self.need(1)
                st.append(st[-1])
            elif op == OP_2DUP:
                self.need(2)
                st.extend(st[-2:])
            elif op == OP_3DUP:
                self.need(3)
                st.extend(st[-3:])
            elif op == OP_IFDUP:
                self.need(1)
                if cast_to_bool(st[-1]):
                    st.append(st[-1])
            elif op == OP_VERIFY:
                self.need(1)
                if not cast_to_bool(st[-1]):
                    raise ScriptFailure(E_VERIFY)
                st.pop()
            elif op == OP_SIZE:
                self.need(1)
                st.append(scriptnum_encode(len(st[-1])))
            elif op in (OP_EQUAL, OP_EQUALVERIFY):
                self.need(2)
                b = st.pop()
                a = st.pop()
                if op == OP_EQUAL:
                    st.append(b"\x01" if a == b else b"")
                elif a != b:
                    raise ScriptFailure(E_EQUALVERIFY)
            elif op in UNARY_NUMERIC:
                self.need(1)
                a = scriptnum_decode(st[-1])
                st.pop()
                st.append(scriptnum_encode(UNARY_NUMERIC[op](a)))
            elif op in BINARY_NUMERIC:
                self.need(2)
                a = scriptnum_decode(st[-2])
                b = scriptnum_decode(st[-1])
                st.pop()
                st.pop()
                result = BINARY_NUMERIC[op](a, b)
                if op != OP_NUMEQUALVERIFY:
                    st.append(scriptnum_encode(result))
                elif not result:
                    raise ScriptFailure(E_NUMEQUALVERIFY)
            elif op == OP_WITHIN:
                # x min max -> min <= x < max
                self.need(3)
                x = scriptnum_decode(st[-3])
                lo = scriptnum_decode(st[-2])
                hi = scriptnum_decode(st[-1])
                del st[-3:]
                st.append(b"\x01" if lo <= x < hi else b"")
            elif op in HASH_OPCODES:
                self.need(1)
                st.append(HASH_OPCODES[op](st.pop()))
            elif op == OP_CHECKLOCKTIMEVERIFY:
                # BIP65: the operand is a number of up to 5 bytes and stays on the stack.
                if "CHECKLOCKTIMEVERIFY" in self.flags:
                    self.need(1)
                    lock_time = scriptnum_decode(st[-1], 5)
                    if lock_time < 0:
                        raise ScriptFailure(E_NEG_LOCKTIME)
                    if not self.check_lock_time(lock_time):
                        raise ScriptFailure(E_LOCKTIME)
            elif op == OP_CHECKSEQUENCEVERIFY:
                # BIP112: as above; an operand with the disable flag set makes the opcode a NOP.
                if "CHECKSEQUENCEVERIFY" in self.flags:
                    self.need(1)
                    sequence = scriptnum_decode(st[-1], 5)
                    if sequence < 0:
                        raise ScriptFailure(E_NEG_LOCKTIME)
                    if not sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG and not self.check_sequence(sequence):
                        raise ScriptFailure(E_LOCKTIME)
            # Signature opcodes.
            elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
                self.need(2)
                pk = st.pop()
                sig = st.pop()
                satisfied = self.signature_check(name, pos, pk, sig)
                if op == OP_CHECKSIGVERIFY:
                    if not satisfied:
                        raise ScriptFailure(E_CHECKSIGVERIFY)
                else:
                    st.append(b"\x01" if satisfied else b"")
            elif op == OP_CHECKSIGADD:
                self.need(3)
                n = scriptnum_decode(st[-2])
                pk = st.pop()
                st.pop()
                sig = st.pop()
                satisfied = self.signature_check(name, pos, pk, sig)
                st.append(scriptnum_encode(n + 1 if satisfied else n))
            else:
                # No opcode is left (see the assertion on OPCODE_NAMES); an undefined one would fail.
                raise ScriptFailure(E_BAD_OPCODE)
            # Elements on the stack and altstack together, after every opcode.
            if len(st) + len(self.alt) > MAX_STACK_SIZE:
                raise ScriptFailure(E_STACK_SIZE)
        if cond:
            raise ScriptFailure(E_UNBALANCED)


def execute_tapscript(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace):
    """Steps 2 to 5 of bip-tapscript-c2 "Specification" (c2), or the
    corresponding steps of BIP342."""
    c2 = leaf_version == LEAF_TAPSCRIPT_C2
    max_element = MAX_ELEMENT_SIZE_C2 if c2 else MAX_ELEMENT_SIZE_BIP342
    # 2. The script is decoded into opcodes: OP_SUCCESSx, then undecodable pushes.
    ops = decode_script(script)
    # 3. Initial stack limits.
    if len(stack) > MAX_STACK_SIZE:
        raise ScriptFailure(E_STACK_SIZE)
    if any(len(e) > max_element for e in stack):
        raise ScriptFailure(E_PUSH_SIZE)
    # 4. Execution. The budget is 50 + the serialized size of the input's witness.
    budget = 50 + len(ser_witness(witness))
    trace["budget"] = budget
    interp = _Interpreter(tx, prevouts, index, annex, tapleaf_hash(leaf_version, script), budget, c2, flags, trace)
    interp.stack = list(stack)
    interp.run(ops)
    if len(interp.stack) != 1:
        raise ScriptFailure(E_CLEANSTACK)
    if not cast_to_bool(interp.stack[0]):
        raise ScriptFailure(E_EVAL_FALSE)


def _run_leaf(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace):
    trace["leaf_version"] = leaf_version
    if leaf_version == LEAF_TAPSCRIPT:
        execute_tapscript(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)
    elif leaf_version == LEAF_TAPSCRIPT_C2 and "TAPSCRIPT_C2" in flags:
        execute_tapscript(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)
    # Any other leaf version: valid without execution.


def _verify_p2tr(tx, prevouts, index, program, witness, flags, trace):
    """BIP341, "Script validation rules"."""
    stack = list(witness)
    if len(stack) == 0:
        raise ScriptFailure(E_WITNESS_EMPTY)
    annex = None
    if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG:
        annex = stack.pop()
    trace["annex"] = annex is not None
    if len(stack) == 1:
        # Key path.
        sig = stack[0]
        if len(sig) == 64:
            hash_type = SIGHASH_DEFAULT
        elif len(sig) == 65:
            hash_type = sig[64]
            if hash_type == SIGHASH_DEFAULT:
                raise ScriptFailure(E_SCHNORR_HASHTYPE)
        else:
            raise ScriptFailure(E_SCHNORR_SIZE)
        msg = sig_msg(tx, prevouts, index, hash_type, annex, None)
        if msg is None:
            raise ScriptFailure(E_SCHNORR_HASHTYPE)
        if not verify_secp256k1(program, msg, sig[:64]):
            raise ScriptFailure(E_SCHNORR_SIG)
        return
    control = stack.pop()
    script = stack.pop()
    if len(control) < 33 or (len(control) - 33) % 32 != 0 or (len(control) - 33) // 32 > MAX_MERKLE_PATH:
        raise ScriptFailure(E_CONTROL_SIZE)
    leaf_version = control[0] & 0xfe
    root = merkle_root(tapleaf_hash(leaf_version, script), control[33:])
    if taproot_output_key(control[1:33], root) != (program, control[0] & 1):
        raise ScriptFailure(E_MISMATCH)
    _run_leaf(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)


def _verify_p2mr(tx, prevouts, index, program, witness, flags, trace):
    """BIP360, "Script Validation"."""
    stack = list(witness)
    # Fail if the witness stack does not have two or more elements.
    if len(stack) == 0:
        raise ScriptFailure(E_WITNESS_EMPTY)
    if len(stack) < 2:
        raise ScriptFailure(E_MISMATCH)
    last_is_annex = len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG
    # Fail if it has exactly two elements and the first byte of the last element is 0x50.
    if len(stack) == 2 and last_is_annex:
        raise ScriptFailure(E_MISMATCH)
    annex = None
    if len(stack) >= 3 and last_is_annex:
        annex = stack.pop()
    trace["annex"] = annex is not None
    control = stack.pop()
    script = stack.pop()
    # c must have length 1 + 32m, for m an integer between 0 and 128, inclusive.
    if len(control) < 1 or (len(control) - 1) % 32 != 0 or (len(control) - 1) // 32 > MAX_MERKLE_PATH:
        raise ScriptFailure(E_CONTROL_SIZE)
    # The last bit of c[0] is unused and must be 1.
    if control[0] & 1 != 1:
        raise ScriptFailure(E_P2MR_BIT)
    leaf_version = control[0] & 0xfe
    if merkle_root(tapleaf_hash(leaf_version, script), control[1:]) != program:
        raise ScriptFailure(E_MISMATCH)
    _run_leaf(tx, prevouts, index, script, leaf_version, stack, annex, witness, flags, trace)


def verify_input(tx, prevouts, index: int, flags, script_sig: bytes = b"", witness=()) -> Result:
    """Validate input `index` of tx, which spends prevouts[index] with the
    given scriptSig and witness, under the rules named in flags (Bitcoin Core's
    names: WITNESS, TAPROOT, P2MR, TAPSCRIPT_C2, CHECKLOCKTIMEVERIFY,
    CHECKSEQUENCEVERIFY; others are ignored).

    Only native witness outputs of version 1 or 2 with a 32-byte program are
    supported; NotImplementedError is raised for anything else."""
    flags = frozenset(flags)
    witness = [bytes(e) for e in witness]
    spk = prevouts[index].script_pubkey
    if not (len(spk) == 34 and spk[0] in (OP_1, OP_1 + 1) and spk[1] == 32):
        raise NotImplementedError("not a P2TR or P2MR output")
    trace = {"sig_checks": []}
    try:
        if "WITNESS" not in flags:
            if script_sig:
                raise NotImplementedError("scriptSig without WITNESS")
            # The output script alone leaves the program on top of the stack.
            if not cast_to_bool(spk[2:]):
                raise ScriptFailure(E_EVAL_FALSE)
        else:
            if script_sig:
                raise ScriptFailure(E_MALLEATED)
            if spk[0] == OP_1 and "TAPROOT" in flags:
                trace["output"] = "P2TR"
                _verify_p2tr(tx, prevouts, index, spk[2:], witness, flags, trace)
            elif spk[0] == OP_1 + 1 and "P2MR" in flags:
                trace["output"] = "P2MR"
                _verify_p2mr(tx, prevouts, index, spk[2:], witness, flags, trace)
    except _Success:
        trace["op_success"] = True
    except ScriptFailure as e:
        return Result(False, e.err, trace)
    return Result(True, E_OK, trace)


def verify_vector(vec: dict) -> Result:
    """Validate an entry in the format of bip-tapscript-c2/test-vectors.json."""
    tx = Tx.deserialize(bytes.fromhex(vec["tx"]))
    prevouts = []
    for p in vec["prevouts"]:
        r = _Reader(bytes.fromhex(p))
        amount = r.u64()
        prevouts.append(TxOut(amount, r.string()))
    spend = vec["success"] if "success" in vec else vec["failure"]
    flags = [f for f in vec["flags"].split(",") if f]
    return verify_input(tx, prevouts, vec["index"], flags, bytes.fromhex(spend["scriptSig"]),
                        [bytes.fromhex(w) for w in spend["witness"]])


def check_file(path: str, verbose: bool = False) -> int:
    """Validate every entry of a vector file. Returns the number of entries
    whose result (validity, and the error string for invalid ones) differs."""
    import json
    with open(path) as f:
        vectors = json.load(f)
    bad = 0
    for n, vec in enumerate(vectors):
        res = verify_vector(vec)
        want_ok = "success" in vec
        want_err = E_OK if want_ok else vec.get("error", "")
        if res.ok != want_ok or res.err != want_err:
            bad += 1
            print("MISMATCH %d %s: expected %s, got %s" % (n, vec.get("comment", ""), want_err, res.err))
        elif verbose:
            print("ok %d %s" % (n, vec.get("comment", "")))
    print("%s: %d entries, %d mismatches" % (path, len(vectors), bad))
    return bad


if __name__ == "__main__":
    import sys
    paths = sys.argv[1:] or [os.path.join(_HERE, "upstream/bip-tapscript-c2/test-vectors.json")]
    sys.exit(1 if sum(check_file(p) for p in paths) else 0)
