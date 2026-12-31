#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Second implementation of P2MR spend validation (BIP-Waystone) and of the
Wayscript rules for leaf version 0xc2 (BIP-Wayscript).

Written from the specification texts, separately from ../wayscript_ref.py, to
cross-check the test vectors.  Standard library only; the secp521r1 Schnorr
and SHRINCS verifiers are the unmodified upstream reference files in
../upstream, the same ones the first implementation uses.  Demonstration
code: slow, not constant time.

Layout: everything that the specification states as a list or a table is a
table here (schemes, signature-message fields, opcodes, large-element rule).
"""
import hashlib, importlib.util, os, struct, sys
from collections import namedtuple

_UP = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "upstream")

def _upstream(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_UP, *path))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

p521ref = _upstream("way2_p521ref", "bip-schnorr-secp521r1", "reference.py")   # BIP-Schnorr-secp521r1
_shr = _upstream("way2_shrincs", "bip-0363", "impl", "shrincs.py")             # BIP363

# ----------------------------------------------------------------------------
# bytes helpers
# ----------------------------------------------------------------------------
def sha(b): return hashlib.sha256(b).digest()

_TAGMID = {}
def th(tag, data):
    pre = _TAGMID.get(tag)
    if pre is None:
        d = sha(tag.encode()); pre = _TAGMID[tag] = d + d
    return sha(pre + data)

def csz(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff: return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")

def lp(b): return csz(len(b)) + b          # length-prefixed

# RIPEMD-160 (for OP_RIPEMD160 and OP_HASH160), built from its design: the
# message word order of a round is the order of the round before it composed
# with the permutation RHO, and the right line starts from PI(i) = 9i + 5 mod 16.
_RHO = (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8)
_ORD_L = [list(range(16))]
_ORD_R = [[(9 * i + 5) % 16 for i in range(16)]]
for _ in range(4):
    _ORD_L.append([_RHO[i] for i in _ORD_L[-1]])
    _ORD_R.append([_RHO[i] for i in _ORD_R[-1]])
_SHIFT = ((11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),      # rotation by round and message word
          (12, 13, 11, 15, 6, 9, 9, 7, 12, 15, 11, 13, 7, 8, 7, 7),
          (13, 15, 14, 11, 7, 7, 6, 8, 13, 14, 13, 12, 5, 5, 6, 9),
          (14, 11, 12, 14, 8, 6, 5, 5, 15, 12, 15, 14, 9, 9, 8, 6),
          (15, 12, 13, 13, 9, 5, 8, 6, 14, 11, 12, 11, 8, 6, 5, 5))
_M32 = 0xffffffff
_BOOL = (lambda x, y, z: x ^ y ^ z,
         lambda x, y, z: (x & y) | (~x & _M32 & z),
         lambda x, y, z: (x | (~y & _M32)) ^ z,
         lambda x, y, z: (x & z) | (y & ~z & _M32),
         lambda x, y, z: x ^ (y | (~z & _M32)))
_ADD_L = (0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e)
_ADD_R = (0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0)

def _rl(v, n): return ((v << n) | (v >> (32 - n))) & _M32

def _rmd_line(state, words, order, consts, funcs):
    a, b, c, d, e = state
    for rnd in range(5):
        for w in order[rnd]:
            t = (_rl((a + funcs[rnd](b, c, d) + words[w] + consts[rnd]) & _M32, _SHIFT[rnd][w]) + e) & _M32
            a, b, c, d, e = e, t, b, _rl(c, 10), d
    return a, b, c, d, e

def rmd160(data):
    h = (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0)
    data = data + b"\x80" + bytes(-(len(data) + 9) % 64) + struct.pack("<Q", 8 * len(data))
    for o in range(0, len(data), 64):
        words = struct.unpack("<16I", data[o:o + 64])
        le = _rmd_line(h, words, _ORD_L, _ADD_L, _BOOL)
        ri = _rmd_line(h, words, _ORD_R, _ADD_R, _BOOL[::-1])
        h = tuple((h[(i + 1) % 5] + le[(i + 2) % 5] + ri[(i + 3) % 5]) & _M32 for i in range(5))
    return struct.pack("<5I", *h)
def u32(n): return n.to_bytes(4, "little")
def u64(n): return n.to_bytes(8, "little")

class Rd:
    """Cursor over a byte string."""
    def __init__(s, b): s.b, s.o = b, 0
    def take(s, n):
        if s.o + n > len(s.b): raise ValueError("truncated")
        r = s.b[s.o:s.o + n]; s.o += n; return r
    def u(s, n): return int.from_bytes(s.take(n), "little")
    def cs(s):
        f = s.u(1)
        return f if f < 0xfd else s.u({0xfd: 2, 0xfe: 4, 0xff: 8}[f])
    def var(s): return s.take(s.cs())
    def done(s): return s.o == len(s.b)

# ----------------------------------------------------------------------------
# transaction
# ----------------------------------------------------------------------------
TxIn = namedtuple("TxIn", "outpoint script_sig sequence witness")
TxOut = namedtuple("TxOut", "amount spk")
Tx = namedtuple("Tx", "version vin vout locktime")

def parse_tx(raw):
    r = Rd(raw)
    version = r.u(4)
    segwit = raw[4:6] == b"\x00\x01"
    if segwit: r.take(2)
    ins = [(r.take(36), r.var(), r.u(4)) for _ in range(r.cs())]
    outs = [TxOut(r.u(8), r.var()) for _ in range(r.cs())]
    wits = [[r.var() for _ in range(r.cs())] for _ in ins] if segwit else [[] for _ in ins]
    locktime = r.u(4)
    if not r.done(): raise ValueError("trailing bytes")
    return Tx(version, [TxIn(o, s, q, w) for (o, s, q), w in zip(ins, wits)], outs, locktime)

def ser_txout(o): return u64(o.amount) + lp(o.spk)
def ser_witness(w): return csz(len(w)) + b"".join(lp(e) for e in w)

def is_p2mr(spk): return len(spk) == 34 and spk[0] == 0x52 and spk[1] == 0x20

def annex_of(txin, prevout):
    """The annex of an input as BIP-Wayscript 'Signature message' defines it, or None."""
    w = txin.witness
    if is_p2mr(prevout.spk) and len(w) >= 2 and w[-1][:1] == b"\x50":
        return w[-1]
    return None

# ----------------------------------------------------------------------------
# BIP340 verification (written here)
# ----------------------------------------------------------------------------
_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _jdbl(A):
    X, Y, Z = A
    if Y == 0: return (0, 1, 0)
    S = 4 * X * Y * Y % _P; M = 3 * X * X % _P
    X3 = (M * M - 2 * S) % _P
    return (X3, (M * (S - X3) - 8 * pow(Y, 4, _P)) % _P, 2 * Y * Z % _P)

def _jadd(A, B):
    if A[2] == 0: return B
    if B[2] == 0: return A
    X1, Y1, Z1 = A; X2, Y2, Z2 = B
    Z1Z1 = Z1 * Z1 % _P; Z2Z2 = Z2 * Z2 % _P
    U1 = X1 * Z2Z2 % _P; U2 = X2 * Z1Z1 % _P
    S1 = Y1 * Z2 * Z2Z2 % _P; S2 = Y2 * Z1 * Z1Z1 % _P
    if U1 == U2:
        return _jdbl(A) if S1 == S2 else (0, 1, 0)
    H = (U2 - U1) % _P; R = (S2 - S1) % _P
    H2 = H * H % _P; H3 = H * H2 % _P; V = U1 * H2 % _P
    X3 = (R * R - H3 - 2 * V) % _P
    return (X3, (R * (V - X3) - S1 * H3) % _P, H * Z1 * Z2 % _P)

def _jmul(Pa, k):
    acc = (0, 1, 0); cur = (Pa[0], Pa[1], 1)
    while k:
        if k & 1: acc = _jadd(acc, cur)
        cur = _jdbl(cur); k >>= 1
    return acc

def _affine(A):
    if A[2] == 0: return None
    zi = pow(A[2], -1, _P)
    return (A[0] * zi * zi % _P, A[1] * zi * zi * zi % _P)

def bip340_verify(pk, msg, sig):
    if len(pk) != 32 or len(sig) != 64: return False
    x = int.from_bytes(pk, "big")
    if x >= _P: return False
    c = (pow(x, 3, _P) + 7) % _P
    y = pow(c, (_P + 1) // 4, _P)
    if y * y % _P != c: return False
    if y & 1: y = _P - y
    r = int.from_bytes(sig[:32], "big"); s = int.from_bytes(sig[32:], "big")
    if r >= _P or s >= _N: return False
    e = int.from_bytes(th("BIP0340/challenge", sig[:32] + pk + msg), "big") % _N
    R = _affine(_jadd(_jmul(_G, s), _jmul((x, y), (_N - e) % _N)))
    return R is not None and R[1] % 2 == 0 and R[0] == r

def p521_verify(pk, msg, sig):
    try: return bool(p521ref.schnorr_verify(msg, pk, sig))
    except Exception: return False

def shrincs_verify(pk, msg, sig):
    try: return _shr.shrincs_verify(msg, sig, b"bitcoin0", pk) is True
    except Exception: return False

# ----------------------------------------------------------------------------
# Key types (BIP-Wayscript "Key types" table; rows are in component order)
# ----------------------------------------------------------------------------
Scheme = namedtuple("Scheme", "name bit keylen siglen cost verify")   # siglen/cost None = variable
SCHEMES = (
    Scheme("secp256k1", 0x01, 32, 64, 50, bip340_verify),
    Scheme("secp521r1", 0x02, 66, 131, 131, p521_verify),
    Scheme("SHRINCS", 0x40, 48, None, None, shrincs_verify),
)
DEFINED_MASK = 0
for _s in SCHEMES: DEFINED_MASK |= _s.bit

def components(t):
    """Component schemes of key type t in component order, or None if t is unknown."""
    if t == 0 or t & ~DEFINED_MASK: return None
    return [s for s in SCHEMES if t & s.bit]

def check_cost(t, sig_len):
    """Cost of a check with a non-empty signature of sig_len bytes under key type t."""
    comps = components(t)
    if comps is None: return 0
    fixed_sig = sum(s.siglen for s in comps if s.siglen is not None)
    total = 0
    for s in comps:
        # SHRINCS: "what remains of sig after the hash type byte and the other
        # components' signatures"; taken as the signed difference (footnote
        # shrincs-cost-bound: "even where the cost of that part is zero or negative").
        total += s.cost if s.cost is not None else sig_len - 1 - fixed_sig
    return total

# ----------------------------------------------------------------------------
# Signature message (BIP-Wayscript "Signature message"), one row per field:
# (name, size or None, condition on hash_type/annex, value)
# ----------------------------------------------------------------------------
ACP = lambda c: c.ht & 0x80 == 0x80
NOT_ACP = lambda c: c.ht & 0x80 != 0x80
ALWAYS = lambda c: True
def over_inputs(f): return lambda c: sha(b"".join(f(c, i) for i in range(len(c.tx.vin))))

MSG_FIELDS = (
    ("hash_type", 1, ALWAYS, lambda c: bytes([c.ht])),
    ("nVersion", 4, ALWAYS, lambda c: u32(c.tx.version)),
    ("nLockTime", 4, ALWAYS, lambda c: u32(c.tx.locktime)),
    ("sha_prevouts", 32, NOT_ACP, over_inputs(lambda c, i: c.tx.vin[i].outpoint)),
    ("sha_amounts", 32, NOT_ACP, over_inputs(lambda c, i: u64(c.prev[i].amount))),
    ("sha_scriptpubkeys", 32, NOT_ACP, over_inputs(lambda c, i: lp(c.prev[i].spk))),
    ("sha_sequences", 32, NOT_ACP, over_inputs(lambda c, i: u32(c.tx.vin[i].sequence))),
    ("sha_annexes", 32, NOT_ACP, over_inputs(lambda c, i: lp(annex_of(c.tx.vin[i], c.prev[i]) or b""))),
    ("sha_outputs", 32, lambda c: c.ht & 3 not in (2, 3),
        lambda c: sha(b"".join(ser_txout(o) for o in c.tx.vout))),
    ("spend_type", 1, ALWAYS, lambda c: bytes([2 + (c.annex is not None)])),
    ("outpoint", 36, ACP, lambda c: c.tx.vin[c.idx].outpoint),
    ("amount", 8, ACP, lambda c: u64(c.prev[c.idx].amount)),
    ("scriptPubKey", 35, ACP, lambda c: lp(c.prev[c.idx].spk)),
    ("nSequence", 4, ACP, lambda c: u32(c.tx.vin[c.idx].sequence)),
    ("sha_annex", 32, lambda c: ACP(c) and c.annex is not None, lambda c: sha(lp(c.annex))),
    ("input_index", 4, NOT_ACP, lambda c: u32(c.idx)),
    ("sha_single_output", 32, lambda c: c.ht & 3 == 3, lambda c: sha(ser_txout(c.tx.vout[c.idx]))),
    ("leaf_path_hash", 32, ALWAYS, lambda c: th("TapLeafPath", c.leaf_hash + c.merkle_path)),
    ("pubkey", None, ALWAYS, lambda c: c.pubkey),
    ("codesep_pos", 4, ALWAYS, lambda c: u32(c.codesep)),
)

MsgCtx = namedtuple("MsgCtx", "tx prev idx annex leaf_hash merkle_path ht pubkey codesep")

def sig_message(c):
    parts = []
    for name, size, cond, val in MSG_FIELDS:
        if cond(c):
            v = val(c)
            assert size is None or len(v) == size, name
            parts.append((name, v))
    msg = b"".join(v for _, v in parts)
    return th("TapSighash", b"\x01" + msg), msg, parts

# ----------------------------------------------------------------------------
# Script
# ----------------------------------------------------------------------------
class Fail(Exception):
    def __init__(s, why): s.why = why

LARGE = 520
INIT_CAP = 6000
STACK_MAX = 1000
HASH_TYPES = (0x01, 0x02, 0x03, 0x81, 0x82, 0x83)

def _ranges(*rs):
    out = set()
    for r in rs: out |= set(range(r[0], r[-1] + 1))
    return out
OP_SUCCESS = _ranges((80,), (98,), (126, 129), (131, 134), (137, 138), (141, 142), (149, 153), (187, 254))

def decode(script):
    """BIP342 step 2: list of (opcode, pushdata or None), or the string 'SUCCESS'."""
    ops, r = [], Rd(script)
    while not r.done():
        op = r.u(1)
        if op in OP_SUCCESS: return "SUCCESS"
        data = None
        if op <= 0x4e:
            n = op if op < 0x4c else None
            try:
                if n is None: n = r.u({0x4c: 1, 0x4d: 2, 0x4e: 4}[op])
                data = r.take(n)
            except ValueError:
                raise Fail("BAD_OPCODE")
        ops.append((op, data))
    return ops

def num_dec(b, maxlen=4):
    if len(b) > maxlen: raise Fail("NUM_OVERFLOW")
    if not b: return 0
    v = int.from_bytes(b, "little")
    top = 1 << (8 * len(b) - 1)
    return -(v & (top - 1)) if v & top else v

def num_enc(n):
    if n == 0: return b""
    a = abs(n); out = bytearray()
    while a: out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if n < 0 else 0)
    elif n < 0: out[-1] |= 0x80
    return bytes(out)

def truthy(b):
    return any(b[:-1]) or (len(b) > 0 and b[-1] not in (0, 0x80))

class Machine:
    def __init__(s, stack, sigctx, tx, idx):
        s.st, s.alt = list(stack), []
        s.sig = sigctx          # callable(opname, pos, pubkey, sig) -> bool, may raise Fail
        s.tx, s.idx = tx, idx   # for OP_CHECKLOCKTIMEVERIFY and OP_CHECKSEQUENCEVERIFY
        s.codesep = 0xffffffff
        s.pos = 0
        s.open = 0              # number of open OP_IF/OP_NOTIF
        s.off_at = 0            # 0 while executing; else the nesting depth at which execution stopped
    def need(s, n):
        if len(s.st) < n: raise Fail("STACK_UNDERFLOW")
    def small(s, *depths):
        """Large-element rule: the elements at these depths (1 = top) are read or copied."""
        for d in depths:
            if len(s.st[-d]) > LARGE: raise Fail("LARGE_ELEMENT")

# Each handler: (needs, read_depths, function).  read_depths is the column
# "Fails if any of these is a large element" of the large-element table.
def _verify(m):
    if not truthy(m.st.pop()): raise Fail("VERIFY")
def _toalt(m): m.alt.append(m.st.pop())
def _fromalt(m):
    if not m.alt: raise Fail("STACK_UNDERFLOW")
    m.st.append(m.alt.pop())
def _2drop(m): del m.st[-2:]
def _depth(m): m.st.append(num_enc(len(m.st)))
def _drop(m): m.st.pop()
def _dup(m): m.st.append(m.st[-1])
def _nip(m): del m.st[-2]
def _over(m): m.st.append(m.st[-2])
def _pickroll(roll):
    def f(m):
        n = num_dec(m.st.pop())
        if n < 0 or n >= len(m.st): raise Fail("STACK_UNDERFLOW")
        if roll: m.st.append(m.st.pop(-1 - n))
        else:
            m.small(n + 1)                     # OP_PICK: "the element it copies"
            m.st.append(m.st[-1 - n])
    return f
def _rot(m): m.st.append(m.st.pop(-3))
def _swap(m): m.st[-1], m.st[-2] = m.st[-2], m.st[-1]
def _tuck(m): m.st.insert(-2, m.st[-1])
def _size(m): m.st.append(num_enc(len(m.st[-1])))
def _equal(vfy):
    def f(m):
        b, a = m.st.pop(), m.st.pop()
        if vfy:
            if a != b: raise Fail("EQUALVERIFY")
        else: m.st.append(b"\x01" if a == b else b"")
    return f
def _numequal(vfy):
    def f(m):
        b = num_dec(m.st.pop()); a = num_dec(m.st.pop())
        if vfy:
            if a != b: raise Fail("NUMEQUALVERIFY")
        else: m.st.append(b"\x01" if a == b else b"")
    return f
def _codesep(m): m.codesep = m.pos
def _disabled(m): raise Fail("DISABLED_OPCODE")
def _fail(why):
    def f(m): raise Fail(why)
    return f
def _restack(n, picks):
    """Replace the top n elements by those of them that picks lists (0 = deepest of the n)."""
    def f(m):
        top = m.st[-n:]; del m.st[-n:]
        m.st.extend(top[i] for i in picks)
    return f
def _ifdup(m):
    if truthy(m.st[-1]): m.st.append(m.st[-1])
def _num(n, fn):
    """Pop n numbers of at most 4 bytes, push fn(deepest, ..., top) as a number."""
    def f(m):
        args = [num_dec(e) for e in m.st[-n:]]
        del m.st[-n:]
        m.st.append(num_enc(int(fn(*args))))
    return f
def _digest(fn):
    def f(m): m.st.append(fn(m.st.pop()))
    return f
def _cltv(m):
    """BIP65.  The operand may have 5 bytes and is not popped."""
    n = num_dec(m.st[-1], 5)
    if n < 0: raise Fail("NEGATIVE_LOCKTIME")
    lock = m.tx.locktime
    if not ((n < 500000000) == (lock < 500000000) and n <= lock and m.tx.vin[m.idx].sequence != 0xffffffff):
        raise Fail("UNSATISFIED_LOCKTIME")
def _csv(m):
    """BIP112.  The operand may have 5 bytes and is not popped."""
    n = num_dec(m.st[-1], 5)
    if n < 0: raise Fail("NEGATIVE_LOCKTIME")
    if n >> 31 & 1: return                      # disable flag: the opcode does nothing
    seq = m.tx.vin[m.idx].sequence
    TYPE, VALUE = 1 << 22, 0xffff
    if not (m.tx.version >= 2 and not seq >> 31 & 1 and n & TYPE == seq & TYPE and n & VALUE <= seq & VALUE):
        raise Fail("UNSATISFIED_LOCKTIME")

# Conditionals (run for every decoded opcode, executed or not).
def _if(negate):
    def f(m):
        m.open += 1
        if m.off_at: return
        if not m.st: raise Fail("UNBALANCED_CONDITIONAL")
        m.small(1)                              # "any other": any operand
        if m.st[-1] not in (b"", b"\x01"): raise Fail("MINIMALIF")   # BIP342
        if bool(m.st.pop()) == negate: m.off_at = m.open
    return f
def _else(m):
    if not m.open: raise Fail("UNBALANCED_CONDITIONAL")
    if not m.off_at: m.off_at = m.open
    elif m.off_at == m.open: m.off_at = 0
def _endif(m):
    if not m.open: raise Fail("UNBALANCED_CONDITIONAL")
    if m.off_at == m.open: m.off_at = 0
    m.open -= 1
FLOW = {0x63: _if(False), 0x64: _if(True), 0x67: _else, 0x68: _endif}
def _checksig(kind):
    def f(m):
        pubkey = m.st.pop()
        if kind == "OP_CHECKSIGADD":
            count = num_dec(m.st.pop())
        sig = m.st.pop()
        ok = m.sig(kind, m.pos, pubkey, sig, m.codesep)
        if kind == "OP_CHECKSIGVERIFY":
            if not ok: raise Fail("CHECKSIGVERIFY")
        elif kind == "OP_CHECKSIG": m.st.append(b"\x01" if ok else b"")
        else: m.st.append(num_enc(count + (1 if ok else 0)))
    return f

OPS = {
    0x61: (0, (), lambda m: None),                 # OP_NOP
    0x69: (1, (1,), _verify),
    0x6a: (0, (), _fail("OP_RETURN")),
    0x6b: (1, (), _toalt),
    0x6c: (0, (), _fromalt),
    0x6d: (2, (), _2drop),
    0x6e: (2, (1, 2), _restack(2, (0, 1, 0, 1))),              # OP_2DUP
    0x6f: (3, (1, 2, 3), _restack(3, (0, 1, 2, 0, 1, 2))),     # OP_3DUP
    0x70: (4, (3, 4), _restack(4, (0, 1, 2, 3, 0, 1))),        # OP_2OVER
    0x71: (6, (), _restack(6, (2, 3, 4, 5, 0, 1))),            # OP_2ROT
    0x72: (4, (), _restack(4, (2, 3, 0, 1))),                  # OP_2SWAP
    0x73: (1, (1,), _ifdup),
    0x74: (0, (), _depth),
    0x75: (1, (), _drop),
    0x76: (1, (1,), _dup),
    0x77: (2, (), _nip),
    0x78: (2, (2,), _over),
    0x79: (2, (1,), _pickroll(False)),
    0x7a: (2, (1,), _pickroll(True)),
    0x7b: (3, (), _rot),
    0x7c: (2, (), _swap),
    0x7d: (2, (1,), _tuck),
    0x82: (1, (), _size),
    0x87: (2, (1, 2), _equal(False)),
    0x88: (2, (1, 2), _equal(True)),
    0x8b: (1, (1,), _num(1, lambda a: a + 1)),                 # OP_1ADD
    0x8c: (1, (1,), _num(1, lambda a: a - 1)),                 # OP_1SUB
    0x8f: (1, (1,), _num(1, lambda a: -a)),                    # OP_NEGATE
    0x90: (1, (1,), _num(1, abs)),                             # OP_ABS
    0x91: (1, (1,), _num(1, lambda a: not a)),                 # OP_NOT
    0x92: (1, (1,), _num(1, bool)),                            # OP_0NOTEQUAL
    0x93: (2, (1, 2), _num(2, lambda a, b: a + b)),            # OP_ADD
    0x94: (2, (1, 2), _num(2, lambda a, b: a - b)),            # OP_SUB
    0x9a: (2, (1, 2), _num(2, lambda a, b: bool(a) and bool(b))),   # OP_BOOLAND
    0x9b: (2, (1, 2), _num(2, lambda a, b: bool(a) or bool(b))),    # OP_BOOLOR
    0x9c: (2, (1, 2), _numequal(False)),
    0x9d: (2, (1, 2), _numequal(True)),
    0x9e: (2, (1, 2), _num(2, lambda a, b: a != b)),           # OP_NUMNOTEQUAL
    0x9f: (2, (1, 2), _num(2, lambda a, b: a < b)),            # OP_LESSTHAN
    0xa0: (2, (1, 2), _num(2, lambda a, b: a > b)),            # OP_GREATERTHAN
    0xa1: (2, (1, 2), _num(2, lambda a, b: a <= b)),           # OP_LESSTHANOREQUAL
    0xa2: (2, (1, 2), _num(2, lambda a, b: a >= b)),           # OP_GREATERTHANOREQUAL
    0xa3: (2, (1, 2), _num(2, min)),                           # OP_MIN
    0xa4: (2, (1, 2), _num(2, max)),                           # OP_MAX
    0xa5: (3, (1, 2, 3), _num(3, lambda x, lo, hi: lo <= x < hi)),  # OP_WITHIN
    0xa6: (1, (1,), _digest(rmd160)),                          # OP_RIPEMD160
    0xa7: (1, (1,), _digest(lambda b: hashlib.sha1(b).digest())),   # OP_SHA1
    0xa8: (1, (1,), _digest(sha)),                             # OP_SHA256
    0xa9: (1, (1,), _digest(lambda b: rmd160(sha(b)))),        # OP_HASH160
    0xaa: (1, (1,), _digest(lambda b: sha(sha(b)))),           # OP_HASH256
    0xab: (0, (), _codesep),
    0xac: (2, (), _checksig("OP_CHECKSIG")),
    0xad: (2, (), _checksig("OP_CHECKSIGVERIFY")),
    0xae: (0, (), _disabled),
    0xaf: (0, (), _disabled),
    0xb1: (1, (1,), _cltv),
    0xb2: (1, (1,), _csv),
    0xba: (3, (), _checksig("OP_CHECKSIGADD")),
    0xff: (0, (), _fail("BAD_OPCODE")),            # invalid opcode: fails when executed
}
for _op in (0xb0, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9): OPS[_op] = OPS[0x61]   # OP_NOP1, OP_NOP4..OP_NOP10
ALWAYS_BAD = {0x65, 0x66}          # OP_VERIF, OP_VERNOTIF: fail even in an unexecuted branch
PUSHES = set(range(0x00, 0x4f)) | {0x4f} | set(range(0x51, 0x61))

def run_script(ops, stack, sigctx, tx, idx):
    m = Machine(stack, sigctx, tx, idx)
    for pos, (op, data) in enumerate(ops):
        m.pos = pos
        if data is not None:                       # the push limit holds for every push opcode
            if len(data) > LARGE: raise Fail("PUSH_SIZE")
        if op in ALWAYS_BAD: raise Fail("BAD_OPCODE")
        if op in FLOW: FLOW[op](m)
        elif m.off_at: pass                        # not executed
        elif data is not None: m.st.append(data)
        elif op == 0x4f: m.st.append(b"\x81")
        elif 0x51 <= op <= 0x60: m.st.append(bytes([op - 0x50]))
        else:
            need, reads, fn = OPS[op]
            m.need(need)
            m.small(*reads)
            fn(m)
        if len(m.st) + len(m.alt) > STACK_MAX: raise Fail("STACK_SIZE")
    if m.open: raise Fail("UNBALANCED_CONDITIONAL")
    if len(m.st) != 1: raise Fail("CLEANSTACK")
    if not truthy(m.st[0]): raise Fail("EVAL_FALSE")

# ----------------------------------------------------------------------------
# P2MR input validation (BIP-Waystone "Specification")
# ----------------------------------------------------------------------------
def validate(tx, prev, idx):
    """Returns (valid, reason, trace)."""
    tr = {"sig_checks": []}
    try:
        return (True, _validate(tx, prev, idx, tr), tr)
    except Fail as e:
        return (False, e.why, tr)

def _validate(tx, prev, idx, tr):
    txin = tx.vin[idx]
    if not is_p2mr(prev[idx].spk):
        raise NotImplementedError("not a P2MR output")
    if txin.script_sig: raise Fail("SCRIPTSIG_NOT_EMPTY")     # BIP141 native witness program
    root = prev[idx].spk[2:]
    w = list(txin.witness)
    annex = None
    if len(w) >= 2 and w[-1][:1] == b"\x50":
        annex = w.pop()
    tr["annex_present"] = annex is not None
    if len(w) < 2: raise Fail("WITNESS_TOO_FEW_ELEMENTS")
    cb = w.pop()
    if len(cb) % 32 != 1 or (len(cb) - 1) // 32 > 128: raise Fail("CONTROL_BLOCK_SIZE")
    script = w.pop()
    v = cb[0]
    k = leaf = th("TapLeaf", bytes([v]) + lp(script))
    for j in range((len(cb) - 1) // 32):
        e = cb[1 + 32 * j:33 + 32 * j]
        k = th("TapBranch", k + e if k < e else e + k)
    tr.update(leaf_version=v, leaf_hash=leaf, merkle_root=k)
    if k != root: raise Fail("MERKLE_ROOT_MISMATCH")
    if v != 0xc2: return "UNDEFINED_LEAF_VERSION"

    ops = decode(script)
    if ops == "SUCCESS": return "OP_SUCCESS"
    if len(w) > STACK_MAX: raise Fail("STACK_SIZE")
    if any(len(e) > INIT_CAP for e in w): raise Fail("INITIAL_STACK_ELEMENT_SIZE")

    budget = [len(ser_witness(txin.witness))]
    tr["budget_start"] = budget[0]

    def sigcheck(opname, pos, pubkey, sig, codesep):
        rec = {"opcode": opname, "opcode_pos": pos, "pubkey": pubkey, "sig_size": len(sig)}
        tr["sig_checks"].append(rec)
        if not pubkey: raise Fail("PUBKEY_EMPTY")                      # step 1
        t, key_data = pubkey[0], pubkey[1:]
        comps = components(t)
        rec["key_type"] = t; rec["defined"] = comps is not None
        if not sig: return False                                       # step 5, failed check
        cost = check_cost(t, len(sig))                                 # step 2
        budget[0] -= cost
        rec["cost"], rec["budget_after"] = cost, budget[0]
        if budget[0] < 0: raise Fail("SIGOPS_BUDGET")
        if comps is None: return True                                  # step 4
        if len(key_data) != sum(s.keylen for s in comps): raise Fail("KEY_DATA_SIZE")
        ht, body = sig[-1], sig[:-1]
        rec["hash_type"] = ht
        if ht not in HASH_TYPES: raise Fail("HASH_TYPE")
        if ht & 3 == 3 and idx >= len(tx.vout): raise Fail("SIGHASH_SINGLE_NO_OUTPUT")
        m, msg, _ = sig_message(MsgCtx(tx, prev, idx, annex, leaf, cb[1:], ht, pubkey, codesep))
        rec["m"], rec["msg"] = m, msg
        fixed = sum(s.siglen for s in comps if s.siglen is not None)
        has_var = any(s.siglen is None for s in comps)
        if len(body) < fixed or (len(body) > fixed and not has_var): raise Fail("SIG_BODY_SIZE")
        ko = so = 0
        mi, all_ok = m, True
        rec["components"] = []
        for n, s in enumerate(comps):
            pk = key_data[ko:ko + s.keylen]; ko += s.keylen
            sl = s.siglen if s.siglen is not None else len(body) - fixed
            cs_ = body[so:so + sl]
            ok = s.verify(pk, mi, cs_)
            rec["components"].append({"scheme": s.name, "pubkey": pk, "sig_offset": so,
                                      "sig_size": sl, "m_i": mi, "valid": ok})
            so += sl
            all_ok &= ok
            mi = th("TapCombine", mi + cs_)
        if not all_ok: raise Fail("SIG_VERIFY")
        return True

    run_script(ops, w, sigcheck, tx, idx)
    return "SCRIPT"

# ----------------------------------------------------------------------------
if __name__ == "__main__":
    import csv
    n = bad = 0
    with open(os.path.join(_UP, "bip-0340", "test-vectors.csv")) as f:
        for row in csv.DictReader(f):
            got = bip340_verify(bytes.fromhex(row["public key"]), bytes.fromhex(row["message"]),
                                bytes.fromhex(row["signature"]))
            n += 1; bad += got != (row["verification result"] == "TRUE")
    print("BIP340 verification vectors: %d, mismatches: %d" % (n, bad))
    rmd = ((b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
           (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
           (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
           (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
           (b"a" * 1000000, "52783243c1697bdbe16d37f97f68f08325dc1528"))
    rbad = sum(rmd160(msg).hex() != want for msg, want in rmd)
    print("RIPEMD-160 vectors: %d, mismatches: %d" % (len(rmd), rbad))
    # every byte value is exactly one of: push, table opcode, conditional, always invalid, OP_SUCCESSx
    kinds = (PUSHES, set(OPS), set(FLOW), ALWAYS_BAD, OP_SUCCESS)
    tbad = set().union(*kinds) != set(range(256)) or sum(len(k) for k in kinds) != 256
    print("opcode tables: %s" % ("incomplete or overlapping" if tbad else "256 byte values, each in one table"))
    sys.exit(1 if bad or rbad or tbad else 0)
