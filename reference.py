#!/usr/bin/env python3
"""Reference implementation of the Anchored Rescue validation primitives.

This file is the normative companion to bip-anchored-rescue.md. It favours
clarity over speed and MUST NOT be used with real keys: the elliptic curve
arithmetic is not constant time.

Run `python3 reference.py` to execute the self-tests. Add `--write` to
regenerate test-vectors.json.
"""

import hashlib
import hmac
import json
import os
import sys

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

T_ANCESTRY = 1008        # minimum age, in blocks, of an ancestry anchor
T_PREIMAGE = 4032        # minimum age, in blocks, of a preimage anchor
VETO_BURIAL = 100        # confirmations required of an exposing block
PREIMAGE_BOND = 100_000  # minimum value, in satoshis, of a preimage anchor
SEGWIT_HEIGHT = 481_824  # first mainnet height with enforced witness commitments
MAX_BRANCH = 32          # maximum Merkle branch length in an exposure proof
MAX_PATH_DEPTH = 8       # maximum number of derivation steps in one path
HARDENED = 0x80000000

TWEAK_NONE = 0           # derived key is used as-is
TWEAK_BIP86 = 1          # BIP 341 tweak with an empty Merkle root
TWEAK_ROOT = 2           # BIP 341 tweak with an explicit 32-byte Merkle root

# --------------------------------------------------------------------------
# secp256k1 (variable time; for specification purposes only)
# --------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(k, pt=G):
    acc = None
    while k:
        if k & 1:
            acc = point_add(acc, pt)
        pt = point_add(pt, pt)
        k >>= 1
    return acc


def lift_x(x):
    """BIP 340 lift_x: the point with the given x and an even y, or None."""
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


def ser_compressed(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def dsha256(b):
    return sha256(sha256(b))


def hash160(b):
    return hashlib.new("ripemd160", sha256(b)).digest()


def tagged_hash(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


# --------------------------------------------------------------------------
# Serialization helpers
# --------------------------------------------------------------------------

class ParseError(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.d = data
        self.o = 0

    def take(self, n):
        if n < 0 or self.o + n > len(self.d):
            raise ParseError("truncated")
        out = self.d[self.o:self.o + n]
        self.o += n
        return out

    def u8(self):
        return self.take(1)[0]

    def le(self, n):
        return int.from_bytes(self.take(n), "little")

    def compact_size(self):
        first = self.u8()
        if first < 253:
            return first
        width = {253: 2, 254: 4, 255: 8}[first]
        v = self.le(width)
        if v < {2: 253, 4: 0x10000, 8: 0x100000000}[width]:
            raise ParseError("non-canonical CompactSize")
        return v

    def done(self):
        return self.o == len(self.d)


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + n.to_bytes(2, "little")
    if n < 0x100000000:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_outputs(outputs):
    """outputs: list of (amount_sats, scriptPubKey). No count prefix."""
    return b"".join(a.to_bytes(8, "little") + compact_size(len(s)) + s
                    for a, s in outputs)


def sha_outputs(outputs):
    """Identical to sha_outputs in BIP 341 for SIGHASH_ALL."""
    return sha256(ser_outputs(outputs))


# --------------------------------------------------------------------------
# Anchor construction
# --------------------------------------------------------------------------

def target_id(spk):
    return tagged_hash("QRescue/target", spk)[:20]


def is_legacy_spk(spk):
    """True unless spk is a witness program of version 2 or higher."""
    if 4 <= len(spk) <= 42 and 0x52 <= spk[0] <= 0x60 and spk[1] == len(spk) - 2:
        return False
    return True


def sha_legacy_prevouts(outpoints):
    """outpoints: the 36-byte outpoints of the legacy inputs, in input order."""
    return sha256(b"".join(outpoints))


def tx_digest(legacy_outpoints, outputs):
    return sha_legacy_prevouts(legacy_outpoints) + sha_outputs(outputs)


def ancestry_commitment(claims, legacy_outpoints, outputs):
    return tagged_hash("QRescue/ancestry", sha256(claims) + tx_digest(legacy_outpoints, outputs))


def preimage_commitment(x, legacy_outpoints, outputs):
    return tagged_hash("QRescue/preimage", sha256(x) + tx_digest(legacy_outpoints, outputs))[:20]


def ancestry_anchor_spk(claims, legacy_outpoints, outputs):
    return b"\x53\x20" + ancestry_commitment(claims, legacy_outpoints, outputs)


def preimage_anchor_spk(x, target_spk, legacy_outpoints, outputs):
    return b"\x53\x28" + preimage_commitment(x, legacy_outpoints, outputs) + target_id(target_spk)


# --------------------------------------------------------------------------
# Ancestry claims
# --------------------------------------------------------------------------

def ckd_priv(k_par, c_par, index):
    """BIP 32 CKDpriv. Returns (k_child, c_child) or None on failure."""
    if index >= HARDENED:
        data = b"\x00" + k_par.to_bytes(32, "big")
    else:
        data = ser_compressed(point_mul(k_par))
    mac = hmac.new(c_par, data + index.to_bytes(4, "big"), hashlib.sha512).digest()
    il = int.from_bytes(mac[:32], "big")
    if il >= N:
        return None
    k = (il + k_par) % N
    if k == 0:
        return None
    return k, mac[32:]


def taproot_output_x(internal_x, merkle_root):
    """x-coordinate of the BIP 341 output key, or None on failure."""
    pt = lift_x(internal_x)
    t = int.from_bytes(tagged_hash("TapTweak", internal_x.to_bytes(32, "big") + merkle_root), "big")
    if pt is None or t >= N:
        return None
    q = point_add(pt, point_mul(t))
    return None if q is None else q[0]


def parse_and_verify_claims(claims):
    """Validate an ancestry claims blob.

    Returns the set of 32-byte x-coordinates the blob proves ancestry for,
    or None if the blob is invalid (the spending transaction is then invalid).
    """
    keys = set()
    try:
        r = Reader(claims)
        if r.done():
            return None                       # at least one group
        while not r.done():
            k_par = int.from_bytes(r.take(32), "big")
            c_par = r.take(32)
            if not 0 < k_par < N:
                return None
            n_paths = r.compact_size()
            if n_paths == 0:
                return None
            for _ in range(n_paths):
                depth = r.u8()
                if not 1 <= depth <= MAX_PATH_DEPTH:
                    return None
                k, c = k_par, c_par
                for step in range(depth):
                    index = int.from_bytes(r.take(4), "big")
                    if step == 0 and index < HARDENED:
                        return None           # first step MUST be hardened
                    child = ckd_priv(k, c, index)
                    if child is None:
                        return None
                    k, c = child
                x = point_mul(k)[0]
                mode = r.u8()
                if mode == TWEAK_NONE:
                    pass
                elif mode == TWEAK_BIP86:
                    x = taproot_output_x(x, b"")
                elif mode == TWEAK_ROOT:
                    x = taproot_output_x(x, r.take(32))
                else:
                    return None
                if x is None:
                    return None
                keys.add(x.to_bytes(32, "big"))
    except ParseError:
        return None
    return keys


def ser_claims(groups):
    """groups: list of (k_par:int, c_par:bytes, [(indices, mode, root)])."""
    out = b""
    for k_par, c_par, paths in groups:
        out += k_par.to_bytes(32, "big") + c_par + compact_size(len(paths))
        for indices, mode, root in paths:
            out += bytes([len(indices)]) + b"".join(i.to_bytes(4, "big") for i in indices)
            out += bytes([mode]) + (root if mode == TWEAK_ROOT else b"")
    return out


def claims_sigop_cost(claims):
    """Sigop cost added by a valid claims blob: one per derivation step plus
    one per path."""
    r, cost = Reader(claims), 0
    while not r.done():
        r.take(64)
        for _ in range(r.compact_size()):
            depth = r.u8()
            r.take(4 * depth)
            if r.u8() == TWEAK_ROOT:
                r.take(32)
            cost += depth + 1
    return cost


def pubkey_x(pubkey):
    """x-coordinate used to match a script public key against the claim set."""
    if len(pubkey) == 32:
        return pubkey
    if len(pubkey) == 33 and pubkey[0] in (2, 3):
        return pubkey[1:]
    if len(pubkey) == 65 and pubkey[0] in (4, 6, 7):
        return pubkey[1:33]
    return None


# --------------------------------------------------------------------------
# Preimage claims
# --------------------------------------------------------------------------

def spk_class(spk):
    """Eligible (single-key, hashed) scriptPubKey templates."""
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac":
        return "p2pkh"
    if len(spk) == 23 and spk[:2] == b"\xa9\x14" and spk[22:] == b"\x87":
        return "p2sh"
    if len(spk) == 22 and spk[:2] == b"\x00\x14":
        return "p2wpkh"
    return None


def is_pubkey_encoding(x):
    return ((len(x) == 33 and x[0] in (2, 3)) or (len(x) == 65 and x[0] in (4, 6, 7)))


def preimage_links(x, spk):
    """True iff X is a public key encoding that hashes to the eligible spk."""
    if not is_pubkey_encoding(x):
        return False
    cls = spk_class(spk)
    if cls == "p2pkh":
        return hash160(x) == spk[3:23]
    if cls == "p2wpkh":
        return hash160(x) == spk[2:22]
    if cls == "p2sh":
        return hash160(b"\x00\x14" + hash160(x)) == spk[2:22]
    return False


def rescue_preimage(spk, script_sig_top, witness):
    """Extract X from a legacy input.

    script_sig_top: the top stack element after executing scriptSig
                    (None if the stack is empty).
    witness:        the input's witness stack (list of bytes).
    Returns X or None if the input is not eligible.
    """
    cls = spk_class(spk)
    if cls == "p2pkh":
        return script_sig_top
    if cls == "p2wpkh":
        return witness[1] if len(witness) == 2 else None
    if cls == "p2sh":
        rs = script_sig_top
        if rs is not None and len(rs) == 22 and rs[:2] == b"\x00\x14" and len(witness) == 2:
            return witness[1]
    return None


# --------------------------------------------------------------------------
# Exposure proofs (veto)
# --------------------------------------------------------------------------

def merkle_root_from_branch(leaf, index, branch):
    h = leaf
    for sibling in branch:
        h = dsha256(sibling + h) if index & 1 else dsha256(h + sibling)
        index >>= 1
    return h if index == 0 else None


def parse_stripped_tx(raw):
    """Return the list of (outpoint, scriptSig) if raw is exactly one
    transaction in the serialization without witness, else None."""
    try:
        r = Reader(raw)
        r.take(4)
        n_in = r.compact_size()
        if n_in == 0:
            return None                       # would be the BIP 144 marker
        ins = []
        for _ in range(n_in):
            op = r.take(36)
            ins.append((op, r.take(r.compact_size())))
            r.take(4)
        for _ in range(r.compact_size()):
            r.take(8)
            r.take(r.compact_size())
        r.take(4)
        return ins if r.done() else None
    except (ParseError, KeyError):
        return None


def strip_witness(raw):
    """Convert a BIP 144 transaction to the serialization without witness."""
    try:
        r = Reader(raw)
        version = r.take(4)
        if r.take(2) != b"\x00\x01":
            return None
        start = r.o
        n_in = r.compact_size()
        if n_in == 0:
            return None
        for _ in range(n_in):
            r.take(36)
            r.take(r.compact_size())
            r.take(4)
        for _ in range(r.compact_size()):
            r.take(8)
            r.take(r.compact_size())
        body = raw[start:r.o]
        for _ in range(n_in):
            for _ in range(r.compact_size()):
                r.take(r.compact_size())
        locktime = r.take(4)
        return version + body + locktime if r.done() else None
    except (ParseError, KeyError):
        return None


def coinbase_witness_commitment(coinbase_stripped):
    """The BIP 141 commitment in a stripped coinbase transaction, or None."""
    r = Reader(coinbase_stripped)
    r.take(4)
    for _ in range(r.compact_size()):
        r.take(36)
        r.take(r.compact_size())
        r.take(4)
    found = None
    for _ in range(r.compact_size()):
        r.take(8)
        spk = r.take(r.compact_size())
        if len(spk) >= 38 and spk[:6] == bytes.fromhex("6a24aa21a9ed"):
            found = spk[6:38]                 # last matching output wins
    return found


def verify_exposure_proof(e, proof, spend_height, anchor_height, header_merkle_root_at):
    """Validate an exposure proof for the 32-byte string e.

    The exposing block must be buried VETO_BURIAL deep and must be earlier
    than the height at which the anchor matures.

    header_merkle_root_at(height) returns the 32-byte Merkle root field of the
    active-chain block header at that height.
    """
    try:
        r = Reader(proof)
        height = r.le(4)
        kind = r.u8()
        if kind not in (0, 1) or height + VETO_BURIAL > spend_height:
            return False
        if height >= anchor_height + T_PREIMAGE:
            return False
        if kind == 1 and height < SEGWIT_HEIGHT:
            return False
        root = header_merkle_root_at(height)
        if root is None or len(e) != 32:
            return False
        tx = r.take(r.compact_size())
        offset = r.compact_size()
        if tx[offset:offset + 32] != e:
            return False
        index = r.compact_size()
        branch_len = r.compact_size()
        if branch_len > MAX_BRANCH:
            return False
        branch = [r.take(32) for _ in range(branch_len)]
        coinbase = r.take(r.compact_size())
        cb_branch = [r.take(32) for _ in range(branch_len)]   # same depth
        reserved = r.take(32) if kind == 1 else None
        if not r.done():
            return False

        # The coinbase fixes the depth of the tree (CVE-2017-12842).
        cb_ins = parse_stripped_tx(coinbase)
        if cb_ins is None or len(coinbase) == 64 or len(cb_ins) != 1:
            return False
        if cb_ins[0][0] != b"\x00" * 32 + b"\xff" * 4:
            return False
        if merkle_root_from_branch(dsha256(coinbase), 0, cb_branch) != root:
            return False

        if kind == 0:
            if len(tx) == 64 or parse_stripped_tx(tx) is None:
                return False
            return merkle_root_from_branch(dsha256(tx), index, branch) == root
        if strip_witness(tx) is None or index == 0:
            return False                      # the coinbase has no wtxid of its own
        witness_root = merkle_root_from_branch(dsha256(tx), index, branch)
        if witness_root is None:
            return False
        return coinbase_witness_commitment(coinbase) == dsha256(witness_root + reserved)
    except (ParseError, KeyError):
        return False


def verify_veto(anchor_program, anchor_height, spend_height, witness, header_merkle_root_at):
    """Veto-mode spend of a preimage anchor. witness = [X, S, proof]."""
    if len(anchor_program) != 40 or len(witness) != 3:
        return False
    x, spk, proof = witness
    if target_id(spk) != anchor_program[20:]:
        return False
    if not preimage_links(x, spk):
        return False
    return verify_exposure_proof(x[1:33], proof, spend_height, anchor_height, header_merkle_root_at)


# --------------------------------------------------------------------------
# Transaction-level rules
# --------------------------------------------------------------------------

def rescue_context(inputs, outputs, spend_height, h_b, header_merkle_root_at=lambda h: None):
    """Validate every anchor input of a transaction.

    inputs: list of dicts with keys
        outpoint        36-byte outpoint being spent
        spk             scriptPubKey of the output being spent
        value           value in satoshis of the output being spent
        height          height of the block that created that output
        witness         witness stack
        script_sig_top  (legacy inputs only) see rescue_preimage()
    spend_height: height of the block containing the transaction (for the
                  mempool: the height of the next block).
    h_b:          the Phase B height.

    Returns (ok, ancestry_keys, covered_spks, extra_sigop_cost). ok is False
    if any anchor input is invalid, which makes the transaction invalid.
    """
    fail = (False, set(), set(), 0)
    legacy = [i["outpoint"] for i in inputs if is_legacy_spk(i["spk"])]
    ancestry_keys, covered, cost = set(), set(), 0
    for inp in inputs:
        spk, wit = inp["spk"], inp["witness"]
        age = spend_height - inp["height"]
        if len(spk) == 34 and spk[:2] == b"\x53\x20":       # ancestry anchor
            if len(wit) != 1 or age < T_ANCESTRY or spend_height < h_b:
                return fail
            keys = parse_and_verify_claims(wit[0])
            if keys is None or ancestry_commitment(wit[0], legacy, outputs) != spk[2:]:
                return fail
            ancestry_keys |= keys
            cost += claims_sigop_cost(wit[0])
        elif len(spk) == 42 and spk[:2] == b"\x53\x28":     # preimage anchor
            if len(wit) == 3:                               # veto mode
                if not verify_veto(spk[2:], inp["height"], spend_height, wit, header_merkle_root_at):
                    return fail
                continue
            if len(wit) != 1 or wit[0] != b"" or age < T_PREIMAGE:
                return fail
            if inp["value"] < PREIMAGE_BOND:
                return fail
            x = target = None
            for other in inputs:
                if spk_class(other["spk"]) and target_id(other["spk"]) == spk[22:]:
                    target = other["spk"]
                    x = rescue_preimage(target, other.get("script_sig_top"), other["witness"])
                    break
            if x is None or not preimage_links(x, target):
                return fail
            if preimage_commitment(x, legacy, outputs) != spk[2:22]:
                return fail
            covered.add(target)
    return True, ancestry_keys, covered, cost


def legacy_sigcheck_allowed(input_spk, pubkey, ancestry_keys, covered):
    """Phase B predicate, evaluated for every successful secp256k1 signature
    check performed while validating a legacy input."""
    return input_spk in covered or pubkey_x(pubkey) in ancestry_keys


def phase_a_output_allowed(spk):
    """Phase A predicate for a newly created output."""
    is_wp = 4 <= len(spk) <= 42 and spk[1] == len(spk) - 2 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60)
    if not is_wp:
        return spk[:1] == b"\x6a"
    if spk[0] == 0:
        return False
    return not (spk[0] == 0x51 and len(spk) == 34)


# --------------------------------------------------------------------------
# Self-tests and test vector generation
# --------------------------------------------------------------------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58check_decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(82, "big")
    assert dsha256(raw[:-4])[:4] == raw[-4:]
    return raw[:-4]


def build_merkle(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1] + ([levels[-1][-1]] if len(levels[-1]) % 2 else [])
        levels.append([dsha256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels


def branch_for(levels, index):
    out = []
    for lvl in levels[:-1]:
        cur = lvl + ([lvl[-1]] if len(lvl) % 2 else [])
        out.append(cur[index ^ 1])
        index >>= 1
    return out


def main():
    vectors = {"ancestry": [], "preimage": [], "exposure": [], "invalid_claims": []}
    H_B = 900_000                                       # test value only

    # --- BIP 32 test vector 1: m/0' and m/0'/1 -----------------------------
    xprv_m0h = b58check_decode("xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7")
    xpub_m0h1 = b58check_decode("xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ")
    c_m0h, k_m0h = xprv_m0h[13:45], int.from_bytes(xprv_m0h[46:78], "big")
    k, c = ckd_priv(k_m0h, c_m0h, 1)
    assert ser_compressed(point_mul(k)) == xpub_m0h1[45:78], "BIP 32 mismatch (normal)"
    assert c == xpub_m0h1[13:45]
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k_m, c_m = int.from_bytes(i[:32], "big"), i[32:]
    assert ckd_priv(k_m, c_m, HARDENED) == (k_m0h, c_m0h), "BIP 32 mismatch (hardened)"

    # --- BIP 86 test vector: m/86'/0'/0'/0/0 -------------------------------
    words = "abandon " * 11 + "about"
    seed86 = hashlib.pbkdf2_hmac("sha512", words.encode(), b"mnemonic", 2048)
    i = hmac.new(b"Bitcoin seed", seed86, hashlib.sha512).digest()
    node = (int.from_bytes(i[:32], "big"), i[32:])
    for idx in (86 + HARDENED, HARDENED):
        node = ckd_priv(node[0], node[1], idx)
    coin_node = node                                   # m/86'/0'
    claims86 = ser_claims([(coin_node[0], coin_node[1],
                            [([HARDENED, 0, 0], TWEAK_BIP86, b""),
                             ([HARDENED, 0, 1], TWEAK_BIP86, b""),
                             ([HARDENED, 0, 0], TWEAK_NONE, b"")])])
    keys86 = parse_and_verify_claims(claims86)
    bip86_out = bytes.fromhex("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")
    bip86_int = bytes.fromhex("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115")
    assert bip86_out in keys86 and bip86_int in keys86 and len(keys86) == 3, "BIP 86 mismatch"
    assert claims_sigop_cost(claims86) == 12

    dest = [(149_000, b"\x52\x20" + sha256(b"example P2MR root"))]
    other = [(149_000, b"\x52\x20" + sha256(b"attacker root"))]
    op_a, op_l, op_l2 = b"\xaa" * 32 + b"\x00" * 4, b"\xbb" * 32 + b"\x01\x00\x00\x00", b"\xcc" * 36
    h0 = H_B + 10
    spk = ancestry_anchor_spk(claims86, [op_l], dest)
    a_in = {"outpoint": op_a, "spk": spk, "value": 330, "height": h0, "witness": [claims86]}
    l_in = {"outpoint": op_l, "spk": b"\x51\x20" + bip86_out, "value": 150_000, "height": 5, "witness": [b"\x00" * 64]}
    fee_in = {"outpoint": b"\xdd" * 36, "spk": dest[0][1], "value": 5000, "height": 9, "witness": []}
    ok, ak, cov, cost = rescue_context([a_in, l_in], dest, h0 + T_ANCESTRY, H_B)
    assert ok and cost == 12 and legacy_sigcheck_allowed(l_in["spk"], bip86_out, ak, cov)
    assert not legacy_sigcheck_allowed(l_in["spk"], b"\x02" + b"\x11" * 32, ak, cov)
    assert rescue_context([fee_in, a_in, l_in], dest, h0 + 5000, H_B)[0], "non-legacy fee input rejected"
    assert not rescue_context([a_in, l_in], dest, h0 + T_ANCESTRY - 1, H_B)[0], "immature anchor accepted"
    assert not rescue_context([a_in, l_in], other, h0 + 5000, H_B)[0], "output substitution accepted"
    assert not rescue_context([a_in], dest, h0 + 5000, H_B)[0], "legacy input removal accepted"
    assert not rescue_context([a_in, l_in, dict(l_in, outpoint=op_l2)], dest, h0 + 5000, H_B)[0]
    assert not rescue_context([dict(a_in, witness=[])], dest, h0 + 10**6, H_B)[0], "empty witness accepted"
    early = dict(a_in, height=H_B - 5000)
    assert not rescue_context([early, l_in], dest, H_B - 1, H_B)[0], "ancestry reveal before Phase B accepted"
    assert rescue_context([early, l_in], dest, H_B, H_B)[0]
    vectors["ancestry"].append({
        "comment": "BIP 86 vector wallet; parent node m/86'/0'; three paths",
        "parent_private_key": coin_node[0].to_bytes(32, "big").hex(),
        "parent_chain_code": coin_node[1].hex(),
        "claims": claims86.hex(),
        "proven_x_coordinates": sorted(x.hex() for x in keys86),
        "sigop_cost": 12,
        "legacy_outpoints": [op_l.hex()],
        "outputs": ser_outputs(dest).hex(),
        "anchor_scriptPubKey": spk.hex(),
    })

    # --- invalid ancestry claims ------------------------------------------
    bad = {
        "first step not hardened": ser_claims([(coin_node[0], coin_node[1], [([0, 0], 0, b"")])]),
        "zero paths": coin_node[0].to_bytes(32, "big") + coin_node[1] + b"\x00",
        "path too deep": ser_claims([(coin_node[0], coin_node[1], [([HARDENED] * 9, 0, b"")])]),
        "unknown tweak mode": ser_claims([(coin_node[0], coin_node[1], [([HARDENED], 3, b"")])]),
        "parent key zero": ser_claims([(0, coin_node[1], [([HARDENED], 0, b"")])]),
        "trailing byte": claims86 + b"\x00",
        "empty": b"",
    }
    for why, blob in bad.items():
        assert parse_and_verify_claims(blob) is None, why
        vectors["invalid_claims"].append({"comment": why, "claims": blob.hex()})

    # --- preimage anchors ---------------------------------------------------
    pt = point_mul(k)                                  # m/0'/1 of BIP 32 TV1
    pk = ser_compressed(pt)
    pk_u = b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    wscript = b"\x51\x21" + pk + b"\x51\xae"
    cases = {
        "p2pkh": (b"\x76\xa9\x14" + hash160(pk) + b"\x88\xac", pk, pk, []),
        "p2pkh-uncompressed": (b"\x76\xa9\x14" + hash160(pk_u) + b"\x88\xac", pk_u, pk_u, []),
        "p2wpkh": (b"\x00\x14" + hash160(pk), pk, None, [b"sig", pk]),
        "p2sh-p2wpkh": (b"\xa9\x14" + hash160(b"\x00\x14" + hash160(pk)) + b"\x87",
                        pk, b"\x00\x14" + hash160(pk), [b"sig", pk]),
    }
    for name, (tspk, x, top, wit) in cases.items():
        assert rescue_preimage(tspk, top, wit) == x and preimage_links(x, tspk), name
        aspk = preimage_anchor_spk(x, tspk, [op_l], dest)
        ins = [{"outpoint": op_a, "spk": aspk, "value": PREIMAGE_BOND, "height": 2000, "witness": [b""]},
               {"outpoint": op_l, "spk": tspk, "value": 1, "height": 7, "witness": wit, "script_sig_top": top}]
        ok, ak, cov, _ = rescue_context(ins, dest, 2000 + T_PREIMAGE, H_B)
        assert ok and legacy_sigcheck_allowed(tspk, pk, ak, cov), name
        assert not rescue_context(ins, dest, 2000 + T_PREIMAGE - 1, H_B)[0], name
        assert not rescue_context(ins, other, 9000, H_B)[0], name
        assert not rescue_context(ins[:1], dest, 9000, H_B)[0], name
        assert not rescue_context([dict(ins[0], value=PREIMAGE_BOND - 1), ins[1]], dest, 9000, H_B)[0], name
        vectors["preimage"].append({
            "comment": name, "target_scriptPubKey": tspk.hex(), "preimage_X": x.hex(),
            "legacy_outpoints": [op_l.hex()], "outputs": ser_outputs(dest).hex(),
            "anchor_scriptPubKey": aspk.hex()})
    # script-hash outputs and exposed-key outputs are not eligible
    for bad_spk, x in ((b"\x51\x20" + pk[1:], pk), (b"\x00\x20" + sha256(wscript), wscript),
                       (b"\xa9\x14" + hash160(wscript) + b"\x87", wscript),
                       (b"\xa9\x14" + hash160(b"\x00\x14" + hash160(pk)) + b"\x87", b"\x00\x14" + hash160(pk))):
        assert not preimage_links(x, bad_spk)

    # --- exposure proofs ----------------------------------------------------
    def tx_with(script_sig, n):
        return (b"\x02\x00\x00\x00\x01" + bytes([n]) * 32 + b"\x00\x00\x00\x00"
                + compact_size(len(script_sig)) + script_sig + b"\xff\xff\xff\xff"
                + b"\x01" + (1000).to_bytes(8, "little") + b"\x01\x51" + b"\x00\x00\x00\x00")

    def coinbase_with(extra_out=b""):
        n_out = b"\x02" if extra_out else b"\x01"
        return (b"\x02\x00\x00\x00\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff\x04\x03\xa0\x5a\x07\xff\xff\xff\xff"
                + n_out + (0).to_bytes(8, "little") + b"\x01\x51" + extra_out + b"\x00\x00\x00\x00")

    def ser_proof(height, kind, tx, e, index, branch, coinbase, cb_branch, reserved=b""):
        return (height.to_bytes(4, "little") + bytes([kind]) + compact_size(len(tx)) + tx
                + compact_size(tx.index(e)) + compact_size(index) + compact_size(len(branch))
                + b"".join(branch) + compact_size(len(coinbase)) + coinbase + b"".join(cb_branch) + reserved)

    e = pk[1:]
    # the chain shows the UNCOMPRESSED key; the anchored address uses the compressed one
    exposing = tx_with(b"\x03sig" + bytes([len(pk_u)]) + pk_u, 2)
    cb = coinbase_with()
    txs = [cb, tx_with(b"\x01\x01", 1), exposing]
    levels = build_merkle([dsha256(t) for t in txs])
    headers = {500: levels[-1][0]}
    proof = ser_proof(500, 0, exposing, e, 2, branch_for(levels, 2), cb, branch_for(levels, 0))
    tspk = cases["p2wpkh"][0]
    aprog = preimage_anchor_spk(pk, tspk, [op_l], dest)[2:]
    assert verify_veto(aprog, 550, 600, [pk, tspk, proof], headers.get)
    assert not verify_veto(aprog, 550, 599, [pk, tspk, proof], headers.get), "exposing block not buried"
    assert not verify_veto(aprog, 550, 600, [pk, cases["p2pkh"][0], proof], headers.get), "wrong target"
    assert not verify_veto(aprog, 550, 600, [pk, tspk, proof], {}.get), "unknown header accepted"
    # an anchor that was already mature when the key was exposed cannot be vetoed
    assert verify_veto(aprog, 500 - T_PREIMAGE + 1, 600, [pk, tspk, proof], headers.get)
    assert not verify_veto(aprog, 500 - T_PREIMAGE, 600, [pk, tspk, proof], headers.get), "mature anchor vetoed"
    veto_in = {"outpoint": op_a, "spk": b"\x53\x28" + aprog, "value": PREIMAGE_BOND, "height": 550,
               "witness": [pk, tspk, proof]}
    assert rescue_context([veto_in], other, 600, H_B, headers.get)[0], "veto spend rejected"
    assert not rescue_context([veto_in], other, 600, H_B)[0]
    assert not rescue_context([dict(veto_in, witness=[pk, tspk])], other, 600, H_B, headers.get)[0]
    vectors["exposure"].append({
        "comment": "kind 0: the x-coordinate appears in a scriptSig (uncompressed key) at height 500",
        "X": pk.hex(), "target_scriptPubKey": tspk.hex(), "anchor_program": aprog.hex(),
        "header_merkle_root": headers[500].hex(), "proof": proof.hex(), "valid_from_spend_height": 600,
        "valid_if_anchor_height_greater_than": 500 - T_PREIMAGE})

    # CVE-2017-12842: a fake transaction "below" a 64-byte node must be rejected
    fake = tx_with(b"\x21" + pk, 7)
    node64 = dsha256(fake) + b"\x11" * 32               # stands in for a mined 64-byte transaction
    lv = build_merkle([dsha256(cb), dsha256(node64)])
    headers[400] = lv[-1][0]
    deep = ser_proof(400, 0, fake, e, 2, [b"\x11" * 32, lv[0][0]], cb, branch_for(lv, 0))
    assert not verify_exposure_proof(e, deep, 600, 550, headers.get), "depth-extension forgery accepted"

    # kind 1: the x-coordinate appears only in witness data
    h1 = SEGWIT_HEIGHT + 1
    wtx = (b"\x02\x00\x00\x00\x00\x01\x01" + b"\x09" * 32 + b"\x00\x00\x00\x00\x00\xff\xff\xff\xff"
           + b"\x01" + (1000).to_bytes(8, "little") + b"\x01\x51"
           + b"\x02\x03sig" + bytes([len(pk)]) + pk + b"\x00\x00\x00\x00")
    assert strip_witness(wtx) is not None and e not in strip_witness(wtx)
    wlevels = build_merkle([b"\x00" * 32, dsha256(wtx)])
    reserved = b"\x00" * 32
    commit = dsha256(wlevels[-1][0] + reserved)
    cbw = coinbase_with((0).to_bytes(8, "little") + b"\x26\x6a\x24\xaa\x21\xa9\xed" + commit)
    blevels = build_merkle([dsha256(cbw), dsha256(strip_witness(wtx))])
    headers[h1] = blevels[-1][0]
    proof1 = ser_proof(h1, 1, wtx, e, 1, branch_for(wlevels, 1), cbw, branch_for(blevels, 0), reserved)
    assert verify_exposure_proof(e, proof1, h1 + 100, h1, headers.get)
    assert not verify_exposure_proof(e, proof1[:-1] + b"\x01", h1 + 100, h1, headers.get)
    headers[1000] = headers[h1]
    assert not verify_exposure_proof(e, (1000).to_bytes(4, "little") + proof1[4:], 2000, 900, headers.get), "pre-segwit kind 1"
    vectors["exposure"].append({
        "comment": "kind 1: the x-coordinate appears only in witness data",
        "X": pk.hex(), "height": h1, "header_merkle_root": headers[h1].hex(), "proof": proof1.hex(),
        "valid_from_spend_height": h1 + 100})

    # --- Phase A ------------------------------------------------------------
    for spk_hex, allowed in (("5220" + "00" * 32, True), ("5320" + "00" * 32, True), ("5328" + "00" * 40, True),
                             ("6a04deadbeef", True), ("51024e73", True), ("5120" + "00" * 32, False),
                             ("0014" + "00" * 20, False), ("0020" + "00" * 32, False),
                             ("76a914" + "00" * 20 + "88ac", False), ("a914" + "00" * 20 + "87", False),
                             ("21" + "02" * 33 + "ac", False), ("", False)):
        assert phase_a_output_allowed(bytes.fromhex(spk_hex)) == allowed, spk_hex

    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-vectors.json")
        with open(path, "w") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")
        print("wrote", path)
    print("all self-tests passed")


if __name__ == "__main__":
    sys.exit(main())
