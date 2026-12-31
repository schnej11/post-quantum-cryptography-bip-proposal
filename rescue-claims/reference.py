#!/usr/bin/env python3
"""Illustrative implementation of the rules in rescue-claims.md (Part 1 and
the Part 2 sketch).

The text of the document governs; this file is not normative. It does not execute
script: values that a script interpreter would produce (the top stack element
after scriptSig, the public key of a successful signature check) are inputs.
It favours clarity over speed and MUST NOT be used with real keys: the
elliptic curve arithmetic is not constant time.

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

T_ANCESTRY = 1008        # minimum age, in blocks, of an ancestry claim output
T_PREIMAGE = 4032        # minimum age, in blocks, of a preimage claim output
VETO_BURIAL = 100        # confirmations required of an exposing block
PREIMAGE_BOND = 100_000  # floor, in satoshis, of the value of a preimage claim output
BOND_DIVISOR = 1000      # the bond is at least 1/BOND_DIVISOR of the value moved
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
# Claim output construction
# --------------------------------------------------------------------------

def target_id(spk):
    return tagged_hash("QRescue/target", spk)[:20]


def witness_program(spk):
    """(version, program) if spk is a BIP 141 witness program, else None."""
    if 4 <= len(spk) <= 42 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2:
        return (0 if spk[0] == 0 else spk[0] - 0x50), spk[2:]
    return None


def is_legacy_spk(spk):
    """True iff spk is a version 0 witness program, a version 1 witness
    program of exactly 32 bytes, or not a witness program at all."""
    wp = witness_program(spk)
    if wp is None:
        return True
    return wp[0] == 0 or (wp[0] == 1 and len(wp[1]) == 32)


def sha_legacy_prevouts(outpoints):
    """outpoints: the 36-byte outpoints of the legacy inputs, in input order."""
    return sha256(b"".join(outpoints))


def tx_digest(legacy_outpoints, outputs):
    return sha_legacy_prevouts(legacy_outpoints) + sha_outputs(outputs)


def ancestry_inner(claims, digest):
    """The value a helper is given. It is bound to one tx_digest."""
    return tagged_hash("QRescue/ancestry/inner", claims + digest)


def preimage_inner(x, digest):
    return tagged_hash("QRescue/preimage/inner", x + digest)


def ancestry_commitment_from_inner(inner, digest):
    return tagged_hash("QRescue/ancestry", inner + digest)


def preimage_commitment_from_inner(inner, digest):
    return tagged_hash("QRescue/preimage", inner + digest)[:20]


def ancestry_commitment(claims, legacy_outpoints, outputs):
    d = tx_digest(legacy_outpoints, outputs)
    return ancestry_commitment_from_inner(ancestry_inner(claims, d), d)


def preimage_commitment(x, legacy_outpoints, outputs):
    d = tx_digest(legacy_outpoints, outputs)
    return preimage_commitment_from_inner(preimage_inner(x, d), d)


def ancestry_claim_spk(claims, legacy_outpoints, outputs):
    return b"\x53\x20" + ancestry_commitment(claims, legacy_outpoints, outputs)


def preimage_claim_spk(x, target_spk, legacy_outpoints, outputs):
    return b"\x53\x28" + preimage_commitment(x, legacy_outpoints, outputs) + target_id(target_spk)


def required_bond(target_value):
    """Minimum value of a preimage claim output that covers inputs worth
    target_value satoshis: max(PREIMAGE_BOND, ceil(target_value / BOND_DIVISOR))."""
    return max(PREIMAGE_BOND, -(-target_value // BOND_DIVISOR))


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
    """Convert a transaction in the BIP 144 extended serialization (marker 00,
    flag 01) to the serialization without witness. Returns None for anything
    else, including a transaction serialized without marker and flag."""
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


def verify_exposure_proof(e, proof, spend_height, claim_height, header_merkle_root_at):
    """Validate an exposure proof for the 32-byte string e.

    The exposing block must be buried VETO_BURIAL deep and must be earlier
    than the height at which the claim output matures.

    header_merkle_root_at(height) returns the 32-byte Merkle root field of the
    header at that height on the chain being validated: the ancestor, at that
    height, of the block that contains the veto (for the mempool, the block at
    that height on the chain ending in the current tip).
    """
    try:
        r = Reader(proof)
        height = r.le(4)
        kind = r.u8()
        if kind not in (0, 1) or height + VETO_BURIAL > spend_height:
            return False
        if height >= claim_height + T_PREIMAGE:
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
        # kind 1 requires the marker and flag: a transaction without witness
        # data is proven with kind 0. The coinbase has no wtxid of its own.
        if strip_witness(tx) is None or index == 0:
            return False
        witness_root = merkle_root_from_branch(dsha256(tx), index, branch)
        if witness_root is None:
            return False
        return coinbase_witness_commitment(coinbase) == dsha256(witness_root + reserved)
    except (ParseError, KeyError):
        return False


def verify_veto(claim_program, claim_height, spend_height, witness, header_merkle_root_at):
    """Veto-mode spend of a preimage claim output. witness = [X, S, proof].

    This checks the input only. The transaction-level rule that the value of
    a vetoed claim output is paid as fee is checked in rescue_context()."""
    if len(claim_program) != 40 or len(witness) != 3:
        return False
    x, spk, proof = witness
    if target_id(spk) != claim_program[20:]:
        return False
    if not preimage_links(x, spk):
        return False
    return verify_exposure_proof(x[1:33], proof, spend_height, claim_height, header_merkle_root_at)


# --------------------------------------------------------------------------
# Transaction-level rules
# --------------------------------------------------------------------------

def rescue_context(inputs, outputs, spend_height, h_r=None, header_merkle_root_at=lambda h: None):
    """Validate every claim input of a transaction.

    inputs: list of dicts with keys
        outpoint        36-byte outpoint being spent
        spk             scriptPubKey of the output being spent
        value           value in satoshis of the output being spent
        height          height of the block that created that output
        witness         witness stack
        script_sig      (claim inputs only, optional) the input's scriptSig;
                        it must be empty
        script_sig_top  (legacy inputs only) see rescue_preimage()
    outputs: list of (value, scriptPubKey).
    spend_height: height of the block containing the transaction (for the
                  mempool: the height of the next block).
    h_r:          the restriction height, or None if no restriction has been
                  deployed. Ancestry claim outputs are defined only together
                  with a restriction; with h_r=None a 32-byte version 3
                  program is not interpreted here.

    Returns (ok, ancestry_keys, covered_spks, extra_sigop_cost). ok is False
    if any claim input is invalid, which makes the transaction invalid.
    """
    fail = (False, set(), set(), 0)
    legacy = [i["outpoint"] for i in inputs if is_legacy_spk(i["spk"])]
    ancestry_keys, covered, cost, vetoed_value = set(), set(), 0, 0
    for inp in inputs:
        spk, wit = inp["spk"], inp["witness"]
        age = spend_height - inp["height"]
        if len(spk) == 34 and spk[:2] == b"\x53\x20":       # ancestry claim output
            if h_r is None:
                continue                                    # undefined until a restriction is deployed
            if inp.get("script_sig"):
                return fail                                 # scriptSig of a claim input MUST be empty
            if len(wit) != 1 or age < T_ANCESTRY or spend_height < h_r:
                return fail
            keys = parse_and_verify_claims(wit[0])
            if keys is None or ancestry_commitment(wit[0], legacy, outputs) != spk[2:]:
                return fail
            ancestry_keys |= keys
            cost += claims_sigop_cost(wit[0])
        elif len(spk) == 42 and spk[:2] == b"\x53\x28":     # preimage claim output
            if inp.get("script_sig"):
                return fail                                 # scriptSig of a claim input MUST be empty
            if len(wit) == 3:                               # veto mode
                if not verify_veto(spk[2:], inp["height"], spend_height, wit, header_merkle_root_at):
                    return fail
                vetoed_value += inp["value"]
                continue
            if len(wit) != 1 or wit[0] != b"" or age < T_PREIMAGE:
                return fail
            x = target = None
            for other in inputs:
                if spk_class(other["spk"]) and target_id(other["spk"]) == spk[22:]:
                    target = other["spk"]
                    x = rescue_preimage(target, other.get("script_sig_top"), other["witness"])
                    break
            if x is None or not preimage_links(x, target):
                return fail
            target_value = sum(i["value"] for i in inputs if i["spk"] == target)
            if inp["value"] < required_bond(target_value):
                return fail
            if preimage_commitment(x, legacy, outputs) != spk[2:22]:
                return fail
            covered.add(target)
    if vetoed_value:
        # The value of every vetoed claim output is paid as fee.
        if sum(v for v, _ in outputs) > sum(i["value"] for i in inputs) - vetoed_value:
            return fail
    return True, ancestry_keys, covered, cost


def sigcheck_allowed(input_spk, pubkey, spend_height, h_r, ancestry_keys, covered):
    """The restriction predicate, evaluated for every successful secp256k1
    signature check performed while validating an input.

    Inputs that do not spend a legacy scriptPubKey are outside the rule, and
    so is every input below the restriction height."""
    if h_r is None or spend_height < h_r or not is_legacy_spk(input_spk):
        return True
    return input_spk in covered or pubkey_x(pubkey) in ancestry_keys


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
    vectors = {"ancestry": [], "preimage": [], "bond": [], "legacy_classification": [],
               "exposure": [], "veto_transaction": [], "invalid_claims": []}
    H_R = 900_000                                       # test value only

    def P2MR(tag):
        return b"\x52\x20" + sha256(tag)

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

    # --- ancestry rescue ----------------------------------------------------
    dest = [(149_000, P2MR(b"example P2MR root"))]
    other = [(149_000, P2MR(b"attacker root"))]
    op_a, op_l, op_l2 = b"\xaa" * 32 + b"\x00" * 4, b"\xbb" * 32 + b"\x01\x00\x00\x00", b"\xcc" * 36
    h0 = H_R + 10
    spk = ancestry_claim_spk(claims86, [op_l], dest)
    tr_spk = b"\x51\x20" + bip86_out
    a_in = {"outpoint": op_a, "spk": spk, "value": 330, "height": h0, "witness": [claims86]}
    l_in = {"outpoint": op_l, "spk": tr_spk, "value": 150_000, "height": 5, "witness": [b"\x00" * 64]}
    fee_in = {"outpoint": b"\xdd" * 36, "spk": dest[0][1], "value": 5000, "height": 9, "witness": []}
    ok, ak, cov, cost = rescue_context([a_in, l_in], dest, h0 + T_ANCESTRY, H_R)
    assert ok and cost == 12 and sigcheck_allowed(tr_spk, bip86_out, h0 + T_ANCESTRY, H_R, ak, cov)
    assert not sigcheck_allowed(tr_spk, b"\x02" + b"\x11" * 32, h0 + T_ANCESTRY, H_R, ak, cov)
    assert rescue_context([fee_in, a_in, l_in], dest, h0 + 5000, H_R)[0], "non-legacy fee input rejected"
    assert not rescue_context([a_in, l_in], dest, h0 + T_ANCESTRY - 1, H_R)[0], "immature claim accepted"
    assert not rescue_context([a_in, l_in], other, h0 + 5000, H_R)[0], "output substitution accepted"
    assert not rescue_context([a_in], dest, h0 + 5000, H_R)[0], "legacy input removal accepted"
    assert not rescue_context([a_in, l_in, dict(l_in, outpoint=op_l2)], dest, h0 + 5000, H_R)[0]
    assert not rescue_context([dict(a_in, witness=[])], dest, h0 + 10**6, H_R)[0], "empty witness accepted"
    # a 3-element witness is defined for preimage claim outputs only
    assert not rescue_context([dict(a_in, witness=[claims86, b"", b""]), l_in], dest, h0 + 5000, H_R)[0]
    early = dict(a_in, height=H_R - 5000)
    assert not rescue_context([early, l_in], dest, H_R - 1, H_R)[0], "ancestry reveal below H_R accepted"
    assert rescue_context([early, l_in], dest, H_R, H_R)[0]
    # Without a restriction deployment the 32-byte program is not defined here.
    assert rescue_context([dict(a_in, witness=[])], dest, h0 + 1, None) == (True, set(), set(), 0)
    d86 = tx_digest([op_l], dest)
    vectors["ancestry"].append({
        "comment": "BIP 86 vector wallet; parent node m/86'/0'; three paths",
        "parent_private_key": coin_node[0].to_bytes(32, "big").hex(),
        "parent_chain_code": coin_node[1].hex(),
        "claims": claims86.hex(),
        "proven_x_coordinates": sorted(x.hex() for x in keys86),
        "sigop_cost": 12,
        "legacy_outpoints": [op_l.hex()],
        "outputs": ser_outputs(dest).hex(),
        "tx_digest": d86.hex(),
        "inner": ancestry_inner(claims86, d86).hex(),
        "claim_scriptPubKey": spk.hex(),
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

    # --- preimage claim outputs ---------------------------------------------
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
        aspk = preimage_claim_spk(x, tspk, [op_l], dest)
        ins = [{"outpoint": op_a, "spk": aspk, "value": PREIMAGE_BOND, "height": 2000, "witness": [b""]},
               {"outpoint": op_l, "spk": tspk, "value": 1, "height": 7, "witness": wit, "script_sig_top": top}]
        ok, ak, cov, _ = rescue_context(ins, dest, 2000 + T_PREIMAGE)
        assert ok and cov == {tspk}, name
        # preimage rescue does not depend on a restriction being deployed
        assert rescue_context(ins, dest, 2000 + T_PREIMAGE, H_R)[0], name
        assert sigcheck_allowed(tspk, pk, H_R, H_R, ak, cov), name
        assert not sigcheck_allowed(tspk, pk, H_R, H_R, set(), set()), name
        assert not rescue_context(ins, dest, 2000 + T_PREIMAGE - 1)[0], name
        assert not rescue_context(ins, other, 9000)[0], name
        assert not rescue_context(ins[:1], dest, 9000)[0], name
        assert not rescue_context([dict(ins[0], value=PREIMAGE_BOND - 1), ins[1]], dest, 9000)[0], name
        assert not rescue_context([dict(ins[0], witness=[b"\x00"]), ins[1]], dest, 9000)[0], name
        d = tx_digest([op_l], dest)
        vectors["preimage"].append({
            "comment": name, "target_scriptPubKey": tspk.hex(), "preimage_X": x.hex(),
            "legacy_outpoints": [op_l.hex()], "outputs": ser_outputs(dest).hex(),
            "tx_digest": d.hex(), "inner": preimage_inner(x, d).hex(),
            "claim_scriptPubKey": aspk.hex()})
    # script-hash outputs and exposed-key outputs are not eligible
    for bad_spk, x in ((b"\x51\x20" + pk[1:], pk), (b"\x00\x20" + sha256(wscript), wscript),
                       (b"\xa9\x14" + hash160(wscript) + b"\x87", wscript),
                       (b"\xa9\x14" + hash160(b"\x00\x14" + hash160(pk)) + b"\x87", b"\x00\x14" + hash160(pk))):
        assert not preimage_links(x, bad_spk)

    # --- proportional bond --------------------------------------------------
    for value, bond in ((0, 100_000), (1, 100_000), (100_000_000, 100_000), (100_000_001, 100_001),
                        (400_000_000, 400_000), (400_000_001, 400_001), (100_000_000_000, 100_000_000)):
        assert required_bond(value) == bond, value
        vectors["bond"].append({"target_input_value": value, "minimum_claim_output_value": bond})
    wpk = cases["p2wpkh"][0]
    op_l3 = b"\xee" * 36
    big_out = [(1_000_000_000, P2MR(b"holder"))]
    bspk = preimage_claim_spk(pk, wpk, [op_l, op_l3], big_out)
    b_claim = {"outpoint": op_a, "spk": bspk, "value": 1_000_000, "height": 2000, "witness": [b""]}
    b_l1 = {"outpoint": op_l, "spk": wpk, "value": 600_000_000, "height": 7, "witness": [b"sig", pk]}
    b_l2 = {"outpoint": op_l3, "spk": wpk, "value": 400_000_001, "height": 8, "witness": [b"sig", pk]}
    # V is the total over every input that spends S: 1,000,000,001 sat -> bond 1,000,001 sat
    assert not rescue_context([b_claim, b_l1, b_l2], big_out, 9000)[0], "bond below V/1000 accepted"
    assert rescue_context([dict(b_claim, value=1_000_001), b_l1, b_l2], big_out, 9000)[0]
    assert rescue_context([b_claim, b_l1, dict(b_l2, value=400_000_000)], big_out, 9000)[0]

    # --- nested commitment: what a helper is given cannot be redirected -----
    thief_out = [(149_000, P2MR(b"thief"))]
    d_h, d_t = tx_digest([op_l], dest), tx_digest([op_l], thief_out)
    inner = preimage_inner(pk, d_h)                    # given to the helper together with op_l and dest
    assert b"\x53\x28" + preimage_commitment_from_inner(inner, d_h) + target_id(wpk) == \
        preimage_claim_spk(pk, wpk, [op_l], dest), "helper cannot recompute c"
    legacy_w = {"outpoint": op_l, "spk": wpk, "value": 1, "height": 7, "witness": [b"sig", pk]}
    for forged_c in (preimage_commitment_from_inner(inner, d_t),                     # inner reused for other outputs
                     tagged_hash("QRescue/preimage", sha256(pk) + d_t)[:20],         # the v0.2.0 construction
                     tagged_hash("QRescue/preimage/inner", inner + d_t)[:20]):
        forged = {"outpoint": b"\xa2" * 36, "spk": b"\x53\x28" + forged_c + target_id(wpk),
                  "value": PREIMAGE_BOND, "height": 2000, "witness": [b""]}
        assert not rescue_context([forged, legacy_w], thief_out, 9000)[0], "competing claim from inner accepted"
        assert not rescue_context([forged, legacy_w], dest, 9000)[0]
    inner_a = ancestry_inner(claims86, d_h)
    assert b"\x53\x20" + ancestry_commitment_from_inner(inner_a, d_h) == spk
    for forged_c in (ancestry_commitment_from_inner(inner_a, d_t),
                     tagged_hash("QRescue/ancestry", sha256(claims86) + d_t)):
        forged = {"outpoint": b"\xa3" * 36, "spk": b"\x53\x20" + forged_c, "value": 330, "height": h0,
                  "witness": [claims86]}
        assert not rescue_context([forged, l_in], thief_out, h0 + 5000, H_R)[0], "competing ancestry claim accepted"

    # --- scope of the restriction ---------------------
    p2a = bytes.fromhex("51024e73")
    way = P2MR(b"leaf with a secp256k1 key")
    for spk_hex, legacy, what in (
            ("76a914" + "00" * 20 + "88ac", True, "P2PKH"), ("a914" + "00" * 20 + "87", True, "P2SH"),
            ("21" + "02" * 33 + "ac", True, "P2PK"), ("0014" + "00" * 20, True, "P2WPKH"),
            ("0020" + "00" * 32, True, "P2WSH"), ("5120" + "00" * 32, True, "P2TR"),
            ("51", True, "bare script without a signature check"),
            ("51024e73", False, "P2A"), ("5114" + "00" * 20, False, "version 1, 20 bytes"),
            ("5220" + "00" * 32, False, "P2MR"), ("5320" + "00" * 32, False, "ancestry claim output"),
            ("5328" + "00" * 40, False, "preimage claim output"), ("6002" + "00" * 2, False, "version 16")):
        assert is_legacy_spk(bytes.fromhex(spk_hex)) == legacy, what
        vectors["legacy_classification"].append({"scriptPubKey": spk_hex, "legacy": legacy, "comment": what})
    some_key = b"\x02" + b"\x11" * 32
    assert not sigcheck_allowed(tr_spk, some_key, H_R, H_R, set(), set()), "restriction not applied at H_R"
    assert sigcheck_allowed(tr_spk, some_key, H_R - 1, H_R, set(), set()), "restriction applied below H_R"
    assert sigcheck_allowed(tr_spk, some_key, H_R + 10**6, None, set(), set()), "restriction without deployment"
    assert sigcheck_allowed(way, some_key, H_R, H_R, set(), set()), "restriction applied to a version 2 input"
    # a P2A or P2MR fee input added later does not change the digest
    fee_p2a = {"outpoint": b"\xfe" * 36, "spk": p2a, "value": 240, "height": H_R + 1, "witness": []}
    fee_mr = {"outpoint": b"\xfd" * 36, "spk": way, "value": 240, "height": H_R + 1, "witness": []}
    assert rescue_context([a_in, l_in, fee_p2a], dest, h0 + 2000, H_R)[0], "rescue with P2A fee input rejected"
    assert rescue_context([a_in, l_in, fee_mr], dest, h0 + 2000, H_R)[0], "rescue with P2MR fee input rejected"
    # a legacy output created after H_R is rescue-only: it is an ordinary legacy input
    late = dict(l_in, height=H_R + 5)
    ok, ak, cov, _ = rescue_context([a_in, late], dest, h0 + 2000, H_R)
    assert ok and sigcheck_allowed(tr_spk, bip86_out, h0 + 2000, H_R, ak, cov)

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
    # the chain shows the UNCOMPRESSED key; the claimed address uses the compressed one
    exposing = tx_with(b"\x03sig" + bytes([len(pk_u)]) + pk_u, 2)
    cb = coinbase_with()
    txs = [cb, tx_with(b"\x01\x01", 1), exposing]
    levels = build_merkle([dsha256(t) for t in txs])
    headers = {500: levels[-1][0]}
    proof = ser_proof(500, 0, exposing, e, 2, branch_for(levels, 2), cb, branch_for(levels, 0))
    tspk = cases["p2wpkh"][0]
    aprog = preimage_claim_spk(pk, tspk, [op_l], dest)[2:]
    assert verify_veto(aprog, 550, 600, [pk, tspk, proof], headers.get)
    assert not verify_veto(aprog, 550, 599, [pk, tspk, proof], headers.get), "exposing block not buried"
    assert not verify_veto(aprog, 550, 600, [pk, cases["p2pkh"][0], proof], headers.get), "wrong target"
    assert not verify_veto(aprog, 550, 600, [pk, tspk, proof], {}.get), "unknown header accepted"
    # the header is looked up on the chain being validated: a competing branch
    # with another block at that height does not validate the proof
    assert not verify_veto(aprog, 550, 600, [pk, tspk, proof], {500: b"\x42" * 32}.get)
    # a claim output that was already mature when the key was exposed cannot be vetoed
    assert verify_veto(aprog, 500 - T_PREIMAGE + 1, 600, [pk, tspk, proof], headers.get)
    assert not verify_veto(aprog, 500 - T_PREIMAGE, 600, [pk, tspk, proof], headers.get), "mature claim vetoed"
    vectors["exposure"].append({
        "comment": "kind 0: the x-coordinate appears in a scriptSig (uncompressed key) at height 500",
        "X": pk.hex(), "target_scriptPubKey": tspk.hex(), "claim_program": aprog.hex(),
        "header_merkle_root": headers[500].hex(), "proof": proof.hex(), "valid_from_spend_height": 600,
        "valid_if_claim_height_greater_than": 500 - T_PREIMAGE})

    # --- veto transactions: the vetoed value is paid as fee -----------------
    # a veto does not pay the party who submits it
    opret = [(0, b"\x6a\x04veto")]
    veto_in = {"outpoint": op_a, "spk": b"\x53\x28" + aprog, "value": PREIMAGE_BOND, "height": 550,
               "witness": [pk, tspk, proof]}
    assert rescue_context([veto_in], opret, 600, None, headers.get)[0], "veto with no other funds rejected"
    assert rescue_context([veto_in], opret, 600, H_R, headers.get)[0]
    assert not rescue_context([veto_in], other, 600, None, headers.get)[0], "veto output took the bond"
    assert not rescue_context([veto_in], [(1, P2MR(b"watcher"))], 600, None, headers.get)[0]
    assert not rescue_context([veto_in], opret, 600, None)[0]
    assert not rescue_context([dict(veto_in, witness=[pk, tspk])], opret, 600, None, headers.get)[0]
    funding = {"outpoint": b"\xdd" * 36, "spk": way, "value": 5000, "height": 9, "witness": []}
    assert rescue_context([veto_in, funding], [(5000, way)], 600, None, headers.get)[0]
    assert not rescue_context([veto_in, funding], [(5001, way)], 600, None, headers.get)[0]
    veto2 = dict(veto_in, outpoint=b"\xab" * 36, value=250_000)
    assert rescue_context([veto_in, veto2, funding], [(5000, way)], 600, None, headers.get)[0]
    assert not rescue_context([veto_in, veto2, funding], [(5001, way)], 600, None, headers.get)[0]
    vectors["veto_transaction"].append({
        "comment": "one vetoed claim output of 100,000 sat plus a 5,000 sat input: outputs may total at most 5,000 sat",
        "vetoed_claim_values": [PREIMAGE_BOND], "other_input_values": [5000], "maximum_output_total": 5000})

    def veto_vsize(tx_len, cb_len, m, s_len=22):
        """Virtual size of a veto with one input and one zero-value OP_RETURN output."""
        proof_len = 4 + 1 + len(compact_size(tx_len)) + tx_len + 3 + 1 + 1 + 32 * m \
            + len(compact_size(cb_len)) + cb_len + 32 * m
        wit = 1 + (1 + 33) + (1 + s_len) + len(compact_size(proof_len)) + proof_len
        base = 4 + 1 + 41 + 1 + (8 + 1 + 6) + 4
        return -(-(4 * base + 2 + wit) // 4)
    assert 51 == 8 + 1 + 42                             # size of a preimage claim output
    small, large = veto_vsize(150, 250, 12), veto_vsize(10_000, 250, 12)
    assert 370 <= small <= 400 and 2800 <= large <= 2900, (small, large)
    assert PREIMAGE_BOND // small >= 250 and PREIMAGE_BOND // large == 35

    # veto size: vsize ~ 86 + (len(tx) + len(coinbase) + 64 * m) / 4
    for tx_len, cb_len, m in ((150, 250, 12), (250, 250, 12), (10_000, 250, 12), (100_000, 400, 13)):
        assert abs(veto_vsize(tx_len, cb_len, m) - (86 + (tx_len + cb_len + 64 * m) / 4)) <= 2
    v250, v100k = veto_vsize(250, 250, 12), veto_vsize(100_000, 250, 12)
    assert v250 == 402 and round(PREIMAGE_BOND / v250) == 249
    assert round(PREIMAGE_BOND / large) == 35 and round(PREIMAGE_BOND / v100k, 1) == 3.9

    # --- an under-bonded claim: never usable, and its veto pays only its value
    small_claim = dict(veto_in, value=330)
    assert rescue_context([small_claim], opret, 600, None, headers.get)[0]
    assert rescue_context([small_claim, funding], [(5000, way)], 600, None, headers.get)[0]
    assert not rescue_context([small_claim, funding], [(5001, way)], 600, None, headers.get)[0]
    under = {"outpoint": op_a, "spk": b"\x53\x28" + aprog, "value": 330, "height": 550, "witness": [b""]}
    assert not rescue_context([under, legacy_w], dest, 550 + T_PREIMAGE)[0], "under-bonded claim rescued"
    assert rescue_context([dict(under, value=PREIMAGE_BOND), legacy_w], dest, 550 + T_PREIMAGE)[0]

    # --- a decoy: a claim naming an address, made without the key -------------
    # t needs only the scriptPubKey; c is checked only at rescue.
    decoy_prog = sha256(b"no secret")[:20] + target_id(tspk)
    decoy = {"outpoint": b"\xa4" * 36, "spk": b"\x53\x28" + decoy_prog, "value": PREIMAGE_BOND, "height": 550,
             "witness": [b""]}
    assert not rescue_context([decoy, legacy_w], dest, 550 + T_PREIMAGE)[0], "decoy claim rescued"
    assert verify_veto(decoy_prog, 550, 600, [pk, tspk, proof], headers.get), "decoy not vetoable with the key"

    # --- the scriptSig of a claim input must be empty --------------------------
    assert not rescue_context([dict(veto_in, script_sig=b"\x51")], opret, 600, None, headers.get)[0]
    assert rescue_context([dict(veto_in, script_sig=b"")], opret, 600, None, headers.get)[0]
    good = {"outpoint": op_a, "spk": b"\x53\x28" + aprog, "value": PREIMAGE_BOND, "height": 550, "witness": [b""]}
    assert rescue_context([good, legacy_w], dest, 550 + T_PREIMAGE)[0]
    assert not rescue_context([dict(good, script_sig=b"\x51"), legacy_w], dest, 550 + T_PREIMAGE)[0]
    assert not rescue_context([dict(a_in, script_sig=b"\x51"), l_in], dest, h0 + T_ANCESTRY, H_R)[0]

    # --- veto inclusion: the cost of keeping a veto out by payment -------------
    # The miner of every block in which a veto is valid can take the bond B as
    # fee. A claimant with hash rate share h must pay the miner of each block it
    # does not mine more than B to leave the veto out: about d * (1 - h) * B.
    def suppression_cost(v, h, d):
        return d * (1 - h) * required_bond(v)
    d_pub = T_PREIMAGE - VETO_BURIAL                    # key published in the block of the claim
    d_old = T_PREIMAGE - 1                              # key buried before the claim confirms
    assert (d_pub, d_old) == (3932, 4031)
    for v in (10**8, 10**10, 10**12):
        for h in (0.0, 0.3, 0.5, 0.74):
            assert suppression_cost(v, h, d_pub) > v, (v, h)
        assert suppression_cost(v, 0.75, d_pub) < v
        assert suppression_cost(v, 0.0, BOND_DIVISOR) <= v < suppression_cost(v, 0.0, BOND_DIVISOR + 1)
    assert round(1 - BOND_DIVISOR / d_pub, 3) == 0.746 and round(1 - BOND_DIVISOR / d_old, 3) == 0.752
    assert suppression_cost(10**6, 0.97, d_pub) > 10**6     # the floor raises the ratio for small targets
    # break-even for a claim on an exposed key: p * V > (1 - p) * V / 1000  <=>  p > 1/1001
    from fractions import Fraction
    p_star = Fraction(1, BOND_DIVISOR + 1)
    assert p_star * 1 == (1 - p_star) * Fraction(1, BOND_DIVISOR)
    # a miner who learns an honest claimant's key: a key published one block after the
    # claim can be used in the 3,931 blocks before maturity; a pool with 0.1% of
    # hash rate mines at least one of them with probability 98%
    assert d_pub - 1 == 3931 and round(1 - (1 - 0.001) ** (d_pub - 1), 2) == 0.98
    # a bond above the block subsidy (3.125 BTC since the 2024 halving)
    SUBSIDY = 312_500_000
    assert required_bond(3125 * 10**8) == SUBSIDY and required_bond(3125 * 10**8 + 1) > SUBSIDY
    assert required_bond(10_000 * 10**8) == 10 * 10**8
    # if the fee share of a vetoed bond were capped at one subsidy, payment would cost
    # less than the prize for targets above d * (1 - h) * cap
    assert d_pub * SUBSIDY / 10**8 == 12287.5 and d_pub * 0.5 * SUBSIDY / 10**8 == 6143.75

    # --- reveal censorship (Part 2), DropKick's condition ------------------------
    # include reward (1 - (1 - h)^d) * delta * v must exceed censor reward h * v;
    # for small h this is delta > 1/d, an exclusive minimum
    def gain(h, delta, d):
        return (1 - (1 - h) ** d) * delta - h
    for d in (T_ANCESTRY, T_PREIMAGE):
        assert gain(1e-7, 1 / d, d) <= 0 < gain(1e-7, 1.01 / d, d)
    assert round(100 / T_ANCESTRY, 3) == 0.099 and round(100 / T_PREIMAGE, 3) == 0.025

    # --- size of a known-key index or filter, per 100 million entries ----------
    import math
    n_keys = 100_000_000
    bloom_bits = lambda p: math.log2(1 / p) / math.log(2)          # optimal Bloom filter, bits per entry
    xor_bits = lambda k: 1.23 * k                                  # xor filter, k-bit fingerprints, fpr 2^-k
    assert (n_keys * 20, n_keys * 32) == (2 * 10**9, 32 * 10**8)
    assert round(bloom_bits(0.01), 2) == 9.59 and round(bloom_bits(0.001), 2) == 14.38
    assert round(n_keys * bloom_bits(0.01) / 8e6) == 120 and round(n_keys * bloom_bits(0.001) / 8e6) == 180
    assert 2 ** -7 < 0.01 and 2 ** -10 < 0.001
    assert round(n_keys * xor_bits(7) / 8e6) == 108 and round(n_keys * xor_bits(10) / 8e6) == 154
    # 20-byte commitment: generic collision bound 2^80 classical; 20-byte target: second preimage
    assert 8 * 20 // 2 == 80

    # --- two claims for one key (documented wallet rule)
    hA1, hA2 = 1_000_000, 1_000_500
    r1 = hA1 + T_PREIMAGE                               # first rescue confirms at once: X on chain at r1
    reveal_tx = tx_with(b"\x03sig" + bytes([len(pk)]) + pk, 9)
    lv = build_merkle([dsha256(cb), dsha256(reveal_tx)])
    headers[r1] = lv[-1][0]
    proof_r1 = ser_proof(r1, 0, reveal_tx, e, 1, branch_for(lv, 1), cb, branch_for(lv, 0))
    second = preimage_claim_spk(pk, tspk, [b"\x22" * 36], dest)[2:]
    assert r1 < hA2 + T_PREIMAGE
    assert verify_veto(second, hA2, r1 + VETO_BURIAL, [pk, tspk, proof_r1], headers.get), \
        "a second, younger claim for the same key is vetoable after the first rescue"
    # --- superseded mature claim (documented cost) ---------------
    assert not verify_veto(aprog, hA1, r1 + VETO_BURIAL, [pk, tspk, proof_r1], headers.get), \
        "a claim that was mature when the key first appeared cannot be vetoed"

    # CVE-2017-12842: a fake transaction "below" a 64-byte node must be rejected
    fake = tx_with(b"\x21" + pk, 7)
    node64 = dsha256(fake) + b"\x11" * 32               # stands in for a mined 64-byte transaction
    lv = build_merkle([dsha256(cb), dsha256(node64)])
    headers[400] = lv[-1][0]
    deep = ser_proof(400, 0, fake, e, 2, [b"\x11" * 32, lv[0][0]], cb, branch_for(lv, 0))
    assert not verify_exposure_proof(e, deep, 600, 550, headers.get), "depth-extension forgery accepted"

    # 64-byte coinbase (documented limitation): no
    # exposure in such a block can be proven, so the key is published again
    cb64 = (b"\x02\x00\x00\x00\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff" + b"\x04\x03\xa0\x5a\x07"
            + b"\xff\xff\xff\xff" + b"\x01" + (0).to_bytes(8, "little") + b"\x00" + b"\x00\x00\x00\x00")
    assert len(cb64) == 64 and parse_stripped_tx(cb64) is not None
    exp64 = tx_with(b"\x21" + pk, 4)
    l64 = build_merkle([dsha256(cb64), dsha256(exp64)])
    headers[700_000] = l64[-1][0]
    p64 = ser_proof(700_000, 0, exp64, e, 1, branch_for(l64, 1), cb64, branch_for(l64, 0))
    assert not verify_exposure_proof(e, p64, 700_200, 700_150, headers.get), "64-byte coinbase accepted"
    republished = tx_with(b"", 5)[:-15] + b"\x01" + (0).to_bytes(8, "little") + b"\x22\x6a\x20" + e + b"\x00" * 4
    assert parse_stripped_tx(republished) is not None
    lrp = build_merkle([dsha256(cb), dsha256(republished)])
    headers[700_001] = lrp[-1][0]
    prp = ser_proof(700_001, 0, republished, e, 1, branch_for(lrp, 1), cb, branch_for(lrp, 0))
    assert verify_exposure_proof(e, prp, 700_200, 700_150, headers.get), "OP_RETURN republication rejected"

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

    # kind 1 requires marker and flag: a transaction
    # without witness data is a leaf of the witness tree, and is proven with kind 0
    h2 = SEGWIT_HEIGHT + 10
    nowit = tx_with(b"\x03sig" + bytes([len(pk)]) + pk, 3)            # wtxid == txid
    wl = build_merkle([b"\x00" * 32, dsha256(nowit)])
    cbw2 = coinbase_with((0).to_bytes(8, "little") + b"\x26\x6a\x24\xaa\x21\xa9\xed" + dsha256(wl[-1][0] + reserved))
    bl = build_merkle([dsha256(cbw2), dsha256(nowit)])
    headers[h2] = bl[-1][0]
    p_k1 = ser_proof(h2, 1, nowit, e, 1, branch_for(wl, 1), cbw2, branch_for(bl, 0), reserved)
    p_k0 = ser_proof(h2, 0, nowit, e, 1, branch_for(bl, 1), cbw2, branch_for(bl, 0))
    assert not verify_exposure_proof(e, p_k1, h2 + 100, h2, headers.get), "kind 1 without marker and flag accepted"
    assert verify_exposure_proof(e, p_k0, h2 + 100, h2, headers.get)
    assert not verify_exposure_proof(e, ser_proof(h1, 0, wtx, e, 1, branch_for(blevels, 1), cbw,
                                                  branch_for(blevels, 0)), h1 + 100, h1, headers.get), \
        "kind 0 with marker and flag accepted"
    vectors["exposure"].append({
        "comment": "invalid: kind 1 for a transaction serialized without marker and flag",
        "X": pk.hex(), "height": h2, "header_merkle_root": headers[h2].hex(), "proof": p_k1.hex(),
        "valid": False})

    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-vectors.json")
        with open(path, "w") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")
        print("wrote", path)
    print("all self-tests passed")


if __name__ == "__main__":
    sys.exit(main())
