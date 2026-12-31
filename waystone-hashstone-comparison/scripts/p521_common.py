"""Shared helpers: load the two reference implementations and convert between encodings.

Waystone  ("way"): bip-schnorr-secp521r1/reference.py  (66-byte header-byte keys, 131-byte signatures)
Hashstone ("hs") : bip-p521-schnorr/reference.py       (66-byte packed66 keys, 132-byte signatures)
"""
import csv, importlib.util, os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

way = _load("way_ref", os.path.join(BASE, "way", "reference.py"))
hs = _load("hs_ref", os.path.join(BASE, "hash", "reference.py"))
assert way.p == hs.P and way.n == hs.N and way.b_coeff == hs.B and way.G == hs.G
p, n = way.p, way.n

def rows(path):
    with open(os.path.join(BASE, path), newline="") as f:
        r = list(csv.reader(f))
    return r[0], r[1:]

# ---- encoding conversion (None when the source is not a well-formed encoding) ----
def way_pk_to_hs(pk):
    if len(pk) != 66 or not 8 <= pk[0] <= 11:
        return None
    return bytes([(((pk[0] >> 1) & 1) << 7) | (pk[0] & 1)]) + pk[1:]

def hs_pk_to_way(pk):
    if len(pk) != 66 or pk[0] & 0x7E:
        return None
    return bytes([8 + 2 * (pk[0] >> 7) + (pk[0] & 1)]) + pk[1:]

def way_sig_to_hs(sig):
    if len(sig) != 131 or not 24 <= sig[0] <= 31:
        return None
    h = sig[0]
    r = bytes([(((h >> 1) & 1) << 7) | (h & 1)]) + sig[1:66]
    s = bytes([(h >> 2) & 1]) + sig[66:131]
    return r + s

def hs_sig_to_way(sig):
    if len(sig) != 132 or sig[0] & 0x7E or sig[66] & 0xFE:
        return None
    h = 24 + 4 * sig[66] + 2 * (sig[0] >> 7) + (sig[0] & 1)
    return bytes([h]) + sig[1:66] + sig[67:132]

def way_verify(msg, pk, sig):
    """Waystone verifier; the reference raises ValueError on wrong lengths."""
    try:
        return way.schnorr_verify(msg, pk, sig)
    except ValueError as e:
        return "ValueError: %s" % e

def hs_verify(msg, pk, sig):
    return hs.verify(msg, pk, sig)
