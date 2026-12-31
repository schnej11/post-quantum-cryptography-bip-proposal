"""Mutation check of the static test vectors: does a deliberately wrong verifier still pass every vector?

Each mutant is the unmodified reference source with one textual replacement.  A mutant that passes
all verification vectors marks a rule the vectors do not pin down.
"""
import os, sys, types
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521_common import *

def mutant(path, name, old, new):
    src = open(os.path.join(BASE, path)).read()
    assert src.count(old) == 1, (name, src.count(old))
    m = types.ModuleType(name); m.__dict__["__name__"] = name
    exec(compile(src.replace(old, new), name, "exec"), m.__dict__)
    return m

_, hr = rows("hash/test-vectors.csv"); _, wr = rows("way/test-vectors.csv"); _, pr = rows("way/point-test-vectors.csv")
def run_hs(m):
    bad = [r[0] for r in hr if m.verify(bytes.fromhex(r[4]), bytes.fromhex(r[2]), bytes.fromhex(r[5])) is not (r[6] == "TRUE")]
    return bad
def run_way(m):
    bad = []
    for r in wr:
        if r[2] == "": continue
        if m.schnorr_verify(bytes.fromhex(r[5]), bytes.fromhex(r[2]), bytes.fromhex(r[6])) is not (r[7] == "TRUE"): bad.append(r[0])
    for r in pr:
        Q = m.point_from_bytes(bytes.fromhex(r[1]))
        if (Q is None) != (r[2] == ""): bad.append("pt" + r[0])
    return bad

def main():
    # a valid Hashstone signature to show what each surviving mutant additionally accepts
    d = 0x1234567; sk = hs.bytes_from_int(d); msg = b"m" * 32
    pk = hs.pubkey_gen(sk); sig = hs.sign(msg, sk)
    wsk = way.scalar_to_bytes(d); wpk = way.schnorr_pubkey_gen(wsk); wsig = way.schnorr_sign(msg, wsk, bytes(32))

    print("Hashstone reference.py mutants against the 27 vectors of test-vectors.csv")
    H = [
     ("H1 reserved bits 2..5 of a point's first byte ignored (mask 0x42 instead of 0x7E)",
      "b[0] & 0x7E:", "b[0] & 0x42:", lambda m: [("pk[0] |= 0x04", m.verify(msg, bytes([pk[0] | 4]) + pk[1:], sig)), ("R[0] |= 0x20", m.verify(msg, pk, bytes([sig[0] | 0x20]) + sig[1:]))]),
     ("H2 reserved bit 6 of a point's first byte ignored (mask 0x3E)",
      "b[0] & 0x7E:", "b[0] & 0x3E:", lambda m: [("R[0] |= 0x40", m.verify(msg, pk, bytes([sig[0] | 0x40]) + sig[1:]))]),
     ("H3 reserved bit 1 of a point's first byte ignored (mask 0x7C)",
      "b[0] & 0x7E:", "b[0] & 0x7C:", lambda m: [("pk[0] |= 0x02", m.verify(msg, bytes([pk[0] | 2]) + pk[1:], sig))]),
     ("H4 s read as its low 521 bits (bits 521..527 of the 66-byte s ignored)",
      "s = int_from_bytes(sig[SIZE:])", "s = int_from_bytes(sig[SIZE:]) % 2**521",
      lambda m: [("s + 2^527", m.verify(msg, pk, sig[:66] + bytes([sig[66] | 0x80]) + sig[67:])), ("s + 2^521", m.verify(msg, pk, sig[:66] + bytes([sig[66] | 0x02]) + sig[67:]))]),
     ("H5 s read as its low 522 bits (bits 522..527 ignored)",
      "s = int_from_bytes(sig[SIZE:])", "s = int_from_bytes(sig[SIZE:]) % 2**522",
      lambda m: [("s + 2^527", m.verify(msg, pk, sig[:66] + bytes([sig[66] | 0x80]) + sig[67:]))]),
     ("H6 s reduced mod n instead of rejected",
      "if pk is None or r is None or s >= N:", "s %= N\n    if pk is None or r is None:", lambda m: []),
     ("H7 x >= p not rejected in decode_point",
      "    if x >= P:\n        return None\n", "    x %= P\n", lambda m: []),
     ("H8 parity bit of R ignored when hashing (challenge over R with bit 7 cleared)",
      "e = challenge(sig[:SIZE], pubkey, msg)", "e = challenge(bytes([sig[0] & 0x7F]) + sig[1:SIZE], pubkey, msg)", lambda m: []),
     ("H9 point length not checked in decode (only total signature length)",
      "if len(b) != SIZE or b[0] & 0x7E:", "if b[0] & 0x7E:", lambda m: []),
    ]
    for name, old, new, extra in H:
        m = mutant("hash/reference.py", "hs_mut", old, new); bad = run_hs(m)
        print("  %-82s -> %s" % (name, "CAUGHT by vectors %s" % bad if bad else "SURVIVES all 27 vectors"))
        if not bad:
            for lab, res in extra(m): print("       mutant accepts valid signature with %-14s: %s   (reference: %s)" % (lab, res, False))

    print("Waystone reference.py mutants against the 91 verification vectors and 13 point vectors")
    Wm = [
     ("W1 pk header: bit 2 ignored (h < 8 or h > 15)", "if h < 8 or h > 11:", "if h < 8 or h > 15:"),
     ("W2 sig header: bits 5..7 ignored", "h = b[0]\n    if h < 24 or h > 31:", "h = b[0] & 31\n    if h < 24 or h > 31:"),
     ("W3 s >= n not rejected (reduced instead)", "    if s >= n:\n        return None\n    return s", "    return s % n"),
     ("W4 x >= p not rejected (reduced instead)", "    if u >= p:\n        return None\n", "    u %= p\n"),
     ("W5 challenge hashes sig[0:66] instead of point_to_bytes(R) (verify only)",
      "    (R, s) = R_s\n    e = int_from_bytes(tagged_hash(\"secp521r1-schnorr/challenge\", point_to_bytes(R) + point_to_bytes(P) + msg))",
      "    (R, s) = R_s\n    e = int_from_bytes(tagged_hash(\"secp521r1-schnorr/challenge\", sig[0:66] + point_to_bytes(P) + msg))"),
     ("W6 challenge reduced mod 2^255", "    (R, s) = R_s\n    e = int_from_bytes(tagged_hash(\"secp521r1-schnorr/challenge\", point_to_bytes(R) + point_to_bytes(P) + msg))",
      "    (R, s) = R_s\n    e = int_from_bytes(tagged_hash(\"secp521r1-schnorr/challenge\", point_to_bytes(R) + point_to_bytes(P) + msg)) % 2**255"),
    ]
    for name, old, new in Wm:
        m = mutant("way/reference.py", "way_mut", old, new); bad = run_way(m)
        print("  %-82s -> %s" % (name, "CAUGHT by vectors %s" % (bad[:6] + (["..."] if len(bad) > 6 else [])) if bad else "SURVIVES all vectors"))

if __name__ == "__main__":
    main()
