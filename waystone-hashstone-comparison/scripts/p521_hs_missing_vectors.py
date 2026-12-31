"""Candidate negative vectors for bip-p521-schnorr that the 27 published vectors do not cover.

Each candidate is rejected by reference.py but accepted by a verifier with one relaxed check, while
all 27 published vectors give the same result on both.  Prints CSV rows in the file's format.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521_common import *
from p521_mutants import mutant, run_hs

N = hs.N
d = int.from_bytes(hs.expand("candidate/sk", 66, b""), "big") % (N - 1) + 1
sk = hs.bytes_from_int(d); msg = bytes(range(32)); pk = hs.pubkey_gen(sk)
k = hs.hash_to_scalar("candidate/nonce", sk, msg)
r = hs.encode_point(hs.point_mul(hs.G, k))
def sig_for(r_bytes, pk_bytes):
    e = hs.challenge(r_bytes, pk_bytes, msg)
    return r_bytes + hs.bytes_from_int((k + e * d) % N)
base = sig_for(r, pk); assert hs.verify(msg, pk, base)

relaxed_point = mutant("hash/reference.py", "m_pt", "b[0] & 0x7E:", "False:")                     # ignores all six reserved bits
relaxed_s = mutant("hash/reference.py", "m_s", "s = int_from_bytes(sig[SIZE:])", "s = int_from_bytes(sig[SIZE:]) % 2**521")
assert run_hs(relaxed_point) == [] and run_hs(relaxed_s) == []

cands = []
for bit in range(1, 7):
    pk2 = bytes([pk[0] | (1 << bit)]) + pk[1:]
    cands.append((pk2, sig_for(r, pk2), "public key reserved bit %d set, challenge computed over these bytes" % bit, relaxed_point))
for bit in range(1, 7):
    r2 = bytes([r[0] | (1 << bit)]) + r[1:]
    cands.append((pk, sig_for(r2, pk), "R reserved bit %d set, challenge computed over these bytes" % bit, relaxed_point))
s = int.from_bytes(base[66:], "big")
for bit in range(521, 528):
    cands.append((pk, base[:66] + hs.bytes_from_int(s + (1 << bit)), "s + 2^%d (s unchanged in its low 521 bits)" % bit, relaxed_s))
ok = True
for i, (pk_, sig_, comment, relaxed) in enumerate(cands):
    ref, rel = hs.verify(msg, pk_, sig_), relaxed.verify(msg, pk_, sig_)
    ok &= (ref is False and rel is True)
    print("%d,,%s,,%s,%s,FALSE,%s" % (27 + i, pk_.hex().upper(), msg.hex().upper(), sig_.hex().upper(), comment))
    print("#   reference: %s   relaxed verifier: %s" % (ref, rel), file=sys.stderr)
print("# all %d candidates rejected by reference.py and accepted by a relaxed verifier that passes the 27 published vectors: %s" % (len(cands), ok), file=sys.stderr)
