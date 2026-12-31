#!/usr/bin/env python3
# CC0-1.0
"""Seeded randomized differential: Hashstone reference.py against a C verifier built on libsecp521r1.
usage: randdiff.py <verify binary> <dir holding reference.py and differential.py> <seed> <keys>
Per key: one valid signature, 25 mutations from Hashstone's differential.py, and 26 more that
recompute the challenge over non-canonical bytes or add multiples of 2^521 to s."""
import random, subprocess, sys, collections
sys.path.insert(0, sys.argv[2])
import reference as R
from differential import mutate

def resign(d, k, r_bytes, pk_bytes, msg):
    return r_bytes + R.bytes_from_int((k + R.challenge(r_bytes, pk_bytes, msg) * d) % R.N)

def main():
    rng = random.Random(int(sys.argv[3])); keys = int(sys.argv[4]); cases = []
    for _ in range(keys):
        d = rng.randrange(1, R.N); sk = R.bytes_from_int(d); pk = R.pubkey_gen(sk)
        msg = rng.randbytes(rng.choice([0, 1, 32, 32, 77, 300]))
        k = rng.randrange(1, R.N); r = R.encode_point(R.point_mul(R.G, k))
        sig = resign(d, k, r, pk, msg)
        cases.append(("valid", pk, msg, sig))
        for _ in range(25):
            cases.append(("hashstone-mutation",) + mutate(rng, pk, msg, sig))
        for bit in range(1, 7):
            pk2 = bytes([pk[0] | 1 << bit]) + pk[1:]
            cases.append(("pk reserved bit, re-signed", pk2, msg, resign(d, k, r, pk2, msg)))
            r2 = bytes([r[0] | 1 << bit]) + r[1:]
            cases.append(("R reserved bit, re-signed", pk, msg, resign(d, k, r2, pk, msg)))
        s = R.int_from_bytes(sig[66:])
        for _ in range(7):
            cases.append(("s + j*2^521", pk, msg, sig[:66] + R.bytes_from_int(s + rng.randrange(1, 128) * 2**521)))
        rneg = bytes([r[0] ^ 0x80]) + r[1:]
        cases.append(("R parity flipped, re-signed with -k", pk, msg, resign(d, R.N - k, rneg, pk, msg)))
        cases.append(("R parity flipped, re-signed with k", pk, msg, resign(d, k, rneg, pk, msg)))
        pkneg = bytes([pk[0] ^ 0x80]) + pk[1:]
        cases.append(("pk parity flipped, re-signed with -d", pkneg, msg, resign(R.N - d, k, r, pkneg, msg)))
        cases.append(("pk parity flipped, re-signed with d", pkneg, msg, resign(d, k, r, pkneg, msg)))
        for v in (0, R.N - 1, R.N, 2**521 - 1, 2**528 - 1):
            cases.append(("s boundary", pk, msg, sig[:66] + R.bytes_from_int(v)))
    inp = "".join("%s %s %s\n" % (p.hex(), m.hex() or "-", s.hex()) for _, p, m, s in cases)
    out = subprocess.run([sys.argv[1]], input=inp, capture_output=True, text=True, check=True).stdout.split()
    assert len(out) == len(cases)
    tally = collections.Counter(); bad = 0
    for (kind, p, m, s), c in zip(cases, out):
        ref = bool(R.verify(m, p, s)); tally[(kind, ref)] += 1
        if ref != (c == "1"):
            bad += 1; print("MISMATCH", kind, "ref", ref, "C", c, p.hex(), m.hex(), s.hex())
    for (kind, ref), n in sorted(tally.items()):
        print("seed %s  %-40s reference=%-5s %6d" % (sys.argv[3], kind, ref, n))
    print("seed %s cases %d mismatches %d" % (sys.argv[3], len(cases), bad))
    return 1 if bad else 0
if __name__ == "__main__":
    sys.exit(main())
