"""Part B: own vectors, cross-feeding, and first point of divergence."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521_common import *

H = lambda b: b.hex().upper()
def short(b, k=12): return H(b)[:k] + ".." if len(b) > k // 2 else H(b)

print("=" * 78); print("B1. Each reference implementation on its own vectors"); print("=" * 78)
# --- Waystone ---
_, wr = rows("way/test-vectors.csv")
cnt = dict(keygen=[0, 0], sign=[0, 0], verify=[0, 0], badsk=[0, 0])
way_verif = []   # (index, pk, msg, sig, expected, comment)
for (idx, sk, pk, cx, aux, msg, sig, res, com) in wr:
    msg = bytes.fromhex(msg)
    if pk == "":
        sk_b, aux_b = bytes.fromhex(sk), bytes.fromhex(aux)
        ok = way.fails(lambda: way.schnorr_pubkey_gen(sk_b)) and all(
            way.fails(lambda: way.schnorr_sign(msg, sk_b, aux_b, c)) for c in way.cxofs.values())
        cnt["badsk"][0] += ok; cnt["badsk"][1] += 1
        continue
    pk_b, sig_b, exp = bytes.fromhex(pk), bytes.fromhex(sig), res == "TRUE"
    if sk:
        sk_b = bytes.fromhex(sk)
        cnt["keygen"][0] += way.schnorr_pubkey_gen(sk_b) == pk_b; cnt["keygen"][1] += 1
        cnt["sign"][0] += way.schnorr_sign(msg, sk_b, bytes.fromhex(aux), way.cxofs[cx]) == sig_b; cnt["sign"][1] += 1
    cnt["verify"][0] += way.schnorr_verify(msg, pk_b, sig_b) is exp; cnt["verify"][1] += 1
    way_verif.append((idx, pk_b, msg, sig_b, exp, com))
print("Waystone test-vectors.csv: %d rows" % len(wr))
for k, (a, b) in cnt.items(): print("  %-7s %d/%d pass" % (k, a, b))
_, pr = rows("way/point-test-vectors.csv")
ok = 0
for (idx, enc, xh, yh, com) in pr:
    P_ = way.point_from_bytes(bytes.fromhex(enc))
    ok += (P_ is None) if xh == "" else (P_ == (int(xh, 16), int(yh, 16)) and way.point_to_bytes(P_) == bytes.fromhex(enc))
print("Waystone point-test-vectors.csv: %d/%d pass" % (ok, len(pr)))

# --- Hashstone ---
_, hr = rows("hash/test-vectors.csv")
cnt = dict(keygen=[0, 0], sign=[0, 0], verify=[0, 0])
hs_verif = []
for (idx, sk, pk, aux, msg, sig, res, com) in hr:
    pk_b, msg_b, sig_b, exp = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig), res == "TRUE"
    if sk:
        sk_b = bytes.fromhex(sk)
        cnt["keygen"][0] += hs.pubkey_gen(sk_b) == pk_b; cnt["keygen"][1] += 1
        cnt["sign"][0] += hs.sign(msg_b, sk_b, bytes.fromhex(aux)) == sig_b; cnt["sign"][1] += 1
    cnt["verify"][0] += hs.verify(msg_b, pk_b, sig_b) is exp; cnt["verify"][1] += 1
    hs_verif.append((idx, pk_b, msg_b, sig_b, exp, com))
print("Hashstone test-vectors.csv: %d rows" % len(hr))
for k, (a, b) in cnt.items(): print("  %-7s %d/%d pass" % (k, a, b))

print(); print("=" * 78); print("B2. Cross-feeding"); print("=" * 78)
def cross(name, vecs, conv_pk, conv_sig, other_verify, own_challenge, other_mod):
    raw_acc = 0; n_valid = sum(1 for v in vecs if v[4]); n_inv = len(vecs) - n_valid
    reenc = dict(valid_ok=0, valid_acc=0, inv_ok=0, inv_acc=0, not_encodable=[])
    hybrid_ok = 0
    for (idx, pk, msg, sig, exp, com) in vecs:
        r = other_verify(msg, pk, sig)          # raw bytes, no conversion
        raw_acc += r is True
        pk2, sig2 = conv_pk(pk), conv_sig(sig)
        if pk2 is None or sig2 is None:
            reenc["not_encodable"].append((idx, "pk" if pk2 is None else "sig", com)); continue
        r2 = other_verify(msg, pk2, sig2)
        if exp: reenc["valid_ok"] += 1; reenc["valid_acc"] += r2 is True
        else:   reenc["inv_ok"] += 1;   reenc["inv_acc"] += r2 is True
        if exp:
            # same curve equation, evaluated with the *other* implementation's decoder and arithmetic,
            # but with the *originating* scheme's challenge e
            hybrid_ok += own_challenge(pk, msg, sig, pk2, sig2)
    print("%s: %d vectors with a public key and signature (%d expected valid, %d expected invalid)" % (name, len(vecs), n_valid, n_inv))
    print("  raw bytes fed unchanged          : %d accepted" % raw_acc)
    print("  re-encodable                     : %d valid + %d invalid; not re-encodable: %d" % (reenc["valid_ok"], reenc["inv_ok"], len(reenc["not_encodable"])))
    print("  re-encoded, other verifier       : %d of %d valid accepted; %d of %d invalid accepted" % (reenc["valid_acc"], reenc["valid_ok"], reenc["inv_acc"], reenc["inv_ok"]))
    print("  re-encoded, other decoder+curve, own challenge hash: %d of %d valid satisfy s*G == R + e*P" % (hybrid_ok, reenc["valid_ok"]))
    for t in reenc["not_encodable"]: print("    not re-encodable: #%s (%s) %s" % t)

def way_chal_on_hs(pk, msg, sig, pk2, sig2):
    # decode with Hashstone, challenge as Waystone
    P_, R_ = hs.decode_point(pk2), hs.decode_point(sig2[:66]); s = int.from_bytes(sig2[66:], "big")
    e = int.from_bytes(way.tagged_hash("secp521r1-schnorr/challenge", way.point_to_bytes(R_) + way.point_to_bytes(P_) + msg), "big")
    return hs.point_mul(hs.G, s) == hs.point_add(R_, hs.point_mul(P_, e))

def hs_chal_on_way(pk, msg, sig, pk2, sig2):
    P_ = way.point_from_bytes(pk2); R_, s = way.sig_from_bytes(sig2)
    e = hs.challenge(sig[:66], pk, msg)
    # way.point_mul only scans 521 bits; e < n < 2^521 so that is sufficient
    return way.point_mul(way.G, s) == way.point_add(R_, way.point_mul(P_, e))

cross("Waystone vectors -> Hashstone verifier", way_verif, way_pk_to_hs, way_sig_to_hs, hs_verify, way_chal_on_hs, hs)
cross("Hashstone vectors -> Waystone verifier", hs_verif, hs_pk_to_way, hs_sig_to_way, way_verify, hs_chal_on_way, way)

print(); print("=" * 78); print("B3. First point of divergence: sk = 3, msg = 32 zero bytes, aux = 32 zero bytes"); print("=" * 78)
d = 3; msg = bytes(32); aux = bytes(32)
Pt = way.point_mul(way.G, d); assert Pt == hs.point_mul(hs.G, d)
print("d            = 3"); print("P.x          = %0132X" % Pt[0]); print("P.y          = %0132X (odd=%d)" % (Pt[1], Pt[1] & 1))
wsk = way.scalar_to_bytes(d); hsk = hs.bytes_from_int(d)
wpk = way.schnorr_pubkey_gen(wsk); hpk = hs.pubkey_gen(hsk)
print("secret key   way: %s  (header 0x%02X)" % (short(wsk, 8), wsk[0])); print("             hs : %s" % short(hsk, 8))
print("public key   way: %s" % H(wpk)); print("             hs : %s" % H(hpk))
print("  tails equal: %s; first byte way=0x%02X hs=0x%02X; converted equal: %s" % (wpk[1:] == hpk[1:], wpk[0], hpk[0], way_pk_to_hs(wpk) == hpk))
# nonce derivation
wmask = way.xsha256("secp521r1-schnorr/aux", aux + wpk, 66)
wt = way.xor_bytes(way.int_to_bytes(d, 66), wmask)
wk = int.from_bytes(way.xsha256("secp521r1-schnorr/nonce", wt + wpk + msg, 66), "big") % 2**521
hmask = hs.expand("schnorr/aux", 66, aux)
ht = bytes(a ^ b for a, b in zip(hs.bytes_from_int(d), hmask))
hk = hs.hash_to_scalar("schnorr/nonce", ht, hpk, msg)
print("aux mask     way: xSHA256_{secp521r1-schnorr/aux}(aux || pk, 66)            = %s" % H(wmask))
print("             hs : SHAKE256(frame(libp521/v4)||frame(SHAKE256)||frame(schnorr/aux)||u64(66)||frame(aux))[:66] = %s" % H(hmask))
print("nonce k      way: %0131X" % wk); print("             hs : %0131X" % hk)
wR = way.point_mul(way.G, wk); hR = hs.point_mul(hs.G, hk)
print("R.x          way: %0131X" % wR[0]); print("             hs : %0131X" % hR[0])
we = int.from_bytes(way.tagged_hash("secp521r1-schnorr/challenge", way.point_to_bytes(wR) + wpk + msg), "big")
he = hs.challenge(hs.encode_point(hR), hpk, msg)
print("challenge e  way: %X  (%d bits; SHA256 tagged hash, not reduced)" % (we, we.bit_length()))
print("             hs : %X  (%d bits; 66-byte SHAKE256 output mod n)" % (he, he.bit_length()))
wsig = way.schnorr_sign(msg, wsk, aux); hsig = hs.sign(msg, hsk, aux)
print("signature    way (%d bytes): %s" % (len(wsig), H(wsig))); print("             hs  (%d bytes): %s" % (len(hsig), H(hsig)))
# hold everything fixed except the challenge: same (P, R, m), each scheme's e
he_on_wR = hs.challenge(hs.encode_point(wR), hpk, msg)
print("same P, same R (Waystone's), same m:")
print("  e_way = %X" % we); print("  e_hs  = %X" % he_on_wR)
ws = (wk + we * d) % n
print("  s for e_way = %X.. ; s for e_hs = %X.." % (ws >> 400, ((wk + he_on_wR * d) % n) >> 400))
conv = way_sig_to_hs(wsig)
print("  Waystone signature re-encoded to 132 bytes -> Hashstone verify: %s" % hs.verify(msg, hpk, conv))
print("  Hashstone signature re-encoded to 131 bytes -> Waystone verify: %s" % way.schnorr_verify(msg, wpk, hs_sig_to_way(hsig)))
# does this match the published vectors?
print("  matches Waystone vector #1: %s; Hashstone vector #0: %s" % (H(wsig) == wr[1][6], H(hsig) == hr[0][5]))

print(); print("=" * 78); print("B4. Encoding bijection on random points (both decoders agree after conversion)"); print("=" * 78)
import random
rng = random.Random(521)
agree = 0; N_ = 40
for i in range(N_):
    k = rng.randrange(1, n); Q = hs.point_mul(hs.G, k)
    a, b = way.point_to_bytes(Q), hs.encode_point(Q)
    agree += (way_pk_to_hs(a) == b and hs_pk_to_way(b) == a and way.point_from_bytes(a) == Q and hs.decode_point(b) == Q)
print("%d/%d random points: encodings convert both ways and both decoders return the same (x, y)" % (agree, N_))
# SEC1 conversion sentences of the Waystone text
Q = hs.point_mul(hs.G, 123456789); sec1 = bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(66, "big")
w = way.point_to_bytes(Q)
print("Waystone SEC1 conversion rule: compressed->66: %s ; 66->compressed: %s" % (
    bytes([8 + 2 * (sec1[0] & 1) + sec1[1]]) + sec1[2:] == w, bytes([2 + ((w[0] >> 1) & 1), w[0] & 1]) + w[1:] == sec1))
