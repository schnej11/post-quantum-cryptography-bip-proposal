"""Auxiliary checks of statements in the two P-521 texts and of helper primitives in the reference code."""
import os, sys, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521_common import *

# 1. Waystone's pure-Python Keccak/cSHAKE128 against the SP 800-185 cSHAKE128 sample #1
#    (data 00 01 02 03, N = "", S = "Email Signature", 256-bit output) and against hashlib SHAKE128.
out = way.cshake128(bytes([0, 1, 2, 3]), 32, b"Email Signature")
print("cSHAKE128 SP 800-185 sample #1:", out.hex().upper() == "C1C36925B6409A04F1B504FCBCA9D82B4017277CB5ED2B2065FC1D3814D5AAF5")
def shake128_via_way_keccak(msg, length):
    rate = 168; data = msg + b"\x1f"; data += bytes(-len(data) % rate); data = data[:-1] + bytes([data[-1] | 0x80])
    st = bytes(200)
    for i in range(0, len(data), rate): st = way.keccak_f1600(way.xor_bytes(st, data[i:i + rate] + bytes(32)))
    o = st[:rate]
    while len(o) < length: st = way.keccak_f1600(st); o += st[:rate]
    return o[:length]
print("Waystone keccak_f1600 reproduces hashlib.shake_128:", all(
    shake128_via_way_keccak(m, 200) == hashlib.shake_128(m).digest(200) for m in (b"", b"abc", bytes(167), bytes(168), bytes(500))))

# 2. "xSHA256_name(x, l) is MGF1 with SHA256 for the seed SHA256(tag) || SHA256(tag) || len4(x) || x"
def mgf1(seed, l):
    t = b""; c = 0
    while len(t) < l: t += hashlib.sha256(seed + c.to_bytes(4, "big")).digest(); c += 1
    return t[:l]
tag = "secp521r1-schnorr/nonce"; th = hashlib.sha256(tag.encode()).digest()
print("xSHA256 == MGF1-SHA256 on the stated seed:", all(
    way.xsha256(tag, x, l) == mgf1(th + th + len(x).to_bytes(4, "big") + x, l) for x in (b"", b"x" * 200) for l in (1, 32, 66, 100)))

# 3. Hashstone expand(): framing as in the text
def expand_text(tag, parts):
    fr = lambda x: len(x).to_bytes(8, "big") + x
    t = fr(b"libp521/v4") + fr(b"SHAKE256") + fr(tag) + (66).to_bytes(8, "big") + b"".join(fr(q) for q in parts)
    return hashlib.shake_256(t).digest(66)
print("Hashstone expand() == text definition:", hs.expand("schnorr/challenge", 66, b"a", b"", b"ccc") == expand_text(b"schnorr/challenge", [b"a", b"", b"ccc"]))

# 4. Sizes and arithmetic quoted in the script-level texts
print("Wayscript largest signature (0x43, stateless):", 64 + 131 + 5777 + 1, "largest key:", 1 + 32 + 66 + 48, "largest non-SHRINCS signature:", 64 + 131 + 1)
print("Wayscript 4,000,000/131 = %.0f ; ratio to 80,000 = %.3f ; break-even k = %.2f" % (4e6 / 131, 4e6 / 131 / 80000, 80000 / (4e6 / 131)))
print("Hashstone P-521 per-check witness bytes:", 132 + 1 + 67 + 1)
print("Hashstone worst-case block vs BIP340 at charge 201: %.3f .. %.3f  (text: '20%% to 50%% longer')" % (4.65 * 50 / 201, 5.95 * 50 / 201))
print("Hashstone suggested charge range: %.1f .. %.1f (text: 233 to 298)" % (4.65 * 50, 5.95 * 50))
for D in (1, 21, 24, 25, 32, 33, 255):
    print("  SHRINCS stateful D=%3d: S=%d" % (D, 1 + 16 + -(-min(D, 32) // 8) + 2 + 512 + 16 * D), end=";")
print()
# budget examples from the Hashstone rationale (charge 243): 2-of-2 P2MR leaf, 3-of-3 P2TR leaf
def wit(nsig, ctrl):
    script = nsig * 67 + nsig + 2
    return 1 + nsig * 133 + 1 + script + 1 + ctrl
print("Hashstone 2-of-2 P2MR: budget %d vs 2*243=%d, 2*201=%d ; 3-of-3 P2TR: budget %d vs 3*243=%d, 3*201=%d" % (
    50 + wit(2, 1), 486, 402, 50 + wit(3, 33), 729, 603))
# the same n-of-n under Wayscript: budget = witness size, cost 131 per check, key push 68, signature 132 + 1
def wwit(nsig):
    script = nsig * 68 + nsig + 2
    return 1 + nsig * 133 + 1 + script + 1 + 1
print("Wayscript n-of-n secp521r1 (n=1,2,3): budget %s vs cost %s" % ([wwit(k) for k in (1, 2, 3)], [131 * k for k in (1, 2, 3)]))
