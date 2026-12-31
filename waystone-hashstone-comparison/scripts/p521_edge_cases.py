"""Part C: edge-case probing of both P-521 reference verifiers with equivalent inputs.

For every case the same abstract object (P, R, s, m) is expressed in each scheme's native
encoding, starting from a valid signature made by that scheme's own signer under the same
secret key and message.  A case that has no encoding in one scheme is reported as such.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p521_common import *

H = lambda b: b.hex().upper()
d = int.from_bytes(__import__("hashlib").sha256(b"edge-case key").digest() * 3, "big") % n
msg = __import__("hashlib").sha256(b"edge-case message").digest(); aux = bytes(32)
wsk, hsk = way.scalar_to_bytes(d), hs.bytes_from_int(d)
wpk, hpk = way.schnorr_pubkey_gen(wsk), hs.pubkey_gen(hsk)
wsig, hsig = way.schnorr_sign(msg, wsk, aux), hs.sign(msg, hsk, aux)
assert way_verify(msg, wpk, wsig) is True and hs_verify(msg, hpk, hsig) is True
wR, ws = way.sig_from_bytes(wsig)
hR, hs_s = hs.decode_point(hsig[:66]), int.from_bytes(hsig[66:], "big")
Ppt = way.point_from_bytes(wpk)

def w_sig(R, s):            # raw header assembly, no range checks
    return bytes([24 + 4 * (s >> 520) + 2 * (R[1] & 1) + (R[0] >> 520)]) + (R[0] % 2**520).to_bytes(65, "big") + (s % 2**520).to_bytes(65, "big")
def h_sig(R, s):
    return bytes([((R[1] & 1) << 7) | (R[0] >> 520)]) + (R[0] % 2**520).to_bytes(65, "big") + s.to_bytes(66, "big")
def w_pt(x, yodd): return bytes([8 + 2 * yodd + (x >> 520)]) + (x % 2**520).to_bytes(65, "big")
def h_pt(x, yodd): return bytes([(yodd << 7) | (x >> 520)]) + (x % 2**520).to_bytes(65, "big")

def not_on_curve_x():
    x = 5
    while hs.decode_point(x.to_bytes(66, "big")) is not None: x += 1
    return x
xbad = not_on_curve_x()
assert way.point_from_bytes(w_pt(xbad, 0)) is None

results = []
def case(name, w_in, h_in, expect=False):
    """w_in/h_in are (pk, sig, msg) or None when not expressible."""
    w = way_verify(w_in[2], w_in[0], w_in[1]) if w_in else "n/a (no encoding)"
    h = hs_verify(h_in[2], h_in[0], h_in[1]) if h_in else "n/a (no encoding)"
    ew, eh = expect if isinstance(expect, tuple) else (expect, expect)
    flag = ""
    for r, e in ((w, ew), (h, eh)):
        if r is True and not e: flag = "  <== ACCEPTED"
        if r is False and e: flag = "  <== REJECTED"
    results.append((name, w, h, flag))
    print("%-58s | way: %-28s | hs: %-18s%s" % (name, str(w)[:28], str(h)[:18], flag)); sys.stdout.flush()

print("Baseline key d = sha256-derived, message 32 bytes; both signers' outputs verify natively.")
case("valid signature (baseline)", (wpk, wsig, msg), (hpk, hsig, msg), expect=True)
case("empty message, signature for 32-byte message", (wpk, wsig, b""), (hpk, hsig, b""))
case("message with one bit flipped", (wpk, wsig, bytes([msg[0] ^ 1]) + msg[1:]), (hpk, hsig, bytes([msg[0] ^ 1]) + msg[1:]))

# --- public key ---
case("P: x not on curve", (w_pt(xbad, 0), wsig, msg), (h_pt(xbad, 0), hsig, msg))
case("P: x = p, y bit 0", (w_pt(p, 0), wsig, msg), (h_pt(p, 0), hsig, msg))
case("P: x = p, y bit 1", (w_pt(p, 1), wsig, msg), (h_pt(p, 1), hsig, msg))
case("P: x = n (Waystone's suggested 'infinity' marker), y even", (w_pt(n, 0), wsig, msg), (h_pt(n, 0), hsig, msg))
case("P: x = 0 (valid point), y even", (w_pt(0, 0), wsig, msg), (h_pt(0, 0), hsig, msg))
case("P: x = 0 (valid point), y odd", (w_pt(0, 1), wsig, msg), (h_pt(0, 1), hsig, msg))
case("P: negated (y parity bit flipped)", (w_pt(Ppt[0], 1 - (Ppt[1] & 1)), wsig, msg), (h_pt(Ppt[0], 1 - (Ppt[1] & 1)), hsig, msg))
case("P: 66 zero bytes", (bytes(66), wsig, msg), (bytes(66), hsig, msg))
case("P: 66 bytes 0xFF", (b"\xff" * 66, wsig, msg), (b"\xff" * 66, hsig, msg))
case("P: SEC1 compressed (67 bytes)", (bytes([2 + (Ppt[1] & 1)]) + Ppt[0].to_bytes(66, "big"), wsig, msg), (bytes([2 + (Ppt[1] & 1)]) + Ppt[0].to_bytes(66, "big"), hsig, msg))
case("P: SEC1 uncompressed (133 bytes)", (b"\x04" + Ppt[0].to_bytes(66, "big") + Ppt[1].to_bytes(66, "big"), wsig, msg), (b"\x04" + Ppt[0].to_bytes(66, "big") + Ppt[1].to_bytes(66, "big"), hsig, msg))
for L in (0, 1, 32, 33, 65):
    case("P: truncated to %d bytes" % L, (wpk[:L], wsig, msg), (hpk[:L], hsig, msg))
case("P: other scheme's encoding of the same point", (hpk, wsig, msg), (wpk, hsig, msg))
case("P: the secret key bytes passed as public key", (wsk, wsig, msg), (hsk, hsig, msg))

# --- R ---
negR_w, negR_h = (wR[0], p - wR[1]), (hR[0], p - hR[1])
case("R: negated (parity bit flipped)", (wpk, w_sig(negR_w, ws), msg), (hpk, h_sig(negR_h, hs_s), msg))
case("R negated and s negated", (wpk, w_sig(negR_w, n - ws), msg), (hpk, h_sig(negR_h, n - hs_s), msg))
case("R: x not on curve", (wpk, w_sig((xbad, 0), ws), msg), (hpk, h_sig((xbad, 0), hs_s), msg))
case("R: x = p, y bit 0", (wpk, w_sig((p, 0), ws), msg), (hpk, h_sig((p, 0), hs_s), msg))
case("R: x = p, y bit 1", (wpk, w_sig((p, 1), ws), msg), (hpk, h_sig((p, 1), hs_s), msg))
case("R: x = n", (wpk, w_sig((n, 0), ws), msg), (hpk, h_sig((n, 0), hs_s), msg))
case("R: x = 0 (valid point)", (wpk, w_sig((0, 0), ws), msg), (hpk, h_sig((0, 0), hs_s), msg))
case("R: replaced by P", (wpk, w_sig(Ppt, ws), msg), (hpk, h_sig(Ppt, hs_s), msg))
case("R: replaced by G", (wpk, w_sig(way.G, ws), msg), (hpk, h_sig(hs.G, hs_s), msg))

# --- s ---
case("s = 0", (wpk, w_sig(wR, 0), msg), (hpk, h_sig(hR, 0), msg))
case("s = 1", (wpk, w_sig(wR, 1), msg), (hpk, h_sig(hR, 1), msg))
case("s = n - 1", (wpk, w_sig(wR, n - 1), msg), (hpk, h_sig(hR, n - 1), msg))
case("s = n", (wpk, w_sig(wR, n), msg), (hpk, h_sig(hR, n), msg))
case("s = n + 1", (wpk, w_sig(wR, n + 1), msg), (hpk, h_sig(hR, n + 1), msg))
case("s = 2^521 - 1", (wpk, w_sig(wR, 2**521 - 1), msg), (hpk, h_sig(hR, 2**521 - 1), msg))
case("s negated (n - s)", (wpk, w_sig(wR, n - ws), msg), (hpk, h_sig(hR, n - hs_s), msg))
# s + n: needs s + n < 2^521 for Waystone (521-bit field) and < 2^528 for Hashstone
case("s + n (same residue)", (wpk, w_sig(wR, ws + n), msg) if ws + n < 2**521 else None, (hpk, h_sig(hR, hs_s + n), msg))
case("s + 2n", None, (hpk, h_sig(hR, hs_s + 2 * n), msg))
case("s + 2^521 (bit 521 set)", None, (hpk, h_sig(hR, hs_s + 2**521), msg))
case("s + 2^527 (top bit of 66 bytes set)", None, (hpk, h_sig(hR, hs_s + 2**527), msg))
print("   note: Waystone s has exactly 521 bits (header bit 2 + 65 bytes); s_way + n < 2^521 is %s" % (ws + n < 2**521))

# --- lengths ---
for L in (0, 64, 65, 130, 131, 132, 133):
    case("sig: first %d bytes of (sig || 00 00)" % L, (wpk, (wsig + b"\0\0")[:L], msg), (hpk, (hsig + b"\0\0")[:L], msg),
         expect=(L == 131, L == 132))
case("sig: other scheme's signature bytes unchanged", (wpk, hsig, msg), (hpk, wsig, msg))

# --- exhaustive sweep of the bytes that hold the spare bits ---
print(); print("Sweep of all 256 values of each byte that carries spare bits (other bytes unchanged):")
def sweep(label, make, verify, base):
    dec, acc = [], []
    for v in range(256):
        pk, sig = make(v)
        r = verify(msg, pk, sig)
        if r is True: acc.append(v)
    print("  %-46s accepted values: %s (original 0x%02X)" % (label, ["0x%02X" % v for v in acc], base))
    return acc
sweep("way  pk[0]  (header)", lambda v: (bytes([v]) + wpk[1:], wsig), way_verify, wpk[0])
sweep("way  sig[0] (header: R bits + s bit)", lambda v: (wpk, bytes([v]) + wsig[1:]), way_verify, wsig[0])
sweep("hs   pk[0]  (parity bit + 6 reserved + x520)", lambda v: (bytes([v]) + hpk[1:], hsig), hs_verify, hpk[0])
sweep("hs   sig[0] (R: parity + 6 reserved + x520)", lambda v: (hpk, bytes([v]) + hsig[1:]), hs_verify, hsig[0])
sweep("hs   sig[66] (s: 7 spare bits + s520)", lambda v: (hpk, hsig[:66] + bytes([v]) + hsig[67:]), hs_verify, hsig[66])

print(); print("Decoder acceptance by first byte (tail = a valid x coordinate's low 520 bits):")
wd = [v for v in range(256) if way.point_from_bytes(bytes([v]) + wpk[1:]) is not None]
hd = [v for v in range(256) if hs.decode_point(bytes([v]) + hpk[1:]) is not None]
print("  way.point_from_bytes: %s" % ["0x%02X" % v for v in wd]); print("  hs.decode_point     : %s" % ["0x%02X" % v for v in hd])
print("   (a first byte that flips bit 520 of x gives another x, which is on the curve with probability 1/2)")
ws_ = [v for v in range(256) if way.scalar_from_bytes_checked(bytes([v]) + wsk[1:]) is not None]
print("  way.scalar_from_bytes_checked accepts headers: %s" % ["0x%02X" % v for v in ws_])
wsg = [v for v in range(256) if way.sig_from_bytes(bytes([v]) + wsig[1:]) is not None]
print("  way.sig_from_bytes accepts headers: %s" % ["0x%02X" % v for v in wsg])

# --- secret-key handling ---
print(); print("Secret-key edge cases (key generation):")
def try_(f):
    try: f(); return "accepted"
    except Exception as e: return type(e).__name__
for name, val in (("0", 0), ("1", 1), ("n-1", n - 1), ("n", n), ("n+1", n + 1), ("2^521-1", 2**521 - 1)):
    w = try_(lambda: way.schnorr_pubkey_gen(bytes([16 + 4 * (val >> 520)]) + (val % 2**520).to_bytes(65, "big")))
    h = try_(lambda: hs.pubkey_gen(val.to_bytes(66, "big")))
    print("  d = %-8s way: %-10s hs: %s" % (name, w, h))
print("  65-byte secret key        way: %-10s hs: %s" % (try_(lambda: way.schnorr_pubkey_gen(wsk[:65])), try_(lambda: hs.pubkey_gen(hsk[1:]))))
print("  hs: d = 3 + 2^521 (66 bytes)  : %s" % try_(lambda: hs.pubkey_gen((3 + 2**521).to_bytes(66, "big"))))
print("  aux of 31 bytes (sign)    way: %-10s hs: %s" % (try_(lambda: way.schnorr_sign(msg, wsk, bytes(31))), try_(lambda: hs.sign(msg, hsk, bytes(31)))))

# --- facts quoted in the texts ---
print(); print("Checks of statements made in the texts:")
print("  n is not an x coordinate (Waystone footnote 'infinity'): %s" % (way.point_from_bytes(w_pt(n, 0)) is None and hs.decode_point(h_pt(n, 0)) is None))
print("  x = 0 is on the curve (both texts): %s" % (way.point_from_bytes(w_pt(0, 0)) is not None and hs.decode_point(bytes(66)) is not None))
print("  x = p rejected, never reduced to 0: way %s, hs %s" % (way.point_from_bytes(w_pt(p, 0)) is None, hs.decode_point(h_pt(p, 0)) is None))
print("  2^521 - n has %d bits (probability of d or k out of range ~ 2^-%d)" % ((2**521 - n).bit_length(), 521 - (2**521 - n).bit_length()))
bad = [r for r in results if r[3]]
print(); print("Cases with an unexpected verdict: %d" % len(bad))
