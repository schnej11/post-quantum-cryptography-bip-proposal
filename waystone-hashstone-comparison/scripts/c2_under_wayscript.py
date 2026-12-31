"""Part D: the Hashstone tapscript-c2 vectors read against the Waystone/Wayscript rules.

Two readings are produced for each of the 200 vectors.

(1) AS-IS: the spend exactly as serialized in the vector, validated by a node that enforces
    Waystone + Wayscript instead of BIP360 + bip-tapscript-c2.  Only hashing of the P2MR Merkle
    path is computed; no script is executed for this reading.

(2) TRANSPLANTED: the same leaf script and the same initial stack placed in a Waystone P2MR
    output under leaf version 0xc2 (control byte 0xc2), i.e. what a wallet gets if it reuses a
    Hashstone script unchanged.  This uses a structural interpreter of the Wayscript rules.
    No signature is ever verified: for these vectors every signature check is decided by the key
    type byte alone (unknown type, or defined type with the wrong key_data length), and the
    script reports "NEEDS-CRYPTO" if that were ever not the case.
"""
import hashlib, json, struct, sys

def tagged(tag, m):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + m).digest()

def cs(n):
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n) if n < 0x10000 else b"\xfe" + struct.pack("<I", n)

def rd_cs(b, o):
    n = b[o]; o += 1
    if n < 253: return n, o
    if n == 253: return struct.unpack_from("<H", b, o)[0], o + 2
    return struct.unpack_from("<I", b, o)[0], o + 4

def merkle_root(v, script, path):
    k = tagged("TapLeaf", bytes([v]) + cs(len(script)) + script)
    for j in range(len(path) // 32):
        e = path[32 * j:32 * j + 32]
        k = tagged("TapBranch", k + e) if k < e else tagged("TapBranch", e + k)
    return k

# ---------------- structural Wayscript interpreter ----------------
SUCCESS = {80, 98} | set(range(126, 130)) | set(range(131, 135)) | {137, 138, 141, 142} | set(range(149, 154)) | set(range(187, 255))
KEY = {0x01: (32, 64, "secp256k1"), 0x02: (66, 131, "secp521r1"), 0x40: (48, None, "SHRINCS")}
class Fail(Exception): pass

def decode(script):
    ops = []; o = 0; err = None
    while o < len(script):
        op = script[o]; o += 1; data = None
        if op <= 0x4e and op != 0:
            if op <= 0x4b: n = op
            elif op == 0x4c:
                if o + 1 > len(script): err = "truncated push"; break
                n = script[o]; o += 1
            elif op == 0x4d:
                if o + 2 > len(script): err = "truncated push"; break
                n = struct.unpack_from("<H", script, o)[0]; o += 2
            else:
                if o + 4 > len(script): err = "truncated push"; break
                n = struct.unpack_from("<I", script, o)[0]; o += 4
            if o + n > len(script): err = "truncated push"; break
            data = script[o:o + n]; o += n
        ops.append((op, data))
    return ops, err

def num(b, maxlen=4):
    if len(b) > maxlen: raise Fail("number operand longer than %d bytes" % maxlen)
    if not b: return 0
    v = int.from_bytes(b, "little"); neg = b[-1] & 0x80
    if neg: v &= ~(0x80 << (8 * (len(b) - 1))); v = -v
    return v

def enc(v):
    if v == 0: return b""
    neg = v < 0; a = abs(v); out = bytearray()
    while a: out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if neg else 0)
    elif neg: out[-1] |= 0x80
    return bytes(out)

def truth(b):
    for i, c in enumerate(b):
        if c: return not (i == len(b) - 1 and c == 0x80)
    return False

LARGE = 520
def wayscript(script, stack):
    """Returns (ok, reason).  Wayscript = BIP342 from opcode decoding on, with the Wayscript changes."""
    ops, derr = decode(script)
    # BIP342: OP_SUCCESSx scan first (opcodes decoded up to the first undecodable push)
    for op, _ in ops:
        if op in SUCCESS: return True, "OP_SUCCESS%d present: unconditionally valid" % op
    if derr: return False, derr
    if len(stack) > 1000: return False, "initial stack has more than 1000 elements"
    for el in stack:
        if len(el) > 6000: return False, "initial stack element larger than 6,000 bytes"
    st = list(stack); alt = []; cond = []
    big = lambda *els: any(len(e) > LARGE for e in els)
    def need(k):
        if len(st) < k: raise Fail("stack underflow")
    def large(what): raise Fail("large-element rule: %s reads or copies an element larger than 520 bytes" % what)
    try:
        for op, data in ops:
            ex = all(cond)
            if data is not None or op == 0:
                if data is not None and len(data) > 520: raise Fail("push larger than 520 bytes (push limit unchanged in Wayscript)")
                if ex: st.append(data or b"")
            elif 0x63 <= op <= 0x68:
                if op in (0x63, 0x64):
                    v = False
                    if ex:
                        need(1); a = st[-1]
                        if big(a): large("OP_IF/OP_NOTIF")
                        if a not in (b"", b"\x01"): raise Fail("MINIMALIF")
                        st.pop(); v = (a == b"\x01") ^ (op == 0x64)
                    cond.append(v)
                elif op == 0x67:
                    if not cond: raise Fail("unbalanced conditional")
                    cond[-1] = not cond[-1]
                elif op == 0x68:
                    if not cond: raise Fail("unbalanced conditional")
                    cond.pop()
                else: raise Fail("OP_VERIF/OP_VERNOTIF")
            elif not ex:
                pass
            elif op == 0x4f: st.append(enc(-1))
            elif 0x51 <= op <= 0x60: st.append(enc(op - 0x50))
            elif op == 0x61: pass
            elif op == 0x69:
                need(1)
                if big(st[-1]): large("OP_VERIFY")
                if not truth(st.pop()): raise Fail("OP_VERIFY on false")
            elif op == 0x6a: raise Fail("OP_RETURN")
            elif op == 0x6b: need(1); alt.append(st.pop())
            elif op == 0x6c:
                if not alt: raise Fail("altstack underflow")
                st.append(alt.pop())
            elif op == 0x6d: need(2); st.pop(); st.pop()
            elif op == 0x6e:
                need(2)
                if big(*st[-2:]): large("OP_2DUP")
                st += st[-2:]
            elif op == 0x6f:
                need(3)
                if big(*st[-3:]): large("OP_3DUP")
                st += st[-3:]
            elif op == 0x70:
                need(4)
                if big(st[-4], st[-3]): large("OP_2OVER")
                st += st[-4:-2]
            elif op == 0x71: need(6); x = st[-6:-4]; del st[-6:-4]; st += x
            elif op == 0x72: need(4); st[-4:] = st[-2:] + st[-4:-2]
            elif op == 0x73:
                need(1)
                if big(st[-1]): large("OP_IFDUP")
                if truth(st[-1]): st.append(st[-1])
            elif op == 0x74: st.append(enc(len(st)))
            elif op == 0x75: need(1); st.pop()
            elif op == 0x76:
                need(1)
                if big(st[-1]): large("OP_DUP")
                st.append(st[-1])
            elif op == 0x77: need(2); del st[-2]
            elif op == 0x78:
                need(2)
                if big(st[-2]): large("OP_OVER")
                st.append(st[-2])
            elif op in (0x79, 0x7a):
                need(2)
                if big(st[-1]): large("OP_PICK/OP_ROLL (n)")
                k = num(st.pop())
                if k < 0 or k >= len(st): raise Fail("pick/roll out of range")
                el = st[-1 - k]
                if op == 0x79:
                    if big(el): large("OP_PICK")
                else: del st[-1 - k]
                st.append(el)
            elif op == 0x7b: need(3); st[-3:] = [st[-2], st[-1], st[-3]]
            elif op == 0x7c: need(2); st[-2:] = [st[-1], st[-2]]
            elif op == 0x7d:
                need(2)
                if big(st[-1]): large("OP_TUCK")
                st.insert(-2, st[-1])
            elif op == 0x82: need(1); st.append(enc(len(st[-1])))
            elif op in (0x87, 0x88):
                need(2)
                if big(st[-1], st[-2]): large("OP_EQUAL/OP_EQUALVERIFY")
                r = st.pop() == st.pop()
                if op == 0x88:
                    if not r: raise Fail("OP_EQUALVERIFY")
                else: st.append(b"\x01" if r else b"")
            elif op in (0x8b, 0x91, 0x92):
                need(1)
                if big(st[-1]): large("numeric opcode")
                a = num(st.pop()); st.append(enc(a + 1 if op == 0x8b else int(a == 0) if op == 0x91 else int(a != 0)))
            elif op in (0x93, 0x9c, 0x9d, 0xa0):
                need(2)
                if big(st[-1], st[-2]): large("numeric opcode")
                b_ = num(st.pop()); a = num(st.pop())
                if op == 0x93: st.append(enc(a + b_))
                elif op == 0xa0: st.append(enc(int(a > b_)))
                else:
                    r = a == b_
                    if op == 0x9d:
                        if not r: raise Fail("OP_NUMEQUALVERIFY")
                    else: st.append(enc(int(r)))
            elif 0xa6 <= op <= 0xaa:
                need(1)
                if big(st[-1]): large("hash opcode")
                a = st.pop()
                h = {0xa7: lambda x: hashlib.sha1(x).digest(), 0xa8: lambda x: hashlib.sha256(x).digest(),
                     0xaa: lambda x: hashlib.sha256(hashlib.sha256(x).digest()).digest(),
                     0xa6: lambda x: hashlib.new("ripemd160", x).digest(),
                     0xa9: lambda x: hashlib.new("ripemd160", hashlib.sha256(x).digest()).digest()}[op]
                st.append(h(a))
            elif op == 0xab: pass
            elif op in (0xac, 0xad, 0xba):
                if op == 0xba:
                    need(3); pk = st.pop(); cnt = num(st.pop()); sig = st.pop()
                else:
                    need(2); pk = st.pop(); sig = st.pop()
                if not pk: raise Fail("empty public key")
                t = pk[0]; defined = t != 0 and not (t & ~0x43)
                ok = False
                if sig:
                    if defined:
                        comps = [KEY[b] for b in (1, 2, 0x40) if t & b]
                        exp = sum(c[0] for c in comps)
                        if len(pk) - 1 != exp:
                            raise Fail("key type 0x%02x (%s) is defined: key_data is %d bytes, expected %d -> fail" % (
                                t, "+".join(c[2] for c in comps), len(pk) - 1, exp))
                        raise Fail("NEEDS-CRYPTO")
                    ok = True   # unknown key type: verification skipped, treated as successful
                    note.append("key type 0x%02x unknown: %d-byte key accepts any non-empty signature" % (t, len(pk)))
                if op == 0xad:
                    if not ok: raise Fail("OP_CHECKSIGVERIFY with empty signature")
                elif op == 0xac: st.append(b"\x01" if ok else b"")
                else: st.append(enc(cnt + int(ok)))
            elif op in (0xae, 0xaf): raise Fail("OP_CHECKMULTISIG(VERIFY) disabled")
            elif 0xb0 <= op <= 0xb9 and op not in (0xb1, 0xb2): pass
            else: raise NotImplementedError("opcode 0x%02x" % op)
            if len(st) + len(alt) > 1000: raise Fail("stack size limit exceeded")
        if cond: raise Fail("unbalanced conditional")
    except Fail as e:
        return False, str(e)
    if len(st) != 1: return False, "cleanstack: %d elements left" % len(st)
    if not truth(st[0]): return False, "final element is false"
    return True, "ok"

note = []
def main(path):
    global note
    vs = json.load(open(path))
    asis, trans = [], []
    summary = {"asis_same": 0, "asis_diff": 0, "trans_same": 0, "trans_diff": 0, "trans_skipped": 0}
    for i, v in enumerate(vs):
        kind = "success" if "success" in v else "failure"
        hs_ok = kind == "success"
        wit = [bytes.fromhex(x) for x in v[kind]["witness"]]
        prev = bytes.fromhex(v["prevouts"][v["index"]]); ln, o = rd_cs(prev, 8); spk = prev[o:o + ln]
        typ = "P2TR" if spk[:2] == b"\x51\x20" else "P2MR" if spk[:2] == b"\x52\x20" else "?"
        active = "TAPSCRIPT_C2" in v["flags"]
        annex = len(wit) >= 2 and wit[-1][:1] == b"\x50"
        rest = wit[:-1] if annex else wit
        ctrl, script, stack = rest[-1], rest[-2], rest[:-2]
        c0 = ctrl[0]; leaf = c0 & 0xfe
        # ---------- (1) as-is ----------
        if typ == "P2TR":
            if leaf == 0xc0:
                w_ok, why = hs_ok, "P2TR leaf 0xc0: BIP342, untouched by either proposal"
            elif v.get("error") == "Witness program hash mismatch":
                w_ok, why = False, "P2TR: BIP341 commitment check fails (independent of leaf rules)"
            else:
                w_ok, why = True, "P2TR leaf version 0x%02x is not defined by Waystone/Wayscript: BIP341 makes it valid without executing the script" % leaf
        else:
            root_way = merkle_root(c0, script, ctrl[1:])
            root_360 = merkle_root(leaf, script, ctrl[1:])
            assert root_360 == spk[2:], i   # the vector commits to TapLeaf(c[0] & 0xfe || ...)
            if root_way == spk[2:]:
                w_ok, why = None, "Merkle root matches under Waystone (unexpected)"
            else:
                w_ok, why = False, "P2MR control byte 0x%02x: Waystone uses v = c[0] = 0x%02x in the leaf hash (BIP360: c[0] & 0xfe = 0x%02x), so k_m != r and the spend fails" % (c0, c0, leaf)
        diff = w_ok != hs_ok
        summary["asis_diff" if diff else "asis_same"] += 1
        asis.append((i, typ, hs_ok, w_ok, diff, why, v["comment"]))
        # ---------- (2) transplanted ----------
        if not active:
            summary["trans_skipped"] += 1
            trans.append((i, hs_ok, None, False, "skipped: vector tests the pre-activation state", v["comment"])); continue
        if v.get("error") == "Witness program hash mismatch":
            summary["trans_skipped"] += 1
            trans.append((i, hs_ok, None, False, "skipped: vector tests the P2TR output-key parity commitment, which P2MR does not have", v["comment"])); continue
        note = []
        if leaf != 0xc2:
            t_ok, why = True, "leaf version 0x%02x is undefined in Waystone P2MR: succeeds with no execution" % leaf
        else:
            t_ok, why = wayscript(script, stack)
            if t_ok and note: why = "; ".join(sorted(set(note)))
        diff = t_ok != hs_ok
        summary["trans_diff" if diff else "trans_same"] += 1
        trans.append((i, hs_ok, t_ok, diff, why, v["comment"]))
    S = lambda b: {True: "valid", False: "INVALID", None: "?"}[b]
    print("(1) AS-IS: vectors whose outcome differs under Waystone + Wayscript (%d of %d)" % (summary["asis_diff"], len(vs)))
    for (i, typ, h, w, d, why, com) in asis:
        if d: print("  #%-3d %s  hashstone=%-7s waystone=%-7s | %s\n        reason: %s" % (i, typ, S(h), S(w), com, why))
    print("\n(1) AS-IS: same outcome (%d)" % summary["asis_same"])
    for (i, typ, h, w, d, why, com) in asis:
        if not d: print("  #%-3d %s  both=%-7s | %s\n        reason: %s" % (i, typ, S(h), com, why))
    print("\n(2) TRANSPLANTED into a Waystone P2MR leaf 0xc2: differing outcomes (%d), same (%d), skipped (%d)" % (
        summary["trans_diff"], summary["trans_same"], summary["trans_skipped"]))
    for (i, h, w, d, why, com) in trans:
        if d: print("  #%-3d hashstone=%-7s wayscript=%-7s | %s\n        reason: %s" % (i, S(h), S(w), com, why))
    print("\n(2) TRANSPLANTED: same outcome or skipped")
    for (i, h, w, d, why, com) in trans:
        if not d: print("  #%-3d hashstone=%-7s wayscript=%-7s | %s\n        reason: %s" % (i, S(h), S(w), com, why))
    print("\nSUMMARY", summary)
    from collections import Counter
    c = Counter()
    for (i, h, w, d, why, com) in trans:
        if d:
            key = ("valid->INVALID: " if h else "INVALID->valid: ") + (why.split(":")[0] if "large-element" in why or "key type" in why else why)
            key = key.split(" (")[0] if "key type" in key else key
            c[key] += 1
    for k, n_ in sorted(c.items()): print("  %3d  %s" % (n_, k))

main(sys.argv[1])
