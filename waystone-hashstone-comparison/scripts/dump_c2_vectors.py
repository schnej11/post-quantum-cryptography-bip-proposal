"""Structural dump of the tapscript-c2 test vectors (no validation is performed)."""
import json, sys, io, struct

def rd_cs(b, o):
    n = b[o]; o += 1
    if n < 253: return n, o
    if n == 253: return struct.unpack_from('<H', b, o)[0], o + 2
    if n == 254: return struct.unpack_from('<I', b, o)[0], o + 4
    return struct.unpack_from('<Q', b, o)[0], o + 8

NAMES = {0x00:'0',0x4f:'1NEG',0x51:'1',0x52:'2',0x53:'3',0x61:'NOP',0x63:'IF',0x64:'NOTIF',0x67:'ELSE',0x68:'ENDIF',0x69:'VERIFY',0x6a:'RETURN',
 0x6b:'TOALT',0x6c:'FROMALT',0x6d:'2DROP',0x6e:'2DUP',0x6f:'3DUP',0x70:'2OVER',0x71:'2ROT',0x72:'2SWAP',0x73:'IFDUP',0x74:'DEPTH',0x75:'DROP',0x76:'DUP',
 0x77:'NIP',0x78:'OVER',0x79:'PICK',0x7a:'ROLL',0x7b:'ROT',0x7c:'SWAP',0x7d:'TUCK',0x82:'SIZE',0x87:'EQUAL',0x88:'EQUALVERIFY',0x8b:'1ADD',0x93:'ADD',
 0x9c:'NUMEQUAL',0x9d:'NUMEQUALVERIFY',0xa6:'RIPEMD160',0xa7:'SHA1',0xa8:'SHA256',0xa9:'HASH160',0xaa:'HASH256',0xab:'CODESEP',0xac:'CHECKSIG',
 0xad:'CHECKSIGVERIFY',0xae:'CHECKMULTISIG',0xaf:'CHECKMULTISIGVERIFY',0xb1:'CLTV',0xb2:'CSV',0xba:'CHECKSIGADD',0x91:'NOT',0x92:'0NOTEQUAL',0xa0:'GREATERTHAN'}
for i in range(0x53, 0x61): NAMES[i] = str(i - 0x50)

def disasm(s):
    out = []; o = 0
    try:
        while o < len(s):
            op = s[o]; o += 1
            if 1 <= op <= 0x4b: n = op
            elif op == 0x4c: n = s[o]; o += 1
            elif op == 0x4d: n = struct.unpack_from('<H', s, o)[0]; o += 2
            elif op == 0x4e: n = struct.unpack_from('<I', s, o)[0]; o += 4
            else:
                out.append(NAMES.get(op, 'OP_%02x' % op)); continue
            d = s[o:o + n]; o += n
            if len(d) < n: out.append('<TRUNCATED push %d>' % n)
            elif n <= 4: out.append('<%s>' % d.hex())
            else: out.append('<%dB:%s..>' % (n, d[:2].hex()))
    except (IndexError, struct.error):
        out.append('<DECODE-ERR>')
    # run-length compress
    res = []; 
    for t in out:
        if res and res[-1][0] == t: res[-1][1] += 1
        else: res.append([t, 1])
    return ' '.join(t if n == 1 else '%s*%d' % (t, n) for t, n in res)

def parse_witness(w):
    return [bytes.fromhex(x) for x in w]

def main(path):
    vs = json.load(open(path))
    for i, v in enumerate(vs):
        kind = 'success' if 'success' in v else 'failure'
        wit = parse_witness(v[kind]['witness'])
        prev = bytes.fromhex(v['prevouts'][v['index']])
        n, o = rd_cs(prev, 8); spk = prev[o:o + n]
        typ = {0x51: 'P2TR', 0x52: 'P2MR'}.get(spk[0], 'v?%02x' % spk[0]) if len(spk) == 34 else 'spk:' + spk.hex()[:12]
        annex = len(wit) >= 2 and len(wit[-1]) > 0 and wit[-1][0] == 0x50
        st = wit[:-1] if annex else wit
        if len(st) >= 2:
            ctrl, script, stack = st[-1], st[-2], st[:-2]
            c0 = '%02x' % ctrl[0] if ctrl else '--'
            dis = disasm(script)
            m = (len(ctrl) - (33 if typ == 'P2TR' else 1)) / 32
        else:
            c0, dis, stack, m = '--', '(no script)', st, -1
        act = 'ACTIVE' if 'TAPSCRIPT_C2' in v['flags'] else 'PRE-ACT'
        print('%3d|%s|%s|%s|c0=%s|m=%g|annex=%d|stack=%s|%s|%s|err=%s' % (
            i, kind[:4], typ, act, c0, m, annex, [len(x) for x in stack][:12], v['comment'], dis[:230], v.get('error', '')))

main(sys.argv[1])
