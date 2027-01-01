# CC0-1.0
"""Checks of pass 1 on single days against an independent Python computation from the dataset's address strings."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sys, hashlib, collections, os
import numpy as np, pyarrow.parquet as pq
from cxlib import *
import pass1
MASK=(1<<64)-1
def fmix(z):
    z^=z>>30; z=z*0xbf58476d1ce4e5b9&MASK; z^=z>>27; z=z*0x94d049bb133111eb&MASK; z^=z>>31; return z
def h20(b):
    a=int.from_bytes(b[0:8],'little'); c=int.from_bytes(b[8:16],'little'); d=int.from_bytes(b[16:20],'little')
    return fmix(a ^ fmix(c ^ fmix((d+0x9e3779b97f4a7c15)&MASK)))
def h32(b):
    w=[int.from_bytes(b[i:i+8],'little') for i in range(0,32,8)]
    return fmix(w[0]^fmix(w[1]^fmix(w[2]^fmix((w[3]+0xd6e8feb86659fd93)&MASK))))
A58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(s):
    n=0
    for c in s: n=n*58+A58.index(c)
    b=n.to_bytes(25,'big'); assert hashlib.sha256(hashlib.sha256(b[:21]).digest()).digest()[:4]==b[21:]
    return b[0],b[1:21]
A32="qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def bech(s):
    d=[A32.index(c) for c in s[3:-6]]; acc=0;bits=0;out=bytearray()
    for v in d[1:]:
        acc=acc<<5|v;bits+=5
        if bits>=8: bits-=8; out.append(acc>>bits&255)
    return d[0],bytes(out)
def key_of_address(a):
    if a is None: return None
    if a[0] in '13':
        v,p=b58(a); return (0 if v==0 else 1, h20(p))
    if a.startswith('bc1'):
        v,p=bech(a)
        if v==0 and len(p)==20: return (2,h20(p))
        if v==0 and len(p)==32: return (3,h32(p))
        if v==1 and len(p)==32: return (4,h32(p))
    return None
def main():
    L=lib(); fs=s3(); ms=list_keys()
    os.makedirs(WORK+'/test',exist_ok=True)
    for d in sys.argv[1:]:
        key=[k for k in ms if 'date='+d in k][0]
        path=WORK+'/test/%s.parquet'%d
        if not os.path.exists(path): fetch(fs,key,None,path)   # whole file
        con=pass1.new_con(WORK+'/test'); st=pass1.new_stats()
        print(d, pass1.process_file(L,con,path,st), 'tx',st['tx'],'mismatch',dict(st['mismatch']),st['mismatch_examples'][:3],'from_ss',st['inputs_from_scriptsig'])
        got={ (f,h):(b,fs_,mp) for h,f,b,fs_,mp in con.execute("SELECT h,form,sum(bal)::BIGINT,min(fs),min(mp) FROM a GROUP BY ALL").fetchall()}
        # independent: python over the dataset's address strings
        ref=collections.defaultdict(lambda:[0,None,None]); noaddr=collections.Counter()
        pf=pq.ParquetFile(path); nin=0
        names=pf.schema_arrow.names
        C=['block_number','size','virtual_size']+['%s.list.element.%s'%(s_,f) for s_ in ('inputs','outputs') if s_ in names for f in ('address','type','value','script_hex') if f in [x.name for x in pf.schema_arrow.field(s_).type.value_type]]
        def rows():
            for rg in range(pf.metadata.num_row_groups):
                for b in pf.read_row_group(rg,columns=C).to_batches(max_chunksize=20000):
                    yield from b.to_pylist()
        for r in rows():
            for o in r['outputs']:
                k=key_of_address(o.get('address')) if 'address' in o else None
                if 'address' not in o:   # early files: derive from script
                    sh=o['script_hex']
                    if len(sh)==50 and sh.startswith('76a914'): k=(0,h20(bytes.fromhex(sh[6:46])))
                if k: ref[k][0]+=round(o['value']*1e8)
                else: noaddr[o['type']]+=round(o['value']*1e8)
            for i in (r.get('inputs') or []):
                nin+=1
                k=key_of_address(i.get('address')) if 'address' in i else None
                if 'address' not in i and i['type']=='pubkeyhash':
                    ss=bytes.fromhex(i['script_hex']); pk=ss[ss[0]+2:]; assert len(pk)==ss[ss[0]+1]
                    k=(0,h20(hashlib.new('ripemd160',hashlib.sha256(pk).digest()).digest()))
                if k:
                    e=ref[k]; e[0]-=round(i['value']*1e8)
                    pbv=r['size'] if k[0]>=2 else (r['size'] if r['size']==r['virtual_size'] else (4*r['virtual_size']-r['size'])//3)
                    e[1]=r['block_number'] if e[1] is None else min(e[1],r['block_number']); e[2]=pbv if e[2] is None else min(e[2],pbv)
                else: noaddr[i['type']]-=round(i['value']*1e8)
        ref={k:tuple(v) for k,v in ref.items()}
        print('   programs',len(got),len(ref),'equal',got==ref,'inputs',nin)
        if got!=ref:
            dk=[k for k in set(got)|set(ref) if got.get(k)!=ref.get(k)][:5]; print('   DIFF',[(k,got.get(k),ref.get(k)) for k in dk])
        tt=collections.Counter()
        for k,(v,c) in st['types'].items():
            side,name,p=k.split('/'); 
            if name not in TYPE_FORM: tt[name]+=v
        print('   noaddr totals equal', dict(tt)=={k:v for k,v in noaddr.items()}, dict(tt))
if __name__ == "__main__":
    main()
