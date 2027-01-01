# CC0-1.0
"""Checks of pass 2 on single days. T is set to the programs spent that day plus, for every P2PK
output key of the day, the P2PKH/P2WPKH programs of its compressed and uncompressed encodings.
Expected hits are computed in Python from the dataset's address strings, scriptSigs and witnesses."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hashlib, collections
import numpy as np, pyarrow.parquet as pq
from cxlib import *
import pass2
from test1 import h20, h32, key_of_address
H160=lambda b: hashlib.new('ripemd160',hashlib.sha256(b).digest()).digest()
P=2**256-2**32-977
def pushes(b):
    out=[];i=0
    while i<len(b):
        o=b[i];i+=1
        if o<=0x4e:
            if o<0x4c:n=o
            elif o==0x4c:
                if i+1>len(b):break
                n=b[i];i+=1
            elif o==0x4d:
                if i+2>len(b):break
                n=int.from_bytes(b[i:i+2],'little');i+=2
            else:
                if i+4>len(b):break
                n=int.from_bytes(b[i:i+4],'little');i+=4
            if i+n>len(b):break
            out.append(b[i:i+n]);i+=n
    return out
def encs(pk):
    """(index of the encoding seen, [the six encodings]) of a valid key"""
    x=int.from_bytes(pk[1:33],'big'); ye=pow((pow(x,3,P)+7)%P,(P+1)//4,P)
    if ye*ye%P!=(pow(x,3,P)+7)%P: return None
    if ye&1: ye=P-ye
    yo=P-ye; X=pk[1:33]; E=[b'\x02'+X,b'\x03'+X,b'\x04'+X+ye.to_bytes(32,'big'),b'\x04'+X+yo.to_bytes(32,'big'),b'\x06'+X+ye.to_bytes(32,'big'),b'\x07'+X+yo.to_bytes(32,'big')]
    return (E.index(pk) if pk in E else None), E
def main():
    L=lib(); fs=s3(); ms=list_keys()
    os.makedirs(WORK+'/test',exist_ok=True)
    for d in sys.argv[1:]:
        key=[k for k in ms if 'date='+d in k][0]
        path=WORK+'/test/%s.parquet'%d
        if not os.path.exists(path): fetch(fs,key,None,path)
        pf=pq.ParquetFile(path); names=pf.schema_arrow.names
        C=['txid','block_number','size','virtual_size']+['%s.list.element.%s'%(s_,f) for s_ in ('inputs','outputs') if s_ in names for f in ('address','type','value','script_hex') if f in [x.name for x in pf.schema_arrow.field(s_).type.value_type]]
        if 'inputs' in names and 'txinwitness' in [x.name for x in pf.schema_arrow.field('inputs').type.value_type]: C.append('inputs.list.element.txinwitness.list.element')
        def rows():
            for rg in range(pf.metadata.num_row_groups):
                for b in pf.read_row_group(rg,columns=C).to_batches(max_chunksize=20000):
                    yield from b.to_pylist()
        Tset=set(); exp={}   # (h, cls, i, sub) -> [min height, min proof]
        want=collections.Counter(); p2pk=[]; examples=[]
        def expect(k,ht,pb):
            e=exp.get(k)
            if e is None: exp[k]=[ht,pb]
            else: e[0]=min(e[0],ht); e[1]=min(e[1],pb)
        allrows=list(rows())
        # T: programs spent that day, and the hashes of P2PK keys paid that day
        for r in allrows:
            for i in (r.get('inputs') or []):
                k=key_of_address(i.get('address'))
                if k and k[0]<4: Tset.add(k[1])
            for o in r['outputs']:
                if o['type']=='pubkey':
                    pk=pushes(bytes.fromhex(o['script_hex']))[0]; e=encs(pk)
                    if e and e[0] is not None:
                        for j in range(4): Tset.add(h20(H160(e[1][j])))
        # expected hits, Python rules: a key is (a) any scriptSig push or witness element that is a key as a whole,
        # (b) any push of an output script, (c) any push inside a redeem or witness script; x-only keys are left out here
        def key_hits(pk,ht,pb):
            if not((len(pk)==33 and pk[0] in(2,3)) or (len(pk)==65 and pk[0] in (4,6,7))): return
            e=encs(pk)
            if not e or e[0] is None: return
            seen,E=e
            for j in range(6 if seen>=4 else 4):
                K=H160(E[j]); W=H160(b'\x00\x14'+K)
                for cls,hh in ((0,h20(K)),(1,h20(W))):
                    if hh in Tset: expect((hh,cls,j),ht,pb); samemark.setdefault((hh,cls,j),set()).add(seen==j)
        def script_hits(s,role,ht,pb):
            sh=hashlib.sha256(s).digest()
            for cls,hh in ((2,h20(hashlib.new('ripemd160',sh).digest())),(3,h20(H160(b'\x00\x20'+sh))),(4,h32(sh))):
                if hh in Tset: expect((hh,cls,role),ht,pb)
        samemark={}
        for r in allrows:
            ht=r['block_number']; pbw=r['size']; pbs=r['size'] if r['size']==r['virtual_size'] else (4*r['virtual_size']-r['size'])//3
            for o in r['outputs']:
                b=bytes.fromhex(o['script_hex'])
                if len(b)==34 and b[:2]==b'\x51\x20': continue
                for p in pushes(b): key_hits(p,ht,pbs)
            for i in (r.get('inputs') or []):
                ss=bytes.fromhex(i['script_hex'] or ''); ps=pushes(ss); wit=[bytes.fromhex(w) for w in (i.get('txinwitness') or [])]
                for p in ps: key_hits(p,ht,pbs)
                for w in wit: key_hits(w,ht,pbw)
                ty=i['type']; nested=False
                if ty=='scripthash' and ps and len(ps[-1])>0:
                    script_hits(ps[-1],0,ht,pbs)
                    if len(ps[-1])==34 and ps[-1][:2]==b'\x00\x20': nested=True
                    else:
                        for p in pushes(ps[-1]): key_hits(p,ht,pbs)
                if (ty=='witness_v0_scripthash' or nested) and wit and len(wit[-1])>0:
                    script_hits(wit[-1],2 if ty=='witness_v0_scripthash' else 1,ht,pbw)
                    for p in pushes(wit[-1]): key_hits(p,ht,pbw)
                if ty=='witness_v1_taproot':
                    w=list(wit)
                    if len(w)>=2 and w[-1][:1]==b'\x50': w.pop()
                    if len(w)>=2 and len(w[-1])>=33 and (len(w[-1])-33)%32==0:
                        if len(w[-2])>0:
                            if len(w[-2])<=10000: script_hits(w[-2],3,ht,pbw)
                            for p in pushes(w[-2]):
                                if len(p) in (33,65): key_hits(p,ht,pbw)
                # the spent program itself must be found
                k=key_of_address(i.get('address'))
                if k and k[0]<4: want[k]+=1
                if len(examples)<3 and ty in('witness_v0_keyhash','pubkeyhash') and k:
                    pk=wit[-1] if ty=='witness_v0_keyhash' else ps[-1]
                    examples.append((r['txid'],ty,i['address'],pk.hex(),H160(pk).hex(), h20(H160(pk))==k[1]))
        T=np.array(sorted(Tset),dtype=np.uint64); bits=np.zeros(1<<29,dtype=np.uint8); L.cx_make_bits(ptr(T),len(T),ptr(bits)); L.cx_set_T(ptr(T),len(T),ptr(bits))
        S=pass2.State(L); con=pass2.new_con(WORK+'/test')
        ntx=pass2.process_file(S,con,path)
        got={}
        for h,cls,i,sub,ht,pb,src in con.execute("SELECT h,cls,i,max(sub),min(ht),min(pb),bit_or(src) FROM hits GROUP BY h,cls,i").fetchall():
            got[(h,cls,i)]=[ht,pb]
            if cls<2 and (h,cls,i) in samemark: assert (sub==1)==(True in samemark[(h,cls,i)]), (h,cls,i,sub,samemark[(h,cls,i)])
        # x-only keys (taproot) can add hits that the Python rules above do not produce
        extra=[k for k in got if k not in exp]; missing=[k for k in exp if k not in got]; diff=[k for k in exp if k in got and got[k]!=exp[k]]
        print(d,'tx',ntx.tolist(),'T',len(T),'hits',len(got),'expected',len(exp),'missing',len(missing),'extra',len(extra),'value diffs',len(diff),'counters',dict(zip(pass2.CNT_NAMES,S.cnt.tolist())))
        if missing or diff: print('   MISSING',missing[:5],'DIFF',[(k,got[k],exp[k]) for k in diff[:5]])
        # every spent program must have its own hit
        own={0:lambda h:any((h,0,j) in got for j in range(6)),2:lambda h:any((h,0,j) in got for j in range(6)),1:lambda h:(h,2,0) in got,3:lambda h:(h,4,2) in got}
        miss=[k for k in want if not own[k[0]](k[1])]
        print('   spent programs',len(want),'without own hit',len(miss),collections.Counter(k[0] for k in miss))
        cross=collections.Counter((cls,i) for (h,cls,i) in got)
        print('   hits by (class, encoding or role)',sorted(cross.items()))
        for e in examples: print('   example',e)
        hll=lambda reg:(lambda z: HLL_est(reg))(0)
        for b,(A,B) in S.sk.items(): print('   sketch bucket',b,'nonzero registers A',int((A>0).sum()),'B',int((B>0).sum()))
def HLL_est(reg): return 0
if __name__=='__main__': main()
