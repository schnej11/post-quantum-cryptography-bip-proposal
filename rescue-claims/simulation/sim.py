#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Scenario simulator for rescue-claims.md (v0.4.0).

A toy chain (heights, blocks, UTXO set, mempool, reorgs) on which every rule
that reference.py implements is decided by reference.py. Script execution and
signature verification are abstracted; see README.md.

    python3 rescue-claims/simulation/sim.py      # run all scenarios, rewrite results.md
"""

import hashlib
import hmac
import os
import random
import sys
import traceback
from functools import lru_cache

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import reference as R  # noqa: E402

BASE = 500_000                    # first simulated height; above SEGWIT_HEIGHT
H = R.HARDENED
cs = R.compact_size
ZERO32 = b"\x00" * 32


class CannotSign(Exception):
    """The actor does not know the private key for a requested signature."""


# --------------------------------------------------------------------------
# Transactions and script templates
# --------------------------------------------------------------------------

def push(b):
    return (bytes([len(b)]) if len(b) < 76 else b"\x4c" + bytes([len(b)])) + b


def parse_pushes(script):
    out, i = [], 0
    while i < len(script):
        n = script[i]
        i += 1
        if n == 0x4c and i < len(script):
            n = script[i]
            i += 1
        elif n > 75:
            return None
        out.append(script[i:i + n])
        i += n
    return out if i == len(script) else None


def p2pkh(pk):
    return b"\x76\xa9\x14" + R.hash160(pk) + b"\x88\xac"


def p2wpkh(pk):
    return b"\x00\x14" + R.hash160(pk)


def p2sh_p2wpkh(pk):
    return b"\xa9\x14" + R.hash160(p2wpkh(pk)) + b"\x87"


def p2pk(pk):
    return push(pk) + b"\xac"


def p2tr(x):
    return b"\x51\x20" + x


def multisig_script(m, pks):
    return bytes([0x50 + m]) + b"".join(push(p) for p in pks) + bytes([0x50 + len(pks), 0xae])


def p2wsh(script):
    return b"\x00\x20" + R.sha256(script)


def p2mr(tag):
    """Stand-in for a quantum-resistant output: OP_2 <32 bytes>."""
    return b"\x52\x20" + R.sha256(b"p2mr:" + tag)


def op_return(data):
    return b"\x6a" + push(data)


def parse_multisig(script):
    if len(script) < 3 or script[-1] != 0xae:
        return None
    keys = parse_pushes(script[1:-2])
    if keys is None or script[-2] - 0x50 != len(keys):
        return None
    return script[0] - 0x50, keys


class Tx:
    """vin: list of (outpoint, scriptSig, witness stack); vout: list of (value, scriptPubKey)."""

    def __init__(self, vin, vout, faucet=False):
        self.vin = [(op, ss, tuple(wit)) for op, ss, wit in vin]
        self.vout = list(vout)
        self.faucet = faucet
        body = cs(len(self.vin)) + b"".join(op + cs(len(ss)) + ss + b"\xff" * 4 for op, ss, _ in self.vin) \
            + cs(len(self.vout)) + R.ser_outputs(self.vout)
        self.stripped = b"\x02\x00\x00\x00" + body + ZERO32[:4]
        if any(wit for _, _, wit in self.vin):
            wits = b"".join(cs(len(w)) + b"".join(cs(len(e)) + e for e in w) for _, _, w in self.vin)
            self.extended = b"\x02\x00\x00\x00\x00\x01" + body + wits + ZERO32[:4]
        else:
            self.extended = self.stripped
        self.txid = R.dsha256(self.stripped)
        self.wtxid = R.dsha256(self.extended)
        self.vsize = -(-(3 * len(self.stripped) + len(self.extended)) // 4)
        self.msg = sigmsg([op for op, _, _ in self.vin], self.vout)


def sigmsg(outpoints, vout):
    """What an abstract signature commits to: all outpoints and all outputs."""
    return R.dsha256(b"".join(outpoints) + R.ser_outputs(vout))


def fake_sig(x, msg, n=72):
    """Placeholder of realistic length. It does not contain the key."""
    return (R.sha256(b"sig" + x + msg) * 3)[:n]


def legacy_eval(spk, script_sig, wit, msg):
    """Abstract script execution for a legacy input.

    Returns (top stack element after scriptSig, [(pubkey, signature) checked])
    or None if the template is not satisfied or not supported."""
    st = parse_pushes(script_sig)
    if st is None:
        return None
    top = st[-1] if st else None
    cls = R.spk_class(spk)
    if cls == "p2pkh":
        if len(st) != 2 or wit or R.hash160(st[1]) != spk[3:23]:
            return None
        return top, [(st[1], st[0])]
    if cls == "p2wpkh":
        if st or len(wit) != 2 or R.hash160(wit[1]) != spk[2:]:
            return None
        return None, [(wit[1], wit[0])]
    if cls == "p2sh":
        if len(st) != 1 or R.hash160(top) != spk[2:22]:
            return None
        if len(top) == 22 and top[:2] == b"\x00\x14" and len(wit) == 2 and R.hash160(wit[1]) == top[2:]:
            return top, [(wit[1], wit[0])]
        return None
    wp = R.witness_program(spk)
    if wp is not None and wp[0] == 1 and len(wp[1]) == 32:          # taproot key path
        if st or len(wit) != 1 or len(wit[0]) != 64:
            return None
        return None, [(wp[1], wit[0])]
    if wp is not None and wp[0] == 0 and len(wp[1]) == 32:          # P2WSH m-of-n
        if st or len(wit) < 2 or R.sha256(wit[-1]) != wp[1] or wit[0] != b"":
            return None
        ms = parse_multisig(wit[-1])
        if ms is None or len(wit) - 2 != ms[0]:
            return None
        checked, keys = [], list(ms[1])
        for sig in wit[1:-1]:                                       # signatures in key order
            while keys and fake_sig(R.pubkey_x(keys[0]), msg) != sig:
                keys.pop(0)
            if not keys:
                return None
            checked.append((keys.pop(0), sig))
        return None, checked
    if spk == b"\x51":                                              # bare OP_TRUE: no signature check
        return (top, []) if not wit else None
    if len(spk) in (35, 67) and spk[0] == len(spk) - 2 and spk[-1] == 0xac:   # P2PK
        if len(st) != 1 or wit:
            return None
        return top, [(spk[1:-1], st[0])]
    return None


def ser_proof(height, kind, tx, e, index, branch, coinbase, cb_branch, reserved=b""):
    return (height.to_bytes(4, "little") + bytes([kind]) + cs(len(tx)) + tx + cs(tx.index(e)) + cs(index)
            + cs(len(branch)) + b"".join(branch) + cs(len(coinbase)) + coinbase + b"".join(cb_branch) + reserved)


def parse_claims(blob):
    """What an observer reads from a revealed claims blob: [(k_par, c_par, [(indices, mode, root)])]."""
    r, groups = R.Reader(blob), []
    while not r.done():
        k, c, paths = int.from_bytes(r.take(32), "big"), r.take(32), []
        for _ in range(r.compact_size()):
            idx = tuple(int.from_bytes(r.take(4), "big") for _ in range(r.u8()))
            mode = r.u8()
            paths.append((idx, mode, r.take(32) if mode == R.TWEAK_ROOT else b""))
        groups.append((k, c, paths))
    return groups


# --------------------------------------------------------------------------
# Keys: real secp256k1 and BIP 32 arithmetic from reference.py
# --------------------------------------------------------------------------

@lru_cache(maxsize=None)
def pub(k):
    return R.point_mul(k)


@lru_cache(maxsize=None)
def _ckd(k, c, i):
    return R.ckd_priv(k, c, i)


def derive(node, path):
    for i in path:
        node = _ckd(node[0], node[1], i)
    return node


def master(seed):
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]


def ckd_pub(point, c, index):
    """BIP 32 CKDpub (non-hardened). Returns (child point, child chain code, I_L)."""
    assert index < H
    mac = hmac.new(c, R.ser_compressed(point) + index.to_bytes(4, "big"), hashlib.sha512).digest()
    il = int.from_bytes(mac[:32], "big")
    return R.point_add(R.point_mul(il), point), mac[32:], il


def x_of(k):
    return pub(k)[0].to_bytes(32, "big")


class Actor:
    """keys: x-coordinates whose private key the actor holds.
    seen: x-coordinates of public keys known privately (leaked xpub, fork chain).
    A CRQC actor can also sign for every key in `seen` and every key the world has shown."""

    def __init__(self, world, name, crqc=False):
        self.w, self.name, self.crqc = world, name, crqc
        self.keys, self.seen = set(), set()
        self.spk = p2mr(name.encode())

    def own(self, k, compressed=True):
        pt = pub(k)
        x = pt[0].to_bytes(32, "big")
        self.keys.add(x)
        self.w.registry[x] = k
        return R.ser_compressed(pt) if compressed else b"\x04" + x + pt[1].to_bytes(32, "big")

    def can_sign(self, x):
        return x in self.keys or (self.crqc and (x in self.seen or x in self.w.exposed))


class HDWallet:
    """BIP 32 wallet. Addresses are parent/account'/chain/index with parent = m/purpose'/0'."""

    def __init__(self, actor, seed, purpose=84):
        self.a = actor
        self.parent = derive(master(seed), (purpose | H, H))

    @staticmethod
    def path(i, account=0, chain=0):
        return (account | H, chain, i)

    def key(self, i, account=0, chain=0):
        k = derive(self.parent, self.path(i, account, chain))[0]
        return k, self.a.own(k)

    def taproot_x(self, i):
        """BIP 86 output key for index i."""
        x = R.taproot_output_x(pub(self.key(i)[0])[0], b"").to_bytes(32, "big")
        self.a.keys.add(x)
        self.a.w.registry[x] = None
        return x

    def claims(self, items):
        """items: [(path, mode)]. One group under self.parent."""
        return R.ser_claims([(self.parent[0], self.parent[1], [(list(p), m, b"") for p, m in items])])

    def account_xpub(self, account=0):
        node = derive(self.parent, (account | H,))
        self.a.own(node[0])
        return pub(node[0]), node[1]


# --------------------------------------------------------------------------
# Chain
# --------------------------------------------------------------------------

class Miner:
    def __init__(self, name, share=1.0, censor=None, first=None):
        self.name, self.share = name, share
        self.censor = censor          # censor(tx) -> True to leave tx out
        self.first = first            # first(tx) -> True to place tx ahead of arrival order


class Block:
    def __init__(self, height, miner, txs, fees):
        self.height, self.miner, self.txs, self.fees = height, miner, txs, fees
        self.levels = R.build_merkle([t.txid for t in txs])
        self.wlevels = R.build_merkle([ZERO32] + [t.wtxid for t in txs[1:]])
        self.root = self.levels[-1][0]
        self.undo = None


def spendable(spk):
    return not spk.startswith(b"\x6a")


class World:
    def __init__(self, seed=1, h_r=None, miners=None, base=BASE):
        self.rng = random.Random(seed)
        self.h_r, self.base = h_r, base
        self.miners = miners or [Miner("honest")]
        self.blocks, self.utxo, self.mempool = [], {}, []
        self.sig_log = set()          # (key, message) pairs issued by the signing oracle
        self.registry = {}            # x-coordinate -> private key, for every key in the scenario
        self.exposed = set()          # x-coordinates seen in any mempool or block transaction
        self.revealed = []            # claims blobs seen in any mempool transaction
        self.branch = self.faucets = 0

    # ---- heights -----------------------------------------------------------
    @property
    def tip(self):
        return self.base + len(self.blocks) - 1

    @property
    def next(self):
        return self.base + len(self.blocks)

    def root_at(self, h):
        return self.blocks[h - self.base].root if self.base <= h <= self.tip else None

    # ---- signing oracles ---------------------------------------------------
    def sign(self, actor, pubkey, msg, n=72):
        x = R.pubkey_x(pubkey)
        if not actor.can_sign(x):
            raise CannotSign(actor.name)
        self.sig_log.add((x, msg))
        return fake_sig(x, msg, n)

    def pq_sign(self, actor, spk, msg):
        if spk != actor.spk:
            raise CannotSign(actor.name)
        self.sig_log.add((spk[2:], msg))
        return fake_sig(spk[2:], msg, 32)

    def dlog(self, actor, x):
        """Shor oracle: the private key of a public key the actor has seen."""
        assert actor.crqc and (x in actor.seen or x in self.exposed)
        return self.registry[x]

    # ---- validation --------------------------------------------------------
    def check_tx(self, tx, h, view=None):
        """Validity of tx in a block at height h. Returns (ok, reason, fee)."""
        if tx.faucet:
            return True, "", 0
        view = self.utxo if view is None else view
        ins, seen = [], set()
        for op, ss, wit in tx.vin:
            if op in seen or op not in view:
                return False, "input missing or spent", 0
            seen.add(op)
            value, spk, ch = view[op]
            ins.append({"outpoint": op, "spk": spk, "value": value, "height": ch,
                        "witness": list(wit), "script_sig": ss})
        fee = sum(i["value"] for i in ins) - sum(v for v, _ in tx.vout)
        if fee < 0:
            return False, "outputs exceed inputs", 0
        checks = []
        for i in ins:
            spk, wp = i["spk"], R.witness_program(i["spk"])
            if wp is not None and wp[0] == 3 and len(wp[1]) in (32, 40):   # claim output
                pass                                                  # decided by reference.rescue_context
            elif R.is_legacy_spk(spk):
                res = legacy_eval(spk, i["script_sig"], i["witness"], tx.msg)
                if res is None:
                    return False, "legacy script not satisfied", 0
                i["script_sig_top"] = res[0]
                for pk, sig in res[1]:
                    x = R.pubkey_x(pk)
                    if (x, tx.msg) not in self.sig_log or sig != fake_sig(x, tx.msg, len(sig)):
                        return False, "bad signature", 0
                    checks.append((spk, pk))
            elif wp is not None and wp[0] == 2 and len(wp[1]) == 32:       # stand-in P2MR
                if i["witness"] != [fake_sig(wp[1], tx.msg, 32)] or (wp[1], tx.msg) not in self.sig_log:
                    return False, "bad post-quantum signature", 0
            else:
                return False, "unsupported output type", 0
        ok, akeys, covered, _ = R.rescue_context(ins, tx.vout, h, self.h_r, self.root_at)
        if not ok:
            return False, "claim input invalid", 0
        for spk, pk in checks:
            if not R.sigcheck_allowed(spk, pk, h, self.h_r, akeys, covered):
                return False, "signature check restricted", 0
        return True, "", fee

    # ---- mempool -----------------------------------------------------------
    def _observe(self, tx):
        for x in self.registry:
            if x in tx.extended:
                self.exposed.add(x)
        for op, _, wit in tx.vin:
            if len(wit) == 1 and op in self.utxo and self.utxo[op][1][:2] == b"\x53\x20":
                self.revealed.append(wit[0])

    def submit(self, tx):
        """Offer tx to the mempool; it must be valid in the next block."""
        ok, why, _ = self.check_tx(tx, self.next)
        if ok:
            self.mempool.append(tx)
            self._observe(tx)
        return ok, why

    def mint(self, spk, value):
        """Create an output out of nothing in the next block (stands for history before the scenario)."""
        self.faucets += 1
        tx = Tx([(R.sha256(b"faucet%d" % self.faucets) + ZERO32[:4], b"", ())], [(value, spk)], faucet=True)
        self.mempool.append(tx)
        return tx.txid + ZERO32[:4]

    # ---- blocks ------------------------------------------------------------
    def _pick(self):
        r, acc = self.rng.random() * sum(m.share for m in self.miners), 0.0
        for m in self.miners:
            acc += m.share
            if r < acc:
                return m
        return self.miners[-1]

    def mine(self, n=1, miner=None):
        for _ in range(n):
            self._mine_one(miner or (self.miners[0] if len(self.miners) == 1 else self._pick()))

    def mine_to(self, next_height):
        while self.next < next_height:
            self.mine()

    def _mine_one(self, miner):
        h, chosen, fees = self.next, [], 0
        if self.mempool:
            view = dict(self.utxo)
            pool = self.mempool
            if miner.first:
                pool = [t for t in pool if miner.first(t)] + [t for t in pool if not miner.first(t)]
            for tx in pool:
                if miner.censor and not tx.faucet and miner.censor(tx):
                    continue
                ok, _, fee = self.check_tx(tx, h, view)
                if not ok:
                    continue
                if not tx.faucet:
                    for op, _, _ in tx.vin:
                        del view[op]
                for n, (v, spk) in enumerate(tx.vout):
                    if spendable(spk):
                        view[tx.txid + n.to_bytes(4, "little")] = (v, spk, h)
                chosen.append(tx)
                fees += fee
        wroot = R.build_merkle([ZERO32] + [t.wtxid for t in chosen])[-1][0]
        outs = ([(fees, p2mr(miner.name.encode()))] if fees else []) \
            + [(0, bytes.fromhex("6a24aa21a9ed") + R.dsha256(wroot + ZERO32))]
        tag = h.to_bytes(4, "little") + self.branch.to_bytes(2, "little") + miner.name.encode()
        cb = Tx([(ZERO32 + b"\xff" * 4, push(tag), ())], outs)
        blk = Block(h, miner.name, [cb] + chosen, fees)
        spent, created = [], []
        for tx in blk.txs:
            if tx is not cb and not tx.faucet:
                for op, _, _ in tx.vin:
                    spent.append((op, self.utxo.pop(op)))
            for n, (v, spk) in enumerate(tx.vout):
                if spendable(spk):
                    op = tx.txid + n.to_bytes(4, "little")
                    self.utxo[op] = (v, spk, h)
                    created.append(op)
        blk.undo = (spent, created)
        self.blocks.append(blk)
        if self.mempool:
            done = {id(t) for t in chosen}
            pending = {t.txid for t in self.mempool}
            self.mempool = [t for t in self.mempool if id(t) not in done and (t.faucet or all(
                op in self.utxo or op[:32] in pending for op, _, _ in t.vin))]

    def reorg(self, depth):
        """Disconnect `depth` blocks. Their transactions return to the mempool unchecked;
        miners validate at inclusion. Replacement blocks get different coinbases."""
        back = []
        for _ in range(depth):
            blk = self.blocks.pop()
            spent, created = blk.undo
            for op in created:
                del self.utxo[op]
            for op, entry in spent:
                self.utxo[op] = entry
            back = blk.txs[1:] + back
        self.branch += 1
        self.mempool = back + self.mempool

    # ---- queries -----------------------------------------------------------
    def balance(self, spk):
        return sum(v for v, s, _ in self.utxo.values() if s == spk)

    def unspent(self, op):
        return op in self.utxo

    def claims_naming(self, target_spk):
        """Outpoints of unspent preimage claim outputs that name target_spk."""
        t = R.target_id(target_spk)
        return [op for op, (_, s, _) in self.utxo.items() if s[:2] == b"\x53\x28" and s[22:] == t]

    def exposure_proof(self, e, height=None):
        """Exposure proof for the 32-byte string e from the active chain, or None.
        Uses kind 0 if e is in the stripped serialization, else kind 1."""
        for blk in self.blocks:
            if height is not None and blk.height != height:
                continue
            cbtx = blk.txs[0].stripped
            for idx, tx in enumerate(blk.txs):
                if e in tx.stripped:
                    return ser_proof(blk.height, 0, tx.stripped, e, idx, R.branch_for(blk.levels, idx),
                                     cbtx, R.branch_for(blk.levels, 0))
                if idx and e in tx.extended:
                    return ser_proof(blk.height, 1, tx.extended, e, idx, R.branch_for(blk.wlevels, idx),
                                     cbtx, R.branch_for(blk.levels, 0), ZERO32)
        return None

    # ---- transaction construction -----------------------------------------
    def make_tx(self, ins, outs):
        """ins: dicts with `op` and one of
             wit=[...]                      claim input (no signature involved)
             actor=A, pk=bytes              single-key legacy input signed by A
             actor=A                        A's own stand-in P2MR input, or a bare OP_TRUE input
             signers=[(A, pk)], script=b    P2WSH multisig
        Raises CannotSign if an actor is asked for a signature it cannot make."""
        msg, vin = sigmsg([i["op"] for i in ins], outs), []
        for i in ins:
            op = i["op"]
            if "wit" in i:
                vin.append((op, b"", i["wit"]))
                continue
            spk = self.utxo[op][1]
            if "script" in i:
                vin.append((op, b"", [b""] + [self.sign(a, pk, msg) for a, pk in i["signers"]] + [i["script"]]))
                continue
            a, pk, cls = i["actor"], i.get("pk"), R.spk_class(spk)
            if spk[:2] == b"\x52\x20":
                vin.append((op, b"", [self.pq_sign(a, spk, msg)]))
            elif spk == b"\x51":
                vin.append((op, b"", []))
            elif cls == "p2pkh":
                vin.append((op, push(self.sign(a, pk, msg)) + push(pk), []))
            elif cls == "p2wpkh":
                vin.append((op, b"", [self.sign(a, pk, msg), pk]))
            elif cls == "p2sh":
                vin.append((op, push(p2wpkh(pk)), [self.sign(a, pk, msg), pk]))
            elif spk[:2] == b"\x51\x20":
                vin.append((op, b"", [self.sign(a, spk[2:], msg, 64)]))
            else:                                                    # P2PK
                vin.append((op, push(self.sign(a, spk[1:-1], msg)), []))
        return Tx(vin, outs)

    def fund(self, actor, outs, fee=1000):
        """Transaction paying `outs` from one of actor's stand-in P2MR outputs, with change."""
        need = sum(v for v, _ in outs) + fee
        busy = {op for t in self.mempool for op, _, _ in t.vin}
        for op, (v, spk, _) in self.utxo.items():
            if spk == actor.spk and v >= need and op not in busy:
                change = [(v - need, actor.spk)] if v > need else []
                return self.make_tx([dict(op=op, actor=actor)], list(outs) + change)
        raise RuntimeError("%s has no funds" % actor.name)

    def veto_tx(self, claim_op, x, target_spk, proof, outs=None):
        """Veto with no funds: one input, one zero-value OP_RETURN output. Needs no signature."""
        return Tx([(claim_op, b"", [x, target_spk, proof])], outs if outs is not None else [(0, op_return(b"veto"))])


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def _doc_text():
    """rescue-claims.md with whitespace collapsed and list markers removed, for checking quotations."""
    with open(os.path.join(os.path.dirname(HERE), "rescue-claims.md")) as f:
        lines = [ln.strip() for ln in f.read().replace("**", "").split("\n")]
    lines = [ln[2:] if ln.startswith("- ") else ln for ln in lines]
    return " ".join(" ".join(lines).split())


class Report:
    def __init__(self):
        self.scenarios, self.discrepancies, self.cur = [], [], None
        self.doc, self.quotes = _doc_text(), 0

    def begin(self, num, title):
        self.cur = {"num": num, "title": title, "lines": [], "checks": 0, "failed": 0}
        self.scenarios.append(self.cur)

    def claim(self, quote, where):
        """Record the sentence under test. Every fragment must appear verbatim in rescue-claims.md."""
        self.cur["lines"].append("\n**Claim** (%s): \"%s\"\n" % (where, quote))
        self.quotes += 1
        for frag in quote.split("[...]"):
            if " ".join(frag.split()) not in self.doc:
                self.check("quoted text not found in rescue-claims.md: \"%s\"" % frag.strip(), False)

    def note(self, text):
        self.cur["lines"].append(text + "\n")

    def check(self, text, cond):
        self.cur["checks"] += 1
        self.cur["failed"] += 0 if cond else 1
        self.cur["lines"].append("- %s: %s" % ("PASS" if cond else "**FAIL**", text))
        return cond

    def table(self, headers, rows):
        out = ["", "| " + " | ".join(headers) + " |", "|" + "|".join(":--" for _ in headers) + "|"]
        out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
        self.cur["lines"].append("\n".join(out) + "\n")

    def finding(self, title, body):
        self.discrepancies.append((self.cur["num"], title, body))

    def render(self):
        ok = sum(1 for s in self.scenarios if not s["failed"])
        out = ["<!-- SPDX-License-Identifier: CC0-1.0 -->", "# Simulation results", "",
               "Generated by `python3 rescue-claims/simulation/sim.py` against `rescue-claims.md` v0.4.0 and",
               "`reference.py`. Do not edit; rerun to regenerate. Output is deterministic.", "",
               "Scenarios: %d. Passed: %d. Failed: %d. Assertions: %d." % (
                   len(self.scenarios), ok, len(self.scenarios) - ok, sum(s["checks"] for s in self.scenarios)),
               "Quoted passages: %d. Each is checked to appear verbatim in `rescue-claims.md`; a missing one" % self.quotes,
               "fails its scenario.",
               "", "| # | Scenario | Assertions | Result |", "|:--|:--|:--|:--|"]
        out += ["| %s | %s | %d | %s |" % (s["num"], s["title"], s["checks"], "FAIL" if s["failed"] else "pass")
                for s in self.scenarios]
        out += ["", "## Findings against v0.3.0", "",
                "Places where a run contradicted the text of version 0.3.0, or showed behaviour that text did",
                "not state. Each entry gives the v0.3.0 text, the behaviour, the scenario that still reproduces",
                "it, and where version 0.4.0 states it.", ""]
        for n, (num, title, body) in enumerate(self.discrepancies, 1):
            out += ["### D%d. %s (scenario %s)" % (n, title, num), "", body, ""]
        for s in self.scenarios:
            out += ["## %s. %s" % (s["num"], s["title"]), ""] + s["lines"] + [""]
        return "\n".join(out).rstrip() + "\n"


def run(scenarios):
    rep = Report()
    for num, title, fn in scenarios:
        rep.begin(num, title)
        try:
            fn(rep)
        except Exception:                                            # a crashed scenario is a failed one
            rep.check("scenario raised: " + traceback.format_exc().strip().splitlines()[-1], False)
            traceback.print_exc()
        s = rep.cur
        print("%-4s %-58s %3d checks  %s" % (s["num"], s["title"], s["checks"], "FAIL" if s["failed"] else "ok"))
    with open(os.path.join(HERE, "results.md"), "w") as f:
        f.write(rep.render())
    failed = sum(1 for s in rep.scenarios if s["failed"])
    print("%d scenarios, %d failed, %d findings against v0.3.0 recorded, %d quoted passages checked"
          % (len(rep.scenarios), failed, len(rep.discrepancies), rep.quotes))
    return 1 if failed else 0


if __name__ == "__main__":
    import scenarios
    sys.exit(run(scenarios.SCENARIOS))
