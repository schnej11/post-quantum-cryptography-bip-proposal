# SPDX-License-Identifier: CC0-1.0
"""Scenarios for sim.py. Each states the sentence of rescue-claims.md it tests."""

import math
import random

import sim as S
from sim import R, H, Actor, HDWallet, Miner, World

T_A, T_P, BURY = R.T_ANCESTRY, R.T_PREIMAGE, R.VETO_BURIAL
BTC = 100_000_000
TRIALS = 2000
SHARES = (0.1, 0.3, 0.5, 0.7, 0.9)


def K(i):
    return int.from_bytes(R.sha256(b"simulation key %d" % i), "big") % R.N


def op0(tx, n=0):
    return tx.txid + n.to_bytes(4, "little")


def pay(w, actor, outs, fee=1000):
    tx = w.fund(actor, outs, fee)
    ok, why = w.submit(tx)
    assert ok, why
    return tx


def funds(w, actor, total, n=4):
    """Give actor `total` sat of stand-in P2MR funds in n outputs."""
    for _ in range(n):
        w.mint(actor.spk, total // n)


def attempt(w, build):
    """Build and submit. Returns (accepted, reason)."""
    try:
        tx = build()
    except S.CannotSign:
        return False, "cannot sign"
    except KeyError:
        return False, "input missing or spent"
    return w.submit(tx)


def world(seed, h_r=S.BASE + 3, **kw):
    return World(seed=seed, h_r=h_r, **kw)


def pre_rescue(w, cop, ops, actor, pk, outs):
    return w.make_tx([dict(op=cop, wit=[b""])] + [dict(op=o, actor=actor, pk=pk) for o in ops], outs)


def fmt(p):
    return "0" if p == 0 else ("%.4f" % p if p >= 1e-4 else "%.1e" % p)


# --------------------------------------------------------------------------
# 1. Happy paths
# --------------------------------------------------------------------------

def s1(rep):
    rep.claim("Once the commitment is `T` blocks old, the holder spends and reveals the secret.",
              "Background")
    V = BTC // 2
    for name, mk, comp in (("P2PKH", S.p2pkh, True), ("P2PKH, uncompressed key", S.p2pkh, False),
                           ("P2WPKH", S.p2wpkh, True), ("P2SH-P2WPKH", S.p2sh_p2wpkh, True)):
        w = world(1)
        a = Actor(w, "holder")
        pk = a.own(K(1), comp)
        spk = mk(pk)
        op = w.mint(spk, V)
        funds(w, a, 1_000_000)
        w.mine_to(w.h_r + 1)
        plain = attempt(w, lambda: w.make_tx([dict(op=op, actor=a, pk=pk)], [(V - 1000, a.spk)]))
        bond = R.required_bond(V)
        outs = [(V + bond - 1000, a.spk)]
        cop = op0(pay(w, a, [(bond, R.preimage_claim_spk(pk, spk, [op], outs))]))
        w.mine()
        hc = w.tip
        w.mine_to(hc + T_P - 1)
        early = attempt(w, lambda: pre_rescue(w, cop, [op], a, pk, outs))
        w.mine_to(hc + T_P)
        ok = attempt(w, lambda: pre_rescue(w, cop, [op], a, pk, outs))
        w.mine()
        rep.check("preimage rescue, %s: plain signature spend rejected after H_R (%s); rescue rejected at age "
                  "T_PREIMAGE-1; accepted at age T_PREIMAGE; coins and bond arrive in the P2MR output"
                  % (name, plain[1]),
                  not plain[0] and not early[0] and ok[0] and w.balance(a.spk) == 1_000_000 - 1000 + V - 1000)

    def ancestry(name, build):
        w = world(1)
        a = Actor(w, "holder")
        funds(w, a, 1_000_000)
        legacy_spk, blob, ins_for, blob_short = build(w, a)
        op = w.mint(legacy_spk, V)
        w.mine_to(w.h_r + 1)
        outs = [(V + 330 - 1000, a.spk)]
        cop = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob, [op], outs))]))
        cop2 = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob_short, [op], outs))])) if blob_short else None
        w.mine()
        hc = w.tip
        plain = attempt(w, lambda: w.make_tx([ins_for(op)], [(V - 1000, a.spk)]))
        w.mine_to(hc + T_A - 1)
        early = attempt(w, lambda: w.make_tx([dict(op=cop, wit=[blob]), ins_for(op)], outs))
        w.mine_to(hc + T_A)
        short = attempt(w, lambda: w.make_tx([dict(op=cop2, wit=[blob_short]), ins_for(op)], outs)) \
            if blob_short else (False, "")
        ok = attempt(w, lambda: w.make_tx([dict(op=cop, wit=[blob]), ins_for(op)], outs))
        w.mine()
        extra = "; a blob proving only one of the two signing keys is rejected" if blob_short else ""
        rep.check("ancestry rescue, %s: plain spend rejected; rejected at age T_ANCESTRY-1; accepted at "
                  "T_ANCESTRY%s" % (name, extra),
                  not plain[0] and not early[0] and not short[0] and ok[0] and w.balance(legacy_spk) == 0
                  and w.balance(a.spk) >= V)

    def b84(w, a):
        hd = HDWallet(a, b"happy84")
        _, pk = hd.key(0)
        return S.p2wpkh(pk), hd.claims([(hd.path(0), 0)]), (lambda op: dict(op=op, actor=a, pk=pk)), None

    def b86(w, a):
        hd = HDWallet(a, b"happy86", 86)
        x = hd.taproot_x(0)
        return S.p2tr(x), hd.claims([(hd.path(0), 1)]), (lambda op: dict(op=op, actor=a)), None

    def bpk(w, a):
        hd = HDWallet(a, b"happy44", 44)
        _, pk = hd.key(0)
        return S.p2pk(pk), hd.claims([(hd.path(0), 0)]), (lambda op: dict(op=op, actor=a)), None

    def bms(w, a):
        cos = [Actor(w, "cosigner%d" % i) for i in range(3)]
        hds = [HDWallet(c, b"happy48-%d" % i, 48) for i, c in enumerate(cos)]
        pks = [hd.key(0)[1] for hd in hds]
        script = S.multisig_script(2, pks)
        blob = hds[0].claims([(hds[0].path(0), 0)]) + hds[2].claims([(hds[2].path(0), 0)])
        ins = lambda op: dict(op=op, signers=[(cos[0], pks[0]), (cos[2], pks[2])], script=script)
        return S.p2wsh(script), blob, ins, hds[0].claims([(hds[0].path(0), 0)])

    ancestry("P2WPKH (BIP 84 path)", b84)
    ancestry("P2TR key path (BIP 86, mode 1)", b86)
    ancestry("P2PK with a BIP 32 key", bpk)
    ancestry("2-of-3 P2WSH, two cosigners' parents revealed", bms)

    # helper-funded preimage claim
    rep.claim("The holder gives the helper `inner`, the legacy outpoints, the outputs and the target, and the helper recomputes `c`.",
              "Part 1, Design notes, Claims as outputs, and the nested commitment")
    w = world(1)
    a, hp = Actor(w, "holder"), Actor(w, "helper")
    pk = a.own(K(1))
    spk = S.p2wpkh(pk)
    op = w.mint(spk, V)
    funds(w, hp, 1_000_000)
    w.mine_to(w.h_r + 1)
    bond, premium = R.required_bond(V), 5000
    outs = [(V - 1000 - premium, a.spk), (bond + premium, hp.spk)]
    d = R.tx_digest([op], outs)
    inner = R.preimage_inner(pk, d)                                  # all the helper receives, with [op], outs, spk
    claim_spk = b"\x53\x28" + R.preimage_commitment_from_inner(inner, d) + R.target_id(spk)
    helper_checks = claim_spk == R.preimage_claim_spk(pk, spk, [op], outs) and (bond + premium, hp.spk) in outs
    cop = op0(pay(w, hp, [(bond, claim_spk)]))
    w.mine()
    w.mine_to(w.tip + T_P)
    ok = attempt(w, lambda: pre_rescue(w, cop, [op], a, pk, outs))
    w.mine()
    rep.check("helper-funded preimage claim: helper recomputes c from inner; holder with no other funds rescues; "
              "helper is repaid bond + premium (net +%d sat after its 1000 sat fee)" % (premium - 1000),
              helper_checks and ok[0] and w.balance(a.spk) == V - 1000 - premium
              and w.balance(hp.spk) == 1_000_000 - 1000 + premium)


# --------------------------------------------------------------------------
# 2. Front-running and censorship of the reveal
# --------------------------------------------------------------------------

def _front_run(kind, censored):
    """Holder reveals; a CRQC attacker reads the mempool. Returns a dict of outcomes."""
    w = world(2)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    V, T = BTC // 2, (T_P if kind == "preimage" else T_A)
    if kind == "preimage":
        pk = a.own(K(2))
        blob = None
    else:
        hd = HDWallet(a, b"frontrun")
        _, pk = hd.key(0)
        blob = hd.claims([(hd.path(0), 0)])
    spk = S.p2wpkh(pk)
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    funds(w, att, 10_000_000)
    w.mine_to(w.h_r + 1)
    cval = R.required_bond(V) if blob is None else 330

    def claim_spk(outs):
        return R.preimage_claim_spk(pk, spk, [op], outs) if blob is None else R.ancestry_claim_spk(blob, [op], outs)

    def rescue(cop, who, outs):
        return w.make_tx([dict(op=cop, wit=[b"" if blob is None else blob]), dict(op=op, actor=who, pk=pk)], outs)

    outs, thief = [(V + cval - 1000, a.spk)], [(V + cval - 1000, att.spk)]
    cop = op0(pay(w, a, [(cval, claim_spk(outs))]))
    w.mine()
    w.mine_to(w.tip + T)
    r = {"blind": not att.can_sign(pk[1:])}                          # before the reveal the attacker has nothing
    reveal = rescue(cop, a, outs)
    assert w.submit(reveal)[0]
    if blob is not None:                                             # attacker reads the parent key from the mempool
        for kp, cp, paths in S.parse_claims(w.revealed[-1]):
            for idx, _, _ in paths:
                att.own(S.derive((kp, cp), idx)[0])
    r["sees"] = att.can_sign(pk[1:])
    r["plain"] = attempt(w, lambda: w.make_tx([dict(op=op, actor=att, pk=pk)], [(V - 1000, att.spk)]))
    r["redirect"] = attempt(w, lambda: rescue(cop, att, thief))
    actx = pay(w, att, [(cval, claim_spk(thief))])
    r["immature"] = attempt(w, lambda: rescue(op0(actx), att, thief))
    if censored:
        w.miners = [Miner("coalition", 1.0, censor=lambda tx: tx is reveal)]
    w.mine()
    ha = w.tip
    r["holder_first"] = w.balance(a.spk) >= V
    w.mine_to(ha + T)
    r["late"] = attempt(w, lambda: rescue(op0(actx), att, thief))
    w.mine()
    r["blocks"] = w.tip - ha + 1
    r["holder"], r["attacker"], r["cval"] = w.balance(a.spk) >= V, w.balance(att.spk) >= V, cval
    r["attacker_claim_stuck"] = w.unspent(op0(actx))
    return r


def race_soft(h, need, trials, rng):
    """Coalition only declines to include: it needs `need` consecutive blocks."""
    wins = 0
    for _ in range(trials):
        n = 0
        while n < need and rng.random() < h:
            n += 1
        wins += n == need
    return wins / trials


GIVE_UP = 32


def race_fork_mc(h, T, trials, rng):
    """Coalition also refuses to build on any block that contains the reveal.

    D = (length of the best chain containing the reveal) - (length of the reveal-free chain).
    Honest miners extend the longest chain and include the reveal; the coalition extends the
    reveal-free chain. The attacker's claim is in coalition block 1 and its rescue in block T+1.
    The attacker wins when the reveal-free chain has at least T+1 blocks and is strictly longest.
    The coalition gives up when GIVE_UP blocks behind or after 2(T+1) of its own blocks."""
    lq, wins = math.log(1 - h), 0
    for _ in range(trials):
        d = -1
        for f in range(1, 2 * (T + 1) + 1):
            g = int(math.log(1.0 - rng.random()) / lq)               # honest blocks before the next coalition block
            if g:
                d = (d if d > 0 else 0) + g
                if d >= GIVE_UP:
                    break
            d = d - 1 if d >= 0 else -1
            if d < 0 and f > T:
                wins += 1
                break
    return wins / trials


def race_fork_exact(h, T):
    """The same Markov chain as race_fork_mc, evaluated exactly."""
    q, p_neg, p, win = 1 - h, 1.0, [0.0] * GIVE_UP, 0.0
    for f in range(1, 2 * (T + 1) + 1):
        base = p[:]
        base[0] += p_neg
        new, s = [0.0] * GIVE_UP, 0.0
        for e in range(GIVE_UP):
            new[e] = h * (p[e] + s)
            s = q * (base[e] + s)
        p_neg = h * p_neg + new[0]
        p = new[1:] + [0.0]
        if f > T:
            win += p_neg
            p_neg = 0.0
    return win


def s2(rep):
    rep.claim("To use a secret seen in the mempool an attacker needs a mature claim output that commits to the attacker's outputs. Creating one before the reveal requires the secret; the value `inner` that a helper holds does not suffice. Creating one after the reveal requires `T_PREIMAGE` blocks.",
              "Security, Forging and front-running")
    for kind in ("preimage", "ancestry"):
        r = _front_run(kind, False)
        rep.check("%s reveal in the mempool, honest miners: attacker cannot sign before the reveal and can after; "
                  "plain spend rejected (%s); holder's claim with attacker outputs rejected (%s); fresh claim "
                  "rejected (%s); holder confirms in the next block; attacker's claim output (%d sat) is stranded"
                  % (kind, r["plain"][1], r["redirect"][1], r["immature"][1], r["cval"]),
                  r["blind"] and r["sees"] and not r["plain"][0] and not r["redirect"][0] and not r["immature"][0]
                  and r["holder_first"] and not r["late"][0] and r["holder"] and not r["attacker"]
                  and r["attacker_claim_stuck"])
    rep.claim("An attacker who keeps a reveal of either kind unconfirmed for `T` blocks while confirming their own claim takes the coins.",
              "Part 2, Problems of this part, Reveal censorship")
    for kind, T in (("preimage", T_P), ("ancestry", T_A)):
        r = _front_run(kind, True)
        rep.check("%s reveal censored by 100%% of hash rate: attacker's claim matures and takes the coins after "
                  "%d consecutive censoring blocks (T + 1)" % (kind, r["blocks"]),
                  r["late"][0] and r["attacker"] and not r["holder"] and r["blocks"] == T + 1)

    rng, bad = random.Random(20), []
    rep.note("**Model A, non-inclusion.** The coalition (share h) leaves the reveal out of its own blocks and "
             "builds on everyone's blocks. Any other miner's block confirms the reveal. The attacker's claim is in "
             "the first block after the reveal is broadcast and its rescue T blocks later, so the attacker needs "
             "T + 1 consecutive coalition blocks: P = h^(T+1). %d seeded trials per cell." % TRIALS)
    rows = []
    for h in SHARES + (0.999, 0.9999):
        row = ["%g" % h]
        for T in (T_A, T_P):
            mc, an = race_soft(h, T + 1, TRIALS, rng), h ** (T + 1)
            row += [fmt(mc), fmt(an)]
            if abs(mc - an) > 4 * math.sqrt(an * (1 - an) / TRIALS) + 1e-9:
                bad.append(("A", h, T))
        rows.append(row)
    rep.table(["h", "T_ANCESTRY simulated", "analytic h^1009", "T_PREIMAGE simulated", "analytic h^4033"], rows)
    rep.note("Share needed for a 50%% chance under model A: %.5f (T_ANCESTRY), %.5f (T_PREIMAGE)."
             % (0.5 ** (1 / (T_A + 1)), 0.5 ** (1 / (T_P + 1))))
    rep.note("**Model B, orphaning.** The coalition also refuses to build on any block that contains the reveal. "
             "Honest miners extend the longest chain. The attacker wins when the reveal-free chain holds the "
             "attacker's claim plus T further blocks and is strictly longest. The coalition gives up when %d blocks "
             "behind or after 2(T+1) of its own blocks. The exact column evaluates the same Markov chain by "
             "dynamic programming. The h = 0.5 row depends on the give-up rule; the others do not to the digits "
             "shown." % GIVE_UP)
    rows = []
    for h in SHARES:
        row = ["%g" % h]
        for T in (T_A, T_P):
            mc, an = race_fork_mc(h, T, TRIALS, rng), race_fork_exact(h, T)
            row += [fmt(mc), fmt(an)]
            if abs(mc - an) > 4 * math.sqrt(max(an * (1 - an), 0) / TRIALS) + 1e-9:
                bad.append(("B", h, T))
        rows.append(row)
    rep.table(["h", "T_ANCESTRY simulated", "exact", "T_PREIMAGE simulated", "exact"], rows)
    rep.check("all 24 simulated rates are within 4 standard errors of the analytic or exact value%s"
              % ("; outside: %r" % bad if bad else ""), not bad)
    rep.note("Reading: the delay T does not help against a coalition that orphans. Below half of the hash rate "
             "the attack fails for either T; above it, it succeeds for either T. T matters only for model A, "
             "where every realistic share already gives a probability of zero.")


# --------------------------------------------------------------------------
# 3. Reused address
# --------------------------------------------------------------------------

def _reused(kind, watcher, censor, share=None, value=None, seed=3):
    """Key on chain through a pre-restriction spend. A CRQC attacker claims the remaining output."""
    miners = [Miner("attacker", share), Miner("honest", 1 - share)] if share else None
    w = world(seed, h_r=S.BASE + 20, miners=miners)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    pk = a.own(K(3))
    spk = S.p2pkh(pk) if kind == 0 else S.p2wpkh(pk)
    V = BTC
    op1, op2 = w.mint(spk, 1_000_000), w.mint(spk, V)
    funds(w, att, 10_000_000)
    w.mine()
    assert w.submit(w.make_tx([dict(op=op1, actor=a, pk=pk)], [(999_000, a.spk)]))[0]
    w.mine()
    e = w.tip
    w.mine_to(e + 150)
    bond = R.required_bond(V) if value is None else value
    thief = [(V + bond - 1000, att.spk)]
    actx = pay(w, att, [(bond, R.preimage_claim_spk(pk, spk, [op2], thief))])
    w.mine()
    hc, cop = w.tip, op0(actx)
    r = dict(w=w, att=att, bond=bond, cop=cop, pk=pk, spk=spk, V=V, op=op2, e=e, hc=hc)
    if watcher:
        proof = w.exposure_proof(pk[1:])
        r["kind_ok"] = proof[4] == kind and int.from_bytes(proof[:4], "little") == e
        veto = w.veto_tx(cop, pk, spk, proof)
        r["veto"], r["veto_ok"] = veto, w.submit(veto)[0]
        if censor:
            w.miners = [Miner("coalition", 1.0, censor=lambda tx: tx is veto)]
    if share:
        return r
    w.mine()
    r["fee_after_veto"] = w.blocks[-1].fees
    r["claim_gone"] = not w.unspent(cop)
    w.mine_to(hc + T_P)
    r["steal"] = attempt(w, lambda: pre_rescue(w, cop, [op2], att, pk, thief))
    w.mine()
    r["holder_coin"], r["stolen"] = w.unspent(op2), w.balance(att.spk) >= V
    return r


def s3(rep):
    rep.claim("Until it matures, anyone can cancel it with a Merkle proof, against a block header, that the key appears in a confirmed transaction. [...] A reused address is safe only if someone submits the proof and a miner includes it within four weeks.",
              "Summary")
    for kind, where in ((0, "scriptSig of a P2PKH spend"), (1, "witness of a P2WPKH spend")):
        r = _reused(kind, True, False)
        rep.check("key in the %s; watcher's kind %d proof vetoes the claim one block after it confirms; the %d sat "
                  "bond goes to the miner as fee; attacker's rescue at maturity fails; coin untouched"
                  % (where, kind, r["bond"]),
                  r["kind_ok"] and r["veto_ok"] and r["claim_gone"] and r["fee_after_veto"] == r["bond"]
                  and not r["steal"][0] and r["holder_coin"] and not r["stolen"])
    rep.claim("Part 1 gives no stronger guarantee: if no veto is mined in that time, the claim succeeds.",
              "Background, Design goal")
    r = _reused(0, False, False)
    rep.check("no watcher: attacker's preimage rescue is valid at maturity and takes the %d sat output"
              % r["V"], r["steal"][0] and r["stolen"] and not r["holder_coin"])
    r = _reused(1, True, True)
    rep.check("watcher present, 100% of hash rate leaves the veto out for T_PREIMAGE blocks: theft succeeds",
              r["veto_ok"] and r["steal"][0] and r["stolen"])
    rng = random.Random(30)
    rep.note("Veto censorship, model A (non-inclusion). The key is long buried, so the veto is valid from the "
             "block after the claim. The attacker needs the T_PREIMAGE blocks after the claim, including the one "
             "that holds its rescue, to be coalition blocks: P = h^4032. %d seeded trials per row." % TRIALS)
    rows, bad = [], []
    for h in SHARES + (0.999, 0.9999):
        mc, an = race_soft(h, T_P, TRIALS, rng), h ** T_P
        rows.append(["%g" % h, fmt(mc), fmt(an)])
        if abs(mc - an) > 4 * math.sqrt(an * (1 - an) / TRIALS) + 1e-9:
            bad.append(h)
    rep.table(["h", "theft probability, simulated", "analytic h^4032"], rows)
    rep.check("all 7 simulated rates are within 4 standard errors of h^4032", not bad)
    rep.note("Against a coalition that orphans veto blocks, the model B table of scenario 2 applies.")

    rep.claim("A claimant with hash rate share `h` recovers the bond with probability about `h`, by mining the veto.",
              "Part 1, Design notes, Bond and veto inclusion")
    rows = []
    for h in (0.1, 0.3, 0.5):
        r = _reused(0, True, False, share=h, seed=31)
        w, got = r["w"], 0
        for _ in range(TRIALS):
            w.mine()
            got += w.blocks[-1].miner == "attacker" and w.blocks[-1].fees == r["bond"]
            w.reorg(1)
        se = math.sqrt(h * (1 - h) / TRIALS)
        rows.append(["%g" % h, "%.4f" % (got / TRIALS), "%.4f" % h])
        rep.check("claimant with share %g mines the veto block and recovers its bond in %.4f of %d trials "
                  "(expected %.4f)" % (h, got / TRIALS, TRIALS, h), abs(got / TRIALS - h) < 4 * se)
    rep.table(["claimant share h", "bond recovered, simulated", "expected h"], rows)

    rep.claim("The bond is checked only at rescue. A claim output of any value is a valid output. A claim worth less than the bond for the smallest output at its target can never be used and need not be vetoed. A veto of it pays only its value.",
              "Security, Under-bonded and abandoned claims")
    r = _reused(0, True, False, value=330)
    ok = rep.check("a preimage claim output worth 330 sat that names a reused address is a valid output and is "
                   "vetoable; the veto pays 330 sat as fee; the claim can never be used for the 1 BTC target", r["veto_ok"] and r["claim_gone"]
                   and r["fee_after_veto"] == 330 and not r["steal"][0])
    if ok:
        rep.finding(
            "A vetoed claim does not forfeit at least PREIMAGE_BOND",
            "v0.3.0 text (Security, Claim flooding): \"Each vetoed claim forfeits at least `PREIMAGE_BOND` to "
            "miners.\"\n\n"
            "The bond is checked only in preimage rescue (rule 4). Nothing constrains the value of a claim output "
            "when it is created, and veto mode has \"no bond requirement\". A claim output of 330 sat naming a "
            "target is accepted, and its veto pays 330 sat as fee.\n\n"
            "Reproduction: `_reused(0, True, False, value=330)` in `scenarios.py`: create `OP_3 <c || t>` with "
            "value 330 for a reused P2PKH address, submit a veto with a kind 0 proof, mine one block; the block's "
            "fee is 330.\n\n"
            "Consequences: (1) flooding costs 51 bytes and a dust value per claim; (2) a claim worth less than "
            "`required_bond` of the smallest output at the address can never be used, so watchers can ignore it "
            "once they apply that filter; (3) the sat/vB figures for the floor hold only for claims that carry "
            "the floor.\n\n"
            "v0.4.0: corrected in \"Security, Under-bonded and abandoned claims\".")


# --------------------------------------------------------------------------
# 4. Bond rule and veto transaction rule
# --------------------------------------------------------------------------

def s4(rep):
    rep.claim("the value of the claim output is at least `PREIMAGE_BOND`, and at least `V / BOND_DIVISOR` rounded up, where `V` is the sum of the values of all outputs with scriptPubKey `S` spent by the transaction",
              "Part 1, Preimage rescue, rule 4")
    w = world(4, h_r=S.BASE + 20)
    a, wat = Actor(w, "holder"), Actor(w, "watcher")
    funds(w, a, 50_000_000)
    w.mint(wat.spk, 5000)
    cases = [("V = 100,000,000 (threshold), bond 100,000", [BTC], 100_000, True),
             ("V = 100,000,001, bond 100,000", [BTC + 1], 100_000, False),
             ("V = 100,000,001, bond 100,001", [BTC + 1], 100_001, True),
             ("V = 10,000, bond 99,999 (below the floor)", [10_000], 99_999, False),
             ("two outputs at S, 60,000,000 + 40,000,001, bond 100,000", [60_000_000, 40_000_001], 100_000, False),
             ("two outputs at S, 60,000,000 + 40,000,001, bond 100,001", [60_000_000, 40_000_001], 100_001, True)]
    built = []
    w.mine()
    for n, (name, values, bond, expect) in enumerate(cases):
        pk = a.own(K(40 + n))
        spk = S.p2wpkh(pk)
        ops = [w.mint(spk, v) for v in values]
        outs = [(sum(values) + bond - 1000, a.spk)]
        w.mine()
        cop = op0(pay(w, a, [(bond, R.preimage_claim_spk(pk, spk, ops, outs))]))
        built.append((name, cop, ops, pk, outs, expect))
    # a reused key and a hostile claim on it, for the veto transaction rule
    pk = a.own(K(49))
    spk = S.p2pkh(pk)
    op1, op2 = w.mint(spk, 500_000), w.mint(spk, BTC)
    w.mine()
    assert w.submit(w.make_tx([dict(op=op1, actor=a, pk=pk)], [(499_000, a.spk)]))[0]
    w.mine_to(w.h_r + 1)
    vcop = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op2], [(BTC, a.spk)]))]))
    w.mine()
    w.mine_to(w.tip + T_P)
    for name, cop, ops, pk_, outs, expect in built:
        got = attempt(w, lambda: pre_rescue(w, cop, ops, a, pk_, outs))
        rep.check("%s: rescue %s" % (name, "accepted" if expect else "rejected"), got[0] == expect)

    rep.claim("A transaction with one or more veto inputs is invalid unless the sum of its output values is at most the sum of its input values minus the sum of the values of the claim outputs spent in veto mode.",
              "Part 1, Veto mode")
    proof = w.exposure_proof(pk[1:])
    fop = next(op for op, (v, s, _) in w.utxo.items() if s == wat.spk)
    fund = dict(op=fop, actor=wat)

    def veto(outs, with_fund=False):
        ins = [dict(op=vcop, wit=[pk, spk, proof])] + ([fund] if with_fund else [])
        return w.check_tx(w.make_tx(ins, outs), w.next)[0]

    rep.check("veto paying the whole bond to the watcher: invalid", not veto([(100_000, wat.spk)]))
    rep.check("veto paying 1 sat to the watcher: invalid", not veto([(1, wat.spk)]))
    rep.check("veto with one zero-value OP_RETURN output and no other input: valid; the bond is fee",
              veto([(0, S.op_return(b"veto"))]))
    rep.check("veto plus a 5,000 sat input of the watcher: outputs of 5,000 valid, 5,001 invalid",
              veto([(5000, wat.spk)], True) and not veto([(5001, wat.spk)], True))


# --------------------------------------------------------------------------
# 5. Freeze by a party that knows the key
# --------------------------------------------------------------------------

def s5(rep):
    rep.claim("Anyone who knows a holder's public key can publish its x-coordinate on chain, for example in an `OP_RETURN` output, and veto the holder's claim once the publication is 100 blocks deep. This needs no quantum computer. [...] The key is on chain, so every later claim for the address is vetoable at once. With no other rescue path the output is unspendable once ordinary signatures are restricted.",
              "Security, Cancelling an honest claim")
    V = BTC
    for hd_wallet in (False, True):
        w = world(5)
        a, g = Actor(w, "holder"), Actor(w, "griefer")
        if hd_wallet:
            hd = HDWallet(a, b"freeze")
            _, pk = hd.key(0)
        else:
            pk = a.own(K(5))
        spk = S.p2wpkh(pk)
        op = w.mint(spk, V)
        funds(w, a, 1_000_000)
        funds(w, g, 100_000)
        w.mine_to(w.h_r + 1)
        bond = R.required_bond(V)
        outs = [(V + bond - 1000, a.spk)]
        cop = op0(pay(w, a, [(bond, R.preimage_claim_spk(pk, spk, [op], outs))]))
        w.mine()
        can = g.can_sign(pk[1:])
        pub_tx = pay(w, g, [(0, S.op_return(pk[1:]))])               # the griefer only knows the public key
        w.mine()
        e = w.tip
        w.mine_to(e + BURY)
        proof = w.exposure_proof(pk[1:])
        v1 = w.submit(w.veto_tx(cop, pk, spk, proof))
        w.mine()
        miner_got = w.blocks[-1].fees                                # the block holds only the veto
        cop2 = op0(pay(w, a, [(bond, R.preimage_claim_spk(pk, spk, [op], outs))]))
        w.mine()
        v2 = w.submit(w.veto_tx(cop2, pk, spk, proof))               # valid one block after the second claim
        w.mine()
        plain = attempt(w, lambda: w.make_tx([dict(op=op, actor=a, pk=pk)], [(V - 1000, a.spk)]))
        holder_cost = 1_000_000 - w.balance(a.spk)
        griefer_cost = 100_000 - w.balance(g.spk)
        frozen = (not can and v1[0] and v2[0] and not plain[0] and w.unspent(op)
                  and not w.unspent(cop) and not w.unspent(cop2))
        if not hd_wallet:
            rep.check("non-HD holder: a party without a CRQC publishes the key (%d-vbyte transaction) and vetoes "
                      "two successive honest claims; the miner of each veto block receives the %d sat bond as fee; "
                      "plain spend is restricted; the %d sat output has no valid spend. Holder paid %d sat in "
                      "bonds and fees, the publisher %d sat"
                      % (pub_tx.vsize, miner_got, V, holder_cost, griefer_cost),
                      frozen and miner_got == bond and holder_cost == 2 * (bond + 1000) and griefer_cost == 1000)
        else:
            aouts = [(V + 330 - 1000, a.spk)]
            blob = hd.claims([(hd.path(0), 0)])
            acop = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob, [op], aouts))]))
            w.mine()
            w.mine_to(w.tip + T_A)
            ok = attempt(w, lambda: w.make_tx([dict(op=acop, wit=[blob]), dict(op=op, actor=a, pk=pk)], aouts))
            w.mine()
            rep.check("BIP 32 holder: same freeze of the preimage path, then ancestry rescue recovers the output "
                      "%d blocks later" % (T_A + 1), frozen and ok[0] and w.balance(a.spk) >= V)
    rep.note("The publisher's only cost is the publication fee. Each attempt costs the holder a bond, which the "
             "miner of the veto block collects. A publisher who mines that block collects it.")


# --------------------------------------------------------------------------
# 6. Leaked extended public key
# --------------------------------------------------------------------------

def _xpub_world(seed=6):
    w = world(seed)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    hd = HDWallet(a, b"xpub-leak")
    k, pk = hd.key(3)
    spk = S.p2wpkh(pk)
    V = BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    funds(w, att, 10_000_000)
    w.mine_to(w.h_r + 1)
    return w, a, att, hd, k, pk, spk, V, op


def _xpub_preimage(delay, self_veto=False):
    """Attacker holds the account xpub and claims an unused address. The holder reacts after
    `delay` blocks with an ancestry claim (None: never)."""
    w, a, att, hd, k, pk, spk, V, op = _xpub_world()
    kacc, cacc = hd.account_xpub(0)
    p1, c1, _ = S.ckd_pub(kacc, cacc, 0)
    p2, _, _ = S.ckd_pub(p1, c1, 3)
    x = R.ser_compressed(p2)                                         # derived from the xpub alone
    att.seen.add(x[1:])
    bond = R.required_bond(V)
    thief = [(V + bond - 1000, att.spk)]
    cop = op0(pay(w, att, [(bond, R.preimage_claim_spk(x, spk, [op], thief))]))
    w.mine()
    hc = w.tip
    r = {"derived": x == pk, "seen": w.claims_naming(spk) == [cop], "unexposed": pk[1:] not in w.exposed}
    aouts = [(V + 330 - 1000, a.spk)]
    blob = hd.claims([(hd.path(3), 0)])
    hold = lambda: w.make_tx([dict(op=acop, wit=[blob]), dict(op=op, actor=a, pk=pk)], aouts)
    steal = lambda: pre_rescue(w, cop, [op], att, x, thief)
    if self_veto:
        pay(w, a, [(0, S.op_return(pk[1:]))])
        w.mine()
        w.mine_to(w.tip + BURY)
        r["veto"] = w.submit(w.veto_tx(cop, pk, spk, w.exposure_proof(pk[1:])))[0]
        w.mine()
    elif delay is not None:
        w.mine_to(hc + delay)
        acop = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob, [op], aouts))]))
        w.mine()
        r["claim_height_offset"] = w.tip - hc
        w.mine_to(min(w.tip + T_A, hc + T_P))
        if w.next == hc + T_P:                                       # both mature for the same block
            attempt(w, steal)
        attempt(w, hold)
    w.mine_to(hc + T_P)
    attempt(w, steal)
    w.mine()
    r["holder"], r["attacker"] = w.balance(a.spk) >= V, w.balance(att.spk) >= V
    r["stuck"] = w.unspent(cop)
    return r


def s6(rep):
    rep.claim("do not publish the key. Complete an ancestry rescue before the claim matures. The simulation gives a window of 3,023 blocks.",
              "Security, Decoy claims")
    r = _xpub_preimage(1)
    rep.check("attacker derives the unused address's key from the account xpub with CKDpub, and with a CRQC makes "
              "a bonded preimage claim; the key is not on chain, so nobody but the holder could veto; the holder "
              "sees a claim naming its address, confirms an ancestry claim 1 block later and rescues first; the "
              "attacker's bond is stranded", r["derived"] and r["seen"] and r["unexposed"] and r["holder"]
              and not r["attacker"] and r["stuck"])
    late = T_P - T_A - 1
    r1, r2 = _xpub_preimage(late), _xpub_preimage(late + 1)
    rep.check("latest reaction: ancestry claim confirmed %d blocks after the hostile claim still wins (rescue in "
              "the block before the hostile claim matures); at %d blocks both rescues become valid for the same "
              "block and the first seen wins (here the attacker's)" % (late, late + 1),
              r1["claim_height_offset"] == late and r1["holder"] and r2["claim_height_offset"] == late + 1
              and r2["attacker"] and not r2["holder"])
    rep.check("the window is T_PREIMAGE - T_ANCESTRY - 1 = %d blocks (text: 3,023)" % late, late == 3023)
    rep.claim("Until then only someone who knows the key can veto a claim made with it. A holder who is not watching loses the coins.",
              "Security, Keys known off chain")
    r = _xpub_preimage(None)
    rep.check("holder not watching: attacker's preimage rescue confirms at maturity", r["attacker"] and not r["holder"])
    r = _xpub_preimage(None, self_veto=True)
    rep.check("alternative reaction: the holder publishes its own key and vetoes; the attacker loses the bond; the "
              "address's preimage path is closed for good and only ancestry rescue remains",
              r["veto"] and not r["attacker"] and not r["stuck"])

    rep.claim("The first index of every path MUST be at least `2^31` (hardened). [...] A non-hardened child's parent private key can be computed from the child private key and the parent's extended public key.",
              "Part 2, Ancestry rescue, and its footnote")
    w, a, att, hd, k, pk, spk, V, op = _xpub_world()
    kacc, cacc = hd.account_xpub(0)
    p1, c1, il1 = S.ckd_pub(kacc, cacc, 0)
    _, _, il2 = S.ckd_pub(p1, c1, 3)
    k_acc_real = S.derive(hd.parent, (H,))[0]
    k_from_child = (k - il2 - il1) % R.N                             # xpub + one child private key, no CRQC
    att.seen.add(kacc[0].to_bytes(32, "big"))
    k_from_crqc = w.dlog(att, kacc[0].to_bytes(32, "big"))           # xpub + CRQC
    rep.check("the account private key follows from the account xpub and one child private key (k_child - I_L "
              "twice), and equally from the xpub with a CRQC", k_from_child == k_acc_real == k_from_crqc)
    att.own(k)
    thief = [(V + 330 - 1000, att.spk)]
    bad = R.ser_claims([(k_acc_real, cacc, [([0, 3], 0, b"")])])
    other = R.ser_claims([(k_acc_real, cacc, [([H, 0, 3], 0, b"")])])
    cops = [op0(pay(w, att, [(330, R.ancestry_claim_spk(b, [op], thief))])) for b in (bad, other)]
    w.mine()
    w.mine_to(w.tip + T_A)
    f1 = attempt(w, lambda: w.make_tx([dict(op=cops[0], wit=[bad]), dict(op=op, actor=att, pk=pk)], thief))
    f2 = attempt(w, lambda: w.make_tx([dict(op=cops[1], wit=[other]), dict(op=op, actor=att, pk=pk)], thief))
    rep.check("ancestry claim with the account key as parent and path 0/3 is rejected (first step not hardened); "
              "with a hardened first step it proves a different key and the spend is restricted (%s)" % f2[1],
              R.parse_and_verify_claims(bad) is None and not f1[0] and not f2[0] and w.unspent(op))

    rep.claim("If that node's extended public key has been disclosed, a quantum attacker computes the node's private key from it and forges an ancestry claim for everything under the node. The claim names no target and cannot be vetoed.",
              "Part 2, Problems of this part")
    w, a, att, hd, k, pk, spk, V, op = _xpub_world()
    thief = [(V + 330 - 1000, att.spk)]
    a.own(hd.parent[0])
    xcoin = S.x_of(hd.parent[0])                                     # xpub of m/84'/0' has left the signer
    att.seen.add(xcoin)
    k_coin = w.dlog(att, xcoin)
    att.own(S.derive((k_coin, hd.parent[1]), hd.path(3))[0])
    blob = R.ser_claims([(k_coin, hd.parent[1], [(list(hd.path(3)), 0, b"")])])
    cop = op0(pay(w, att, [(330, R.ancestry_claim_spk(blob, [op], thief))]))
    w.mine()
    hc = w.tip
    named = w.claims_naming(spk)
    no_veto = attempt(w, lambda: w.make_tx([dict(op=cop, wit=[pk, spk, b""])], [(0, S.op_return(b"veto"))]))
    w.mine_to(hc + T_A)
    st = attempt(w, lambda: w.make_tx([dict(op=cop, wit=[blob]), dict(op=op, actor=att, pk=pk)], thief))
    w.mine()
    ok = rep.check("xpub of a node above a hardened step (here m/84'/0') disclosed: the attacker forges a valid "
                   "ancestry claim for 330 sat; no claim on chain names the holder's address; a 3-element witness "
                   "on an ancestry claim is invalid, so there is no veto; the coins are taken %d blocks later"
                   % (T_A + 1), named == [] and not no_veto[0] and st[0] and w.balance(att.spk) >= V)
    if ok:
        rep.finding(
            "A disclosed xpub above a hardened step gives an unannounced, unvetoable one-week theft path",
            "v0.3.0 text: Assumption 6 says ancestry rescue \"fails if the parent's extended public key has been "
            "disclosed\", and the wallet rule \"Choose the parent\" tells the holder which node to reveal. Neither "
            "says what the failure is. The holder's choice of parent is irrelevant: the attacker chooses the "
            "parent.\n\n"
            "Behaviour: with the xpub of any node that has a hardened step between it and the signing key, a CRQC "
            "holder computes that node's private key from the public key inside the xpub, builds a valid `claims` "
            "blob, and spends after `T_ANCESTRY` (one week). The ancestry claim output is a bare 32-byte "
            "commitment. It names no target, costs 330 sat, carries no bond and has no veto mode. The holder "
            "cannot see it coming, and a watcher cannot stop it. This is weaker than the preimage path for the "
            "same coins (four weeks, target named, vetoable), and it applies to every output type, including "
            "outputs whose preimage claims would be vetoed.\n\n"
            "Reproduction: scenario 6, last block: disclose `(K, c)` of `m/84'/0'`, `k = dlog(K)`, claim with path "
            "`0'/0/3`, wait 1008 blocks, spend. `World.claims_naming(spk)` is empty throughout.\n\n"
            "Not affected: an account-level xpub with only non-hardened steps below it (the usual BIP 44/84/86 "
            "export). The hardened-first-step rule blocks that, as scenario 6 also shows. Affected: any export of "
            "a node above the account level, and BIP 48 style trees where the cosigner xpub is shared at a level "
            "that still has a hardened step below it.\n\n"
            "v0.4.0: stated as the first item of \"Part 2, Problems of this part\". How often keys above the "
            "account level are exported is not known.")


# --------------------------------------------------------------------------
# 7. Partial sweep after an ancestry reveal
# --------------------------------------------------------------------------

COINS = [(0, 0, 10_000_000), (0, 1, 20_000_000), (0, 2, 30_000_000), (1, 0, 40_000_000), (0, 3, 50_000_000)]


def _partial(swept, staged_rest=False):
    w = world(7)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    hd = HDWallet(a, b"partial")
    coins = []
    for acct, i, v in COINS:
        k = S.derive(hd.parent, hd.path(i, acct))[0]
        pk = a.own(k)
        coins.append((hd.path(i, acct), pk, w.mint(S.p2wpkh(pk), v), v))
    funds(w, a, 1_000_000)
    funds(w, att, 1_000_000)
    w.mine_to(w.h_r + 1)

    def claim(group, who, parent):
        blob = R.ser_claims([(parent[0], parent[1], [(list(p), 0, b"") for p, _, _, _ in group])])
        outs = [(sum(c[3] for c in group) + 330 - 1000, who.spk)]
        cop = op0(pay(w, who, [(330, R.ancestry_claim_spk(blob, [c[2] for c in group], outs))]))
        return lambda: w.make_tx([dict(op=cop, wit=[blob])] + [dict(op=c[2], actor=who, pk=c[1]) for c in group], outs)

    first = claim(coins[:swept], a, hd.parent)
    rest = claim(coins[swept:], a, hd.parent) if staged_rest and swept < len(coins) else None
    w.mine()
    w.mine_to(w.tip + T_A)
    assert w.submit(first())[0]
    h_reveal = w.next
    if rest:
        assert w.submit(rest())[0]
    # the attacker reads (k_par, c_par) from the mempool and scans accounts 0-1, indexes 0-3
    (kp, cp, _), = S.parse_claims(w.revealed[0])
    found = []
    for acct in (0, 1):
        for i in range(4):
            p = hd.path(i, acct)
            pk = att.own(S.derive((kp, cp), p)[0])
            for op, (v, s, _) in w.utxo.items():
                if s == S.p2wpkh(pk) and not any(op == c[2] for c in coins[:swept]):
                    found.append((p, pk, op, v))
    take = claim(found, att, (kp, cp)) if found else None
    w.mine()
    if take:
        w.mine_to(w.tip + T_A)
        attempt(w, take)
        w.mine()
    stolen = sum(c[3] for c in found if not w.unspent(c[2])) if w.balance(att.spk) > 1_000_000 else 0
    return stolen, w.tip - h_reveal + 1, w.balance(a.spk)


def s7(rep):
    rep.claim("Every output under that parent that is left unswept, or paid to later, can be taken by anyone after `T_ANCESTRY` blocks.",
              "Part 2, Problems of this part")
    total, rows = sum(c[2] for c in COINS), []
    for swept in (1, 3, 5):
        lost, blocks, _ = _partial(swept)
        expect = sum(c[2] for c in COINS[swept:])
        rows.append([swept, len(COINS) - swept, lost, "%.0f%%" % (100 * lost / total), blocks if lost else "-"])
        rep.check("holder sweeps %d of 5 outputs under m/84'/0': attacker derives the siblings from the revealed "
                  "parent and takes %d sat" % (swept, expect), lost == expect and (not lost or blocks == T_A + 1))
    rep.table(["outputs swept", "left behind", "sat lost", "share of wallet", "blocks from reveal broadcast to loss"],
              rows)
    lost, _, bal = _partial(3, staged_rest=True)
    rep.check("same wallet with a second mature claim for the remaining outputs, revealed in the same block: "
              "nothing lost", lost == 0 and bal >= total)
    rep.note("The outputs left behind include one in a second hardened account (m/84'/0'/1'): the revealed node "
             "m/84'/0' is above it. The attacker's cost is one 330 sat claim output and two fees.")
    rep.finding(
        "Design goal 3 does not hold for outputs under a revealed parent",
        "v0.3.0 text (Motivation, design goal 3): \"Theft by a CRQC through the rescue path must require either a secret "
        "the chain does not show, or four weeks in which no proof that the secret is on chain is mined.\"\n\n"
        "After any ancestry reveal the parent private key and chain code are on chain. Every output under that "
        "parent that was not swept, or that is paid to later, is taken through the rescue path with a secret the "
        "chain shows, after one week (`T_ANCESTRY`), and no proof of exposure can stop it because ancestry claims "
        "have no veto. The v0.3.0 text stated the consequence elsewhere (\"can be taken by anyone after `T_ANCESTRY` "
        "blocks\"), so the goal as worded was contradicted by the design itself.\n\n"
        "Reproduction: `_partial(3)` in `scenarios.py`: five outputs under `m/84'/0'`, claim and reveal for three; "
        "the attacker parses the blob from the mempool, derives the other two keys, confirms an ancestry claim, "
        "and spends 1008 blocks later. 90,000,000 of 150,000,000 sat lost.\n\n"
        "v0.4.0: the design goal is reworded to what Part 1 delivers, and the loss of unswept siblings is the "
        "second item of \"Part 2, Problems of this part\".")


# --------------------------------------------------------------------------
# 8. Timing edges and reorganizations
# --------------------------------------------------------------------------

def _hostile_claim(seed=8, extra=0):
    """A CRQC attacker who knows a key off chain claims its output. Returns the world at the claim."""
    w = world(seed)
    a, att, wat = Actor(w, "holder"), Actor(w, "attacker", crqc=True), Actor(w, "watcher")
    pk = a.own(K(8))
    att.seen.add(pk[1:])
    spk = S.p2wpkh(pk)
    V = BTC
    op = w.mint(spk, V)
    funds(w, att, 1_000_000)
    funds(w, wat, 1_000_000)
    funds(w, a, 1_000_000)
    w.mine_to(w.h_r + 1 + extra)
    bond = R.required_bond(V)
    thief = [(V + bond - 1000, att.spk)]
    cop = op0(pay(w, att, [(bond, R.preimage_claim_spk(pk, spk, [op], thief))]))
    w.mine()
    steal = lambda: pre_rescue(w, cop, [op], att, pk, thief)
    return w, a, att, wat, pk, spk, op, cop, w.tip, steal, V


def _hr_reorg(wait, depth):
    """Ancestry reveal confirmed `wait` blocks past H_R, then a reorganization of `depth` blocks."""
    w = World(seed=8, h_r=S.BASE + T_A + 10)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    hd = HDWallet(a, b"hr-reorg")
    _, pk = hd.key(0)
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    w.mine()
    outs, blob = [(V + 330 - 1000, a.spk)], hd.claims([(hd.path(0), 0)])
    cop = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob, [op], outs))]))
    w.mine()
    reveal = lambda: w.make_tx([dict(op=cop, wit=[blob]), dict(op=op, actor=a, pk=pk)], outs)
    w.mine_to(w.h_r - 1)
    below = attempt(w, reveal)[0]                                     # spend height H_R - 1
    w.mine_to(w.h_r + wait)
    at = attempt(w, reveal)[0]
    w.mine()
    for kp, cp, paths in S.parse_claims(w.revealed[-1]):
        att.own(S.derive((kp, cp), paths[0][0])[0])
    w.reorg(depth)
    theft = attempt(w, lambda: w.make_tx([dict(op=op, actor=att, pk=pk)], [(V - 1000, att.spk)]))[0]
    w.mine(2)
    return below, at, theft and w.balance(att.spk) >= V - 1000, w.balance(a.spk) >= V


def s8(rep):
    rep.claim("`height + VETO_BURIAL` is at most the spend height. [...] `height` is less than the claim output's height plus `T_PREIMAGE`.",
              "Part 1, Exposure proofs")
    w, a, att, wat, pk, spk, op, cop, hc, steal, V = _hostile_claim()
    x, M = pk[1:], hc + T_P
    w.mine_to(M - 1)
    pay(w, wat, [(0, S.op_return(x))])
    w.mine()                                                          # exposure A at height M - 1
    prompt = w.check_tx(steal(), M)[0]
    pay(w, wat, [(0, S.op_return(x + b"again"))])
    w.mine()                                                          # exposure B at height M
    pa, pb = w.exposure_proof(x, M - 1), w.exposure_proof(x, M)
    va, vb = w.veto_tx(cop, pk, spk, pa), w.veto_tx(cop, pk, spk, pb)
    w.mine_to(M + BURY - 2)
    a98 = w.check_tx(va, w.next)[0]
    w.mine_to(M + BURY - 1)
    a99 = w.check_tx(va, w.next)[0]
    w.mine_to(M + BURY)
    b100 = w.check_tx(vb, w.next)[0]
    rep.check("exposure at maturity-1: veto invalid at spend height maturity+98, valid at maturity+99 (burial "
              "boundary); the claimant's rescue was already valid at maturity, so only a claimant who waits 99 "
              "blocks is stopped", not a98 and a99 and prompt)
    rep.check("exposure at the maturity height: veto invalid even when buried", not b100)

    rep.claim("Exposure at or after maturity does not count. Otherwise an honest reveal seen in the mempool could be copied on chain to cancel the claim it depends on.",
              "Part 1, Design notes, Burial and the maturity bound")
    w = world(8)
    a, g = Actor(w, "holder"), Actor(w, "griefer")
    pk = a.own(K(8))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    funds(w, g, 1_000_000)
    w.mine_to(w.h_r + 1)
    bond = R.required_bond(V)
    outs = [(V + bond - 1000, a.spk)]
    cop = op0(pay(w, a, [(bond, R.preimage_claim_spk(pk, spk, [op], outs))]))
    w.mine()
    M = w.tip + T_P
    w.mine_to(M)
    reveal = pre_rescue(w, cop, [op], a, pk, outs)
    assert w.submit(reveal)[0]
    honest, w.miners = w.miners, [Miner("coalition", 1.0, censor=lambda tx: tx is reveal)]
    pay(w, g, [(0, S.op_return(pk[1:]))])                             # the key, copied from the mempool
    w.mine()
    w.mine_to(M + BURY)
    v = w.check_tx(w.veto_tx(cop, pk, spk, w.exposure_proof(pk[1:])), w.next)[0]
    w.miners = honest
    w.mine()
    rep.check("honest reveal held back for 100 blocks while its key is copied into the first possible block "
              "(height = maturity): the copy cannot veto; the reveal then confirms", not v and w.balance(a.spk) >= V)

    rep.claim("The first rescue puts the key on chain, and any other claim for that key that is still immature can then be vetoed.",
              "Security, Wallet rules for Part 1")
    for gap in (500, 0):
        w = world(8)
        a = Actor(w, "holder")
        pk = a.own(K(8))
        s1_, s2_ = S.p2wpkh(pk), S.p2pkh(pk)                          # one key, two addresses
        o1, o2 = w.mint(s1_, BTC), w.mint(s2_, BTC)
        funds(w, a, 1_000_000)
        w.mine_to(w.h_r + 1)
        out1, out2 = [(BTC + 100_000 - 1000, a.spk)], [(BTC + 100_000 - 1001, a.spk)]
        c1 = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, s1_, [o1], out1))]))
        w.mine()
        h1 = w.tip
        w.mine_to(h1 + gap + 1)
        c2 = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, s2_, [o2], out2))]))
        w.mine()
        w.mine_to(w.tip + T_P if gap == 0 else h1 + T_P)
        assert w.submit(pre_rescue(w, c1, [o1], a, pk, out1))[0]
        w.mine()
        e = w.tip
        w.mine_to(e + BURY)
        proof = w.exposure_proof(pk[1:])
        v = w.submit(w.veto_tx(c2, pk, s2_, proof))[0]
        w.mine()
        if gap:
            c3 = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, s2_, [o2], out2))]))
            w.mine()
            v3 = w.submit(w.veto_tx(c3, pk, s2_, proof))[0]
            rep.check("second claim confirmed 501 blocks after the first: the first rescue exposes the key (kind %d "
                      "proof from the rescue's witness) and the second claim is vetoed 100 blocks later; a third "
                      "claim is vetoable at once; the second address is frozen for a non-HD wallet"
                      % proof[4], v and v3 and w.unspent(o2))
        else:
            ok2 = attempt(w, lambda: pre_rescue(w, c2, [o2], a, pk, out2))[0]
            rep.check("both claims mature before the first reveal: the second cannot be vetoed and its rescue is "
                      "accepted", not v and ok2)

    rep.claim("If the exposing block were reorganized away, a confirmed veto would become invalid, so the exposing block must be `VETO_BURIAL` deep, the depth of coinbase maturity.",
              "Part 1, Design notes, Burial and the maturity bound")
    w, a, att, wat, pk, spk, op, cop, hc, steal, V = _hostile_claim()
    pub_tx = pay(w, wat, [(0, S.op_return(pk[1:]))])
    w.mine()
    e = w.tip
    w.mine_to(e + BURY)
    veto = w.veto_tx(cop, pk, spk, w.exposure_proof(pk[1:]))
    assert w.submit(veto)[0]
    w.mine()
    confirmed = not w.unspent(cop) and w.tip == e + BURY
    w.reorg(BURY)                                                     # removes e+1 .. e+100, keeps the exposing block
    back = w.unspent(cop) and w.next == e + 1
    w.mine_to(e + BURY + 1)
    again = not w.unspent(cop)
    w.reorg(BURY + 1)                                                 # removes the exposing block too
    invalid = not w.check_tx(veto, w.next + BURY)[0]
    w.miners = [Miner("late", 1.0, censor=lambda tx: tx is pub_tx)]
    w.mine(3)
    w.miners = [Miner("honest")]
    w.mine(1)                                                         # exposure re-mined 3 blocks later
    moved = w.exposure_proof(pk[1:]) is not None and int.from_bytes(w.exposure_proof(pk[1:])[:4], "little") == e + 3
    veto2 = w.veto_tx(cop, pk, spk, w.exposure_proof(pk[1:]))
    w.mine_to(e + 3 + BURY - 1)
    early = w.check_tx(veto2, w.next)[0]
    w.mine_to(e + 3 + BURY)
    okv = w.check_tx(veto2, w.next)[0]
    rep.check("a veto mined at exposure+100 survives a 100-block reorganization (the exposing block stays; the same "
              "veto is mined again); a 101-block reorganization removes the exposing block, the old proof is "
              "invalid on the new chain, and a new veto must wait 100 blocks from the new exposure",
              confirmed and back and again and invalid and moved and not early and okv)

    rep.claim("A reveal first confirmed in block `H_R + w` is lost to a reorganization of depth `w + 2`. [...] The simulation found no loss from a reorganization at claim maturity, and no wait is recommended there.",
              "Part 2, Problems of this part, Reorganizations around `H_R`")
    res = {(wt, d): _hr_reorg(wt, d) for wt, d in ((0, 1), (0, 2), (6, 7), (6, 8), (100, 101), (100, 102))}
    rep.check("ancestry reveal is rejected at spend height H_R-1 and accepted at H_R, with a claim that aged "
              "before H_R", all(not r[0] and r[1] for r in res.values()))
    rep.check("reveal confirmed in block H_R, 1-block reorganization: replacement block is at H_R, the attacker's "
              "plain signature with the derived key is restricted, holder keeps the coins",
              not res[(0, 1)][2] and res[(0, 1)][3])
    rep.check("reveal confirmed in block H_R, 2-block reorganization: the replacement chain has a block at H_R-1, "
              "where no restriction applies; the attacker signs an ordinary spend with the key derived from the "
              "revealed parent and takes the coins", res[(0, 2)][2] and not res[(0, 2)][3])
    rep.check("reveal confirmed in block H_R+6: safe against a 7-block reorganization, lost to an 8-block one",
              not res[(6, 7)][2] and res[(6, 7)][3] and res[(6, 8)][2])
    rep.check("reveal confirmed in block H_R+100: safe against a 101-block reorganization, lost to a 102-block "
              "one", not res[(100, 101)][2] and res[(100, 101)][3] and res[(100, 102)][2])
    rep.note("Measured rule: a reveal confirmed w blocks past H_R is exposed to reorganizations of depth w + 2 or "
             "more. The reveal itself can never be mined below H_R; the danger is the attacker's ordinary spend in "
             "a replacement block below H_R.")
    rep.finding(
        "The stated reason for the 6-block wait does not describe what happens",
        "v0.3.0 text (Wallet requirements): \"Wait 6 blocks past maturity before broadcasting a rescue, and 6 "
        "blocks past `H_R` for ancestry rescue. A reorganization could otherwise place the reveal below maturity "
        "or below `H_R`.\"\n\n"
        "A reveal is invalid below `H_R` and below maturity on every chain, so no reorganization places it "
        "there. What the runs show instead:\n\n"
        "- `H_R`: once the reveal has been seen, the parent key is public. If a reorganization replaces a block "
        "below `H_R`, that replacement block is unrestricted and an ordinary signature with a derived key spends "
        "the output. A reveal confirmed in block `H_R + w` is lost to a reorganization of depth `w + 2`; `w = 6` "
        "covers depth 7 and fails at depth 8 (`_hr_reorg(6, 7)` and `_hr_reorg(6, 8)`).\n"
        "- Maturity: no loss could be produced by a short reorganization. A key copied into a replacement block "
        "at maturity-1 gives a proof that is valid only from maturity+99, and the reveal is mined again at "
        "maturity. The claim is lost only if the reveal then stays unconfirmed for a further 100 blocks.\n\n"
        "v0.4.0: \"Part 2, Problems of this part, Reorganizations around `H_R`\" names the attacker's spend "
        "below `H_R`, recommends that no reveal confirm before `H_R + 100` (`_hr_reorg(100, 101)` keeps the "
        "coins, `_hr_reorg(100, 102)` loses them), and drops the wait at maturity.")
    # maturity side of the same rule
    w = world(8)
    a, g = Actor(w, "holder"), Actor(w, "griefer")
    pk = a.own(K(8))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    funds(w, g, 1_000_000)
    w.mine_to(w.h_r + 1)
    outs = [(V + 100_000 - 1000, a.spk)]
    cop = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], outs))]))
    w.mine()
    hc = w.tip
    M = hc + T_P
    w.mine_to(M)
    assert w.submit(pre_rescue(w, cop, [op], a, pk, outs))[0]
    w.mine()
    w.reorg(2)                                                        # blocks M-1 and M are replaced
    pay(w, g, [(0, S.op_return(pk[1:]))])                             # key copied into replacement block M-1
    w.mine(2)
    proof = w.exposure_proof(pk[1:], M - 1)
    would = proof is not None and R.verify_exposure_proof(pk[1:], proof, M + BURY - 2, hc, w.root_at)
    passes = proof is not None and R.verify_exposure_proof(pk[1:], proof, M + BURY - 1, hc, w.root_at)
    rep.check("preimage reveal confirmed at maturity, 2-block reorganization, key copied into the replacement "
              "block at maturity-1: the reveal is mined again at maturity and the holder keeps the coins; the "
              "exposure proof is valid from maturity+99, so the claim would have been vetoable had the reveal "
              "stayed unconfirmed for 100 blocks", w.balance(a.spk) >= V and passes and not would)

    rep.claim("A claim whose committed outpoints have been spent can never be used. If it was mature when the key first appeared it cannot be vetoed either.",
              "Security, Wallet rules for Part 1")
    w = world(8)
    a = Actor(w, "holder")
    pk = a.own(K(8))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    w.mine_to(w.h_r + 1)
    o1, o2 = [(V + 100_000 - 1000, a.spk)], [(V + 100_000 - 2000, a.spk)]
    c1 = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], o1))]))
    w.mine()
    c2 = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], o2))]))
    w.mine()
    w.mine_to(w.tip + T_P)
    assert w.submit(pre_rescue(w, c1, [op], a, pk, o1))[0]
    w.mine()
    w.mine_to(w.tip + BURY)
    use = attempt(w, lambda: pre_rescue(w, c2, [op], a, pk, o2))[0]
    v = w.submit(w.veto_tx(c2, pk, spk, w.exposure_proof(pk[1:])))[0]
    sweep = [w.check_tx(S.Tx([(c2, b"", wit)], [(0, S.op_return(b"x"))]), w.next)[0] for wit in ([], [b""], [b"", b""])]
    rep.check("second mature claim for an outpoint spent through the first: rescue, veto, empty witness, lone "
              "empty element and two-element witness all rejected; 100,000 sat stay in the UTXO set",
              not use and not v and not any(sweep) and w.unspent(c2))


# --------------------------------------------------------------------------
# 9. Helper as adversary
# --------------------------------------------------------------------------

def s9(rep):
    rep.claim("`inner` is bound to one `tx_digest`, so no commitment to other outputs can be derived from it.",
              "Part 1, Design notes, Claims as outputs, and the nested commitment")
    V = BTC
    for kind, T in (("preimage", T_P), ("ancestry", T_A)):
        w = world(9)
        a, hp = Actor(w, "holder"), Actor(w, "helper", crqc=True)     # the helper is given a CRQC as well
        hd = HDWallet(a, b"helper")
        _, pk = hd.key(0)
        spk = S.p2wpkh(pk)
        op = w.mint(spk, V)
        funds(w, hp, 10_000_000)
        w.mine_to(w.h_r + 1)
        cval = R.required_bond(V) if kind == "preimage" else 330
        outs = [(V - 6000, a.spk), (cval + 5000, hp.spk)]
        thief = [(V + cval - 1000, hp.spk)]
        d, dt = R.tx_digest([op], outs), R.tx_digest([op], thief)
        if kind == "preimage":
            secret, inner = b"", R.preimage_inner(pk, d)
            mk = lambda i, dg: b"\x53\x28" + R.preimage_commitment_from_inner(i, dg) + R.target_id(spk)
        else:
            secret = hd.claims([(hd.path(0), 0)])
            inner = R.ancestry_inner(secret, d)
            mk = lambda i, dg: b"\x53\x20" + R.ancestry_commitment_from_inner(i, dg)
        honest_c = op0(pay(w, hp, [(cval, mk(inner, d))]))
        forged = [op0(pay(w, hp, [(cval, mk(inner, dt))])),           # inner reused for other outputs
                  op0(pay(w, hp, [(cval, mk(R.sha256(inner), dt))]))]
        knows_before = hp.can_sign(pk[1:])
        w.mine()
        w.mine_to(w.tip + T)
        reveal = w.make_tx([dict(op=honest_c, wit=[secret]), dict(op=op, actor=a, pk=pk)], outs)
        assert w.submit(reveal)[0]
        if kind == "ancestry":
            hp.own(S.derive(hd.parent, hd.path(0))[0])                # read from the revealed blob
        tries = [attempt(w, lambda c=c: w.make_tx([dict(op=c, wit=[secret]), dict(op=op, actor=hp, pk=pk)], thief))
                 for c in forged]
        w.mine()
        rep.check("%s: helper with `inner`, a CRQC and competing claims as old as the holder's cannot redirect: "
                  "before the reveal it cannot sign; after it both forged claims are rejected (%s); holder and "
                  "helper are paid as committed; the helper's forged claims strand %d sat"
                  % (kind, tries[0][1], 2 * cval),
                  not knows_before and not any(t[0] for t in tries) and w.balance(a.spk) == V - 6000
                  and all(w.unspent(c) for c in forged))

    rep.claim("The helper locks the bond for four weeks and loses it if the holder never completes the rescue or the claim is vetoed.",
              "Security, Wallet rules for Part 1")
    rows = []
    for kind, v_btc in (("preimage", 0.01), ("preimage", 1), ("preimage", 100), ("preimage", 10_000),
                        ("ancestry", 100)):
        w = world(9)
        hp = Actor(w, "helper")
        cval = R.required_bond(int(v_btc * BTC)) if kind == "preimage" else 330
        w.mint(hp.spk, cval + 1000)
        w.mine_to(w.h_r + 1)
        spk = (b"\x53\x28" + b"\x11" * 40) if kind == "preimage" else (b"\x53\x20" + b"\x11" * 32)
        tx = pay(w, hp, [(cval, spk)])
        w.mine()
        w.mine_to(w.tip + T_P)
        sweep = any(w.check_tx(S.Tx([(op0(tx), b"", wit)], [(0, S.op_return(b"x"))]), w.next)[0]
                    for wit in ([], [b""]))
        rows.append([kind, "%g" % v_btc, cval, cval + 1000, "%.4f%%" % (100 * (cval + 1000) / (v_btc * BTC))])
        rep.check("%s claim for %g BTC abandoned by the holder: helper cannot take back the %d sat claim output"
                  % (kind, v_btc, cval), not sweep and w.balance(hp.spk) == 0)
    rep.table(["kind", "value rescued (BTC)", "claim output (sat)", "helper loss incl. 1000 sat fee",
               "loss / value"], rows)
    rep.note("A helper that takes the request and never broadcasts the claim costs the holder only time: the "
             "helper holds `inner`, the outpoints, the outputs and the target, none of which spends or vetoes. "
             "The simulator has no clock for this case; the holder repeats the request with another helper.")


# --------------------------------------------------------------------------
# 10. Key exposed only on a fork chain
# --------------------------------------------------------------------------

def _fork_exposed(off, attacker_first):
    w, a, att, wat, pk, spk, op, cop, hc, steal, V = _hostile_claim(seed=10)
    M = hc + T_P
    if off is not None:
        w.mine_to(M + off)
        pay(w, wat, [(0, S.op_return(pk[1:]))])
        w.mine()
    else:
        w.mine_to(M - 3)
    sent_v = sent_s = False
    while w.unspent(cop) and w.next <= M + BURY + 2:
        def try_steal():
            return attempt(w, steal)[0]

        def try_veto():
            p = w.exposure_proof(pk[1:])
            return p is not None and w.submit(w.veto_tx(cop, pk, spk, p))[0]
        for who in (("s", "v") if attacker_first else ("v", "s")):
            if who == "s" and not sent_s:
                sent_s = try_steal()
            if who == "v" and not sent_v:
                sent_v = try_veto()
        w.mine()
    return "attacker" if w.balance(att.spk) >= V else "veto", w.tip - M


def s10(rep):
    rep.claim("Anyone can make such a key vetoable by publishing its x-coordinate in a small transaction more than `VETO_BURIAL` blocks before the claim matures.",
              "Security, Keys known off chain")
    r0 = _fork_exposed(None, True)
    rep.check("key known to the attacker from a fork chain, nobody republishes it: no proof exists and the coins "
              "are taken at maturity", r0 == ("attacker", 0))
    rows, res = [], {}
    for off in (-102, -101, -100, -99):
        res[off] = (_fork_exposed(off, True), _fork_exposed(off, False))
        rows.append(["maturity%+d" % off, "maturity%+d" % (off + BURY), res[off][0][0], res[off][1][0]])
    rep.table(["republication mined at", "veto first valid in block", "outcome, attacker's rescue seen first",
               "outcome, veto seen first"], rows)
    rep.check("republication mined at maturity-101 or earlier always wins; at maturity-100 veto and rescue become "
              "valid for the same block and the miner's choice decides; at maturity-99 or later the attacker wins",
              res[-102] == (("veto", -2), ("veto", -2)) and res[-101] == (("veto", -1), ("veto", -1))
              and res[-100][0][0] == "attacker" and res[-100][1][0] == "veto"
              and res[-99][0][0] == res[-99][1][0] == "attacker")
    rep.note("Latest block for a republication that does not depend on a race: claim height + T_PREIMAGE - "
             "VETO_BURIAL - 1 = claim height + %d. This matches \"more than `VETO_BURIAL` blocks before the claim "
             "matures\". A key published in the block of the claim leaves %d blocks in which the veto can be "
             "mined, the `d` of the incentive analysis; one published a block later leaves %d."
             % (T_P - BURY - 1, T_P - BURY, T_P - BURY - 1))


# --------------------------------------------------------------------------
# 11. Veto inclusion: bribery cost, break-even, large bonds; DropKick's condition for reveals
# --------------------------------------------------------------------------

def suppression_cost(v, h, d):
    """Expected cost, in satoshis, of paying every other miner more than the bond for d blocks."""
    return d * (1 - h) * R.required_bond(v)


def max_share(delta, d):
    """Largest h with (1 - (1-h)^d) * delta > h, or 0 if there is none (DropKick's condition)."""
    f = lambda h: (1 - (1 - h) ** d) * delta - h
    if d * delta <= 1:
        return 0.0
    lo, hi = 0.0, min(delta, 1.0)
    if f(hi) > 0:
        return hi
    for _ in range(200):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if f(mid) > 0 else (lo, mid)
    return lo


def s11(rep):
    rep.claim("This exceeds `V` while `d · (1 - h) > 1000`. For a key published in the block of the claim, "
              "`d = T_PREIMAGE - VETO_BURIAL = 3932` and the condition holds for `h` below about 74.6%. For a key "
              "already buried, `d = 4031` and the bound is about 75.2%. With 1,000 or fewer blocks left, payment "
              "costs no more than the prize at any `h`.", "Part 1, Design notes, Bond and veto inclusion")
    ds = (T_P - 1, T_P - BURY, 2000, 1001, 1000, 500)
    hs = (0.0, 0.1, 0.3, 0.5, 0.7, 0.74, 0.75, 0.9)
    v = 100 * BTC
    rep.table(["claimant share h"] + ["d = %d" % d for d in ds],
              [["%g" % h] + ["%.3f" % (suppression_cost(v, h, d) / v) for d in ds] for h in hs])
    rep.note("Cell: cost of paying the miner of every block the claimant does not mine more than the bond, for d "
             "blocks, as a multiple of the target value V (any V of 1 BTC or more). Above 1 the payment costs more "
             "than the prize.")
    d_pub, d_old = T_P - BURY, T_P - 1
    rep.check("d = %d: threshold share 1 - 1000/d = %.2f%% (text: about 74.6%%); d = %d: %.2f%% (text: about 75.2%%)"
              % (d_pub, 100 * (1 - 1000 / d_pub), d_old, 100 * (1 - 1000 / d_old)),
              d_pub == 3932 and d_old == 4031 and round(100 * (1 - 1000 / d_pub), 1) == 74.6
              and round(100 * (1 - 1000 / d_old), 1) == 75.2)
    rep.check("the cost exceeds V at h = 0.74 and falls below it at h = 0.75 for d = 3932, for targets of 1, 100 "
              "and 10,000 BTC", all(suppression_cost(x * BTC, 0.74, d_pub) > x * BTC > suppression_cost(x * BTC, 0.75, d_pub)
                                    for x in (1, 100, 10_000)))
    rep.check("with 1,000 blocks left the cost equals V at h = 0; with 1,001 it exceeds V",
              suppression_cost(v, 0, 1000) == v < suppression_cost(v, 0, 1001))
    rep.check("the bond floor raises the ratio for small targets: for 0.01 BTC the cost exceeds V up to h = 0.97 "
              "at d = 3932", suppression_cost(BTC // 100, 0.97, d_pub) > BTC // 100)
    rep.note("Not covered by this argument: a coalition that refuses to build on blocks containing the veto (model "
             "B of scenario 2: 8.9e-322 at 30% of hash rate, 8.7e-05 at 50%, 1.0 at 70%, for T_PREIMAGE), miners "
             "who decline the fee, and the case where nobody submits a veto.")

    rep.claim("An attacker's claim on an exposed key has positive expected value when the chance that no veto is "
              "mined exceeds 1 in 1,001: the stake is `V / 1000` and the prize is `V`.",
              "Part 1, Design notes, Bond and veto inclusion")
    p = 1 / (R.BOND_DIVISOR + 1)
    ev = lambda q: q * v - (1 - q) * R.required_bond(v)
    rep.check("expected value of a claim on a 100 BTC target is negative at p = 1/1002, zero at 1/1001 and "
              "positive at 1/1000", ev(1 / 1002) < 0 and abs(ev(p)) < 1 and ev(1 / 1000) > 0)

    rep.claim("A key published one block after the claim leaves 3,931 blocks before maturity. A pool with 0.1% of "
              "hash rate mines at least one of them with probability 98%.", "Security, Cancelling an honest claim")
    rep.check("1 - (1 - 0.001)^3931 = %.4f" % (1 - 0.999 ** (d_pub - 1)),
              d_pub - 1 == 3931 and round(1 - 0.999 ** (d_pub - 1), 2) == 0.98)

    rep.claim("The bond on a target above 3,125 BTC exceeds the 3.125 BTC block subsidy.", "Security, Large bonds")
    subsidy = 312_500_000
    rep.check("required_bond(3,125 BTC) = %d sat = the subsidy; one satoshi more of target exceeds it"
              % R.required_bond(3125 * BTC),
              R.required_bond(3125 * BTC) == subsidy < R.required_bond(3125 * BTC + 1))
    rep.claim("With a cap of one subsidy, suppression by payment costs less than the prize for targets above about "
              "12,288 BTC at `h = 0` and 6,144 BTC at `h = 0.5`.", "Open questions, 3")
    rep.check("d · (1 - h) · 3.125 BTC = %.1f BTC at h = 0 and %.2f BTC at h = 0.5, d = 3932"
              % (d_pub * 3.125, d_pub * 0.5 * 3.125),
              round(d_pub * 3.125) == 12288 and round(d_pub * 0.5 * 3.125) == 6144)

    rep.claim("more than 0.099% of the value for `T_ANCESTRY` and 0.025% for `T_PREIMAGE`",
              "Part 2, Problems of this part, Reveal censorship")
    rep.check("1/T_ANCESTRY = %.4f%%, 1/T_PREIMAGE = %.4f%%" % (100 / T_A, 100 / T_P),
              round(100 / T_A, 3) == 0.099 and round(100 / T_P, 3) == 0.025)
    rep.check("DropKick's condition (1 - (1-h)^d)·δ > h has no solution at δ = 1/d and has one just above it, for "
              "both delays", all(max_share(1 / d, d) == 0 and max_share(1.01 / d, d) > 0 for d in (T_A, T_P)))


# --------------------------------------------------------------------------
# 12. Cost table
# --------------------------------------------------------------------------

def _synthetic_veto(tx_len, kind, leaves=4096, cb_len=250):
    """A veto whose proof is checked by reference.py against a synthetic block of `leaves` transactions."""
    pk = R.ser_compressed(S.pub(K(12)))
    e, spk = pk[1:], S.p2wpkh(pk)
    def sized(build, want):
        """build(n) with a filler of n bytes, n chosen so the result is `want` bytes long."""
        n = want - len(build(0))
        while len(build(n)) != want:
            n -= len(build(n)) - want
        return build(n)

    if kind == 0:
        tx = sized(lambda n: S.Tx([(b"\x21" * 36, b"", ())],
                                  [(0, S.op_return(e)), (0, b"\x6a" + b"\x00" * n)]).stripped, tx_len)
    else:
        tx = sized(lambda n: S.Tx([(b"\x21" * 36, b"", (b"\x30" * 72, pk))],
                                  [(0, b"\x6a" + b"\x00" * n)]).extended, tx_len)
    rnd = random.Random(12)
    ids = [rnd.randbytes(32) for _ in range(leaves)]
    idx = leaves // 2 + 1
    if kind == 0:
        ids[idx] = R.dsha256(tx)
        wroot = b"\x22" * 32
    else:
        wl = [rnd.randbytes(32) for _ in range(leaves)]
        wl[0], wl[idx] = S.ZERO32, R.dsha256(tx)
        wlv = R.build_merkle(wl)
        wroot = wlv[-1][0]
        ids[idx] = R.dsha256(R.strip_witness(tx))
    commit = (0, bytes.fromhex("6a24aa21a9ed") + R.dsha256(wroot + S.ZERO32))
    cb = sized(lambda n: S.Tx([(S.ZERO32 + b"\xff" * 4, b"\x04" + b"\x00" * 4, ())],
                              [(0, S.p2mr(b"pool")), (0, b"\x6a" + b"\x00" * n), commit]).stripped, cb_len)
    ids[0] = R.dsha256(cb)
    lv = R.build_merkle(ids)
    if kind == 0:
        proof = S.ser_proof(600_000, 0, tx, e, idx, R.branch_for(lv, idx), cb, R.branch_for(lv, 0))
    else:
        proof = S.ser_proof(600_000, 1, tx, e, idx, R.branch_for(wlv, idx), cb, R.branch_for(lv, 0), S.ZERO32)
    ok = R.verify_exposure_proof(e, proof, 600_100, 599_000, {600_000: lv[-1][0]}.get) and len(tx) == tx_len \
        and len(cb) == cb_len
    return S.Tx([(b"\x33" * 36, b"", (pk, spk, proof))], [(0, S.op_return(b"veto"))]), ok


def s12(rep):
    rep.claim("A preimage claim adds about 93 vbytes to a rescue.",
              "Part 1, Design notes, Claims as outputs, and the nested commitment")
    sig, pk, dummy = b"\x30" * 72, b"\x02" + b"\x44" * 32, b"\x55" * 36
    fund_in = (dummy, b"", (sig, pk))                                 # P2WPKH funding input, 68 vbytes
    mr = (1000, S.p2mr(b"dest"))
    blob = lambda n, groups=1: R.ser_claims([(1, S.ZERO32, [([H, 0, i], 0, b"") for i in range(n)])] * groups)
    wscript = S.multisig_script(2, [pk] * 3)
    flows = [
        ("preimage claim creation: 1 P2WPKH in, claim out, change", S.Tx([fund_in], [(1, b"\x53\x28" + b"\x00" * 40), mr])),
        ("ancestry claim creation: 1 P2WPKH in, claim out, change", S.Tx([fund_in], [(1, b"\x53\x20" + b"\x00" * 32), mr])),
        ("preimage rescue of 1 P2WPKH output -> 1 P2MR output", S.Tx([(dummy, b"", (b"",)), fund_in], [mr])),
        ("preimage rescue of 1 P2PKH output -> 1 P2MR output",
         S.Tx([(dummy, b"", (b"",)), (dummy, S.push(sig) + S.push(pk), ())], [mr])),
        ("ancestry rescue of 1 P2WPKH output (path depth 3)", S.Tx([(dummy, b"", (blob(1),)), fund_in], [mr])),
        ("ancestry rescue of 10 P2WPKH outputs, one parent", S.Tx([(dummy, b"", (blob(10),))] + [fund_in] * 10, [mr])),
        ("ancestry rescue of 1 P2TR output (key path)", S.Tx([(dummy, b"", (blob(1),)), (dummy, b"", (b"\x30" * 64,))], [mr])),
        ("ancestry rescue of 1 2-of-3 P2WSH output (2 parents)",
         S.Tx([(dummy, b"", (blob(1, 2),)), (dummy, b"", (b"", sig, sig, wscript))], [mr])),
        ("key publication: 1 P2WPKH in, 32-byte OP_RETURN, change", S.Tx([fund_in], [(0, S.op_return(b"\x00" * 32)), mr])),
    ]
    vetoes = [("veto, kind 0, 250-byte exposing transaction", 250, 0), ("veto, kind 1, 250-byte exposing transaction", 250, 1),
              ("veto, kind 0, 10,000-byte exposing transaction", 10_000, 0)]
    vs = {}
    for name, n, kind in vetoes:
        tx, ok = _synthetic_veto(n, kind)
        rep.check("%s: proof for a 4096-transaction block with a 250-byte coinbase verifies" % name, ok)
        flows.append((name + " (4096-tx block)", tx))
        vs[(n, kind)] = tx.vsize
    rep.table(["flow", "vbytes", "fee at 1 sat/vB", "10 sat/vB", "50 sat/vB"],
              [[n, t.vsize, t.vsize, 10 * t.vsize, 50 * t.vsize] for n, t in flows])
    rep.note("Funding inputs and change are P2WPKH and stand-in P2MR. After H_R the funding input of a claim "
             "would carry a post-quantum signature, whose size depends on the scheme and is not modelled. "
             "A veto needs no funding input.")
    anc1 = 43 + 41 + (2 + len(blob(1))) / 4
    per_key = (len(blob(2)) - len(blob(1))) / 4
    pre = 51 + 41 + 2 / 4
    rep.check("marginal cost of a claim (its output, its input and its witness): ancestry, one key %.2f vB; each "
              "further key %.2f vB; preimage %.2f vB" % (anc1, per_key, pre),
              abs(anc1 - 104) < 1 and per_key == 3.5 and abs(pre - 93) < 1)
    rep.claim("With a 250-byte coinbase and `m = 12` this is 402 vbytes for a 250-byte exposing transaction, 2,840 for 10 kB and 25,341 for 100 kB. The floor of 100,000 sat then pays 249, 35 and 3.9 sat/vB.",
              "Part 1, Design notes, Bond and veto inclusion")
    small, large = vs[(250, 0)], vs[(10_000, 0)]
    rep.check("measured on real proofs: %d vbytes and %.0f sat/vB for the 250-byte case; %d vbytes and %.0f sat/vB "
              "for the 10,000-byte case; the formula 86 + (len(tx) + len(coinbase) + 64·m)/4 gives %.1f and %.1f"
              % (small, R.PREIMAGE_BOND / small, large, R.PREIMAGE_BOND / large,
                 86 + (250 + 250 + 64 * 12) / 4, 86 + (10_000 + 250 + 64 * 12) / 4),
              small == 402 and round(R.PREIMAGE_BOND / small) == 249 and large == 2840
              and round(R.PREIMAGE_BOND / large) == 35 and abs(86 + (250 + 250 + 768) / 4 - small) <= 2
              and abs(86 + (10_000 + 250 + 768) / 4 - large) <= 2)


# --------------------------------------------------------------------------
# 13. Scope of the rules
# --------------------------------------------------------------------------

def s13(rep):
    rep.claim("A rule that restricts ordinary signatures is in force. Without one, an attacker who sees the key in a reveal signs an ordinary conflicting spend.",
              "Security, Assumption 6")
    w = World(seed=13, h_r=None)
    a, att = Actor(w, "holder"), Actor(w, "attacker", crqc=True)
    pk = a.own(K(13))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    w.mine()
    outs = [(V + 100_000 - 1000, a.spk)]
    cop = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], outs))]))
    w.mine()
    w.mine_to(w.tip + T_P)
    assert w.submit(pre_rescue(w, cop, [op], a, pk, outs))[0]
    theft = attempt(w, lambda: w.make_tx([dict(op=op, actor=att, pk=pk)], [(V - 5000, att.spk)]))
    rep.check("part 1 without a restriction: the reveal shows the key in the mempool and a CRQC attacker's "
              "ordinary conflicting spend is valid; preimage rescue protects nothing until H_R", theft[0])

    rep.claim("Legacy inputs with no successful signature check, such as a hash lock, are unaffected. [...] Inputs that are not legacy inputs are outside this rule.",
              "Part 2, Restriction")
    w = world(13)
    a = Actor(w, "holder")
    hd = HDWallet(a, b"scope")
    _, pk = hd.key(0)
    o_true, o_mr = w.mint(b"\x51", 50_000), w.mint(a.spk, 50_000)
    w.mine_to(w.h_r + 1)
    t1 = attempt(w, lambda: w.make_tx([dict(op=o_true, actor=a)], [(49_000, a.spk)]))
    t2 = attempt(w, lambda: w.make_tx([dict(op=o_mr, actor=a)], [(49_000, a.spk)]))
    rep.check("after H_R a bare OP_TRUE output and a stand-in P2MR output are spent without any claim", t1[0] and t2[0])

    rep.claim("Creating legacy outputs is not forbidden at any height. One created at or after `H_R` is spendable only through rescue.",
              "Part 2, Restriction")
    w.mine()
    spk = S.p2wpkh(pk)
    newtx = pay(w, a, [(20_000, spk)])
    w.mine()
    op = op0(newtx)
    plain = attempt(w, lambda: w.make_tx([dict(op=op, actor=a, pk=pk)], [(19_000, a.spk)]))
    blob, outs = hd.claims([(hd.path(0), 0)]), [(19_000, a.spk)]
    cop = op0(pay(w, a, [(330, R.ancestry_claim_spk(blob, [op], outs))]))
    w.mine()
    w.mine_to(w.tip + T_A)
    ok = attempt(w, lambda: w.make_tx([dict(op=cop, wit=[blob]), dict(op=op, actor=a, pk=pk)], outs))
    rep.check("a P2WPKH output created after H_R: plain spend rejected, ancestry rescue accepted",
              not plain[0] and ok[0])

    rep.claim("Other inputs are uncovered so that anyone can add fees.",
              "Part 1, Design notes, Claims as outputs, and the nested commitment")
    w = world(13)
    a, third = Actor(w, "holder"), Actor(w, "third", crqc=True)
    pk = a.own(K(13))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    extra = w.mint(third.spk, 40_000)
    w.mine_to(w.h_r + 1)
    outs = [(V + 100_000 - 1000, a.spk)]
    cop = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], outs))]))
    w.mine()
    w.mine_to(w.tip + T_P)
    orig = pre_rescue(w, cop, [op], a, pk, outs)
    assert w.submit(orig)[0]
    bumped = w.make_tx([dict(op=cop, wit=[b""]), dict(op=op, actor=third, pk=pk), dict(op=extra, actor=third)], outs)
    okb, _, fee = w.check_tx(bumped, w.next)
    moved = w.make_tx([dict(op=cop, wit=[b""]), dict(op=op, actor=third, pk=pk), dict(op=extra, actor=third)],
                      [(V, third.spk)])
    rep.check("a third party with a CRQC re-signs the revealed rescue with an added non-legacy input: valid, same "
              "outputs, fee raised from 1000 to %d sat; the same party cannot change an output" % fee,
              okb and fee == 41_000 and not w.check_tx(moved, w.next)[0])

    rep.claim("The 32-byte version 3 program is undefined until this part is deployed and is spendable by anyone before then.",
              "Part 2, Deployment constraints")
    w = World(seed=13, h_r=None)
    a, b = Actor(w, "holder"), Actor(w, "anyone")
    funds(w, a, 1_000_000)
    w.mine()
    tx = pay(w, a, [(330, b"\x53\x20" + b"\x77" * 32)])
    w.mine()
    grab = w.submit(S.Tx([(op0(tx), b"", ())], [(0, S.op_return(b"swept"))]))
    rep.check("with part 2 not deployed (h_r unset), a 32-byte version 3 output is spendable by anyone with an "
              "empty witness; ancestry claims must not be created before part 2 is active", grab[0])

    rep.claim("An input that spends a preimage claim output is valid only if its scriptSig is empty",
              "Part 1, Claim outputs")
    tx = pay(w, a, [(330, b"\x53\x28" + b"\x77" * 40)])
    w.mine()
    with_ss = S.Tx([(op0(tx), b"\x51", (b"",))], [(0, S.op_return(b"x"))])
    no_ss = S.Tx([(op0(tx), b"", (b"",))], [(0, S.op_return(b"x"))])
    ins = lambda t: [{"outpoint": op0(tx), "spk": b"\x53\x28" + b"\x77" * 40, "value": 330, "height": w.tip,
                      "witness": [b"x", b"y", b"z"], "script_sig": t}]
    rep.check("a claim input with a non-empty scriptSig is rejected by `reference.rescue_context` (%s); the "
              "same check on `script_sig` alone: a veto-shaped input fails before its proof is read"
              % w.check_tx(with_ss, w.next)[1],
              w.check_tx(with_ss, w.next)[1] == "claim input invalid" and not w.check_tx(no_ss, w.next)[0]
              and not R.rescue_context(ins(b"\x51"), [], w.next)[0])

    # decoy claims
    rep.claim("Anyone who knows only an address can post a bonded claim that names it, with an arbitrary `c`.",
              "Security, Decoy claims")
    w = world(13)
    a, d = Actor(w, "holder"), Actor(w, "decoy")
    pk = a.own(K(13))
    spk, V = S.p2wpkh(pk), BTC
    op = w.mint(spk, V)
    funds(w, a, 1_000_000)
    funds(w, d, 1_000_000)
    w.mine_to(w.h_r + 1)
    garbage = b"\x53\x28" + R.sha256(b"no secret")[:20] + R.target_id(spk)    # needs the address only
    dc = op0(pay(w, d, [(R.required_bond(V), garbage)]))
    w.mine()
    same_shape = w.claims_naming(spk) == [dc] and not d.can_sign(pk[1:])
    pay(w, a, [(0, S.op_return(pk[1:]))])                                     # the holder reacts as if it were real
    w.mine()
    w.mine_to(w.tip + BURY)
    v = w.submit(w.veto_tx(dc, pk, spk, w.exposure_proof(pk[1:])))[0]
    w.mine()
    outs = [(V + 100_000 - 1000, a.spk)]
    mine_c = op0(pay(w, a, [(100_000, R.preimage_claim_spk(pk, spk, [op], outs))]))
    w.mine()
    self_frozen = w.check_tx(w.veto_tx(mine_c, pk, spk, w.exposure_proof(pk[1:])), w.next)[0]
    ok = rep.check("a party that knows only the address (no key, no CRQC) creates a bonded claim output naming it, "
                   "with an arbitrary commitment; on chain it is indistinguishable from a claim by someone who "
                   "holds the key; a non-HD holder who answers by publishing the key and vetoing has made every "
                   "later claim of its own vetoable", same_shape and v and self_frozen)
    if ok:
        rep.finding(
            "A claim can be made by someone who does not know the key, and the holder cannot tell",
            "v0.3.0 text: the freeze and theft cases in \"Freeze by a party that knows the key\" and \"Keys known off "
            "chain\" all start from a party that knows the public key. The abstract says \"Whoever knows a "
            "holder's public key can cancel that holder's preimage claims.\"\n\n"
            "Behaviour: `t` is computed from the scriptPubKey alone and `c` is not checked until rescue, so "
            "anyone who knows an address can create a claim output that names it, with the full bond, for a key "
            "that has never been shown to anyone. It can never be used. The holder sees a bonded claim on an "
            "unexposed key and cannot distinguish it from a claim by a CRQC holder who got the key off chain. A "
            "holder with an ancestry path can ignore the question and rescue. A holder without one must choose "
            "between doing nothing (and losing everything if the claim is real) and publishing the key to veto "
            "(after which its own preimage claims are vetoable by anyone, and the output is frozen from `H_R`). "
            "The decoy costs its maker the bond, 0.1% of the target value, or 100,000 sat for targets up to "
            "1 BTC.\n\n"
            "Reproduction: scenario 13, last block: `OP_3 <sha256(\"no secret\")[:20] || t>` with value "
            "`required_bond(V)`; `World.claims_naming(spk)` returns it; the holder publishes the key, vetoes it "
            "after 100 blocks, and its own next claim is vetoable in the following block.\n\n"
            "v0.4.0: \"Security, Decoy claims\" states this and the holder's response for HD and non-HD "
            "wallets.")


SCENARIOS = [
    ("1", "Happy paths", s1),
    ("2", "Front-running and censorship of the reveal", s2),
    ("3", "Reused address and the veto", s3),
    ("4", "Bond rule and veto transaction rule", s4),
    ("5", "Cancelling an honest claim by a party that knows the key", s5),
    ("6", "Leaked extended public key", s6),
    ("7", "Partial sweep after an ancestry reveal", s7),
    ("8", "Timing edges and reorganizations", s8),
    ("9", "Helper as adversary", s9),
    ("10", "Key exposed only on a fork chain", s10),
    ("11", "Veto inclusion: bribery cost, break-even, large bonds", s11),
    ("12", "Cost table", s12),
    ("13", "Scope of the rules, malleability, decoy claims", s13),
]
