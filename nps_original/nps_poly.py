"""Polynomial stabilization check for NPS (no enumeration of quiescent leaves).

Theorem 2 makes fault-free progress monotone and persistent, so every maximal progress run from a
state s ends with the same phases Ph* and the same registration SET R* (confluence); only the
attach ORDER per path differs between leaves. first(p) at a leaf is therefore decided by order
races only, and each race is decided by one restricted closure:
  * BEFORE group (FIFO): x can be the earliest new BEFORE attacher on p
        <=> x is registered in Cl(s, forbid = other new BEFORE providers of p)
  * DEFAULT / AFTER group (LIFO): x can be the latest new attacher of its group on p
        <=> Cl(s, forbid = {x}) registers every other new provider of that group on p
s stabilizes <=> Ph* all 2, required providers in R*, and PossibleFirst(p(c)) == {expected(c)}
with connect permitted, for every client c.  Cost: O(|P| * closure) per state.

Usage: python3 -I nps_poly.py [seconds]  -> differential test vs leaf enumeration + scaling."""
import os, sys, random, time, json, math
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v11_core import Model
from nps import NPS, PState


def closure(n, s, forbid=frozenset()):
    m = n.m
    phase = list(s.phase)
    regs = {p for o in s.orders for p in o}
    changed = True
    while changed:
        changed = False
        for name in m.names:
            i = m.idx[name]; g = m.graph[name]
            if phase[i] == 0 and all(phase[m.idx[d]] == 2 for d, _ in g['deps']):
                phase[i] = 1; changed = True
            if (phase[i] > 0 and name in m.providers and name not in regs and name not in forbid
                    and m.can_attach(name)):
                regs.add(name); changed = True
            if phase[i] == 1 and (g['wait'] is None or any(m.providers[p]['path'] == g['wait'] for p in regs)):
                phase[i] = 2; changed = True
    return tuple(phase), regs


def possible_first(n, s, path, R):
    pr = n.m.providers
    O = n.order_of(s, path)
    allp = [p for p in R if pr[p]['path'] == path]
    new = [p for p in allp if p not in O]
    for flag in ('before', 'default', 'after'):
        if not any(pr[p]['flag'] == flag for p in allp):
            continue
        old = [p for p in O if pr[p]['flag'] == flag]
        grp = [p for p in new if pr[p]['flag'] == flag]
        if flag == 'before':
            if old:
                return {old[0]}
            return {x for x in grp if x in closure(n, s, frozenset(set(grp) - {x}))[1]}
        if not grp:
            return {old[-1]}
        out = set()
        for x in grp:
            Rx = closure(n, s, frozenset({x}))[1]
            if all(y in Rx for y in grp if y != x):
                out.add(x)
        return out
    return set()


def stabilizes_poly(n, s):
    m = n.m
    ph, R = closure(n, s)
    if any(x != 2 for x in ph):
        return False
    if any(p not in R for p, v in m.providers.items() if not v.get('optional', False)):
        return False
    for c in m.clients:
        if (m.typ(c['component']), m.typ(c['expected'])) not in m.connect:
            return False
        if possible_first(n, s, c['path'], R) != {c['expected']}:
            return False
    return True


def gen(rng):
    """Richer than diff_nps.gen: up to 3 paths x 3 providers, services that wait on paths, acyclic deps."""
    paths = ['/dev/a', '/dev/b', '/dev/c'][:rng.randint(1, 3)]
    g, providers, names = {}, {}, []
    for k, path in enumerate(paths):
        for j in range(rng.randint(1, 3)):
            nme = f'P{k}{j}'
            g[nme] = {'deps': [], 'wait': path if rng.random() < .4 else None, 'type': nme + '_t'}
            providers[nme] = {'path': path, 'flag': rng.choice(('before', 'default', 'default', 'after'))}
            if j:
                providers[nme]['optional'] = rng.random() < .6
            names.append(nme)
    for j in range(rng.randint(0, 2)):
        nme = f'S{j}'
        g[nme] = {'deps': [], 'wait': rng.choice(paths) if rng.random() < .7 else None, 'type': nme + '_t'}
        names.append(nme)
    topo = names[:]; rng.shuffle(topo)
    for i, nme in enumerate(topo):
        if i and rng.random() < .35:
            g[nme]['deps'] = [(rng.choice(topo[:i]), rng.choice(('session', 'stateless')))]
    clients = []
    for i in range(rng.randint(1, 3)):
        c = f'C{i}'; exp = rng.choice(list(providers))
        g[c] = {'deps': [(exp, rng.choice(('session', 'stateless')))] if rng.random() < .6 else [],
                'wait': None, 'type': c + '_t'}
        clients.append({'component': c, 'path': providers[exp]['path'], 'expected': exp,
                        'guard': rng.choice(('none', 'none', 'ready', 'bound'))})
    types = {v['type'] for v in g.values()}
    attach = {(g[p]['type'], v['path']) for p, v in providers.items() if rng.random() < .85}
    connect = {(g[c['component']]['type'], g[p]['type']) for c in clients for p in providers if rng.random() < .8}
    order = list(providers); rng.shuffle(order)
    spec = {'providers': providers, 'clients': clients, 'restart_targets': rng.sample(list(g), k=rng.randint(1, 2)),
            'initial_registration': order, 'max_restarts': rng.randint(1, 2), 'max_states': 60000}
    return g, (types, attach, connect), spec


def reach_capped(n, boot, cap=20000):
    from collections import deque
    start = n.initial(boot); seen = {start}; q = deque([start])
    while q:
        s = q.popleft()
        for _, t in n.successors(s):
            if t not in seen:
                seen.add(t); q.append(t)
                if len(seen) > cap:
                    return None
    return seen


def differential(seconds):
    rng = random.Random(20261211)
    st = dict(systems=0, skipped=0, runs=0, states=0, verdict_mismatch=0, confluence_violations=0,
              stabilizing_states=0, max_leaves_per_state=0, t_leaves=0.0, t_poly=0.0)
    t0 = time.time()
    while time.time() - t0 < seconds:
        g, p, s = gen(rng)
        try:
            m = Model(g, p, s); m.initial()
        except Exception:
            st['skipped'] += 1; continue
        st['systems'] += 1
        for boot in (False, True):
            n = NPS(m)
            states = reach_capped(n, boot)
            if states is None:
                st['skipped'] += 1; continue
            st['runs'] += 1; st['states'] += len(states)
            memo = {}
            t1 = time.time()
            ver = {}
            for x in states:
                L = n.leaves(x, memo)
                ver[x] = all(n.normal(PState(ph, od, x.checked, x.faults)) for ph, od in L)
            st['t_leaves'] += time.time() - t1
            t1 = time.time()
            poly = {x: stabilizes_poly(n, x) for x in states}
            st['t_poly'] += time.time() - t1
            for x in states:
                if ver[x] != poly[x]:
                    st['verdict_mismatch'] += 1
                    if st['verdict_mismatch'] <= 3:
                        print('MISMATCH', boot, x, ver[x], poly[x], json.dumps(s, default=str)[:400])
                st['stabilizing_states'] += ver[x]
                L = memo[(x.phase, x.orders)]
                st['max_leaves_per_state'] = max(st['max_leaves_per_state'], len(L))
                ph, R = closure(n, x)
                if any(lp != ph or {q for o in lo for q in o} != R for lp, lo in L):
                    st['confluence_violations'] += 1
    st['t_leaves'] = round(st['t_leaves'], 2); st['t_poly'] = round(st['t_poly'], 2)
    return st


def scaling(kmax=12, kleaves=8):
    """One path, k providers that may all attach concurrently (all running, none registered yet),
    one unguarded client expecting P0.  variant 'race': all DEFAULT (LIFO) -> any of k can end first;
    variant 'pinned': P0 uses BEFORE -> P0 always first.  Leaf enumeration only for k <= kleaves."""
    rows = []
    for variant in ('race', 'pinned'):
        for k in range(2, kmax + 1):
            names = [f'P{j}' for j in range(k)]
            g = {nme: {'deps': [], 'wait': None, 'type': nme + '_t'} for nme in names}
            g['C'] = {'deps': [], 'wait': None, 'type': 'C_t'}
            providers = {nme: {'path': '/dev/x', 'flag': 'before' if (variant == 'pinned' and j == 0) else 'default',
                               **({'optional': True} if j else {})} for j, nme in enumerate(names)}
            spec = {'providers': providers,
                    'clients': [{'component': 'C', 'path': '/dev/x', 'expected': 'P0', 'guard': 'none'}],
                    'restart_targets': ['P0'], 'initial_registration': list(names), 'max_restarts': 1, 'max_states': 250000}
            m = Model(g, ({v['type'] for v in g.values()}, {(nme + '_t', '/dev/x') for nme in names},
                          {('C_t', nme + '_t') for nme in names}), spec)
            n = NPS(m)
            s0 = PState((2,) * len(m.names), tuple(() for _ in n.paths), (), 0)   # all running, nothing attached yet
            t1 = time.time(); ok_poly = stabilizes_poly(n, s0); tp = time.time() - t1
            row = dict(variant=variant, k=k, poly_verdict=ok_poly, poly_s=round(tp, 5),
                       possible_first=len(possible_first(n, s0, '/dev/x', closure(n, s0)[1])))
            if k <= kleaves:
                memo = {}; t1 = time.time(); L = n.leaves(s0, memo); tl = time.time() - t1
                row.update(leaves=len(L), k_factorial=math.factorial(k), progress_states=len(memo),
                           leaves_s=round(tl, 3),
                           leaves_verdict=all(n.normal(PState(ph, od, s0.checked, s0.faults)) for ph, od in L))
            rows.append(row)
    return rows


if __name__ == '__main__':
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 150
    print(json.dumps(differential(secs)))
    for r in scaling():
        print(json.dumps(r))
