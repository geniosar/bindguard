"""Independent re-implementation of the V11 analyses AS DESCRIBED in the research brief
(V11 source was not provided). Works on the unmodified V9 Model (check.py)."""
import os, sys, json, copy, itertools
from collections import deque, defaultdict
sys.path.insert(0, os.environ.get('BINDGUARD_DIR', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'baseline')))
from check import Model, read_slm, read_policy, Unsupported
FIX = os.environ.get('BINDGUARD_DIR', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'baseline')) + '/fixtures'

def load(name):
    d = f'{FIX}/{name}'
    return read_slm(open(d+'/slm.xml').read()), read_policy(open(d+'/policy.txt').read()), json.load(open(d+'/contracts.json'))

def is_goal(m, s):
    return (all(p == 2 for p in s.phase) and all(s.fd[i] == c['expected'] for i, c in enumerate(m.clients))
            and all(p in s.order for p, v in m.providers.items() if not v.get('optional', False)))

def explore(m, init=None):
    """All states reachable with faults (<= max_restarts). Returns states + labelled edges."""
    start = init or m.initial(); seen = {start}; q = deque([start]); edges = []
    while q:
        s = q.popleft()
        for lab, t in m.successors(s):
            edges.append((s, lab, t))
            if t not in seen:
                seen.add(t); q.append(t)
    return seen, edges

def recovery_graph(m, states, edges, drop=lambda s, lab, t: False):
    """Fault-free recovery relation restricted to explored states; `drop` removes edges (contracts)."""
    succ = defaultdict(list)
    for s, lab, t in edges:
        if t.faults == s.faults and not drop(s, lab, t):
            succ[s].append((lab, t))
    return succ

def eg_ef(states, succ, goals):
    pred = defaultdict(list)
    for s in states:
        for _, t in succ[s]: pred[t].append(s)
    ok = set(goals); q = deque(goals)
    while q:
        for p in pred[q.popleft()]:
            if p not in ok: ok.add(p); q.append(p)
    return ok

def ag_af(states, succ, goals):
    """Least fixpoint X = G u {s | Succ(s) != {} and Succ(s) <= X} with ranks (V11 as described)."""
    rank = {s: 0 for s in goals}
    pending = {s: len({t for _, t in succ[s]}) for s in states if s not in goals}
    pred = defaultdict(set)
    for s in states:
        for _, t in succ[s]: pred[t].add(s)
    q = deque(goals)
    while q:
        t = q.popleft()
        for s in pred[t]:
            if s in rank: continue
            pending[s] -= 1
            if pending[s] == 0:
                rank[s] = 1 + max(rank[u] for _, u in succ[s]); q.append(s)
    return rank   # keys = states where AF G holds (deadlocks never enter: pending starts at 0 but no trigger)

def analyse(m, drop=lambda s, lab, t: False, init=None):
    states, edges = explore(m, init)
    succ = recovery_graph(m, states, edges, drop)
    goals = {s for s in states if is_goal(m, s)}
    E = eg_ef(states, succ, goals); R = ag_af(states, succ, goals)
    bad = [s for s in states if m.violations(s)]
    dead = [s for s in states if s not in goals and not succ[s]]
    return dict(states=len(states), goals=len(goals), E=len(E), U=len(R), max_rank=max(R.values()) if R else None,
                unsafe=len(bad), deadlocks=len(dead)), (states, edges, succ, goals, R)

def no_voluntary_close(m, clients):
    """V11 contract family: chosen client does not close a CORRECT connection before G."""
    idx = {c['component']: i for i, c in enumerate(m.clients)}
    def drop(s, lab, t):
        if ' close ' not in lab: return False
        comp, _, prov = lab.partition(' close ')
        i = idx[comp]
        return comp in clients and prov == m.clients[i]['expected'] and not is_goal(m, s)
    return drop

def synthesize(m):
    names = [c['component'] for c in m.clients]
    base, _ = analyse(m)
    for k in range(0, len(names) + 1):
        hits = []
        for combo in itertools.combinations(names, k):
            r, _ = analyse(m, no_voluntary_close(m, set(combo)))
            if r['U'] == base['states'] and r['deadlocks'] == 0: hits.append((combo, r))
        if hits: return base, hits
    return base, []
