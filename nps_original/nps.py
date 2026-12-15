"""Namespace Projection Semantics (NPS) - research prototype.
State = (phase, per-path registration orders, 'checked' bits of ready-guarded clients, faults).
Unguarded and bound clients carry NO state: identity safety is a predicate on the projection.
Recovery = namespace stabilization: every quiescent progress-closure leaf satisfies N."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from collections import deque
from dataclasses import dataclass, replace
from v11_core import Model

@dataclass(frozen=True)
class PState:
    phase: tuple
    orders: tuple     # one tuple per path, registration order on that path only
    checked: tuple    # one bit per ready-guarded client
    faults: int

class NPS:
    def __init__(self, m: Model, bound=None):
        self.m = m; self.bound = m.bound if bound is None else bound
        self.paths = tuple(sorted({v['path'] for v in m.providers.values()}))
        self.pidx = {p: i for i, p in enumerate(self.paths)}
        self.ready_clients = tuple(i for i, c in enumerate(m.clients) if c['guard'] == 'ready')
        self.rpos = {i: k for k, i in enumerate(self.ready_clients)}
    # --- helpers -------------------------------------------------------------
    def order_of(self, s, path): return s.orders[self.pidx[path]] if path in self.pidx else ()
    def resolve(self, s, path):
        o = self.order_of(s, path); pr = self.m.providers
        return [p for f in ('before', 'default', 'after') for p in (o if f == 'before' else o[::-1]) if pr[p]['flag'] == f]
    def registered(self, s, p): return p in self.order_of(s, self.m.providers[p]['path'])
    def initial(self, boot=False):
        m = self.m
        if boot:
            return PState((0,) * len(m.names), tuple(() for _ in self.paths), (False,) * len(self.ready_clients), 0)
        v3 = m.initial()
        return PState(v3.phase, tuple(tuple(p for p in v3.order if m.providers[p]['path'] == path) for path in self.paths),
                      (False,) * len(self.ready_clients), 0)
    def project(self, v3s):
        """Map a V3 state onto NPS (drops fd and the checked bits of non-ready clients)."""
        m = self.m
        return PState(v3s.phase, tuple(tuple(p for p in v3s.order if m.providers[p]['path'] == path) for path in self.paths),
                      tuple(v3s.checked[i] for i in self.ready_clients), v3s.faults)
    # --- transition relation ---------------------------------------------------
    def successors(self, s, faults=True, clients=True):
        m = self.m; slot = Model.slot
        if faults:
            for target in m.faults:
                if (self.bound is not None and s.faults >= self.bound) or s.phase[m.idx[target]] == 0: continue
                stop = m.stop_set(target)
                yield 'restart ' + target, PState(
                    tuple(0 if n in stop else s.phase[m.idx[n]] for n in m.names),
                    tuple(tuple(p for p in o if p not in stop) for o in s.orders),
                    tuple(False if m.clients[i]['component'] in stop else s.checked[k] for k, i in enumerate(self.ready_clients)),
                    s.faults + 1 if self.bound is not None else 0)
        for n in m.names:
            i = m.idx[n]; g = m.graph[n]
            if s.phase[i] == 0 and all(s.phase[m.idx[d]] == 2 for d, _ in g['deps']):
                yield 'launch ' + n, replace(s, phase=slot(s.phase, i, 1))
            if s.phase[i] > 0 and n in m.providers and not self.registered(s, n) and m.can_attach(n):
                k = self.pidx[m.providers[n]['path']]
                yield 'attach ' + n, replace(s, orders=slot(s.orders, k, s.orders[k] + (n,)))
            if s.phase[i] == 1 and (g['wait'] is None or self.resolve(s, g['wait'])):
                yield 'ready ' + n, replace(s, phase=slot(s.phase, i, 2))
        if clients:
            for k, i in enumerate(self.ready_clients):
                c = m.clients[i]
                if s.phase[m.idx[c['component']]] == 0: continue
                if not s.checked[k] and self.registered(s, c['expected']):
                    yield 'check ' + c['component'], replace(s, checked=slot(s.checked, k, True))
                prov = self.resolve(s, c['path'])
                if s.checked[k] and prov and (m.typ(c['component']), m.typ(prov[0])) in m.connect:
                    yield f"{c['component']} open -> {prov[0]}", replace(s, checked=slot(s.checked, k, False))
    def violations(self, s):
        m = self.m; out = []
        for i, c in enumerate(m.clients):
            if c['guard'] == 'bound' or s.phase[m.idx[c['component']]] == 0: continue
            prov = self.resolve(s, c['path'])
            if not prov or prov[0] == c['expected'] or (m.typ(c['component']), m.typ(prov[0])) not in m.connect: continue
            if c['guard'] == 'none' or s.checked[self.rpos[i]]:
                out.append(f"{c['component']} can open {prov[0]} (expected {c['expected']})")
        return out
    def normal(self, s):
        m = self.m
        return (all(p == 2 for p in s.phase)
                and all((pr := self.resolve(s, c['path'])) and pr[0] == c['expected'] and (m.typ(c['component']), m.typ(c['expected'])) in m.connect for c in m.clients)
                and all(self.registered(s, p) for p, v in m.providers.items() if not v.get('optional', False)))
    def potential(self, s):
        """Phi(s): exact number of progress steps still possible fault-free (each one lowers it by 1)."""
        m = self.m
        return sum(2 - p for p in s.phase) + sum(1 for p in m.providers if m.can_attach(p) and not self.registered(s, p))
    # --- analyses ------------------------------------------------------------
    def reach(self, boot=False):
        start = self.initial(boot); seen = {start}; q = deque([start]); prev = {start: None}
        while q:
            s = q.popleft()
            for lab, t in self.successors(s):
                if t not in seen: seen.add(t); prev[t] = (s, lab); q.append(t)
        return seen, prev
    def leaves(self, s, memo):
        """Quiescent projections reachable from s by fault-free progress actions (launch/attach/ready)."""
        key = (s.phase, s.orders)
        if key in memo: return memo[key]
        nxt = list(self.successors(s, faults=False, clients=False))
        out = frozenset([key]) if not nxt else frozenset().union(*(self.leaves(t, memo) for _, t in nxt))
        memo[key] = out
        return out
    def analyse(self, boot=False):
        states, prev = self.reach(boot)
        unsafe = [s for s in states if self.violations(s)]
        memo, verdict = {}, {}
        for s in states:
            L = self.leaves(s, memo)
            verdict[s] = all(self.normal(PState(ph, od, s.checked, s.faults)) for ph, od in L)
        rec = sum(verdict.values())
        bad = next((s for s in states if not verdict[s]), None)
        return dict(states=len(states), unsafe=len(unsafe), recovered=rec, max_phi=max(self.potential(s) for s in states),
                    leaves=len({l for s in states for l in memo[(s.phase, s.orders)]})), dict(states=states, prev=prev, verdict=verdict, bad=bad, unsafe=unsafe)
    def trace(self, prev, s):
        out = []
        while prev[s] is not None: s, lab = prev[s]; out.append(lab)
        return list(reversed(out))
