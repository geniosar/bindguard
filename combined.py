"""Research portfolio with one shared V11 joint goal.

The bridge is conditional on monotone fault-free startup, identity-aware client
latches, weak fairness, and the unchanged V11 transition semantics. It is not a
native QNX controller, a new general synthesis algorithm, or a timed proof.
"""
from collections import defaultdict, deque
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'baseline'))
sys.path.insert(0, str(ROOT / 'nps_original'))
import os
os.environ['BINDGUARD_DIR'] = str(ROOT / 'baseline')

from check import accepted
from recovery_contract import goal, restricted
from nps import NPS
from nps_poly import closure, possible_first


class NamespaceBridge:
    """Reuse unmodified NPS closure/race queries; use V11 accepted contracts."""
    def __init__(self, model):
        self.model = model
        self.nps = NPS(model)
        self.cache = {}

    def sealable(self, state):
        """Runtime-model checkpoint, independent of the current client FDs.

        Future convergence alone is insufficient: startup must already be
        quiescent and the actual current resolver must satisfy all contracts.
        Native telemetry for these observations is an unresolved obligation.
        """
        model = self.model
        return (all(phase == 2 for phase in state.phase)
                and all(p in state.order for p, value in model.providers.items()
                        if model.can_attach(p) or not value.get('optional', False))
                and model.normal_connectivity(state))

    def summary(self, state):
        projected = self.nps.project(state)
        key = projected.phase, projected.orders
        if key in self.cache:
            return self.cache[key]
        phase, registered = closure(self.nps, projected)
        paths = {client['path'] for client in self.model.clients}
        winners = {path: possible_first(self.nps, projected, path, registered) for path in paths}
        valid = all(p == 2 for p in phase)
        valid &= all(p in registered for p, declaration in self.model.providers.items()
                     if self.model.can_attach(p) or not declaration.get('optional', False))
        for client in self.model.clients:
            candidates = winners[client['path']]
            valid &= bool(candidates) and all(
                accepted(client, p) and (self.model.typ(client['component']), self.model.typ(p))
                in self.model.connect for p in candidates)
        result = dict(namespace_all_leaves_good=bool(valid), closure_phase=phase,
                      registered=sorted(registered), possible_first={p: sorted(v) for p, v in winners.items()})
        self.cache[key] = result
        return result


def owner(model, state, label, target):
    if label == 'arbitrary_idle':
        return 'idle'
    if label.startswith(('launch ', 'ready ')):
        return 'slm:' + label.split(' ', 1)[1]
    if label.startswith('attach '):
        return 'driver:' + label[7:]
    for k, client in enumerate(model.clients):
        if state.fd[k] != target.fd[k] or state.checked[k] != target.checked[k]:
            return 'client:' + client['component']
    raise ValueError('Unclassified recovery event: ' + label)


def recovery_edges(model, graph, latch=True, idle=False):
    names = [c['component'] for c in model.clients] if latch else []
    rows = restricted(model, graph, names)
    states, _, _, goals = graph
    result = []
    for i, row in enumerate(rows):
        if i in goals:
            result.append([])  # first-hit recovery episode terminates here
            continue
        values = [(j, owner(model, states[i], label, states[j])) for j, label in row]
        if idle:
            values.append((i, 'idle'))
        result.append(values)
    return result


def components(nodes, adjacency):
    """Iterative Kosaraju; independent of the NPS archive's Tarjan routine."""
    visited, finish = set(), []
    for root in nodes:
        if root in visited:
            continue
        visited.add(root)
        pending = [(root, iter(adjacency[root]))]
        while pending:
            node, iterator = pending[-1]
            target = next(iterator, None)
            if target is None:
                finish.append(node)
                pending.pop()
            elif target not in visited:
                visited.add(target)
                pending.append((target, iter(adjacency[target])))
    reverse = {node: [] for node in nodes}
    for node in nodes:
        for target in adjacency[node]:
            reverse[target].append(node)
    assigned, result = set(), []
    for root in reversed(finish):
        if root in assigned:
            continue
        part, pending = set(), [root]
        assigned.add(root)
        for node in pending:
            part.add(node)
            for target in reverse[node]:
                if target not in assigned:
                    assigned.add(target)
                    pending.append(target)
        result.append(part)
    return result


def fair_recovery(rows, goals, fair_owners):
    """All maximal weakly-fair continuations reach the SAME joint goal.

    A process justice condition is GF(disabled OR taken). Non-goal deadlocks
    lose. A bad SCC supports a fair closed walk iff each fair owner is disabled
    somewhere in the SCC or labels an internal edge. No finite step bound.
    """
    nodes = [i for i in range(len(rows)) if i not in goals]
    adjacency = {i: [j for j, _ in rows[i] if j not in goals] for i in nodes}
    enabled = [{actor for _, actor in row} for row in rows]
    bad = {i for i in nodes if not rows[i]}
    fair_cycles = []
    for part in components(nodes, adjacency):
        internal = [(i, j, actor) for i in part for j, actor in rows[i] if j in part]
        if not internal:
            continue
        always_enabled = {actor for actor in fair_owners if all(actor in enabled[i] for i in part)}
        taken = {actor for _, _, actor in internal}
        if always_enabled <= taken:
            bad.update(part)
            fair_cycles.append(sorted(part))
    predecessors = defaultdict(list)
    for i in nodes:
        for j in adjacency[i]:
            predecessors[j].append(i)
    lost, pending = set(bad), deque(bad)
    while pending:
        for predecessor in predecessors[pending.popleft()]:
            if predecessor not in lost:
                lost.add(predecessor)
                pending.append(predecessor)
    return set(range(len(rows))) - lost, fair_cycles


def all_fair_owners(rows):
    return {actor for row in rows for _, actor in row if actor != 'idle'}


def local_reconnect_rank(model, state, k):
    """After namespace quiescence: close wrong FD; optional ready check; open.

    Rank 0 for accepted FD, never voluntarily closed by the latch. This is a
    local operation bound under the contract, not scheduler time.
    """
    client = model.clients[k]
    if accepted(client, state.fd[k]):
        return 0
    unbound = 2 if client['guard'] == 'ready' and not state.checked[k] else 1
    return unbound + bool(state.fd[k])
