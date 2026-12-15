"""Experimental universal recovery over V10's finite structural model.
No additional faults during the recovery suffix; no unmodeled idle/stutter.
Not a real-time guarantee. This does not modify the V10 gate.
"""
import argparse
import itertools
import json
from collections import deque
from pathlib import Path
from xml.etree.ElementTree import ParseError
from check import Model, accepted, require_coverage, Unsupported, read_slm, read_policy
from gate import read_input, strict_json, COMPONENT_LIMIT


def goal(model, s):
    return (all(p == 2 for p in s.phase)
            and all(accepted(c, s.fd[i]) for i, c in enumerate(model.clients))
            and model.normal_connectivity(s)
            and all(p in s.order for p, v in model.providers.items()
                    if model.can_attach(p) or not v.get('optional', False)))


def build(model, boot=False):
    require_coverage(model)
    states = [model.boot() if boot else model.initial()]
    ids = {states[0]: 0}
    parent = [None]
    edges = []
    for i, s in enumerate(states):
        row = []
        for label, t in model.successors(s):
            if t not in ids:
                if len(states) >= model.cap:
                    return None
                ids[t] = len(states)
                states.append(t)
                parent.append((i, label))
            if t.faults == s.faults:
                row.append((ids[t], label))
        edges.append(row)
    goals = {i for i, s in enumerate(states) if goal(model, s)}
    return states, parent, edges, goals


def universal_rank(edges, goals):
    """Least fixed point of G union {nondeadlocked v: all successors in X}.
    Rank is exact worst-case number of transitions to first goal; deadlocks fail.
    O(V+E), including parallel edges. A goal is absorbing for this property.
    """
    reverse = [[] for _ in edges]
    remaining = [len(row) for row in edges]
    largest = [0] * len(edges)
    rank = {i: 0 for i in sorted(goals)}
    queue = deque(rank)
    for i, row in enumerate(edges):
        if i not in goals:
            for j, _ in row:
                reverse[j].append(i)
    while queue:
        j = queue.popleft()
        for i in reverse[j]:
            remaining[i] -= 1
            largest[i] = max(largest[i], rank[j])
            if remaining[i] == 0:
                rank[i] = largest[i] + 1
                queue.append(i)
    return rank


def verify_certificate(edges, goals, rank):
    # Independent local check of the exact rank equations on the whole graph.
    if len(rank) != len(edges) or set(rank) != set(range(len(edges))):
        return False
    for i, row in enumerate(edges):
        if type(rank[i]) is not int or rank[i] < 0:
            return False
        if i in goals:
            if rank[i] != 0:
                return False
        elif not row or rank[i] != 1 + max(rank[j] for j, _ in row):
            return False
    return True


def witness(edges, rank, parent):
    start = next(i for i in range(len(edges)) if i not in rank)
    prefix = []
    i = start
    while parent[i] is not None:
        i, label = parent[i]
        prefix.append(label)
    prefix.reverse()
    path = []
    seen = {}
    i = start
    while i not in seen:
        seen[i] = len(path)
        out = [(j, label) for j, label in edges[i] if j not in rank]
        if not out:
            return {'kind': 'deadlock', 'start_state': start, 'prefix': prefix,
                    'suffix': path, 'cycle': [], 'states': list(seen)}
        j, label = out[0]
        path.append(label)
        i = j
    return {'kind': 'cycle', 'start_state': start, 'prefix': prefix,
            'suffix': path[:seen[i]], 'cycle': path[seen[i]:], 'states': list(seen)}


def existential(edges, goals):
    reverse = [[] for _ in edges]
    for i, row in enumerate(edges):
        for j, _ in row:
            reverse[j].append(i)
    found = set(goals)
    queue = deque(goals)
    while queue:
        for i in reverse[queue.popleft()]:
            if i not in found:
                found.add(i)
                queue.append(i)
    return found


def restricted(model, graph, holds):
    """Hypothetical client cooperation: keep accepted FDs while outside goal.
    Filter only close transitions; never suppress faults in reachability.
    Analyze every original reachable state, not just states surviving edits.
    """
    states, _, edges, goals = graph
    idx = {c['component']: i for i, c in enumerate(model.clients)}
    result = []
    for i, row in enumerate(edges):
        blocked = set()
        if i not in goals:
            for name in holds:
                k = idx[name]
                if accepted(model.clients[k], states[i].fd[k]):
                    blocked.add(f'{name} close {states[i].fd[k]}')
        # Match the state change as well as its label, not a textual prefix.
        result.append([(j, label) for j, label in row if not (label in blocked and
            any(accepted(model.clients[idx[n]], states[i].fd[idx[n]]) and
                states[j].fd[idx[n]] == '' and label == f'{n} close {states[i].fd[idx[n]]}'
                for n in holds))])
    return result


def assess(model, graph, holds=()):
    states, parent, _, goals = graph
    edges = restricted(model, graph, holds)
    rank = universal_rank(edges, goals)
    exists = existential(edges, goals)
    complete = len(rank) == len(states)
    return {'status': 'INEVITABLE_IN_MODEL' if complete else 'NOT_INEVITABLE_IN_MODEL',
            'states': len(states), 'goal_states': len(goals),
            'existential_states': len(exists), 'universal_states': len(rank),
            'max_transitions': max(rank.values()) if complete else None,
            'certificate_verified': verify_certificate(edges, goals, rank) if complete else False,
            'counterexample': None if complete else witness(edges, rank, parent)}


def analyze(model, max_candidates=256):
    if type(max_candidates) is not int or max_candidates < 1:
        raise ValueError('Positive candidate limit required')
    if len(model.names) > COMPONENT_LIMIT:
        raise Unsupported('Research component limit exceeded')
    scope = ('V10 structural bounded model; every original reachable state, no further faults, '
             'every modeled transition sequence until first joint goal, no idle/stutter; '
             'hypothetical application contract, not native timing or deployment approval')
    graphs = {name: build(model, boot) for name, boot in [('steady', False), ('cold_boot', True)]}
    if any(g is None for g in graphs.values()):
        return {'scope': scope, 'status': 'UNKNOWN_LIMIT', 'repairs': []}
    baselines = {n: assess(model, g) for n, g in graphs.items()}
    result = {'scope': scope, 'status': 'RESEARCH_ONLY', 'baseline': baselines,
              'candidates_tested': 0, 'minimum_hold_contracts': [], 'synthesis_complete': False}
    # No liveness proposal is an identity safety fix. Reject any structural safety violation.
    if any(model.violations(s) for g in graphs.values() for s in g[0]):
        result['status'] = 'UNSAFE_BASELINE_NO_SYNTHESIS'
        return result
    names = sorted(c['component'] for c in model.clients)
    for k in range(len(names) + 1):
        for holds in itertools.combinations(names, k):
            if result['candidates_tested'] >= max_candidates:
                result['status'] = 'UNKNOWN_CANDIDATE_LIMIT'
                return result
            result['candidates_tested'] += 1
            analyses = {n: assess(model, g, holds) for n, g in graphs.items()}
            if all(a['certificate_verified'] for a in analyses.values()):
                result['minimum_hold_contracts'].append({'hold_clients': holds, 'analyses': analyses})
        if result['minimum_hold_contracts']:
            break
    result['synthesis_complete'] = True
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fixture', type=Path)
    a = p.parse_args()
    d = a.fixture
    try:
        graph = read_slm(read_input(d/'slm.xml').decode('utf-8'))
        if len(graph) > COMPONENT_LIMIT:
            raise Unsupported('Research component limit exceeded')
        model = Model(graph, read_policy(read_input(d/'policy.txt').decode('utf-8')),
                      strict_json(read_input(d/'contracts.json').decode('utf-8')))
        result = analyze(model)
    except (Unsupported, ValueError, OSError, KeyError, TypeError, ParseError) as e:
        result = {'status': 'UNKNOWN_OR_INVALID', 'reason': str(e)}
    print(json.dumps(result, indent=2))
    return 2 if result['status'].startswith('UNKNOWN') else 0


if __name__ == '__main__':
    raise SystemExit(main())
