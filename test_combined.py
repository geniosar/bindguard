import itertools
import random
import unittest

from combined import (NamespaceBridge, all_fair_owners, fair_recovery, local_reconnect_rank,
                      recovery_edges)
from check import Model
from recovery_contract import build, goal
from test_timed import simple
from test_recovery_contract import two_clients


def subset_oracle(rows, goals, fairness):
    """Enumerate possible recurrent supports; no SCC algorithm is called."""
    n = len(rows)
    enabled = [{owner for _, owner in row} for row in rows]
    recurrent = {i for i in range(n) if i not in goals and not rows[i]}
    for mask in range(1, 1 << n):
        part = {i for i in range(n) if mask & (1 << i)}
        if part & goals:
            continue
        edges = [(i, j, owner) for i in part for j, owner in rows[i] if j in part]
        if not edges:
            continue
        connected = True
        for start in part:
            reached, pending = {start}, [start]
            for i in pending:
                for source, target, _ in edges:
                    if source == i and target not in reached:
                        reached.add(target)
                        pending.append(target)
            connected &= reached == part
        if connected and all(any(owner not in enabled[i] for i in part)
                             or any(actor == owner for _, _, actor in edges) for owner in fairness):
            recurrent.update(part)
    lost = set(recurrent)
    changed = True
    while changed:
        changed = False
        for i, row in enumerate(rows):
            if i not in goals and i not in lost and any(j in lost for j, _ in row):
                lost.add(i)
                changed = True
    return set(range(n)) - lost


class CombinedTests(unittest.TestCase):
    def test_namespace_seal_makes_blind_reopen_realizable(self):
        from namespace_contract_game import binding_game
        from recovery_game import solve, certificate
        from verify_recovery import verify
        self.assertFalse(solve(binding_game(False)).winning)
        game = binding_game(True)
        solution = solve(game)
        self.assertEqual(solution.bound, 3)
        self.assertTrue(verify(game, certificate(game, solution)))

    def test_fair_solver_against_support_enumeration(self):
        rng = random.Random(20261211)
        for n in (1, 2, 3, 4, 5):
            for _ in range(150):
                goals = {i for i in range(n) if rng.randrange(4) == 0}
                rows = [[(j, rng.choice(('a', 'b', 'idle'))) for j in range(n) if rng.randrange(3) == 0]
                        if i not in goals else [] for i in range(n)]
                fairness = {actor for actor in ('a', 'b') if rng.randrange(2)}
                actual, _ = fair_recovery(rows, goals, fairness)
                self.assertEqual(actual, subset_oracle(rows, goals, fairness))

    def test_namespace_is_not_joint_goal(self):
        model = Model(*two_clients())
        state = model.initial()
        self.assertTrue(NamespaceBridge(model).summary(state)['namespace_all_leaves_good'])
        self.assertFalse(goal(model, state))
        bridge = NamespaceBridge(model)
        self.assertTrue(bridge.sealable(state))
        self.assertTrue(bridge.summary(model.boot())['namespace_all_leaves_good'])
        self.assertFalse(bridge.sealable(model.boot()))

    def test_latch_is_necessary_for_the_bridge(self):
        model = Model(*two_clients())
        graph = build(model)
        free = recovery_edges(model, graph, latch=False, idle=True)
        latched = recovery_edges(model, graph, latch=True, idle=True)
        without, _ = fair_recovery(free, graph[3], all_fair_owners(free))
        with_latch, _ = fair_recovery(latched, graph[3], all_fair_owners(latched))
        self.assertNotIn(0, without)
        self.assertEqual(len(with_latch), len(graph[0]))

    def test_progress_fairness_alone_does_not_connect_clients(self):
        model = Model(*two_clients())
        graph = build(model)
        rows = recovery_edges(model, graph, latch=True, idle=True)
        progress_only = {actor for actor in all_fair_owners(rows) if not actor.startswith('client:')}
        found, _ = fair_recovery(rows, graph[3], progress_only)
        self.assertNotIn(0, found)

    def test_alternates_use_actual_v11_contract(self):
        graph, policy, spec = simple()
        graph['q'] = {'deps': [], 'wait': None, 'type': 'qt'}
        spec['providers']['q'] = {'path': '/dev/p', 'flag': 'before'}
        spec['initial_registration'].append('q')
        spec['clients'][0]['alternates'] = ['q']
        policy[0].add('qt')
        policy[1].add(('qt', '/dev/p'))
        policy[2].add(('ct', 'qt'))
        model = Model(graph, policy, spec)
        summary = NamespaceBridge(model).summary(model.initial())
        self.assertTrue(summary['namespace_all_leaves_good'])
        self.assertEqual(summary['possible_first']['/dev/p'], ['q'])

    def test_local_client_rank_decreases_after_quiescence(self):
        for guard in ('none', 'ready', 'bound'):
            graph, policy, spec = simple()
            spec['clients'][0]['guard'] = guard
            model = Model(graph, policy, spec)
            full = build(model)
            for i, state in enumerate(full[0]):
                # Only the stable final namespace; faults are excluded below.
                if not all(p == 2 for p in state.phase) or not model.normal_connectivity(state):
                    continue
                for label, target in model.successors(state):
                    if state.faults != target.faults:
                        continue
                    if state.fd != target.fd or state.checked != target.checked:
                        if ' close ' in label and local_reconnect_rank(model, state, 0) == 0:
                            continue
                        self.assertLess(local_reconnect_rank(model, target, 0), local_reconnect_rank(model, state, 0))


if __name__ == '__main__':
    unittest.main()
