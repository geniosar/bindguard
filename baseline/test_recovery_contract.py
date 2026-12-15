"""Independent small-graph oracle and V10 integration tests."""
import copy
import itertools
import unittest
from check import Model, Unsupported
from availability import recoverability
from recovery_contract import (analyze, assess, build, existential, restricted,
                               universal_rank, verify_certificate, witness)
from test_timed import simple
from test_check import fixture


def oracle(edges, goals):
    """Enumerate branches without revisiting a state. Any goal-avoiding
    cycle or deadlock makes a worst-case bound impossible."""
    def visit(i, visited):
        if i in goals:
            return 0
        if i in visited or not edges[i]:
            return None
        lengths = [visit(j, visited | {i}) for j, _ in edges[i]]
        return None if None in lengths else 1 + max(lengths)
    return {i: r for i in range(len(edges)) if (r := visit(i, set())) is not None}


def two_clients():
    g, p, s = simple()
    g['d'] = {'deps': [], 'wait': None, 'type': 'ct'}
    s['clients'].append(dict(s['clients'][0], component='d'))
    return g, p, s


class RecoveryContractTests(unittest.TestCase):
    def test_exhaustive_graphs(self):
        count = 0
        for n in (1, 2, 3):
            for mask in range(1 << (n*n)):
                e = [[(j, str(j)) for j in range(n) if mask & (1 << (i*n+j))] for i in range(n)]
                for gm in range(1 << n):
                    goals = {i for i in range(n) if gm & (1 << i)}
                    r = universal_rank(e, goals)
                    self.assertEqual(r, oracle(e, goals))
                    if len(r) == n:
                        self.assertTrue(verify_certificate(e, goals, r))
                    count += 1
        self.assertEqual(count, 4164)

    def test_parallel_edges(self):
        e = [[(1, 'a'), (1, 'b')], []]
        self.assertEqual(universal_rank(e, {1}), {1: 0, 0: 1})
        self.assertFalse(verify_certificate(e, {1}, {1: 0, 0: 2}))

    def test_goal_absorbing_and_deadlock(self):
        self.assertEqual(universal_rank([[(0, 'x')], []], {0}), {0: 0})
        self.assertEqual(universal_rank([[(1, 'x')], []], set()), {})
        self.assertEqual(witness([[]], {}, [None])['kind'], 'deadlock')

    def test_single_client(self):
        m = Model(*simple())
        for boot in (False, True):
            self.assertEqual(recoverability(m, boot=boot)['status'], 'RECOVERY_PATH_EXISTS_FROM_EVERY_STATE_IN_MODEL')
            graph = build(m, boot)
            r = assess(m, graph)
            self.assertEqual(r['status'], 'NOT_INEVITABLE_IN_MODEL')
            self.assertEqual(r['existential_states'], r['states'])
            self.assertEqual(r['counterexample']['kind'], 'cycle')
            w = r['counterexample']
            edges = graph[2]
            i = 0
            for label in w['prefix']:
                i = next(j for j, l in self.full_edges(m, graph, i) if l == label)
            self.assertEqual(i, w['start_state'])
            for label in w['suffix']:
                self.assertNotIn(i, graph[3])
                i = next(j for j, l in edges[i] if l == label)
            start = i
            for label in w['cycle']:
                self.assertNotIn(i, graph[3])
                i = next(j for j, l in edges[i] if l == label)
            self.assertEqual(i, start)
        r = analyze(m)
        self.assertEqual([x['hold_clients'] for x in r['minimum_hold_contracts']], [('c',)])
        self.assertTrue(r['synthesis_complete'])

    @staticmethod
    def full_edges(m, graph, i):
        ids = {s: j for j, s in enumerate(graph[0])}
        return [(ids[t], label) for label, t in m.successors(graph[0][i])]

    def test_two_clients(self):
        m = Model(*two_clients())
        r = analyze(m)
        self.assertEqual(r['candidates_tested'], 4)
        self.assertEqual([x['hold_clients'] for x in r['minimum_hold_contracts']], [('c', 'd')])
        graph = build(m)
        self.assertFalse(assess(m, graph, ['c'])['certificate_verified'])
        self.assertFalse(assess(m, graph, ['d'])['certificate_verified'])
        self.assertTrue(assess(m, graph, ['c','d'])['certificate_verified'])

    def test_unsafe_and_coverage(self):
        g,p,s = fixture('a')
        self.assertEqual(analyze(Model(g,p,s))['status'], 'UNSAFE_BASELINE_NO_SYNTHESIS')
        del s['providers']['sim']; s['initial_registration'].remove('sim')
        with self.assertRaises(Unsupported):
            analyze(Model(g,p,s))

    def test_limit(self):
        g,p,s = simple(); s['max_states'] = 1
        self.assertEqual(analyze(Model(g,p,s))['status'], 'UNKNOWN_LIMIT')
        r = analyze(Model(*two_clients()), max_candidates=2)
        self.assertEqual(r['status'], 'UNKNOWN_CANDIDATE_LIMIT')
        self.assertFalse(r['synthesis_complete'])

    def test_no_solution(self):
        g,p,s = simple(); p[2].clear()
        r = analyze(Model(g,p,s))
        self.assertTrue(r['synthesis_complete'])
        self.assertEqual(r['minimum_hold_contracts'], [])


if __name__ == '__main__':
    unittest.main()
