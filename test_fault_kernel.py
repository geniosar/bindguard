from collections import defaultdict
import itertools
import math
import random
import unittest

from fault_kernel import ResolverSpec, V11Kernel


def all_orders(n):
    return [order for length in range(n + 1) for order in itertools.permutations(range(n), length)]


def reference_winners(spec, order):
    # Independent implementation: minimum of priority keys, not bucket traversal.
    position = {provider: i for i, provider in enumerate(order)}
    result = []
    for path in sorted(set(spec.paths)):
        choices = [p for p in order if spec.paths[p] == path]
        result.append(min(choices, key=lambda p: (spec.flags[p], position[p] if spec.flags[p] == 0
                                                 else -position[p])) if choices else None)
    return tuple(result)


def check_congruence(test, spec, orders, max_budget):
    keys = {(order, budget): spec.key(order, budget) for order in orders for budget in range(max_budget + 1)}
    representatives = {}
    collisions = 0
    for (order, budget), key in keys.items():
        for label, target, remaining in spec.successors(order, budget):
            test.assertEqual(spec.advance(key, label), keys[(target, remaining)],
                             ('compressed update failed', spec, order, budget, label))
        if key not in representatives:
            representatives[key] = order
            continue
        collisions += 1
        other = representatives[key]
        test.assertEqual(reference_winners(spec, order), reference_winners(spec, other))
        left = {(label, keys[(target, remaining)]) for label, target, remaining in spec.successors(order, budget)}
        right = {(label, keys[(target, remaining)]) for label, target, remaining in spec.successors(other, budget)}
        test.assertEqual(left, right, (spec, order, other, budget))
    return len(keys), collisions


class FaultKernelTests(unittest.TestCase):
    def test_exhaustive_three_provider_stop_families(self):
        states = collisions = configurations = 0
        orders = all_orders(3)
        for stops in itertools.product(range(8), repeat=3):
            for flags in ((1, 1, 1), (0, 1, 2)):
                spec = ResolverSpec(('/x',) * 3, flags, stops)
                count, merged = check_congruence(self, spec, orders, 2)
                configurations += 1
                states += count
                collisions += merged
        print(dict(exhaustive_configurations=configurations, state_keys=states,
                   equivalent_state_checks=collisions))

    def test_seeded_four_provider_multi_path_flags(self):
        rng = random.Random(20261211)
        states = collisions = 0
        for _ in range(100):
            spec = ResolverSpec(tuple(rng.choice(('/a', '/b')) for _ in range(4)),
                                tuple(rng.randrange(3) for _ in range(4)),
                                tuple(rng.randrange(16) for _ in range(4)))
            count, merged = check_congruence(self, spec, all_orders(4), 3)
            states += count
            collisions += merged
        print(dict(seeded_configurations=100, state_keys=states, equivalent_state_checks=collisions))

    def test_exact_independent_failure_prefix_law(self):
        for n in range(1, 7):
            spec = ResolverSpec(('/x',) * n, (1,) * n, tuple(1 << p for p in range(n)))
            for budget in range(n + 1):
                keys = {spec.key(order, budget) for order in itertools.permutations(range(n))}
                h = min(budget + 1, n)
                self.assertEqual(len(keys), math.factorial(n) // math.factorial(n - h))
        spec = ResolverSpec(('/x',) * 6, (1,) * 6, tuple(1 << p for p in range(6)))
        self.assertEqual(len({spec.key(o, 1) for o in itertools.permutations(range(6))}), 30)

    def test_budget_reset_breaks_forgetting(self):
        spec = ResolverSpec(('/x',) * 3, (1,) * 3, (1, 2, 4))
        # Both currently resolve to 2; only the tails differ.
        a, b = (0, 1, 2), (1, 0, 2)
        self.assertEqual(spec.key(a, 0), spec.key(b, 0))
        self.assertNotEqual(spec.key(a, 1), spec.key(b, 1))
        self.assertNotEqual(reference_winners(spec, a[:-1]), reference_winners(spec, b[:-1]))

    def test_cascade_frontier_is_not_top_k_plus_one(self):
        # One fault removes two front providers, so the third is exposed at k=1.
        spec = ResolverSpec(('/x',) * 3, (1,) * 3, (0b110,))
        self.assertEqual(spec.key((0, 1, 2), 1)[2], ((2, 0),))

    def test_old_exposure_depth_is_not_global_safety_radius(self):
        # 0 = good, 1 = bad. Only the bad provider can fail.
        spec = ResolverSpec(('/x', '/x'), (1, 1), (0b10,))
        original = (1, 0)
        key = spec.key(original, 1)
        self.assertEqual(key[2], ((0,),))
        after_fault = spec.advance(key, ('fault', 0))
        after_reattach = spec.advance(after_fault, ('attach', 1))
        self.assertEqual(after_reattach, spec.key((0, 1), 0))
        self.assertEqual(reference_winners(spec, (0, 1)), (1,))


if __name__ == '__main__':
    unittest.main()
