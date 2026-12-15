"""Independent local certificate checker; never calls the synthesis solver.

The explicitly supplied transition table remains part of the trusted input.
A hash binds this certificate to that table, not to actual QNX execution.
"""
from collections import defaultdict


def verify(game, proof):
    try:
        if proof['schema'] != 1 or proof['model_sha256'] != game.digest():
            return False
        table = {}
        for entry in proof['entries']:
            values = entry['belief']
            if (not values or any(type(s) is not int for s in values)
                    or sorted(set(values)) != values):
                return False
            belief = frozenset(values)
            if belief in table or not belief <= set(range(len(game.transitions))):
                return False
            if len({game.observation[s] for s in belief}) != 1 or belief & game.bad:
                return False
            if type(entry['rank']) is not int or entry['rank'] < 0:
                return False
            table[belief] = entry
        expected_roots = defaultdict(set)
        for s in game.initial:
            expected_roots[game.observation[s]].add(s)
        roots = [frozenset(x) for x in proof['roots']]
        if (len(roots) != len(set(roots))
                or set(roots) != {frozenset(x) for x in expected_roots.values()}
                or any(root not in table for root in roots)):
            return False
        for belief, entry in table.items():
            if belief <= game.goals:
                if entry['rank'] != 0 or entry['action'] is not None:
                    return False
                continue
            if entry['rank'] <= 0 or not isinstance(entry['action'], str):
                return False
            groups = {}
            for s in belief:
                outcomes = game.transitions[s].get(entry['action'], ())
                if not outcomes:
                    return False
                for t in outcomes:
                    groups.setdefault(game.observation[t], set()).add(t)
            for group in groups.values():
                successor = frozenset(group)
                if successor not in table or table[successor]['rank'] >= entry['rank']:
                    return False
        if type(proof['max_rounds']) is not int:
            return False
        return proof['max_rounds'] == max(table[b]['rank'] for b in roots)
    except (KeyError, TypeError, ValueError, IndexError):
        return False
