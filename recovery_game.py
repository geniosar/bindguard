"""Finite, synchronous, one-sided partial-observation recovery games.

Established belief-game construction, NOT a new game-solving algorithm.
An action is a real request or control mask, never a choice of an environment
successor. Empty outcomes mean that action is unavailable. All nonempty
outcomes are adversarial. Goals must be observable and absorbing; safety is
checked through the first recovery goal. No scheduler, fairness, or time model
is inferred. A state cap raises UnknownLimit, never returns a losing verdict.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, replace
import hashlib
import itertools
import json


class UnknownLimit(RuntimeError):
    pass


@dataclass(frozen=True)
class Game:
    transitions: tuple  # state -> {action: tuple(successor states)}
    observation: tuple  # state -> hashable, JSON-serializable observation
    goals: frozenset
    bad: frozenset
    initial: frozenset

    def __post_init__(self):
        n = len(self.transitions)
        if not n or len(self.observation) != n or not self.initial:
            raise ValueError('Nonempty finite game and initial set required')
        universe = set(range(n))
        if not self.goals <= universe or not self.bad <= universe or not self.initial <= universe:
            raise ValueError('Invalid state set')
        if self.goals & self.bad:
            raise ValueError('Goal and bad sets must be disjoint')
        for row in self.transitions:
            for action, targets in row.items():
                if not isinstance(action, str) or not action or not set(targets) <= universe:
                    raise ValueError('Invalid action or target')
        for g in self.goals:
            if any(t not in self.goals for targets in self.transitions[g].values() for t in targets):
                raise ValueError('This prototype requires absorbing goals')
        observations_of_goals = {self.observation[g] for g in self.goals}
        if any(self.observation[s] in observations_of_goals for s in universe - self.goals):
            raise ValueError('This prototype requires observable goals')

    def digest(self):
        raw = dict(transitions=self.transitions, observation=self.observation,
                   goals=sorted(self.goals), bad=sorted(self.bad), initial=sorted(self.initial))
        return hashlib.sha256(json.dumps(raw, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


@dataclass
class Solution:
    beliefs: list
    roots: tuple
    choices: list
    rank: dict
    policy: dict

    @property
    def winning(self):
        return all(i in self.rank for i in self.roots)

    @property
    def bound(self):
        return max(self.rank[i] for i in self.roots) if self.winning else None


def solve(game, max_beliefs=100000):
    """Generate knowledge arena; solve the AND-OR reachability attractor.

    In the explicit knowledge arena, the reverse worklist is O(B + I),
    where I counts action-successor incidences. Arena construction is
    exponential in concrete states; we do not hide that cost.
    """
    if type(max_beliefs) is not int or max_beliefs < 1:
        raise ValueError('Positive belief cap required')
    beliefs, ids, choices = [], {}, []

    def intern(values):
        key = frozenset(values)
        if key not in ids:
            if len(beliefs) >= max_beliefs:
                raise UnknownLimit('Knowledge arena exceeded the declared belief cap')
            ids[key] = len(beliefs)
            beliefs.append(key)
        return ids[key]

    blocks = defaultdict(set)
    for s in sorted(game.initial):
        blocks[game.observation[s]].add(s)
    roots = tuple(intern(block) for block in blocks.values())
    for belief in beliefs:
        row = {}
        if not belief & game.bad and not belief <= game.goals:
            actions = set.intersection(*(set(game.transitions[s]) for s in belief))
            for action in sorted(actions):
                if any(not game.transitions[s][action] for s in belief):
                    continue
                observations = defaultdict(set)
                for s in belief:
                    for t in game.transitions[s][action]:
                        observations[game.observation[t]].add(t)
                row[action] = tuple(intern(block) for block in observations.values())
        choices.append(row)

    reverse = [[] for _ in beliefs]
    remaining, largest = {}, {}
    for i, row in enumerate(choices):
        for action, successors in row.items():
            key = (i, action)
            remaining[key] = len(successors)
            largest[key] = 0
            for j in successors:
                reverse[j].append(key)
    rank = {i: 0 for i, b in enumerate(beliefs) if b <= game.goals}
    policy = {}
    work = deque(rank)
    while work:
        j = work.popleft()
        for key in reverse[j]:
            remaining[key] -= 1
            largest[key] = max(largest[key], rank[j])
            i, action = key
            if remaining[key] == 0 and i not in rank:
                rank[i] = 1 + largest[key]
                policy[i] = action
                work.append(i)
    return Solution(beliefs, roots, choices, rank, policy)


def certificate(game, solution):
    """Ship only the policy-reachable knowledge subgraph, not losing search."""
    if not solution.winning:
        raise ValueError('No winning policy for all initial observations')
    reached = set(solution.roots)
    pending = list(solution.roots)
    for i in pending:
        if solution.rank[i] == 0:
            continue
        for j in solution.choices[i][solution.policy[i]]:
            if j not in reached:
                reached.add(j)
                pending.append(j)
    return dict(schema=1, model_sha256=game.digest(),
                scope='observable absorbing goal; synchronous actions; adversarial outcomes; no inferred fairness/time',
                roots=[sorted(solution.beliefs[i]) for i in solution.roots],
                entries=[dict(belief=sorted(solution.beliefs[i]), rank=solution.rank[i],
                              action=solution.policy.get(i)) for i in sorted(reached)],
                max_rounds=solution.bound)


def sensor_designs(game, sensors, costs=None):
    """Exact exhaustive design-space enumeration; costs are declared units.

    Returns every sufficient subset. No unsupported claim of a globally
    minimal architecture or a new sensor-minimization technique.
    """
    names = sorted(sensors)
    costs = costs or {n: 1 for n in names}
    if any(len(sensors[n]) != len(game.transitions) for n in names):
        raise ValueError('Each sensor needs one reading per state')
    result = []
    for k in range(len(names) + 1):
        for selected in itertools.combinations(names, k):
            obs = tuple((game.observation[s], *(sensors[n][s] for n in selected))
                        for s in range(len(game.transitions)))
            candidate = replace(game, observation=obs)
            solution = solve(candidate)
            if solution.winning:
                result.append(dict(sensors=list(selected), cost=sum(costs[n] for n in selected),
                                   max_rounds=solution.bound))
    return sorted(result, key=lambda x: (x['cost'], len(x['sensors']), x['sensors']))
