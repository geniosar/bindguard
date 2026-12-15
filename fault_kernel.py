"""Bounded-fault resolver information kernel: a theoretical candidate.

Static exact paths/flags, fixed fault deletion sets, one active registration
per provider. Only a budget-consuming fault removes registrations. Append is
the QNX-subset re-registration operation. No claim of global scientific novelty.
"""
from dataclasses import dataclass
from itertools import combinations


@dataclass(frozen=True)
class ResolverSpec:
    paths: tuple
    flags: tuple  # 0 = before FIFO; 1 = default LIFO; 2 = after LIFO
    stops: tuple  # one provider bit mask per fault target

    def __post_init__(self):
        if not self.paths or len(self.paths) != len(self.flags):
            raise ValueError('One path and flag per provider required')
        if any(flag not in (0, 1, 2) for flag in self.flags):
            raise ValueError('Unsupported resolution flag')
        if any(type(mask) is not int or not 0 <= mask < (1 << len(self.paths)) for mask in self.stops):
            raise ValueError('Invalid fault stop mask')

    def deletion_masks(self, budget):
        if type(budget) is not int or budget < 0:
            raise ValueError('Nonnegative fault budget required')
        masks = {0}
        for count in range(1, min(budget, len(self.stops)) + 1):
            for chosen in combinations(self.stops, count):
                combined = 0
                for mask in chosen:
                    combined |= mask
                masks.add(combined)
        return tuple(sorted(masks))

    def priority(self, order):
        return tuple(tuple(p for flag in (0, 1, 2)
                           for p in (order if flag == 0 else tuple(reversed(order)))
                           if self.paths[p] == path and self.flags[p] == flag)
                     for path in sorted(set(self.paths)))

    def key(self, order, budget):
        priority = self.priority(order)
        exposed = set()
        for deleted in self.deletion_masks(budget):
            for row in priority:
                winner = next((p for p in row if not deleted & (1 << p)), None)
                if winner is not None:
                    exposed.add(winner)
        return (budget, frozenset(order),
                tuple(tuple(p for p in row if p in exposed) for row in priority))

    def successors(self, order, budget):
        if budget:
            for target, stopped in enumerate(self.stops):
                yield ('fault', target), tuple(p for p in order if not stopped & (1 << p)), budget - 1
        for p in range(len(self.paths)):
            if p not in order:
                yield ('attach', p), order + (p,), budget

    def advance(self, key, label):
        """Update a compressed state WITHOUT consulting the full old order."""
        budget, registered, frontier = key
        kind, value = label
        paths = tuple(sorted(set(self.paths)))

        def old_winners(deleted):
            return tuple(next((p for p in row if not deleted & (1 << p)), None) for row in frontier)

        if kind == 'fault':
            if budget < 1 or not 0 <= value < len(self.stops):
                raise ValueError('Unavailable fault')
            stopped = self.stops[value]
            next_budget = budget - 1
            next_registered = frozenset(p for p in registered if not stopped & (1 << p))
            candidates = frontier

            def winners(deleted):
                return old_winners(deleted | stopped)
        elif kind == 'attach':
            if value in registered or not 0 <= value < len(self.paths):
                raise ValueError('Unavailable registration')
            next_budget = budget
            next_registered = registered | {value}
            rows = [list(row) for row in frontier]
            path_index = paths.index(self.paths[value])
            row = rows[path_index]
            flag = self.flags[value]
            index = next((i for i, p in enumerate(row)
                          if self.flags[p] > flag or (self.flags[p] == flag and flag != 0)), len(row))
            row.insert(index, value)
            candidates = tuple(tuple(row) for row in rows)

            def winners(deleted):
                result = list(old_winners(deleted))
                if not deleted & (1 << value):
                    incumbent = result[path_index]
                    if (incumbent is None or self.flags[value] < self.flags[incumbent]
                            or (self.flags[value] == self.flags[incumbent] and self.flags[value] != 0)):
                        result[path_index] = value
                return tuple(result)
        else:
            raise ValueError('Unsupported operation')
        exposed = {p for deleted in self.deletion_masks(next_budget) for p in winners(deleted) if p is not None}
        return (next_budget, frozenset(next_registered),
                tuple(tuple(p for p in row if p in exposed) for row in candidates))


class V11Kernel:
    """Adapter; does not modify the V11 model or its transition generator."""
    def __init__(self, model):
        self.model = model
        self.providers = tuple(sorted(model.providers))
        self.ids = {name: i for i, name in enumerate(self.providers)}
        flags = {'before': 0, 'default': 1, 'after': 2}
        stops = tuple(sum(1 << self.ids[p] for p in self.providers if p in model.stop_set(target))
                      for target in model.faults)
        self.spec = ResolverSpec(tuple(model.providers[p]['path'] for p in self.providers),
                                 tuple(flags[model.providers[p]['flag']] for p in self.providers), stops)

    def key(self, state):
        order = tuple(self.ids[p] for p in state.order)
        return (state.phase, state.fd, state.checked, state.faults,
                self.spec.key(order, self.model.bound - state.faults))

    def build(self, boot=False):
        from check import require_coverage
        from recovery_contract import goal
        require_coverage(self.model)
        first = self.model.boot() if boot else self.model.initial()
        states, parents, edges = [first], [None], []
        ids = {self.key(first): 0}
        for i, state in enumerate(states):
            row = []
            for label, successor in self.model.successors(state):
                key = self.key(successor)
                if key not in ids:
                    if len(states) >= self.model.cap:
                        return None
                    ids[key] = len(states)
                    states.append(successor)
                    parents.append((i, label))
                if state.faults == successor.faults:
                    row.append((ids[key], label))
            edges.append(row)
        goals = {i for i, state in enumerate(states) if goal(self.model, state)}
        return states, parents, edges, goals
