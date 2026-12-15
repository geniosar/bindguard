"""Run the supported QNX configuration model entirely on the host.

No QNX binaries, SDK headers, compiler or license are used by this program.
Model counterexamples and proposed client contracts are not native evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
from xml.etree.ElementTree import ParseError

from combined import NamespaceBridge, all_fair_owners, fair_recovery, recovery_edges
from check import Model, Unsupported, read_policy, read_slm
from gate import COMPONENT_LIMIT, read_input, strict_json
from recovery_contract import analyze, assess, build


SCHEMA = 'bindguard-host-report-v1'
SCOPE = 'bounded declared structural model; no native QNX, deployment or millisecond guarantee'


def trace_to(parents, state_id):
    trace = []
    while parents[state_id] is not None:
        state_id, label = parents[state_id]
        trace.append(label)
    return list(reversed(trace))


def inspect_fixture(directory, max_candidates=256):
    result = dict(schema=SCHEMA, scope=SCOPE, native_status='UNKNOWN_UNVALIDATED',
                  time_bound_ms=None, input_sha256={}, analyses={})
    try:
        if type(max_candidates) is not int or max_candidates < 1:
            raise ValueError('Positive candidate limit required')
        raw = {name: read_input(directory / name) for name in ('slm.xml', 'policy.txt', 'contracts.json')}
        result['input_sha256'] = {name: hashlib.sha256(data).hexdigest() for name, data in raw.items()}
        graph = read_slm(raw['slm.xml'].decode('utf-8'))
        if len(graph) > COMPONENT_LIMIT:
            raise Unsupported(f'Component limit: {COMPONENT_LIMIT}')
        model = Model(graph, read_policy(raw['policy.txt'].decode('utf-8')),
                      strict_json(raw['contracts.json'].decode('utf-8')))
        result['effective_bounds'] = dict(max_faults=model.bound, max_states_per_root=model.cap,
                                          candidate_limit=max_candidates)
        graphs = {name: build(model, boot) for name, boot in [('steady', False), ('cold_boot', True)]}
        if any(graph is None for graph in graphs.values()):
            return 2, result | dict(status='UNKNOWN_LIMIT', reason='Original reachability exceeded state cap')
        bridge = NamespaceBridge(model)
        unsafe = False
        strict_pass = True
        for name, graph in graphs.items():
            states, parents, _, goals = graph
            unsafe_id = next((i for i, state in enumerate(states) if model.violations(state)), None)
            unsafe |= unsafe_id is not None
            strict = assess(model, graph)
            strict_pass &= strict['certificate_verified']
            fair = {}
            for held in (False, True):
                rows = recovery_edges(model, graph, latch=held, idle=True)
                wins, cycles = fair_recovery(rows, goals, all_fair_owners(rows))
                if held:
                    summarized = {i for i, state in enumerate(states)
                                  if bridge.summary(state)['namespace_all_leaves_good']}
                    if wins != summarized:
                        return 2, result | dict(status='UNKNOWN_INTERNAL_DISAGREEMENT',
                                                reason='Structural bridge and explicit fair checker disagree')
                fair['all_clients_hold_accepted' if held else 'original_clients'] = dict(
                    recovery_states=len(wins), total_states=len(states),
                    all_original_states_recover=len(wins) == len(states),
                    fair_avoiding_scc_count=len(cycles),
                    weak_fairness_of=sorted(all_fair_owners(rows)), arbitrary_idle_included=True,
                    no_further_faults=True, max_transitions=None, time_bound_ms=None,
                    hypothetical_client_change=held)
            result['analyses'][name] = dict(
                states=len(states), goal_states=len(goals),
                identity_safety='VIOLATION_IN_MODEL' if unsafe_id is not None else 'NO_VIOLATION_IN_MODEL',
                identity_counterexample=None if unsafe_id is None else dict(
                    state_id=unsafe_id, events=trace_to(parents, unsafe_id),
                    violation=model.violations(states[unsafe_id])),
                strict_v11=strict, fair_recovery=fair,
                namespace_bridge=dict(all_clients_hold_accepted_equivalence_checked=True,
                                      seal_available_at_root=bridge.sealable(states[0])))
        # This existing V11 search requires both roots and original identity safety.
        # It minimizes only within the finite accepted-FD hold family.
        result['proposed_strict_contracts'] = analyze(model, max_candidates=max_candidates)
        result['assumptions'] = [
            'manually declared complete provider inventory; syntactic coverage is not source proof',
            'declared guards are correctly implemented; actual FD identity is not inferred',
            'supported exact-path static-policy registration and controlled restart semantics',
            'all states reachable under the original bounded-fault model are checked',
            'no new faults in the recovery suffix; joint goal is first-hit',
            'strict V11 excludes idle and fairness; fair views explicitly assume owner justice',
            'holds are proposed application behavior, not existing SLM configuration',
        ]
        result['strict_original_model_pass'] = bool(strict_pass and not unsafe)
        # A proposed contract never changes the baseline verdict or exit code.
        if unsafe:
            return 1, result | dict(status='IDENTITY_VIOLATION_IN_MODEL')
        if not strict_pass:
            return 1, result | dict(status='RECOVERY_NOT_INEVITABLE_IN_MODEL')
        return 0, result | dict(status='PASS_DECLARED_STRICT_MODEL_ONLY')
    except (Unsupported, ValueError, KeyError, TypeError, OSError, ParseError,
            RecursionError, AttributeError) as error:
        return 2, result | dict(status='UNKNOWN_OR_INVALID', reason=str(error))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixture', type=Path, help='Directory containing slm.xml, policy.txt, contracts.json')
    parser.add_argument('--max-candidates', type=int, default=256)
    parser.add_argument('--output', type=Path, help='Also write the JSON report here')
    arguments = parser.parse_args(argv)
    if arguments.output and arguments.output.resolve() in {
            (arguments.fixture / name).resolve() for name in ('slm.xml', 'policy.txt', 'contracts.json')}:
        parser.error('Output must not overwrite an input')
    code, result = inspect_fixture(arguments.fixture, arguments.max_candidates)
    rendered = json.dumps(result, indent=2) + '\n'
    if arguments.output:
        try:
            arguments.output.write_text(rendered, encoding='utf-8')
        except OSError as error:
            parser.exit(2, f'Cannot write report: {error}\n')
    print(rendered, end='')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
