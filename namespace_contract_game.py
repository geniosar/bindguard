"""Connect the previous observation-game solver to a namespace seal contract.

After a validated quiescent namespace seal, successful opens can return only
accepted providers in the supported model. A client can close an old unknown
FD, reopen, then publish without observing the old FD identity. The seal is a
real additional contract/observation obligation, not a free omniscient signal.
"""
import json
from pathlib import Path
from recovery_game import Game, solve, certificate
from verify_recovery import verify


def binding_game(sealed):
    # 0 old accepted FD, 1 old wrong FD, 2 unbound,
    # 3 fresh accepted FD, 4 fresh wrong FD, 5 recovered, 6 unsafe publish.
    rows = ({'close': (2,), 'publish': (5,)}, {'close': (2,), 'publish': (6,)},
            {'open': (3,) if sealed else (3, 4)},
            {'close': (2,), 'publish': (5,)}, {'close': (2,), 'publish': (6,)}, {}, {})
    obs = ('fd_present', 'fd_present', 'unbound', 'fd_present', 'fd_present', 'completed', 'unsafe')
    return Game(rows, obs, frozenset({5}), frozenset({6}), frozenset({0, 1}))


def main():
    from combined import NamespaceBridge
    from check import Model
    from test_recovery_contract import two_clients
    model = Model(*two_clients())
    bridge = NamespaceBridge(model)
    results = {}
    for name, state in [('before_seal', model.boot()), ('after_seal', model.initial())]:
        sealed = bridge.sealable(state)
        game = binding_game(sealed)
        solution = solve(game)
        proof = certificate(game, solution) if solution.winning else None
        results[name] = dict(
            wins=solution.winning, max_actions=solution.bound,
            certificate_verified=verify(game, proof) if proof else None,
            seal_allowed=sealed,
            future_namespace_good=bridge.summary(state)['namespace_all_leaves_good'],
            source_checkpoint='two-client V11 model ' + ('initial' if sealed else 'boot'),
            native_seal_telemetry='UNKNOWN_UNVALIDATED',
            scope='local close/open/publish protocol; no identity sensor; explicit namespace seal assumption')
        if proof:
            (Path(__file__).parent / 'evidence/sealed-policy-certificate.json').write_text(json.dumps(proof, indent=2) + '\n')
    (Path(__file__).parent / 'evidence/observation-game.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
