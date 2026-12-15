"""Reproduce the host-only end-to-end demo and assert its expected outcomes."""
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent


def main():
    evidence = ROOT / 'evidence'
    evidence.mkdir(exist_ok=True)
    results = {}
    for name in ('two-clients', 'connect-denied', 'unsafe-a', 'capped'):
        # Ignore Python environment settings and disable site packages.
        command = [sys.executable, '-E', '-S', str(ROOT / 'bindguard.py'), str(ROOT / 'demo' / name)]
        process = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if not process.stdout:
            raise RuntimeError(process.stderr)
        report = json.loads(process.stdout)
        (evidence / (name + '.json')).write_text(process.stdout)
        results[name] = dict(exit_code=process.returncode, status=report['status'])
        assert report['native_status'] == 'UNKNOWN_UNVALIDATED'
        if name == 'two-clients':
            assert process.returncode == 1
            repairs = report['proposed_strict_contracts']['minimum_hold_contracts']
            assert [proposal['hold_clients'] for proposal in repairs] == [['c', 'd']]
            for analysis in report['analyses'].values():
                assert analysis['fair_recovery']['all_clients_hold_accepted']['all_original_states_recover']
                assert not analysis['strict_v11']['certificate_verified']
        elif name == 'connect-denied':
            assert process.returncode == 1
            assert report['proposed_strict_contracts']['minimum_hold_contracts'] == []
            assert all(not item['fair_recovery']['all_clients_hold_accepted']['all_original_states_recover']
                       for item in report['analyses'].values())
        elif name == 'unsafe-a':
            assert process.returncode == 1
            assert report['proposed_strict_contracts']['status'] == 'UNSAFE_BASELINE_NO_SYNTHESIS'
            assert any(item['identity_counterexample'] for item in report['analyses'].values())
        else:
            assert process.returncode == 2 and report['status'] == 'UNKNOWN_LIMIT'
        print(name, results[name], flush=True)
    (evidence / 'demo-summary.json').write_text(json.dumps(results, indent=2) + '\n')


if __name__ == '__main__':
    main()
