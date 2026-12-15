import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from bindguard import inspect_fixture
from check import Model, read_policy, read_slm


ROOT = Path(__file__).resolve().parent


class HostTests(unittest.TestCase):
    def test_real_input_files_and_proposed_contracts(self):
        code, report = inspect_fixture(ROOT / 'demo/two-clients')
        self.assertEqual(code, 1)
        self.assertFalse(report['strict_original_model_pass'])
        self.assertEqual(report['native_status'], 'UNKNOWN_UNVALIDATED')
        proposals = report['proposed_strict_contracts']['minimum_hold_contracts']
        self.assertEqual([list(item['hold_clients']) for item in proposals], [['c', 'd']])
        for name, root in report['analyses'].items():
            self.assertEqual(root['states'], 14 if name == 'steady' else 136)
            self.assertEqual(root['strict_v11']['universal_states'], 2)
            self.assertEqual(root['fair_recovery']['original_clients']['recovery_states'], 2)
            self.assertEqual(root['fair_recovery']['all_clients_hold_accepted']['recovery_states'], root['states'])
        self.assertTrue(all(analysis['certificate_verified'] for analysis in proposals[0]['analyses'].values()))

    def test_unsafe_prefix_replays_and_blocks_liveness_synthesis(self):
        fixture = ROOT / 'demo/unsafe-a'
        code, report = inspect_fixture(fixture)
        self.assertEqual(code, 1)
        self.assertEqual(report['status'], 'IDENTITY_VIOLATION_IN_MODEL')
        self.assertEqual(report['proposed_strict_contracts']['status'], 'UNSAFE_BASELINE_NO_SYNTHESIS')
        model = Model(read_slm((fixture / 'slm.xml').read_text()),
                      read_policy((fixture / 'policy.txt').read_text()),
                      json.loads((fixture / 'contracts.json').read_text()))
        for name, result in report['analyses'].items():
            witness = result['identity_counterexample']
            if witness is None:
                continue
            state = model.boot() if name == 'cold_boot' else model.initial()
            for event in witness['events']:
                state = next(target for label, target in model.successors(state) if label == event)
            self.assertEqual(model.violations(state), witness['violation'])

    def test_denied_connect_is_not_fixed_by_holding(self):
        code, report = inspect_fixture(ROOT / 'demo/connect-denied')
        self.assertEqual(code, 1)
        self.assertEqual(report['proposed_strict_contracts']['minimum_hold_contracts'], [])
        for root in report['analyses'].values():
            fair = root['fair_recovery']['all_clients_hold_accepted']
            self.assertEqual(fair['recovery_states'], 0)
            self.assertIsNone(fair['max_transitions'])
            self.assertIsNone(fair['time_bound_ms'])

    def test_unknown_inputs_are_not_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp) / 'fixture'
            shutil.copytree(ROOT / 'demo/two-clients', fixture)
            (fixture / 'contracts.json').write_text('{"providers": {}, "providers": {}}')
            code, report = inspect_fixture(fixture)
            self.assertEqual(code, 2)
            self.assertIn('Duplicate JSON key', report['reason'])
            shutil.copyfile(ROOT / 'demo/two-clients/contracts.json', fixture / 'contracts.json')
            (fixture / 'slm.xml').write_text('<!DOCTYPE system><system/>')
            code, report = inspect_fixture(fixture)
            self.assertEqual(code, 2)
            self.assertIn('External entities/DTD', report['reason'])

    def test_unmanaged_attach_permission_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp) / 'fixture'
            shutil.copytree(ROOT / 'demo/two-clients', fixture)
            policy = fixture / 'policy.txt'
            policy.write_text(policy.read_text() + '\ntype rogue_t;\nallow_attach rogue_t /dev/p;\n')
            code, report = inspect_fixture(fixture)
            self.assertEqual(code, 2)
            self.assertIn('Incomplete provider coverage', report['reason'])

    def test_cap_returns_unknown(self):
        code, report = inspect_fixture(ROOT / 'demo/capped')
        self.assertEqual(code, 2)
        self.assertEqual(report['status'], 'UNKNOWN_LIMIT')
        self.assertEqual(report['native_status'], 'UNKNOWN_UNVALIDATED')

    def test_cli_runs_without_site_packages_from_another_directory(self):
        fixture = ROOT / 'demo/two-clients'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            process = subprocess.run([sys.executable, '-E', '-S', str(ROOT / 'bindguard.py'),
                                      str(fixture), '--output', str(output)],
                                     cwd=temp, capture_output=True, text=True, timeout=30)
            self.assertEqual(process.returncode, 1, process.stderr)
            report = json.loads(process.stdout)
            self.assertEqual(report, json.loads(output.read_text()))
            for name, digest in report['input_sha256'].items():
                self.assertEqual(digest, hashlib.sha256((fixture / name).read_bytes()).hexdigest())

    def test_cli_cannot_overwrite_input(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp) / 'fixture'
            shutil.copytree(ROOT / 'demo/two-clients', fixture)
            source = fixture / 'contracts.json'
            before = source.read_bytes()
            process = subprocess.run([sys.executable, str(ROOT / 'bindguard.py'), str(fixture),
                                      '--output', str(source)], capture_output=True, text=True, timeout=30)
            self.assertEqual(process.returncode, 2)
            self.assertEqual(source.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
