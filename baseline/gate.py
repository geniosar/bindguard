"""Fail-closed host quality gate. Native QNX approval is intentionally unavailable."""
import argparse
import hashlib
import json
from pathlib import Path
from xml.etree.ElementTree import ParseError
from check import Model, Unsupported, read_slm, read_policy, coverage_gaps
from availability import recoverability
from timed import TimedModel, Timing

INPUT_LIMIT = 2 * 1024 * 1024
COMPONENT_LIMIT = 128
SCOPE = 'bounded synthetic model; no native QNX validation or deployment approval'


def strict_json(text):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError('Duplicate JSON key: '+k)
            out[k] = v
        return out
    def reject_constant(value):
        raise ValueError('Invalid JSON constant: '+value)
    return json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)


def read_input(path):
    with path.open('rb') as stream:
        data = stream.read(INPUT_LIMIT + 1)
    if len(data) > INPUT_LIMIT:
        raise Unsupported('Input size limit: '+str(path))
    return data



def attest(directory, raw, timing_raw, model):
    """Explicit, hash-bound *synthetic* assumption acknowledgement; not source verification."""
    path = directory/'coverage.json'
    if not path.exists():
        return 'Missing coverage.json: closed-world and guard assumptions not acknowledged'
    data = strict_json(read_input(path).decode('utf-8'))
    expected = {'scope', 'closed_world', 'sha256', 'guard_semantics'}
    if not isinstance(data, dict) or set(data) != expected or data['scope'] != 'synthetic' or data['closed_world'] is not True:
        return 'Invalid synthetic coverage declaration'
    hashes = {n: hashlib.sha256(b).hexdigest() for n, b in (raw | {'timing': timing_raw}).items()}
    if data['sha256'] != hashes:
        return 'Coverage declaration is stale or does not match the analyzed inputs'
    guards = {c['component']: ('provider_identity_before_open' if c['guard'] == 'ready' else 'actual_connection_before_publish')
              for c in model.clients if c['guard'] != 'none'}
    if data['guard_semantics'] != guards:
        return 'Guard semantics not explicitly acknowledged; pathname existence is not provider identity'
    return None


def inspect(directory, timing_file, *, symmetry=False, model_only=False):
    result = {'scope': SCOPE, 'native_timing': 'UNKNOWN_UNVALIDATED', 'model_only_requested': model_only}
    def finish(code, status, reason):
        return code, result | {'status': status, 'reason': reason}
    try:
        raw = {n: read_input(directory/n) for n in ('slm.xml', 'policy.txt', 'contracts.json')}
        timing_raw = read_input(timing_file)
        graph = read_slm(raw['slm.xml'].decode('utf-8'))
        if len(graph) > COMPONENT_LIMIT:
            return finish(2, 'UNKNOWN_LIMIT', f'Gate component limit {COMPONENT_LIMIT}; parsed {len(graph)} components')
        model = Model(graph, read_policy(raw['policy.txt'].decode('utf-8')), strict_json(raw['contracts.json'].decode('utf-8')))
        timing = Timing(**strict_json(timing_raw.decode('utf-8')))
        gaps = coverage_gaps(model)
        result['coverage_gaps'] = gaps
        if gaps:
            return finish(2, 'UNKNOWN_COVERAGE', 'Policy permits providers not represented by the model')
        if timing.max_faults > model.bound:
            return finish(2, 'UNKNOWN_COVERAGE', 'Timed fault budget exceeds structural fault budget')
        result['analyses'] = analyses = {}
        # Separate all-ready and cold-boot roots; explore beyond any recovery goal.
        for name, boot in (('steady', False), ('cold_boot', True)):
            safety = model.check(boot=boot)
            recovery = recoverability(model, boot=boot)
            analyses[name] = {'safety': safety, 'recoverability': recovery}
        try:
            result['model'] = TimedModel(model, timing).check(symmetry=symmetry)
        except Unsupported as e:
            result['model'] = {'status': 'UNKNOWN_OR_INVALID', 'reason': str(e)}
        timed = result['model']
        failed = any(x['safety']['status'] == 'COUNTEREXAMPLE' or x['safety']['stable_connectivity_regression']
                     or x['recoverability']['status'] == 'UNRECOVERABLE_STATE_IN_MODEL' for x in analyses.values())
        if failed or timed.get('safety') == 'COUNTEREXAMPLE' or timed.get('deadline') == 'DEADLINE_COUNTEREXAMPLE':
            return finish(1, 'FAIL_MODEL', 'At least one bounded model has a violation; not a confirmed native defect')
        complete = all(x['safety']['status'] == 'NO_COUNTEREXAMPLE_IN_MODEL' and not x['safety']['truncated']
                       and x['recoverability']['status'] == 'RECOVERY_PATH_EXISTS_FROM_EVERY_STATE_IN_MODEL'
                       for x in analyses.values())
        if not complete or timed.get('truncated') or timed.get('safety') != 'NO_COUNTEREXAMPLE_IN_EPISODE_MODEL' or timed.get('deadline') != 'ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE':
            return finish(2, 'UNKNOWN_INCOMPLETE', 'One or more required analyses did not complete successfully')
        if not model_only:
            return finish(2, 'UNKNOWN_NATIVE_TIMING', 'No native timing evidence; polling, recovery limits and scheduler behavior are not modeled faithfully')
        issue = attest(directory, raw, timing_raw, model)
        if issue:
            return finish(2, 'UNKNOWN_COVERAGE', issue)
        return finish(0, 'PASS_SYNTHETIC_MODEL', 'All bounded checks passed under explicitly acknowledged synthetic assumptions only')
    except (ValueError, KeyError, TypeError, OSError, ParseError, RecursionError, AttributeError) as e:
        return finish(2, 'UNKNOWN_OR_INVALID', str(e))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('fixture', type=Path)
    p.add_argument('timing', type=Path)
    p.add_argument('--symmetry', action='store_true')
    p.add_argument('--model-only', action='store_true', help='Synthetic fixture gate only; requires hash-bound coverage.json')
    a = p.parse_args()
    code, r = inspect(a.fixture, a.timing, symmetry=a.symmetry, model_only=a.model_only)
    print(json.dumps(r, indent=2))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
