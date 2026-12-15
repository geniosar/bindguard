"""Bounded recoverability: AG EF joint correct bindings if no more faults occur.
Existential recovery paths, not fairness, timing or functional availability proof.
"""
from collections import deque, defaultdict
from check import Model, analyze, Unsupported, accepted, repair_candidates, require_coverage
import json
import itertools


def recoverability(model, *, boot=False):
    require_coverage(model)
    start=model.boot() if boot else model.initial(); prev={start:None}; q=deque([start]); reverse=defaultdict(list); goals=set(); cutoff=False
    while q:
        s=q.popleft()
        if all(p==2 for p in s.phase) and all(accepted(c,s.fd[i]) for i,c in enumerate(model.clients)) and model.normal_connectivity(s) and all(p in s.order for p,v in model.providers.items() if model.can_attach(p) or not v.get('optional',False)):
            goals.add(s)
        for label,t in model.successors(s):
            if t not in prev:
                if len(prev)>=model.cap:
                    cutoff=True; continue
                prev[t]=(s,label); q.append(t)
            if t.faults==s.faults:
                reverse[t].append(s)
    reachable=set(goals); q=deque(goals)
    while q:
        for p in reverse[q.popleft()]:
            if p not in reachable:
                reachable.add(p); q.append(p)
    bad=next((s for s in prev if s not in reachable),None)
    trace=[]
    if bad is not None and not cutoff:
        while prev[bad] is not None:
            bad,label=prev[bad]; trace.append(label)
    return {'status':'UNKNOWN_LIMIT' if cutoff else 'UNRECOVERABLE_STATE_IN_MODEL' if bad is not None else 'RECOVERY_PATH_EXISTS_FROM_EVERY_STATE_IN_MODEL', 'states':len(prev),'goal_states':len(goals),'unrecoverable_states':None if cutoff else len(prev)-len(reachable),'counterexample':None if cutoff or bad is None else list(reversed(trace))}


def repair_is_viable(model):
    """A hypothetical edit must survive both structural roots, not just one episode."""
    for boot in (False, True):
        safety = model.check(boot=boot)
        if (safety['status'] != 'NO_COUNTEREXAMPLE_IN_MODEL' or safety['truncated']
                or safety['stable_connectivity_regression']):
            return False
        if recoverability(model, boot=boot)['status'] != 'RECOVERY_PATH_EXISTS_FROM_EVERY_STATE_IN_MODEL':
            return False
    return True


def evaluate(graph,policy,spec):
    # Preserve V3 results; independently enumerate candidate repairs so a rejected
    # minimum edit set doesn't prevent checking larger candidate sets.
    baseline=Model(graph,policy,spec)
    result={'baseline':baseline.check(),'recoverability':recoverability(baseline),
            'cold_boot':{'safety':baseline.check(boot=True),'recoverability':recoverability(baseline,boot=True)},
            'fixes':[],'candidates_tested':0,'scope':'hypothetical bounded model; use gate.py for combined verdict'}
    edits=repair_candidates(graph,policy,spec)
    if len(edits)>10: raise Unsupported('Too many repair candidates')
    if not any(r['status']=='COUNTEREXAMPLE' or r['stable_connectivity_regression'] for r in (result['baseline'],result['cold_boot']['safety'])) and not any(r['status']=='UNRECOVERABLE_STATE_IN_MODEL' for r in (result['recoverability'],result['cold_boot']['recoverability'])):
        return result
    for k in range(1,len(edits)+1):
        for combination in itertools.combinations(edits,k):
            modified=json.loads(json.dumps(spec)); attach=set(policy[1]); result['candidates_tested']+=1
            for kind,value in combination:
                if kind=='bound': modified['clients'][value]['guard']='bound'
                else: attach.discard(value)
            try:
                model=Model(graph,(policy[0],attach,policy[2]),modified)
                safety=model.check(); recovery=recoverability(model)
            except Unsupported:
                continue
            if safety['status']=='NO_COUNTEREXAMPLE_IN_MODEL' and safety['initial_connectivity'] and not safety['stable_connectivity_regression'] and recovery['status']=='RECOVERY_PATH_EXISTS_FROM_EVERY_STATE_IN_MODEL' and repair_is_viable(model):
                result['fixes'].append({'edits':combination,'safety':safety,'recoverability':recovery,'scope':'hypothetical bounded-model edit only'})
        if result['fixes']: break
    return result


if __name__=='__main__':
    import argparse
    from pathlib import Path
    from check import read_slm,read_policy
    p=argparse.ArgumentParser();p.add_argument('fixture',type=Path);a=p.parse_args();f=a.fixture
    print(json.dumps(evaluate(read_slm((f/'slm.xml').read_text()),read_policy((f/'policy.txt').read_text()),json.loads((f/'contracts.json').read_text())),indent=2))
