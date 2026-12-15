"""Discrete-time, bounded recovery episode exploration. Not a QNX scheduler.
One modeled ordinary action per tick; detection and crash are separate events.
All time assumptions are supplied explicitly. See V6 documentation.
"""
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
import argparse
import itertools
import json
from check import Model, Unsupported, read_slm, read_policy, accepted, repair_candidates, require_coverage


@dataclass(frozen=True)
class Timing:
    tick_ms: int
    deadline_ms: int
    detect_ticks: int
    backoff_ticks: int
    max_idle_ticks: int
    max_faults: int
    max_states: int
    fault_window_ticks: int = 0  # 0 = no additional-fault window restriction

    def __post_init__(self):
        if any(type(v) is not int for v in vars(self).values()):
            raise ValueError('Timing parameters must be integers')
        if not (1 <= self.tick_ms <= 100000 and 1 <= self.deadline_ms <= 1000000
                and self.deadline_ms % self.tick_ms == 0
                and 1 <= self.deadline_ms // self.tick_ms <= 1000
                and 0 <= self.detect_ticks <= 1000 and 0 <= self.backoff_ticks <= 1000
                and 0 <= self.max_idle_ticks <= 1000 and 1 <= self.max_faults <= 3
                and 1 <= self.max_states <= 250000
                and 0 <= self.fault_window_ticks <= self.horizon):
            raise ValueError('Invalid timing/search bounds or nonintegral deadline')

    @property
    def horizon(self):
        return self.deadline_ms // self.tick_ms


@dataclass(frozen=True)
class TimedState:
    base: object
    tick: int
    pending: tuple  # detection due tick, -1 means no pending notification
    release: tuple  # backoff release tick for each component
    idle: int = 0


class TimedModel:
    def __init__(self, model, timing):
        require_coverage(model)
        self.model, self.timing = model, timing
        if not model.faults:
            raise ValueError('At least one crash target required')
        if not model.clients:
            raise ValueError('At least one client contract required')
        if not model.normal_connectivity(model.initial()):
            raise Unsupported('Timing requires a correctly connected initial state')
        if any(not model.can_attach(p) for p,v in model.providers.items() if not v.get('optional',False)):
            raise Unsupported('Required provider cannot attach initially')

    def initial(self):
        m=self.model
        b=replace(m.initial(),fd=tuple(m.resolve(m.initial().order,c['path'])[0] for c in m.clients))
        return TimedState(b,0,(-1,)*len(m.names),(0,)*len(m.names))

    def stop(self,b,names):
        m=self.model
        return replace(b, phase=tuple(0 if n in names else b.phase[m.idx[n]] for n in m.names),
            order=tuple(p for p in b.order if p not in names),
            fd=tuple('' if c['component'] in names or b.fd[i] in names else b.fd[i] for i,c in enumerate(m.clients)),
            checked=tuple(False if c['component'] in names else b.checked[i] for i,c in enumerate(m.clients)))

    def crash(self,s,target):
        m=self.model; i=m.idx[target]
        b=replace(self.stop(s.base,{target}),faults=s.base.faults+1)
        return replace(s,base=b,pending=m.slot(s.pending,i,s.tick+self.timing.detect_ticks))

    def goal(self,s):
        m=self.model; b=s.base
        return (all(p==2 for p in b.phase) and all(x<0 for x in s.pending)
                and all(accepted(c,b.fd[i]) for i,c in enumerate(m.clients)) and m.normal_connectivity(b)
                and all(p in b.order for p in m.providers if m.can_attach(p)))

    def due(self,s):
        m=self.model
        # All due notifications processed before ordinary actions at this boundary.
        due=[i for i,x in enumerate(s.pending) if 0<=x<=s.tick]
        if not due: return None
        stop=set().union(*(m.stop_set(m.names[i]) for i in due))
        release=list(s.release); pending=list(s.pending)
        for i in due:
            pending[i]=-1
            release[i]=max(release[i],s.tick+self.timing.backoff_ticks)
        return ('detect '+','.join(m.names[i] for i in due)+'; stop '+','.join(sorted(stop)),
                replace(s,base=self.stop(s.base,stop),pending=tuple(pending),release=tuple(release)))

    def actions(self,s):
        m=self.model
        # V3 provides the ordinary transitions. Controlled restart is replaced by
        # the separate crash/detect/backoff sequence. A healthy connection stays open;
        # a bound guard rejects a wrong connection and may close it to retry.
        for label,b in m.successors(s.base):
            if b.faults!=s.base.faults: continue
            if label.startswith('launch '):
                i=m.idx[label[7:]]
                if s.pending[i]>=0 or s.release[i]>s.tick: continue
            if ' close ' in label:
                i=next(i for i,(a,z) in enumerate(zip(s.base.fd,b.fd)) if a!=z)
                c=m.clients[i]
                if c['guard']!='bound' or accepted(c,s.base.fd[i]): continue
            yield label,b

    def successors(self,s):
        m=self.model; t=self.timing
        if (event:=self.due(s)) is not None:
            yield event; return
        # Faults are allowed at tick boundaries before recovery, including during
        # earlier recovery; total budget counts the initial crash.
        if s.base.faults<t.max_faults and (not t.fault_window_ticks or s.tick<=t.fault_window_ticks):
            for n in m.faults:
                if s.base.phase[m.idx[n]]>0:
                    yield 'crash '+n,self.crash(s,n)
        if s.tick>=t.horizon: return
        actions=list(self.actions(s))
        for label,b in actions:
            yield label,replace(s,base=b,tick=s.tick+1,idle=0)
        if not actions or s.idle<t.max_idle_ticks:
            yield 'idle',replace(s,tick=s.tick+1,idle=s.idle+1 if actions else 0)

    def check(self, *, symmetry=False):
        m=self.model;t=self.timing
        from symmetry import TimedQuotient
        quotient=TimedQuotient(m) if symmetry else None
        key=quotient.key if quotient else lambda s:s
        start=self.initial(); prev={}; seen=set() if quotient and quotient.groups else None; q=deque(); truncated=False
        def add(s,parent,label):
            nonlocal truncated
            k=key(s) if seen is not None else s
            if k in (seen if seen is not None else prev): return
            if len(prev)>=t.max_states: truncated=True; return
            if seen is not None: seen.add(k)
            # Retain the actual representative and concrete parent chain.
            # Canonicalizing only the visited key preserves replayable witnesses.
            prev[s]=(parent,label);q.append(s)
        for n in m.faults: add(self.crash(start,n),None,'crash '+n)
        def trace(s):
            out=[]
            while s is not None:
                parent,label=prev[s]
                out.append({'time_ms':s.tick*t.tick_ms,'event':label})
                s=parent
            return list(reversed(out))
        unsafe=None; missed=None; recovered=[]; goals=0
        while q:
            s=q.popleft()
            if (v:=m.violations(s.base)) and unsafe is None:
                unsafe=trace(s)+[{'time_ms':s.tick*t.tick_ms,'event':v[0]}]
            if self.goal(s):
                recovered.append(s.tick*t.tick_ms);goals+=1;continue
            if s.tick==t.horizon:
                # A due notification cannot make an unrecovered state a goal;
                # it only stops processes. No ordinary actions fit after deadline.
                if missed is None: missed=trace(s)
                continue
            for label,z in self.successors(s): add(z,s,label)
        result={'safety':'COUNTEREXAMPLE' if unsafe else 'UNKNOWN_LIMIT' if truncated else 'NO_COUNTEREXAMPLE_IN_EPISODE_MODEL',
                'deadline':'DEADLINE_COUNTEREXAMPLE' if missed else 'UNKNOWN_LIMIT' if truncated else 'ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE',
                'states':len(prev),'truncated':truncated,'goal_states':goals,
                'earliest_observed_goal_ms':min(recovered,default=None),'latest_observed_goal_ms':max(recovered,default=None),
                'safety_trace':unsafe,'deadline_trace':missed,'assumptions':vars(t),'scope':'synthetic first recovery episode only; no runtime deadline guarantee','native_timing':'NOT_VALIDATED'}
        if symmetry:
            result['reduction']={'method':'passive_leaf_symmetry', 'groups':[[m.names[i] for i in g] for g in quotient.groups], 'state_counts':'equivalence classes'}
        return result


def evaluate(graph,policy,spec,timing, *, symmetry=False):
    baseline=TimedModel(Model(graph,policy,spec),timing).check(symmetry=symmetry)
    result={'baseline':baseline,'candidates_tested':0,'fixes':[]}
    if baseline['safety']!='COUNTEREXAMPLE' and baseline['deadline']!='DEADLINE_COUNTEREXAMPLE': return result
    edits=repair_candidates(graph,policy,spec)
    if len(edits)>10: raise Unsupported('Too many repair candidates')
    for k in range(1,len(edits)+1):
        for combination in itertools.combinations(edits,k):
            modified=json.loads(json.dumps(spec));attach=set(policy[1]);result['candidates_tested']+=1
            for kind,value in combination:
                if kind=='bound': modified['clients'][value]['guard']='bound'
                else: attach.discard(value)
            try: r=TimedModel(Model(graph,(policy[0],attach,policy[2]),modified),timing).check(symmetry=symmetry)
            except Unsupported: continue
            if r['safety']=='NO_COUNTEREXAMPLE_IN_EPISODE_MODEL' and r['deadline']=='ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE':
                from availability import repair_is_viable
                if repair_is_viable(Model(graph,(policy[0],attach,policy[2]),modified)):
                    result['fixes'].append({'edits':combination,'result':r,'scope':'hypothetical synthetic edit only'})
        if result['fixes']: break
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('fixture',type=Path);p.add_argument('timing',type=Path);p.add_argument('--symmetry',action='store_true');a=p.parse_args();f=a.fixture
    try:
        r=evaluate(read_slm((f/'slm.xml').read_text()),read_policy((f/'policy.txt').read_text()),json.loads((f/'contracts.json').read_text()),Timing(**json.loads(a.timing.read_text())), symmetry=a.symmetry)
    except (Unsupported,ValueError,KeyError,TypeError) as e:
        print(json.dumps({'status':'UNKNOWN_OR_INVALID','reason':str(e)},indent=2));return 2
    print(json.dumps(r,indent=2));return 0

if __name__=='__main__': raise SystemExit(main())
