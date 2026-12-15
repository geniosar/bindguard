"""Bounded host-side model, not a QNX emulator. See README."""
import argparse
import itertools
import json
import re
from collections import deque, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from xml.etree import ElementTree as ET

class Unsupported(ValueError):
    pass


def read_slm(text):
    # QNX documentation uses literal SLM prefixes without an xmlns declaration.
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', text, re.I):
        raise Unsupported('External entities/DTD require a separately reviewed flattened input')
    text = re.sub(r'(<\/?)(SLM:)', r'\1', text)
    text = re.sub(r'\s+xmlns:SLM\s*=\s*([\"\']).*?\1', '', text)
    root = ET.fromstring(text)
    if root.tag != 'system':
        raise Unsupported('Expected SLM:system')
    if root.attrib or (root.text or '').strip():
        raise Unsupported('Unsupported system attributes or text')
    out = {}
    for elem in root:
        if elem.tag != 'component':
            raise Unsupported('Only flat component definitions supported: ' + elem.tag)
        if set(elem.attrib) != {'name'} or (elem.text or '').strip() or (elem.tail or '').strip():
            raise Unsupported('Unsupported component attributes or text')
        name = elem.attrib['name']
        if not name or name in out:
            raise ValueError('Duplicate/empty component')
        if any(x.tag not in {'command','args','depend','waitfor','type','repair'} for x in elem):
            raise Unsupported('Unsupported component property: ' + name)
        for child in elem:
            allowed = {'depend': {'state'}, 'waitfor': {'wait'}}.get(child.tag, set())
            if set(child.attrib) - allowed or len(child) or (child.tail or '').strip():
                raise Unsupported('Unsupported attributes or nested content: '+child.tag)
            if child.tag != 'depend' and len(elem.findall(child.tag)) != 1:
                raise Unsupported('Duplicate component property: '+child.tag)
        cmd = elem.find('command')
        if cmd is None or cmd.attrib or not (cmd.text or '').strip():
            raise Unsupported('Only ordinary executable commands supported')
        deps = []
        for d in elem.findall('depend'):
            if d.get('state') not in {'session','stateless'}:
                raise Unsupported('Explicit dependency state required')
            deps.append(((d.text or '').strip(), d.get('state')))
        if len({d for d,_ in deps}) != len(deps):
            raise Unsupported('Duplicate dependency')
        wait = elem.find('waitfor')
        if wait is not None and wait.get('wait','none') not in {'none','pathname'}:
            raise Unsupported('Unsupported wait mode')
        if wait is not None and ((wait.get('wait','none') == 'pathname') != bool((wait.text or '').strip())):
            raise Unsupported('Missing pathname or unexpected wait data')
        repair = elem.find('repair')
        if repair is None or (repair.text or '').strip() != 'restart' or repair.attrib:
            raise Unsupported('Explicit restart repair without backoff required; global SLM defaults are not modeled')
        out[name] = {'deps':deps, 'wait':(wait.text or '').strip() if wait is not None and wait.get('wait')=='pathname' else None, 'type':elem.findtext('type','').strip()}
    validate_graph(out)
    return out


def validate_graph(graph):
    """Kahn traversal: O(vertices + edges), including converging DAGs."""
    remaining = {n: len(g['deps']) for n, g in graph.items()}
    dependents = defaultdict(list)
    for n, g in graph.items():
        for d, _ in g['deps']:
            if d not in graph:
                raise ValueError('Missing dependency '+d)
            dependents[d].append(n)
    queue = deque(n for n, count in remaining.items() if count == 0)
    visited = 0
    while queue:
        n = queue.popleft()
        visited += 1
        for child in dependents[n]:
            remaining[child] -= 1
            if remaining[child] == 0:
                queue.append(child)
    if visited != len(graph):
        raise ValueError('Cyclic dependency')


def accepted(client, provider):
    return provider == client['expected'] or provider in client.get('alternates', ())


def coverage_gaps(model):
    """Conservative policy/contract consistency, not proof of process inventory."""
    paths = {c['path'] for c in model.clients} | {g['wait'] for g in model.graph.values() if g['wait']}
    gaps = []
    for typ, path in sorted(model.attach):
        if path not in paths:
            if any(path.startswith(x.rstrip('/')+'/') or x.startswith(path.rstrip('/')+'/') for x in paths):
                gaps.append(f'Overlapping pathname outside exact-path model: {typ} {path}')
            continue
        components = [n for n in model.names if model.typ(n) == typ]
        if not components:
            gaps.append(f'Unmanaged permitted type: {typ} {path}')
        for n in components:
            if model.providers.get(n, {}).get('path') != path:
                gaps.append(f'Undeclared permitted provider: {n} {path}')
    return gaps


def require_coverage(model):
    gaps = coverage_gaps(model)
    if gaps:
        raise Unsupported("Incomplete provider coverage: " + "; ".join(gaps))


def repair_candidates(graph, policy, spec):
    """Hypothetical edits only. Optional does not imply removable."""
    edits = [('bound', i) for i, c in enumerate(spec['clients']) if c['guard'] != 'bound']
    by_rule = defaultdict(list)
    protected = {p for c in spec['clients'] for p in [c['expected'], *c.get('alternates', [])]}
    for p, v in spec['providers'].items():
        by_rule[graph[p]['type'], v['path']].append(p)
    for rule, names in by_rule.items():
        # Removing a type-wide rule must be explicitly authorized for every
        # affected modeled provider; never remove an accepted provider.
        if (rule in policy[1] and all(n not in protected and spec['providers'][n].get('optional', False)
                and spec['providers'][n].get('allow_remove_attach', False) for n in names)
                and all(n in names for n, g in graph.items() if g['type'] == rule[0])):
            edits.append(('remove_attach', rule))
    return edits


def read_policy(text):
    # Strict exact-path _FTYPE_ANY allow_attach subset, plus channel connect.
    clean = re.sub(r'#[^\n]*','',text)
    if clean.strip() and not clean.rstrip().endswith(';'): raise ValueError('Missing semicolon')
    types, attach, connect = set(), set(), set()
    for stmt in clean.split(';'):
        s=stmt.strip()
        if not s: continue
        m=re.fullmatch(r'type\s+(\w+)',s)
        if m: types.add(m[1]); continue
        m=re.fullmatch(r'allow_attach\s+(\w+)\s+(/[\w./-]+)',s)
        if m and re.fullmatch(r'/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', m[2]) and not any(x in ('.','..') for x in m[2].split('/')):
            attach.add((m[1],m[2])); continue
        m=re.fullmatch(r'allow\s+(\w+)\s+(\w+)\s*:\s*channel\s+connect',s)
        if m: connect.add((m[1],m[2])); continue
        raise Unsupported('Unsupported policy statement: '+s)
    if any(t not in types for t,_ in attach) or any(a not in types or b not in types for a,b in connect):
        raise ValueError('Undeclared security type')
    return types,attach,connect


def validate_spec(spec):
    """Reject ambiguous or out-of-scope sidecars instead of silently dropping data."""
    def keys(obj, required, optional=()):
        if not isinstance(obj, dict) or not set(required) <= set(obj) or set(obj) - set(required) - set(optional):
            raise Unsupported('Invalid or unsupported contract fields')
    def path(value):
        return isinstance(value, str) and bool(re.fullmatch(r'/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', value)) and not any(x in ('.','..') for x in value.split('/'))
    def names(value):
        return isinstance(value,list) and all(isinstance(x,str) and x for x in value) and len(set(value))==len(value)
    keys(spec, ('providers','clients','restart_targets','initial_registration'), ('max_restarts','max_states'))
    if not isinstance(spec['providers'],dict) or not spec['providers'] or not isinstance(spec['clients'],list) or not spec['clients']:
        raise Unsupported('At least one provider and client contract required')
    if not names(spec['restart_targets']) or not spec['restart_targets'] or not names(spec['initial_registration']):
        raise Unsupported('Explicit unique fault targets and initial registration required')
    if any(type(spec[k]) is not int for k in ('max_restarts','max_states') if k in spec):
        raise ValueError('Search bounds must be integers')
    for name, provider in spec['providers'].items():
        keys(provider, ('path','flag'), ('optional','allow_remove_attach'))
        if not isinstance(name,str) or not name or not path(provider['path']) or type(provider.get('optional',False)) is not bool or type(provider.get('allow_remove_attach',False)) is not bool:
            raise Unsupported('Invalid provider contract')
    for client in spec['clients']:
        keys(client, ('component','path','expected','guard'), ('alternates',))
        if not names(client.get('alternates',[])) or client['expected'] in client.get('alternates',[]):
            raise Unsupported('Invalid alternate providers')
        if client.get('alternates') and client['guard']=='ready':
            raise Unsupported('Ready guard with alternate providers is not modeled')
        if not path(client['path']) or any(not isinstance(client[k],str) or not client[k] for k in ('component','expected','guard')):
            raise Unsupported('Invalid client contract')


@dataclass(frozen=True)
class State:
    phase: tuple  # 0 stopped, 1 launched, 2 ready
    order: tuple  # registration order, one exact-path registration per provider
    fd: tuple     # provider name or empty, binding persists until close/server stop
    checked: tuple
    faults: int


class Model:
    def __init__(self, graph, policy, spec):
        validate_spec(spec)
        validate_graph(graph)
        self.graph=graph; self.types,self.attach,self.connect=policy
        self.names=tuple(sorted(graph)); self.idx={n:i for i,n in enumerate(self.names)}
        self.providers=spec['providers']; self.clients=tuple(spec['clients']); self.faults=tuple(spec['restart_targets'])
        self.bound=spec.get('max_restarts',2); self.cap=spec.get('max_states',100000)
        self.order=tuple(spec['initial_registration'])
        self.session_children=defaultdict(list)
        for n,g in graph.items():
            for d,mode in g['deps']:
                if mode=='session': self.session_children[d].append(n)
        if not 0<=self.bound<=3 or not 1<=self.cap<=250000: raise ValueError('Invalid search bounds')
        if any(graph[n]['type'] not in self.types for n in self.names): raise Unsupported('All component types must be explicit and declared')
        if set(self.order)!=set(self.providers) or len(self.order)!=len(self.providers): raise ValueError('Invalid registration order')
        if not set(self.providers)|set(self.faults) <= set(self.names): raise ValueError('Unknown provider/restart target')
        if len({c['component'] for c in self.clients})!=len(self.clients): raise Unsupported('One contract per client in this spike')
        for p,v in self.providers.items():
            if v['flag'] not in ('before','default','after') or not v['path'].startswith('/'): raise ValueError('Invalid provider')
        for c in self.clients:
            if c['component'] not in self.idx or c['expected'] not in self.providers or c['guard'] not in ('none','ready','bound'): raise ValueError('Invalid contract')
            if any(p not in self.providers or c['path']!=self.providers[p]['path'] for p in [c['expected'], *c.get('alternates', [])]): raise ValueError('Accepted provider path mismatch')
        if any(g['wait'] and g['wait'] not in {v['path'] for v in self.providers.values()} for g in graph.values()): raise Unsupported('Unknown external readiness path')

    def typ(self,n): return self.graph[n]['type']
    def can_attach(self,p): return (self.typ(p),self.providers[p]['path']) in self.attach
    def resolve(self, order, path):
        return [p for f in ('before','default','after') for p in (order if f=='before' else order[::-1]) if self.providers[p]['path']==path and self.providers[p]['flag']==f]
    def stop_set(self,target):
        stop={target}; queue=deque([target])
        while queue:
            for n in self.session_children[queue.popleft()]:
                if n not in stop:
                    stop.add(n); queue.append(n)
        return stop
    def initial(self):
        order=tuple(p for p in self.order if self.can_attach(p))
        # Baseline fixture explicitly assumes all components initially ready;
        # check readiness exists and normal expected connectivity separately.
        if any(g['wait'] and not self.resolve(order,g['wait']) for g in self.graph.values()): raise Unsupported('Initial readiness not achievable in fixture')
        return State((2,)*len(self.names),order,('',)*len(self.clients),(False,)*len(self.clients),0)
    def boot(self):
        return State((0,)*len(self.names),(),('',)*len(self.clients),(False,)*len(self.clients),0)

    @staticmethod
    def slot(t,i,x): return t[:i]+(x,)+t[i+1:]
    def successors(self,s):
        for target in self.faults:
            if s.faults>=self.bound or s.phase[self.idx[target]]==0: continue
            stop=self.stop_set(target)
            yield 'restart '+target+'; stopped '+','.join(sorted(stop)),State(tuple(0 if n in stop else s.phase[self.idx[n]] for n in self.names),tuple(p for p in s.order if p not in stop),tuple('' if c['component'] in stop or s.fd[i] in stop else s.fd[i] for i,c in enumerate(self.clients)),tuple(False if c['component'] in stop else s.checked[i] for i,c in enumerate(self.clients)),s.faults+1)
        for n in self.names:
            i=self.idx[n]; g=self.graph[n]
            if s.phase[i]==0 and all(s.phase[self.idx[d]]==2 for d,_ in g['deps']):
                yield 'launch '+n,replace(s,phase=self.slot(s.phase,i,1))
            if s.phase[i]>0 and n in self.providers and n not in s.order and self.can_attach(n):
                yield 'attach '+n,replace(s,order=s.order+(n,))
            if s.phase[i]==1 and (g['wait'] is None or self.resolve(s.order,g['wait'])):
                yield 'ready '+n,replace(s,phase=self.slot(s.phase,i,2))
        for i,c in enumerate(self.clients):
            if s.phase[self.idx[c['component']]]==0: continue
            if not s.fd[i]:
                if c['guard']=='ready' and not s.checked[i] and c['expected'] in s.order:
                    yield 'check '+c['expected'],replace(s,checked=self.slot(s.checked,i,True))
                providers=self.resolve(s.order,c['path'])
                # All registrations accept normal opens. Access denial stops resolution
                # in this abstraction; no assumption of fallback after EACCES.
                if providers and (c['guard']!='ready' or s.checked[i]):
                    p=providers[0]
                    if (self.typ(c['component']),self.typ(p)) in self.connect:
                        yield f"{c['component']} open -> {p}",replace(s,fd=self.slot(s.fd,i,p),checked=self.slot(s.checked,i,False))
            else:
                p=s.fd[i]
                yield f"{c['component']} close {p}",replace(s,fd=self.slot(s.fd,i,''))
    def violations(self,s):
        return [f"{c['component']} publish data from {s.fd[i]} (expected {c['expected']})" for i,c in enumerate(self.clients) if s.fd[i] and not accepted(c,s.fd[i]) and c['guard']!='bound']
    def normal_connectivity(self,s):
        return all((p:=self.resolve(s.order,c['path'])) and accepted(c,p[0]) and (self.typ(c['component']),self.typ(p[0])) in self.connect for c in self.clients)
    def check(self, *, boot=False):
        require_coverage(self)
        start=self.boot() if boot else self.initial(); seen={start}; q=deque([(start,())]); first=None; stable_blocked=False; stable_trace=None; cutoff=False
        while q:
            s,trace=q.popleft()
            v=self.violations(s)
            if v and first is None: first=trace+(v[0],)
            if all(p==2 for p in s.phase) and all(p in s.order for p in self.providers if self.can_attach(p)) and not self.normal_connectivity(s):
                stable_blocked=True
                if stable_trace is None: stable_trace=trace
            for label,t in self.successors(s):
                if t in seen: continue
                if len(seen)>=self.cap: cutoff=True;continue
                seen.add(t);q.append((t,trace+(label,)))
        return {'status':'COUNTEREXAMPLE' if first else 'UNKNOWN_LIMIT' if cutoff else 'NO_COUNTEREXAMPLE_IN_MODEL','states':len(seen),'truncated':cutoff,'counterexample':first,'initial_connectivity':self.normal_connectivity(start),'stable_connectivity_regression':stable_blocked,'stable_connectivity_trace':stable_trace,'start':'cold_boot' if boot else 'ready'}


def analyze(graph,policy,spec):
    model=Model(graph,policy,spec)
    base=model.check(); cold=model.check(boot=True)
    # Search only declared candidate edits; never claim global optimality.
    candidates=repair_candidates(graph,policy,spec); fixes=[]; tried=0
    if len(candidates)>10: raise Unsupported('Too many repair candidates')
    if any(r['status']=='COUNTEREXAMPLE' or r['stable_connectivity_regression'] for r in (base,cold)):
        for k in range(1,len(candidates)+1):
            for edits in itertools.combinations(candidates,k):
                updated=json.loads(json.dumps(spec)); attach=set(policy[1])
                for kind,value in edits:
                    if kind=='bound': updated['clients'][value]['guard']='bound'
                    else: attach.discard(value)
                tried+=1
                try: result=Model(graph,(policy[0],attach,policy[2]),updated).check()
                except Unsupported: continue
                if result['status']=='NO_COUNTEREXAMPLE_IN_MODEL' and result['initial_connectivity'] and not result['stable_connectivity_regression']:
                    from availability import repair_is_viable
                    if repair_is_viable(Model(graph,(policy[0],attach,policy[2]),updated)):
                        fixes.append({'edits':edits,'result':result,'scope':'hypothetical bounded-model edit only'})
            if fixes: break
    return {'baseline':base,'cold_boot':cold,'candidates_tested':tried,'minimum_cardinality_fixes':fixes,'scope':'hypothetical bounded model; use gate.py for combined verdict'}


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);p.add_argument('policy',type=Path);p.add_argument('contracts',type=Path);a=p.parse_args()
    try: r=analyze(read_slm(a.xml.read_text()),read_policy(a.policy.read_text()),json.loads(a.contracts.read_text()))
    except (Unsupported,ValueError,KeyError,ET.ParseError) as e: r={'status':'UNKNOWN_OR_INVALID','reason':str(e)}
    print(json.dumps(r,indent=2))

if __name__=='__main__': main()
