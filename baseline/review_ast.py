"""Corroborate reviewed model inputs with host AST evidence; no safety certification."""
import argparse
import json
from pathlib import Path
from ast_extract import scan_ast
from availability import evaluate
from check import read_policy, read_slm


def review(directory, source_directory, mapping, constants):
    spec=json.loads((directory/'contracts.json').read_text())
    reports={name:scan_ast(source_directory/file,constants) for name,file in mapping.items()}
    issues=[]
    for name,provider in spec['providers'].items():
        r=reports.get(name,{})
        sites=[e for e in r.get('evidence',[]) if e['api'] in ('resmgr_attach','secpol_resmgr_attach')]
        if r.get('status')!='AST_EVIDENCE_ONLY' or r.get('unresolved_indirect_or_header_calls') or len(sites)!=1 or sites[0].get('status')!='AST_CANDIDATE' or sites[0].get('path')!=provider['path'] or sites[0].get('flag')!=provider['flag']:
            issues.append(f'{name}: registration not corroborated')
    for c in spec['clients']:
        r=reports.get(c['component'],{})
        sites=[e for e in r.get('evidence',[]) if e['api']=='open']
        if r.get('status')!='AST_EVIDENCE_ONLY' or r.get('unresolved_indirect_or_header_calls') or not sites or any(e.get('status')!='AST_CANDIDATE' or e.get('path')!=c['path'] for e in sites) or c['guard']!='none':
            issues.append(f"{c['component']}: open or guard not corroborated")
    result={'status':'UNKNOWN' if issues else 'MODEL_RESULT_ONLY','issues':issues,'source_evidence':reports,'model':None}
    if not issues:
        result['model']=evaluate(read_slm((directory/'slm.xml').read_text()),read_policy((directory/'policy.txt').read_text()),spec)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('fixture',type=Path);p.add_argument('sources',type=Path);a=p.parse_args()
    print(json.dumps(review(a.fixture,a.sources,json.loads((a.sources/'mapping.json').read_text()),json.loads((a.sources/'constants.json').read_text())),indent=2))
