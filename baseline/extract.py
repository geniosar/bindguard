"""Conservative lexical evidence extractor, not C/C++ semantic analysis."""
import argparse
import json
import re
from pathlib import Path

TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|(?:u8|u|U|L)?"(?:\\.|[^"\\])*"|(?:u|U|L)?\'(?:\\.|[^\'\\])*\'|[A-Za-z_]\w*|\d+[A-Za-z0-9]*|::|->|[^\s]')
CALLS = {'resmgr_attach': (8, 2, 3, 4), 'secpol_resmgr_attach': (10, 3, 4, 5), 'open': (None, 0, None, None), 'ConnectServerInfo': (3, None, None, None)}
FLAGS = {'0': 'default', '_RESMGR_FLAG_BEFORE': 'before', '_RESMGR_FLAG_AFTER': 'after'}


def arguments(tokens, start):
    stack = ['(']
    args = [[]]
    pairs = {')': '(', ']': '[', '}': '{'}
    for tok, _ in tokens[start+1:]:
        if tok in ('(', '[', '{'):
            stack.append(tok)
        elif tok in pairs:
            if not stack or stack.pop() != pairs[tok]:
                return None
            if not stack:
                return args
        elif tok == ',' and len(stack) == 1:
            args.append([])
            continue
        args[-1].append(tok)
    return None


def scan(text, filename='<input>'):
    evidence, limitations = [], []
    if re.search(r'\\\r?\n|\?\?/', text):
        limitations.append('line splicing/trigraphs not interpreted')
    if re.search(r'(?m)^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b', text):
        limitations.append('conditional compilation not evaluated')
    if re.search(r'\b(?:u8|u|U|L)?R"', text):
        limitations.append('C++ raw strings not supported')
    # Keep line offsets; directives are not executable call sites.
    source = re.sub(r'(?m)^\s*#[^\n]*', lambda m: re.sub(r'[^\n]', ' ', m[0]), text)
    tokens = [(m[0], source.count('\n', 0, m.start())+1) for m in TOKEN.finditer(source) if not m[0].startswith(('//', '/*'))]
    for i, (name, line) in enumerate(tokens):
        if name not in CALLS or i+1 >= len(tokens) or tokens[i+1][0] != '(':
            continue
        arity, path_i, type_i, flag_i = CALLS[name]
        args = arguments(tokens, i+1)
        item = {'file': filename, 'line': line, 'api': name, 'status': 'UNRESOLVED', 'reason': None}
        if i and tokens[i-1][0] in ('.', '->', '::'):
            item['reason'] = 'qualified/member call not resolved'
        elif args is None or (arity is not None and len(args) != arity) or (name == 'open' and len(args) not in (2,3)):
            item['reason'] = 'unsupported argument list'
        elif path_i is None:
            item['reason'] = 'identity API occurrence is not proof of enforcement'
        else:
            path = ''.join(args[path_i])
            if len(args[path_i]) != 1 or not re.fullmatch(r'"/dev/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"', path) or any(p in ('.','..') for p in path[1:-1].split('/')):
                item['reason'] = 'nonliteral or unsupported device path'
            elif type_i is not None and args[type_i] != ['_FTYPE_ANY']:
                item['reason'] = 'unsupported file type'
            elif flag_i is not None and (len(args[flag_i]) != 1 or args[flag_i][0] not in FLAGS):
                item['reason'] = 'unsupported registration flags'
            else:
                item.update(status='CANDIDATE', path=path[1:-1], reason=None)
                if flag_i is not None:
                    item['flag'] = FLAGS[args[flag_i][0]]
        evidence.append(item)
    return {'evidence': evidence, 'limitations': limitations, 'semantic_completeness': 'UNKNOWN'}


def verify(spec, mapping, root):
    """Compare reviewed sidecar against lexical evidence. Never infer expected identity."""
    reports = {name: scan((root / file).read_text(), file) for name, file in mapping.items()}
    issues = []
    for name, provider in spec['providers'].items():
        report = reports.get(name, {})
        sites = [x for x in report.get('evidence', []) if x['api'] in ('resmgr_attach','secpol_resmgr_attach')]
        if report.get('limitations') or len(sites) != 1 or not any(x['status']=='CANDIDATE' and x.get('path')==provider['path'] and x.get('flag')==provider['flag'] for x in sites):
            issues.append({'component':name, 'reason':'registration not uniquely corroborated'})
    for client in spec['clients']:
        name=client['component']; report=reports.get(name,{})
        sites=[x for x in report.get('evidence',[]) if x['api']=='open']
        if report.get('limitations') or not sites or any(x['status']!='CANDIDATE' or x.get('path')!=client['path'] for x in sites):
            issues.append({'component':name,'reason':'open paths not corroborated'})
        if client['guard'] != 'none':
            issues.append({'component':name,'reason':'guard requires semantic/manual validation'})
    return {'status':'REVIEW_REQUIRED' if issues else 'LEXICALLY_CORROBORATED_NOT_PROVEN', 'issues':issues, 'sources':reports, 'limitations':['manual component mapping, expected identity, restart targets and guard semantics remain required','macros, wrappers, call targets, build variants and control flow not resolved']}


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('sources',nargs='+',type=Path); a=p.parse_args()
    print(json.dumps([scan(f.read_text(),str(f)) for f in a.sources],indent=2))
