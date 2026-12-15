"""Clang JSON AST call-site evidence; no interprocedural or runtime proof."""
import argparse
import json
import re
import subprocess
from pathlib import Path
from extract import CALLS


def walk(node):
    yield node
    for child in node.get('inner', []):
        yield from walk(child)


def unwrap(node):
    while node.get('kind') in {'ImplicitCastExpr', 'ParenExpr'} and len(node.get('inner', [])) == 1:
        # Do not erase an integral conversion unless the literal is handled below.
        node = node['inner'][0]
    return node


def integer(node):
    # Restricted to nonnegative int literals (including preprocessed macros),
    # where conversion to the API's integer arguments preserves the value.
    node = unwrap(node)
    if node.get('kind') == 'IntegerLiteral':
        value = int(node['value'])
        if 0 <= value <= 2147483647:
            return value
    return None


def scan_ast(source, constants, clang='clang', defines=()):
    source = Path(source).resolve()
    raw = source.read_bytes()
    if len(raw) > 2_000_000:
        return {'status':'UNKNOWN', 'reason':'source too large', 'evidence':[]}
    if set(constants) != {'any','before','after'} or any(type(v) is not int or v < 0 or v > 2147483647 for v in constants.values()) or len({0,constants['before'],constants['after']}) != 3:
        raise ValueError('Explicit reviewed file-type and flag constants required')
    if any(not re.fullmatch(r'[A-Za-z_]\w*(?:=[A-Za-z0-9_]+)?', d) for d in defines):
        raise ValueError('Unsupported define')
    cmd = [clang, '-fsyntax-only', '-Xclang', '-ast-dump=json', *['-D'+d for d in defines], str(source)]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=20)
        if proc.returncode:
            return {'status':'UNKNOWN', 'reason':'clang failed', 'diagnostics':proc.stderr.decode(errors='replace')[:4000], 'evidence':[]}
        tree = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return {'status':'UNKNOWN', 'reason':str(exc), 'evidence':[]}
    nodes = list(walk(tree))
    definitions = {n.get('name') for n in nodes if n.get('kind') == 'FunctionDecl' and any(c.get('kind') == 'CompoundStmt' for c in n.get('inner',[]))}
    non_global = set()
    def contexts(node, nested=False):
        nested = nested or node.get('kind') in {'NamespaceDecl','CXXRecordDecl','RecordDecl','FunctionDecl'}
        for child in node.get('inner', []):
            if nested and child.get('kind')=='FunctionDecl':
                non_global.add(child.get('id'))
            contexts(child,nested)
    contexts(tree)
    evidence = []
    unknown_calls = 0
    for n in nodes:
        if n.get('kind') not in {'CallExpr','CXXMemberCallExpr','CXXOperatorCallExpr'} or not n.get('inner'):
            continue
        callee = unwrap(n['inner'][0])
        decl = callee.get('referencedDecl',{})
        name = decl.get('name')
        if callee.get('kind') != 'DeclRefExpr' or decl.get('kind') != 'FunctionDecl':
            unknown_calls += 1
            continue
        if name not in CALLS:
            continue
        loc = n.get('range',{}).get('begin',{})
        loc = loc.get('expansionLoc',loc)
        # Header call sites require a separate TU/source review; don't mislabel them.
        if loc.get('includedFrom') or ('file' in loc and Path(loc['file']).resolve() != source) or 'offset' not in loc or not 0 <= loc['offset'] < len(raw):
            unknown_calls += 1
            continue
        item = {'file':source.name, 'line':raw.count(b'\n',0,loc['offset'])+1, 'api':name,'status':'UNRESOLVED'}
        evidence.append(item)
        args = n['inner'][1:]
        arity,path_i,type_i,flag_i = CALLS[name]
        if decl.get('id') in non_global:
            item['reason']='non-global function declaration'
        elif name in definitions:
            item['reason']='same-named function defined in translation unit'
        elif path_i is None:
            item['reason']='identity API is not evidence of enforcement'
        elif (arity is not None and len(args)!=arity) or (name=='open' and len(args) not in (2,3)):
            item['reason']='unsupported arity'
        else:
            path = unwrap(args[path_i])
            value = path.get('value','')
            if path.get('kind')!='StringLiteral' or not re.fullmatch(r'"/dev/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*"', value) or any(p in ('.','..') for p in value[1:-1].split('/')):
                item['reason']='nonliteral or unsupported device path'
            elif type_i is not None and integer(args[type_i])!=constants['any']:
                item['reason']='unsupported file type'
            elif flag_i is not None and integer(args[flag_i]) not in (0,constants['before'],constants['after']):
                item['reason']='unsupported flags'
            else:
                item.update(status='AST_CANDIDATE',path=value[1:-1])
                if flag_i is not None:
                    item['flag']={0:'default',constants['before']:'before',constants['after']:'after'}[integer(args[flag_i])]
    return {'status':'AST_EVIDENCE_ONLY','evidence':evidence,'unresolved_indirect_or_header_calls':unknown_calls,'semantic_completeness':'UNKNOWN','defines':list(defines),'constants':constants,'limitations':['single host translation unit; API declaration provenance and actual QNX ABI not established','call presence does not prove reachability, success, identity enforcement or complete source coverage']}


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('source',type=Path); p.add_argument('--constants',type=Path,required=True); p.add_argument('-D',action='append',default=[]); a=p.parse_args()
    print(json.dumps(scan_ast(a.source,json.loads(a.constants.read_text()),defines=a.D),indent=2))
