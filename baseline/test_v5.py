import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from ast_extract import scan_ast
from check import Model, read_slm, read_policy
from availability import recoverability, evaluate
from review_ast import review

ROOT=Path(__file__).parent
AST=ROOT/'fixtures/ast'
C=json.loads((AST/'constants.json').read_text())

def load(name='a'):
    d=ROOT/'fixtures'/name
    return read_slm((d/'slm.xml').read_text()),read_policy((d/'policy.txt').read_text()),json.loads((d/'contracts.json').read_text())

@unittest.skipUnless(shutil.which('clang'),'clang not installed')
class AstTests(unittest.TestCase):
    def scan(self, code, suffix='.c', defines=()):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/('test'+suffix); p.write_text(code)
            shutil.copy(AST/'research_api.h',Path(d)/'research_api.h')
            return scan_ast(p,C,defines=defines)
    def test_macro_concatenation(self):
        e=scan_ast(AST/'physical.c',C)['evidence'][0]
        self.assertEqual((e['path'],e['flag'],e['line']),('/dev/sensor','before',4))
    def test_secpol(self):
        e=scan_ast(AST/'sim.c',C)['evidence'][0];self.assertEqual((e['api'],e['flag']),('secpol_resmgr_attach','after'))
    def test_cpp(self):
        self.assertEqual(scan_ast(AST/'control.cpp',C)['evidence'][0]['path'],'/dev/sensor')
    def test_preprocessor(self):
        code='#include "research_api.h"\nint f(){\n#ifdef ALT\nreturn open("/dev/alt",0);\n#else\nreturn open("/dev/base",0);\n#endif\n}'
        self.assertEqual(self.scan(code)['evidence'][0]['path'],'/dev/base')
        self.assertEqual(self.scan(code,defines=['ALT'])['evidence'][0]['path'],'/dev/alt')
    def test_dynamic(self):
        self.assertEqual(self.scan('#include "research_api.h"\nint f(char*p){return open(p,0);}')['evidence'][0]['status'],'UNRESOLVED')
    def test_bad_compile(self):
        self.assertEqual(self.scan('int f(){ return missing(); }')['status'],'UNKNOWN')
    def test_indirect(self):
        r=self.scan('#include "research_api.h"\nint f(){int (*p)(const char*,int,...)=open;return p("/dev/a",0);}')
        self.assertEqual(r['evidence'],[]); self.assertGreater(r['unresolved_indirect_or_header_calls'],0)
    def test_fake(self):
        r=self.scan('int open(const char*p,int f){return 0;} int g(){return open("/dev/a",0);}')
        self.assertEqual(r['evidence'][0]['status'],'UNRESOLVED')
    def test_namespace(self):
        r=self.scan('namespace fake { int open(const char*,int); } int f(){return fake::open("/dev/a",0);}',suffix='.cpp')
        self.assertEqual(r['evidence'][0]['status'],'UNRESOLVED')
    def test_extra_flags(self):
        r=self.scan('#include "research_api.h"\nint f(){return resmgr_attach(0,0,"/dev/a",_FTYPE_ANY,96,0,0,0);}')
        self.assertEqual(r['evidence'][0]['status'],'UNRESOLVED')
    def test_integration(self):
        r=review(ROOT/'fixtures/a',AST,json.loads((AST/'mapping.json').read_text()),C)
        self.assertEqual(r['status'],'MODEL_RESULT_ONLY');self.assertEqual(r['model']['baseline']['status'],'COUNTEREXAMPLE')
    def test_integration_missing(self):
        r=review(ROOT/'fixtures/a',AST,{'physical':'physical.c'},C)
        self.assertEqual(r['status'],'UNKNOWN');self.assertIsNone(r['model'])

class RecoveryTests(unittest.TestCase):
    def test_two_fixtures(self):
        for name in ('a','b'):
            r=evaluate(*load(name));self.assertTrue(r['fixes'])
            self.assertTrue(all(f['recoverability']['unrecoverable_states']==0 for f in r['fixes']))
    def test_limit(self):
        g,p,s=load();s['max_states']=1
        self.assertEqual(recoverability(Model(g,p,s))['status'],'UNKNOWN_LIMIT')
    def test_safe_but_unavailable(self):
        g,p,s=load();s['providers']['sim']['flag']='before';s['clients'][0]['guard']='bound'
        m=Model(g,p,s);self.assertEqual(m.check()['status'],'NO_COUNTEREXAMPLE_IN_MODEL')
        r=recoverability(m);self.assertEqual(r['status'],'UNRECOVERABLE_STATE_IN_MODEL');self.assertTrue(r['counterexample'])
    def test_repair_filters(self):
        g,p,s=load();s['providers']['sim']['flag']='before'
        r=evaluate(g,p,s);self.assertEqual(len(r['fixes']),1);self.assertEqual(r['fixes'][0]['edits'][0][0],'remove_attach')
    def test_wrong_registration_initial(self):
        g,p,s=load();s['providers']['physical']['flag']='after';s['providers']['sim']['flag']='before'
        self.assertEqual(recoverability(Model(g,p,s))['counterexample'],[])

if __name__=='__main__':unittest.main()
