import json
import unittest
from pathlib import Path
from check import Model, Unsupported, analyze, read_slm, read_policy


def fixture(n):
    p=Path(__file__).parent/'fixtures'/n
    return read_slm((p/'slm.xml').read_text()),read_policy((p/'policy.txt').read_text()),json.loads((p/'contracts.json').read_text())


class Tests(unittest.TestCase):
    def test_a(self):
        g,p,s=fixture('a'); r=analyze(g,p,s)
        self.assertEqual(r['baseline']['status'],'COUNTEREXAMPLE')
        self.assertEqual(len(r['minimum_cardinality_fixes']),2)
        self.assertIn('ready physical',r['baseline']['counterexample'])

    def test_b(self):
        g,p,s=fixture('b'); r=analyze(g,p,s)
        self.assertEqual(r['baseline']['status'],'COUNTEREXAMPLE')
        self.assertEqual(len(r['minimum_cardinality_fixes']),1)
        self.assertEqual(r['minimum_cardinality_fixes'][0]['edits'][0][0],'remove_attach')

    def test_transitive_stop(self):
        m=Model(*fixture('a')); self.assertEqual(m.stop_set('physical'),{'physical','control','analytics'})

    def test_bound_all(self):
        g,p,s=fixture('b')
        for c in s['clients']: c['guard']='bound'
        self.assertEqual(Model(g,p,s).check()['status'],'NO_COUNTEREXAMPLE_IN_MODEL')

    def test_regression(self):
        g,p,s=fixture('a'); types,attach,connect=p
        old=(types,attach-{('sim_t','/dev/sensor')},connect)
        self.assertEqual(Model(g,old,s).check()['status'],'NO_COUNTEREXAMPLE_IN_MODEL')
        self.assertEqual(Model(g,p,s).check()['status'],'COUNTEREXAMPLE')

    def test_flags(self):
        g,p,s=fixture('a'); m=Model(g,p,s)
        for flag,expected in [('before',['physical','sim']),('default',['sim','physical']),('after',['sim','physical'])]:
            for v in s['providers'].values(): v['flag']=flag
            self.assertEqual(m.resolve(('physical','sim'),'/dev/sensor'),expected)

    def test_state_cap(self):
        g,p,s=fixture('a'); s['max_states']=1
        self.assertEqual(Model(g,p,s).check()['status'],'UNKNOWN_LIMIT')

    def test_no_dtd(self):
        with self.assertRaises(Unsupported): read_slm('<!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]><SLM:system/>')

    def test_cycle(self):
        with self.assertRaises(ValueError): read_slm('<SLM:system><SLM:component name="a"><SLM:command>a</SLM:command><SLM:depend state="session">a</SLM:depend></SLM:component></SLM:system>')

    def test_unknown_policy(self):
        with self.assertRaises(Unsupported): read_policy('type foo; allow_attach foo /dev/*;')

    def test_missing_explicit_dependency(self):
        with self.assertRaises(Unsupported): read_slm('<SLM:system><SLM:component name="a"><SLM:command>a</SLM:command><SLM:depend>b</SLM:depend></SLM:component></SLM:system>')

    def test_security_fix_cannot_break_expected_connection(self):
        g,p,s=fixture('a'); s['providers']['physical']['optional']=True
        # Removing expected provider can remove violations only with other edits;
        # it must never qualify as a proposed fix.
        for f in analyze(g,p,s)['minimum_cardinality_fixes']:
            self.assertNotIn(('remove_attach',('physical_t','/dev/sensor')),f['edits'])

if __name__=='__main__': unittest.main()
