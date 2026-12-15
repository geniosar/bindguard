import copy
import unittest
from dataclasses import replace
from check import Model, Unsupported
from test_v5 import load
from timed import Timing, TimedModel, evaluate


def timing(**kw):
    return Timing(**(dict(tick_ms=10,deadline_ms=200,detect_ticks=2,backoff_ticks=2,
                         max_idle_ticks=1,max_faults=1,max_states=100000)|kw))


def simple():
    graph={'p':{'deps':[],'wait':'/dev/p','type':'pt'},'c':{'deps':[],'wait':None,'type':'ct'}}
    policy=({'pt','ct'},{('pt','/dev/p')},{('ct','pt')})
    spec={'providers':{'p':{'path':'/dev/p','flag':'default'}},
          'clients':[{'component':'c','path':'/dev/p','expected':'p','guard':'none'}],
          'restart_targets':['p'],'initial_registration':['p'],'max_restarts':1}
    return graph,policy,spec


class TimedTests(unittest.TestCase):
    def test_oracle_four_actions(self):
        # Independent arithmetic: 2 detection + 2 backoff + 4 actions.
        for idle in (0,1,2):
            r=TimedModel(Model(*simple()),timing(max_idle_ticks=idle)).check()
            self.assertEqual(r['earliest_observed_goal_ms'],80)
            self.assertEqual(r['latest_observed_goal_ms'],80+40*idle)
            self.assertEqual(r['deadline'],'ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE')

    def test_exact_deadline_and_one_tick_less(self):
        for deadline,expected in ((120,'ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE'),(110,'DEADLINE_COUNTEREXAMPLE')):
            r=TimedModel(Model(*simple()),timing(deadline_ms=deadline)).check()
            self.assertEqual(r['deadline'],expected)

    def test_detection_is_not_atomic_with_crash(self):
        m=TimedModel(Model(*load('a')),timing());s=m.crash(m.initial(),'physical')
        self.assertEqual(s.base.phase[m.model.idx['control']],2)
        self.assertEqual(s.base.fd,('',)); self.assertIsNone(m.due(s))
        r=m.check();self.assertEqual(r['safety'],'COUNTEREXAMPLE')
        self.assertEqual(r['safety_trace'][-1]['time_ms'],10)
        self.assertFalse(any('detect' in x['event'] for x in r['safety_trace']))

    def test_zero_detection_stops_dependents_before_actions(self):
        m=TimedModel(Model(*load('a')),timing(detect_ticks=0));s=m.crash(m.initial(),'physical')
        [(label,z)]=list(m.successors(s));self.assertTrue(label.startswith('detect'))
        self.assertEqual(z.base.phase[m.model.idx['control']],0)
        self.assertEqual(z.base.phase[m.model.idx['analytics']],0)

    def test_guard_is_not_availability(self):
        g,p,s=load('a');s['clients'][0]['guard']='bound'
        r=TimedModel(Model(g,p,s),timing()).check()
        self.assertEqual(r['safety'],'NO_COUNTEREXAMPLE_IN_EPISODE_MODEL')
        self.assertEqual(r['deadline'],'DEADLINE_COUNTEREXAMPLE')

    def test_removing_optional_provider(self):
        args=load('a');original=copy.deepcopy(args)
        r=evaluate(*args,timing());self.assertEqual(args,original)
        self.assertEqual(len(r['fixes']),1)
        self.assertEqual(r['fixes'][0]['edits'][0][0],'remove_attach')
        self.assertEqual(r['fixes'][0]['result']['latest_observed_goal_ms'],200)

    def test_repeat_crash_with_window(self):
        r=evaluate(*load('a'),timing(deadline_ms=300,max_faults=2,fault_window_ticks=5))
        self.assertEqual(r['fixes'][0]['result']['latest_observed_goal_ms'],250)

    def test_second_topology_budget(self):
        g,p,s=load('b');p[1].remove(('replay_t','/dev/position'))
        for deadline,expected in ((300,'DEADLINE_COUNTEREXAMPLE'),(400,'ALL_EXPLORED_SCHEDULES_RECOVER_BY_DEADLINE')):
            r=TimedModel(Model(g,p,s),timing(deadline_ms=deadline,max_faults=2,fault_window_ticks=5)).check()
            self.assertEqual(r['deadline'],expected)
            self.assertEqual(r['safety'],'NO_COUNTEREXAMPLE_IN_EPISODE_MODEL')
            if deadline==400:self.assertEqual(r['latest_observed_goal_ms'],330)

    def test_limit_cannot_pass(self):
        r=TimedModel(Model(*simple()),timing(max_states=1)).check()
        self.assertTrue(r['truncated']);self.assertEqual(r['safety'],'UNKNOWN_LIMIT');self.assertEqual(r['deadline'],'UNKNOWN_LIMIT')

    def test_missing_initial_identity(self):
        g,p,s=load('a');s['providers']['sim']['flag']='before';s['initial_registration'].reverse()
        with self.assertRaises(Unsupported):TimedModel(Model(g,p,s),timing())

    def test_invalid_parameters(self):
        for kw in ({'deadline_ms':113},{'tick_ms':0},{'detect_ticks':-1},{'max_faults':0},{'fault_window_ticks':21},{'max_idle_ticks':True}):
            with self.subTest(kw=kw),self.assertRaises(ValueError):timing(**kw)

    def test_no_future_faults_after_recovery(self):
        r=TimedModel(Model(*simple()),timing(max_faults=1)).check()
        self.assertLess(r['latest_observed_goal_ms'],200)

if __name__=='__main__':unittest.main()
