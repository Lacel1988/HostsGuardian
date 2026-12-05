"""Ground-truth and adversarial lifecycle checks for research prototypes only."""
import unittest
import random
from graph_bench import Evidence, Incremental, SCENARIOS, fixture, rebuild, eligible, patch, traverse, union_find, stable_slots
from dns_bench import simulate,workload


class ResearchTests(unittest.TestCase):
    def test_scenarios_and_bidirectional_deltas(self):
        for scenario in SCENARIOS:
            n,e,nn,ee=fixture(50,scenario);inc=Incremental(n,e)
            self.assertEqual(inc.edges,eligible(n,e,0))
            self.assertEqual(inc.apply(*patch(n,e,nn,ee))[1],eligible(nn,ee,0))
            self.assertEqual(inc.apply(*patch(nn,ee,n,e))[1],eligible(n,e,0))

    def test_expiry_tombstones_and_conflict_recovery(self):
        nodes={x:('Registered',x,'') for x in ('a','b','c')}
        e1=Evidence('1','a','b','access','Ethernet',5)
        inc=Incremental(nodes,{'1':e1})
        inc.apply({},set(),{'1':Evidence('1','a','b','access','Ethernet',10)},set(),6)
        self.assertIn('1',inc.edges)
        inc.apply({},set(),{'2':Evidence('2','a','c','access','Wi-Fi',9)},set(),6)
        self.assertEqual(inc.edges,{})
        inc.apply({},set(),{},set(),9)
        self.assertEqual(set(inc.edges),{'1'})
        inc.apply({},set(),{},set(),10)
        self.assertEqual(inc.edges,{})

    def test_delete_bridge_splits_components_and_duplicate_support(self):
        nodes={x:('Registered',x,'') for x in ('a','b','c')}
        edges={k:Evidence(k,a,b,'dns') for k,a,b in [('1','a','b'),('2','a','b'),('3','b','c')]}
        inc=Incremental(nodes,edges)
        self.assertEqual(traverse(inc.apply({},set(),{}, {'1'}))[0],1)
        result=inc.apply({},set(),{}, {'3'})
        self.assertEqual(traverse(result)[0],2)
        self.assertEqual(union_find(result),2)
        self.assertEqual(inc.apply({}, {'b'}, {},set())[2],{'a':set(),'c':set()})

    def test_random_sequences_against_independent_oracle(self):
        rng=random.Random(9001);nodes={str(i):('Registered',str(i),'') for i in range(20)}
        evidence={};inc=Incremental(nodes,evidence)
        for now in range(80):
            key=str(rng.randrange(40));edge=Evidence(key,str(rng.randrange(20)),str(rng.randrange(20)),rng.choice(['dns','access']),'Ethernet',now+rng.randrange(1,8))
            evidence[key]=edge;evidence={k:v for k,v in evidence.items() if v.expires>now}
            result=inc.apply({},set(),{key:edge},set(),now)
            reference=rebuild(nodes,evidence,now)
            self.assertEqual(result[1],eligible(nodes,evidence,now));self.assertEqual(result[2],reference[2])

    def test_stable_slots_preserve_common_nodes(self):
        old={str(i):() for i in range(100)};slots=stable_slots(old,{})
        new=dict(old);del new['2'];new['new']=()
        updated=stable_slots(new,slots)
        self.assertEqual(len(set(updated.values())),len(new))
        self.assertTrue(all(updated[k]==slots[k] for k in old.keys()&new.keys()))

    def test_dns_conservation_capacity_and_determinism(self):
        for profile in ('steady','burst','slow','tail','retry','idle_tcp'):
            for strategy in ('drop_new','bounded_queue','receive_pause_kernel_model'):
                result=simulate(workload(profile),strategy)
                self.assertEqual(result,simulate(workload(profile),strategy))
                self.assertLessEqual(result['peakActive'],16)
                self.assertLessEqual(result['peakQueued'],result['queueCapacity'])
                self.assertEqual(sum(result[k] for k in ('completed','upstreamFailed','slotExpired','rejected','queueExpired')),1000)
        self.assertEqual(simulate(workload('burst'),'drop_new')['completed'],16)


if __name__=='__main__':unittest.main()
