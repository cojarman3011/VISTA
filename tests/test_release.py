import unittest,tempfile,json,os
from vista_core import Vista
class ReleaseTests(unittest.TestCase):
 def test_local_learning(self):
  with tempfile.TemporaryDirectory() as d:
   v=Vista(d)
   def flow(i,n):return {'event_type':'flow','timestamp':str(i),'src_ip':'10.0.0.1','dest_ip':'10.0.0.2','dest_port':51820,'proto':'UDP','flow':{'bytes_toserver':n,'bytes_toclient':200,'pkts_toserver':2,'pkts_toclient':3,'age':2}}
   for i in range(6):
    v.import_eve(json.dumps(flow(i,100+i*10)));v.adaptive.review(v.list_events()[0],'allow')
   self.assertEqual(Vista(d).adaptive.status()['local_profiles_ready'],1)
   self.assertTrue(Vista(d).adaptive.assess(flow(7,125))['familiar'])
   self.assertEqual(Vista(d).adaptive.assess(flow(8,1000000))['status'],'local-deviation-candidate')
 def test_unverified_observations_not_training(self):
  with tempfile.TemporaryDirectory() as d:
   v=Vista(d);f={'event_type':'flow','src_ip':'10.0.0.1','dest_ip':'10.0.0.2','proto':'TCP','flow':{'bytes_toserver':100,'bytes_toclient':200,'pkts_toserver':2,'pkts_toclient':3,'age':2}}
   for i in range(10):v.adaptive.assess(f)
   self.assertEqual(v.adaptive.status()['local_profiles_ready'],0)
