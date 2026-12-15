import unittest,tempfile,json,csv,random
from pathlib import Path
from vista_core import Vista
from adaptive import train
class AdaptiveTests(unittest.TestCase):
 def test_review_persistence_and_conflict(self):
  with tempfile.TemporaryDirectory() as d:
   v=Vista(d);item={'event_type':'flow','timestamp':'1','src_ip':'10.0.0.1','dest_ip':'10.0.0.2','dest_port':51820,'proto':'UDP','flow':{'bytes_toserver':100,'bytes_toclient':200,'pkts_toserver':2,'pkts_toclient':3,'age':2}}
   v.import_eve(json.dumps(item));e=v.list_events()[0];v.adaptive.review(e,'allow');self.assertTrue(Vista(d).adaptive.assess(item)['familiar']);v.adaptive.review(e,'deny');self.assertEqual(Vista(d).adaptive.assess(item)['status'],'previously-rejected-candidate');self.assertFalse(Vista(d).adaptive.assess(item)['familiar'])
 def test_training_pipeline_synthetic_only(self):
  with tempfile.TemporaryDirectory() as d:
   rng=random.Random(2)
   for name in ['train','test']:
    with open(Path(d)/(name+'.csv'),'w',newline='') as f:
     w=csv.writer(f);w.writerow(['sbytes','dbytes','spkts','dpkts','dur','proto','attack_cat','label'])
     for j,cat in enumerate(['Normal','Generic','Worms']):
      for i in range(70):w.writerow([rng.uniform(10,50)*(j+1),rng.uniform(1,100),1+j,2,3,'tcp',cat,int(j>0)])
   r=train(d,Path(d)/'train.csv',Path(d)/'test.csv');self.assertEqual(r['holdout'],'Worms');self.assertEqual(r['train_rows'],140);self.assertTrue(Vista(d).adaptive.status()['trained'])
if __name__=='__main__':unittest.main()
