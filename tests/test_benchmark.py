import csv, tempfile, unittest, random
from pathlib import Path
from benchmark import read,train
from adaptive import Adaptive

class BenchmarkTests(unittest.TestCase):
 def test_cic_units_and_protocol(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'cic.csv';p.write_text('Tot Fwd Pkts,Tot Bwd Pkts,Flow Duration,Protocol,Label\n2,3,2000000,6,Benign\n1,1,100,0,Benign\nTot Fwd Pkts,Tot Bwd Pkts,Flow Duration,Protocol,Label\n')
   x,y,r=read([p],'cic2018');self.assertEqual(y.tolist(),['normal']);self.assertAlmostEqual(x[0,2],__import__('math').log1p(2));self.assertEqual(r['skipped'],{'unsupported_protocol':1,'repeated_header':1})
 def test_pipeline_shadow_and_partition(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);rng=random.Random(42);paths=[]
   for split in ('train','test'):
    p=root/(split+'.csv');paths.append(p)
    with p.open('w',newline='') as f:
     w=csv.writer(f);w.writerow(['spkts','dpkts','dur','proto','attack_cat','label'])
     for j,cat in enumerate(('Normal','Generic','Worms')):
      for i in range(75):w.writerow([2+j*20,3+j*10,rng.random()+j,'tcp',cat,int(j>0)])
   r=train(root,[paths[0]],[paths[1]],'unsw','Worms');self.assertEqual(r['excluded_train_holdout'],75);self.assertEqual(r['train_rows'],150);self.assertEqual(r['test_rows'],225)
   a=Adaptive(root);item={'src_ip':'10.0.0.1','dest_ip':'10.0.0.2','proto':'TCP','dest_port':80,'flow':{'bytes_toserver':100,'bytes_toclient':100,'pkts_toserver':40,'pkts_toclient':30,'age':2}}
   result=a.assess(item);self.assertEqual(result['status'],'untrained');self.assertFalse(result['benchmark_shadow']['alerting']);self.assertTrue(a.status()['benchmark_shadow'])
   with self.assertRaises(ValueError):train(root,[paths[0]],[paths[0]],'unsw','Worms')
