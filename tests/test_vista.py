import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import hashlib

from vista_core import Vista, classify, flow_features, get_sample, list_samples, parse_ip, stage_binary

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.v=Vista(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_ip_normalization(self):
        self.assertEqual(parse_ip('2001:db8::1'),'2001:db8::1')
        self.assertEqual(parse_ip('10.0.0.1'),'10.0.0.1')
        self.assertIsNone(parse_ip('not-an-ip'))
    def test_signature_and_dedup(self):
        obj={'event_type':'alert','timestamp':'2026-01-01T00:00:00Z','src_ip':'192.0.2.1',
             'dest_ip':'10.0.0.2','proto':'TCP','dest_port':443,
             'alert':{'signature':'Synthetic known test','severity':2}}
        blob=json.dumps(obj)
        self.assertEqual(self.v.import_eve(blob)['signature_alerts'],1)
        self.assertEqual(self.v.import_eve(blob)['created'],0)
        x=self.v.list_events(10,True)
        self.assertEqual(len(x),1)
        self.assertEqual(x[0]['source_ip'],'192.0.2.1')
        self.assertIn('Observed network source',x[0]['details']['source_caveat'])
    def test_baseline_and_ml_real_model(self):
        import random
        rng=random.Random(3)
        rows=[]
        for i in range(100):
            rows.append(json.dumps({'event_type':'flow','src_ip':'10.0.0.1','dest_ip':'10.0.0.2',
              'proto':'TCP','dest_port':443 if i%5 else 80,
              'flow':{'bytes_toserver':rng.randint(100,1000),
                      'bytes_toclient':rng.randint(500,2000),
                      'pkts_toserver':rng.randint(5,12),
                      'pkts_toclient':rng.randint(4,10),'age':rng.randint(1,9)}}))
        state=self.v.ingest_baseline('\n'.join(rows))
        self.assertTrue(state['training']['ready'])
        bad={'event_type':'flow','src_ip':'198.51.100.23','dest_ip':'10.0.0.2',
              'proto':'TCP','dest_port':31337,
              'flow':{'bytes_toserver':50000000,'bytes_toclient':0,
                      'pkts_toserver':100000,'pkts_toclient':0,'age':10000}}
        result=self.v.ml.evaluate(flow_features(bad))
        self.assertTrue(result['ready'])
        self.assertTrue(result['anomaly'])
        self.assertEqual(self.v.import_eve(json.dumps(bad))['ml_anomalies'],1)
        self.assertTrue(self.v.stats()['ml']['ready'])
        self.assertEqual(self.v.retrain()['baseline_rows'],100)
    def test_invalid_json_skipped(self):
        result=self.v.import_eve('not json\n{"event_type":"dns"}\n')
        self.assertEqual(result['skipped'],2)
    def test_file_stage_exact_copy_and_format(self):
        payload=b'\x7fELF'+b'\x02\x01\x01\x00'+b'X'*24+b'VERIFIED TEST STRING'+b'\x00'
        path=Path(self.tmp.name)/'source'
        path.write_bytes(payload)
        m=stage_binary(self.v,path,'../../dangerous.exe')
        self.assertEqual(m['filename'],'dangerous.exe')
        self.assertEqual(m['sha256'],hashlib.sha256(payload).hexdigest())
        self.assertIn('ELF',m['format'])
        self.assertEqual((Path(self.tmp.name)/'binaries'/m['id']/'sample.bin').read_bytes(),payload)
        self.assertEqual(get_sample(self.v,m['id'])['id'],m['id'])
        self.assertEqual(len(list_samples(self.v)),1)
    def test_pdf_is_not_executable(self):
        self.assertIn('not a native executable',classify(b'%PDF-1.6 fake'))
    def test_pcap_parser_with_mocked_tshark(self):
        from unittest.mock import Mock
        p=Path(self.tmp.name)/'test.pcap'
        p.write_bytes(b'pcap placeholder')
        line=lambda i:'\t'.join([str(i),str(1234567+i),'198.51.100.23','10.20.0.2','','',
                                  '44550',str(8000+i),'','','1','0','60','eth:ip:tcp','64','','0x0002','0',''])
        with patch('vista_core.shutil.which',return_value='/usr/bin/tshark'),\
             patch('vista_core.subprocess.run',return_value=Mock(returncode=0,stdout='\n'.join(map(line,range(10))),stderr='')):
            res=self.v.import_pcap(p)
        self.assertEqual(res['packet_records_created'],10)
        self.assertEqual(res['heuristic_alerts_created'],1)
        self.assertEqual(len(self.v.list_events(20,True)),1)
    def test_email_alert_has_observed_source_with_upstream_caveat(self):
        class MockSMTP:
            def __init__(self):self.msg=None
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def login(self,*args):pass
            def send_message(self,msg):self.msg=msg
        fake=MockSMTP()
        obj={'event_type':'alert','timestamp':'2026-12-01T00:00:00Z',
             'src_ip':'198.51.100.23','dest_ip':'10.0.0.2',
             'alert':{'signature':'Synthetic IDS alert','severity':2}}
        env={'VISTA_EMAIL_TO':'test@example.com',
             'VISTA_EMAIL_FROM':'sender@example.com','VISTA_SMTP_USER':'sender@example.com',
             'VISTA_SMTP_PASS':'test-secret','VISTA_SMTP_HOST':'smtp.example.com',
             'VISTA_SMTP_PORT':'465'}
        with patch.dict(os.environ,env),patch('vista_core.smtplib.SMTP_SSL',return_value=fake):
            self.v.import_eve(json.dumps(obj))
            import notifications
            notifications.process(self.v)
        self.assertIn('198.51.100.23',fake.msg['Subject'])
        self.assertIn('UPSTREAM_ORIGIN_NOT_VERIFIED',fake.msg.get_content())
        with self.v.connect() as db:
            status=db.execute('SELECT status FROM notifications').fetchone()[0]
        self.assertEqual(status,'email:sent')
    def test_demo_idempotent(self):
        self.v.seed_demo()
        n=self.v.stats()['evidence']
        self.v.seed_demo()
        self.assertEqual(n,self.v.stats()['evidence'])

class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        os.environ['VISTA_DATA_DIR']=self.tmp.name
        import importlib,sys
        if 'app' in sys.modules:del sys.modules['app']
        self.app=importlib.import_module('app').app
        from fastapi.testclient import TestClient
        self.client=TestClient(self.app,base_url="http://127.0.0.1:8766",client=("127.0.0.1",50000))
    def tearDown(self):self.client.close();self.tmp.cleanup()
    def test_home_and_status(self):
        self.assertEqual(self.client.get('/').status_code,200)
        self.assertEqual(self.client.get('/api/status').json()['evidence'],0)
        self.assertEqual(self.client.get('/api/whoami').status_code,200)
    def test_demo_and_api_ip(self):
        r=self.client.post('/api/demo')
        self.assertEqual(r.status_code,200)
        self.assertGreaterEqual(len(self.client.get('/api/events?alerts_only=true').json()['events']),1)
        r=self.client.get('/api/ip/198.51.100.23')
        self.assertEqual(r.status_code,200)
        self.assertGreaterEqual(len(r.json()['events']),1)
        self.assertEqual(self.client.get('/api/ip/not-valid').status_code,422)
    def test_binary_route_and_download(self):
        payload=b'\x7fELF\x00\x00VISTA RESEARCH SAMPLE'
        response=self.client.post('/api/binaries',files={'file':('sample',payload,'application/octet-stream')})
        self.assertEqual(response.status_code,200)
        id=response.json()['id']
        download=self.client.get('/api/binaries/'+id+'/download')
        self.assertEqual(download.content,payload)
    def test_eve_upload_and_baseline_api(self):
        from pathlib import Path
        sample=Path(__file__).resolve().parent.parent/'samples'
        benign=(sample/'baseline_benign_synthetic.jsonl').read_bytes()
        r=self.client.post('/api/baseline',files={'file':('baseline.jsonl',benign)})
        self.assertEqual(r.status_code,200)
        self.assertTrue(r.json()['training']['ready'])
        event=(sample/'incident_synthetic_eve.jsonl').read_bytes()
        r=self.client.post('/api/ingest/eve',files={'file':('events.jsonl',event)})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['signature_alerts'],1)
        self.assertGreaterEqual(r.json()['ml_anomalies'],1)
    def test_oversized_upload(self):
        payload=b'X'*(32*1024*1024+1)
        response=self.client.post('/api/binaries',files={'file':('big.bin',payload)})
        self.assertEqual(response.status_code,413)

if __name__=='__main__':unittest.main()
