import json, tempfile, unittest, os, sys, importlib, hashlib
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import intelligence as intel
import offline_intel as off
class OfflineTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.c=intel.db(self.root)
 def tearDown(self):self.c.close();self.tmp.cleanup()
 def fixture(self,modified='2025-01-01T00:00:00',description='Apache test fixture'):
  p=self.root/'test.json';p.write_text(json.dumps({'vulnerabilities':[{'cve':{'id':'CVE-2025-12345','lastModified':modified,'descriptions':[{'lang':'en','value':description}],'metrics':{'test':True},'references':[{'url':'https://example.com'}]}}]}));return p
 def test_full_records_search_and_nonregression(self):
  off.import_file(self.c,self.fixture(),'2025','x');off.import_file(self.c,self.fixture('2024-01-01T00:00:00','old'),'modified','y')
  self.assertTrue(off.detail(self.c,'CVE-2025-12345')['metrics']['test']);self.assertEqual(len(off.search(self.c,'Apache fixture')),1);self.assertEqual(len(off.search(self.c,'%')),0);self.assertFalse(off.coverage(self.c)['complete'])
 def test_failure_preserves_data(self):
  off.import_file(self.c,self.fixture(),'2025','x')
  with self.assertRaises(OSError):off.sync_feed(self.c,self.root,'2025',lambda url:(_ for _ in ()).throw(OSError('offline')))
  self.assertIsNotNone(off.detail(self.c,'CVE-2025-12345'));self.assertEqual(self.c.execute("SELECT error FROM nvd_mirror WHERE feed='2025'").fetchone()[0],'offline')
 def test_pause_no_network_and_owasp(self):
  off.set_setting(self.c,'offline','1')
  with patch.object(intel,'fetch',side_effect=AssertionError('network attempted')) as f:intel.sync(self.root);f.assert_not_called()
  self.assertEqual(len(off.reference()['categories']),10)
 def test_api_offline(self):
  off.import_file(self.c,self.fixture(),'2025','x')
  with patch.dict(os.environ,{'VISTA_DATA_DIR':str(self.root),'VISTA_INTEL_AUTO':'0'}):
   sys.modules.pop('app',None);a=importlib.import_module('app')
   with TestClient(a.app,base_url="http://127.0.0.1:8766",client=("127.0.0.1",50000)) as client,patch.object(intel,'fetch',side_effect=AssertionError('network attempted')):
    self.assertEqual(client.post('/api/intel/offline?enabled=true').status_code,200);self.assertEqual(client.post('/api/intel/sync').status_code,409)
    self.assertEqual(len(client.get('/api/intel/search?q=Apache').json()['records']),1);self.assertIsNotNone(client.get('/api/intel/detail/CVE-2025-12345').json()['record']);self.assertEqual(len(client.get('/api/intel/owasp').json()['categories']),10)
 def test_metadata(self):
  sha=hashlib.sha256(b'fixture').hexdigest();self.assertEqual(off.meta(('sha256:'+sha.upper()).encode()),sha)
  with self.assertRaises(ValueError):off.meta(b'wrong')
