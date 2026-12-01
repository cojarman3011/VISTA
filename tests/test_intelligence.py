import tempfile, unittest, json, os, importlib, sys
from unittest.mock import patch
import intelligence as intel
from fastapi.testclient import TestClient

class IntelligenceTests(unittest.TestCase):
 def setUp(self): self.temp=tempfile.TemporaryDirectory(); self.root=self.temp.name
 def tearDown(self): self.temp.cleanup()
 def test_source_parsers_and_categories(self):
  self.assertEqual(intel.parse('rca',b'<table><tr><td>CVE-2024-12345: sample</td></tr></table>','https://example.com')[0][0],'CVE-2024-12345')
  self.assertEqual(intel.parse('rss',b'<rss><channel><item><title>Fix CVE-2024-12345</title><link>https://example.com/a</link></item></channel></rss>','https://example.com')[0][0],'CVE-2024-12345')
  self.assertEqual(intel.parse('nvd',b'{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"sample"}]}}]}','https://example.com')[0][0],'CVE-2024-12345')
  self.assertEqual(intel.parse('page',b'page','https://example.com')[0][0],'page')
 def test_sync_retains_cache_on_failure(self):
  sources={'KEV':('kev','https://example.com','known exploited')}
  fixture=b'{"vulnerabilities":[{"cveID":"CVE-2024-12345","vulnerabilityName":"Example"}]}'
  with patch.dict(intel.SOURCES,sources,clear=True):
   with patch.object(intel,'fetch',return_value=fixture):intel.sync(self.root)
   self.assertEqual(len(intel.lookup(self.root,'CVE-2024-12345')),1)
   self.assertEqual(intel.lookup(self.root,'CVE-2024-1234'),[])
   with patch.object(intel,'fetch',side_effect=OSError('offline')):intel.sync(self.root)
   status=intel.status(self.root)
   self.assertEqual(status['total'],1);self.assertEqual(status['sources'][0]['error'],'offline');self.assertTrue(status['sources'][0]['success'])
 def test_integrated_api_and_retrospective_match(self):
  with patch.dict(os.environ,{'VISTA_DATA_DIR':self.root,'VISTA_INTEL_AUTO':'0'}):
   sys.modules.pop('app',None); module=importlib.import_module('app')
   with TestClient(module.app,base_url="http://127.0.0.1:8766",client=("127.0.0.1",50000)) as client:
    self.assertEqual(client.post('/api/demo').status_code,200)
    self.assertEqual(client.get('/api/cov/lab-complete').json()['technical_origin'],'10.0.0.42')
    self.assertEqual(client.get('/api/cov/lab-conflict').json()['status'],'UNRESOLVED')
    self.assertEqual(client.get('/api/cov/lab-missing').json()['status'],'UNRESOLVED')
    self.assertEqual(client.get('/api/intel/lookup?cve=bad').status_code,422)
    event={'event_type':'alert','src_ip':'192.0.2.1','dest_ip':'10.0.0.2','alert':{'signature':'test CVE-2024-12345'}}
    client.post('/api/ingest/eve',files={'file':('eve.json',json.dumps(event))})
    def get():return next(x for x in client.get('/api/events').json()['events'] if x['title']=='test CVE-2024-12345')['intelligence_matches']
    self.assertEqual(get()['CVE-2024-12345'],[])
    with patch.dict(intel.SOURCES,{'KEV':('kev','https://example.com','known exploited')},clear=True),patch.object(intel,'fetch',return_value=b'{"vulnerabilities":[{"cveID":"CVE-2024-12345","vulnerabilityName":"Example"}]}'):intel.sync(self.root)
    self.assertEqual(len(get()['CVE-2024-12345']),1)
    self.assertEqual(client.get('/api/intel').json()['total'],1)
