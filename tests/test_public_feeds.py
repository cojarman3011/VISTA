import json, unittest, tempfile
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
import public_feeds as pf
import intelligence as intel

class PublicFeedsTests(unittest.TestCase):
    def test_project_zero_csv(self):
        b=b'CVE,Vendor,Product,Description,Date Discovered,Date Patched\nCVE-2025-12345,Example,OS,Test,2025-01-01,2025-01-02\n'
        self.assertEqual(pf.zero_csv(b,pf.SHEET)[0][0],'CVE-2025-12345')
        with self.assertRaises(ValueError):pf.zero_csv(b'<html>login</html>',pf.SHEET)
    def test_osv_delta_and_alias(self):
        now=datetime.now(timezone.utc);recent=now.isoformat();old=(now-timedelta(days=3)).isoformat()
        files={pf.OSV+'modified_id.csv':f'{recent},PyPI/PYSEC-2025-1\n{old},PyPI/PYSEC-2024-1\n'.encode(),pf.OSV+'PyPI/PYSEC-2025-1.json':json.dumps({'id':'PYSEC-2025-1','aliases':['CVE-2025-12345'],'summary':'Test','affected':[]}).encode()}
        self.assertEqual({r[0] for r in pf.osv_updates(files.__getitem__,None)},{'PYSEC-2025-1','CVE-2025-12345'})
        with self.assertRaises(ValueError):pf.osv_updates(lambda u:b'',None)
    def test_osv_withdrawal(self):
        r=pf.osv_record(b'{"id":"GHSA-example","withdrawn":"2025-01-01","aliases":["CVE-2025-12345"]}')
        self.assertTrue(all(x[1].startswith('WITHDRAWN') for x in r))
    def test_github_alias_and_withdrawn(self):
        rows=pf.gh_rows(b'[{"ghsa_id":"GHSA-test","cve_id":"CVE-2025-12345","summary":"Example","withdrawn_at":"2025-01-01"}]')
        self.assertEqual(len(rows),2);self.assertIn('WITHDRAWN',rows[0][1])
    def test_fortinet_csaf_discovery(self):
        advisory='https://www.fortiguard.com/psirt/FG-IR-25-123'; doc='https://filestore.fortinet.com/fortiguard/psirt/csaf_example_fg-ir-25-123.json'
        files={pf.PSIRT:f'<rss><channel><item><link>{advisory}</link></item></channel></rss>'.encode(),advisory:f'<a href="{doc}">CSAF</a><a href="https://evil.example/csaf.json">ignore</a>'.encode(),doc:b'{"document":{"title":"Example"},"vulnerabilities":[{"cve":"CVE-2025-12345","product_status":{},"remediations":[]}]}' }
        rows,error=pf.fortinet_csaf(files.__getitem__);self.assertEqual(error,'');self.assertEqual(rows[0][0],'CVE-2025-12345')
        files[advisory]=b'<html>No downloads</html>'
        with self.assertRaises(ValueError):pf.fortinet_csaf(files.__getitem__)
    def test_osv_no_changes_does_not_erase_cache(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(intel.SOURCES,{'OSV':('osv',pf.OSV,'dependency advisory')},clear=True):
            with patch.object(pf,'osv_updates',return_value=[('CVE-2025-12345','Example','https://osv.dev')]):intel.sync(root)
            with patch.object(pf,'osv_updates',return_value=[]):intel.sync(root)
            s=intel.status(root);self.assertEqual(s['total'],1);self.assertEqual(s['sources'][0]['count'],0);self.assertEqual(s['sources'][0]['cached'],1)
    def test_no_active_page_fingerprint_sources(self):
        self.assertTrue(all(v[0]!='page' for v in intel.SOURCES.values()))
