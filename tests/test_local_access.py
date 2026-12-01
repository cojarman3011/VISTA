import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from vista_core import Vista

class LocalAccessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.env=patch.dict(os.environ,{'VISTA_DATA_DIR':self.tmp.name,'VISTA_INTEL_AUTO':'0'})
        self.env.start()
        self.app=importlib.reload(importlib.import_module('app')).app
    def tearDown(self):
        self.env.stop(); self.tmp.cleanup()
    def client(self,peer='127.0.0.1',url='http://127.0.0.1:8766'):
        return TestClient(self.app,base_url=url,client=(peer,50000))
    def test_local_no_login(self):
        with self.client() as c:
            self.assertEqual(c.get('/').status_code,200)
            self.assertEqual(c.get('/api/status').status_code,200)
            self.assertEqual(c.get('/api/notifications').status_code,200)
            self.assertEqual(c.get('/login').status_code,404)
    def test_remote_denied(self):
        with self.client('192.0.2.10') as c:
            for path in ('/','/api/events','/static/app.js','/api/captures/'+'a'*64):
                self.assertEqual(c.get(path).status_code,403)
    def test_host_rebinding_denied(self):
        with self.client(url='http://untrusted.example:8766') as c:
            self.assertEqual(c.get('/api/status').status_code,403)
    def test_cross_origin_denied(self):
        with self.client() as c:
            self.assertEqual(c.post('/api/demo',headers={'Origin':'http://untrusted.example'}).status_code,403)
            self.assertEqual(c.get('/api/status',headers={'Sec-Fetch-Site':'cross-site'}).status_code,403)
    def test_private_runtime(self):
        root=Path(self.tmp.name)/'runtime'
        Vista(root)
        self.assertEqual(root.stat().st_mode & 0o777,0o700)
        root.chmod(0o755)
        with self.assertRaises(PermissionError): Vista(root)
