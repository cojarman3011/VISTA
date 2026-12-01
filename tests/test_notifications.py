import os,tempfile,json,unittest,ssl,socket,threading,subprocess,shutil
from pathlib import Path
from unittest.mock import patch
from vista_core import Vista
import notifications as n

class NotificationTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.v=Vista(self.tmp.name)
  with self.v.connect() as c:n.save(c,['ops@example.test'],[],True)
 def tearDown(self):self.tmp.cleanup()
 def alert(self,ip='198.51.100.23'):
  return self.v.import_eve(json.dumps({'event_type':'alert','src_ip':ip,'dest_ip':'10.0.0.2','alert':{'signature':'Synthetic test alert'}}))
 def status(self):
  with self.v.connect() as c:return n.status(c)
 def test_queue_restart_retry(self):
  self.alert()
  with patch.object(n,'send_email',side_effect=OSError('offline')):n.process(self.v)
  self.assertEqual(self.status()['counts'],{'pending':1})
  restarted=Vista(self.tmp.name)
  with restarted.connect() as c:c.execute('UPDATE outbox SET next_at=0')
  with patch.object(n,'send_email') as send:n.process(restarted);send.assert_called_once()
  self.assertEqual(self.status()['counts'],{'sent':1})
 def test_suppress_and_remove_pending(self):
  self.alert()
  with self.v.connect() as c:n.save(c,['ops@example.test'],['198.51.100.0/24'],True)
  self.alert('198.51.100.24')
  with patch.object(n,'send_email') as send:n.process(self.v);send.assert_not_called()
  self.assertEqual(self.status()['counts'],{'suppressed':2})
  self.assertEqual(self.v.stats()['evidence'],2)
  self.alert('203.0.113.1')
  with self.v.connect() as c:n.save(c,[],[],True)
  with patch.object(n,'send_email') as send:n.process(self.v);send.assert_not_called()
  self.assertEqual(self.status()['counts'],{'suppressed':3})
 def test_invalid_settings(self):
  with self.v.connect() as c:
   with self.assertRaises(ValueError):n.save(c,['bad\naddress'],[],True)
   with self.assertRaises(ValueError):n.save(c,['ops@example.test'],['bad'],True)
 def test_fail2ban_stats(self):
  text='2026-12-01 01:00:00,123 fail2ban.filter [1]: INFO [sshd] Found 198.51.100.23 - now\n2026-12-01 01:00:01,123 fail2ban.actions [1]: NOTICE [sshd] Ban 198.51.100.23\n2026-12-01 01:00:02,123 fail2ban.actions [1]: NOTICE [sshd] Unban 198.51.100.23'
  self.assertEqual(self.v.import_fail2ban(text)['created'],3)
  self.assertEqual(self.v.import_fail2ban(text)['created'],0)
  self.assertEqual(self.v.operational_stats()['counts'],{'auth-failure':1,'ban':1,'unban':1})
  self.assertEqual(self.status()['counts'],{'pending':1})
 def test_test_message_and_demo_no_mail(self):
  self.v.seed_demo();self.assertEqual(self.status()['counts'],{})
  with self.v.connect() as c:n.enqueue_test(c)
  with patch.object(n,'send_email') as send:n.process(self.v);self.assertEqual(send.call_args.args[1]['alert_kind'],'test')
  self.assertEqual(self.status()['counts'],{'sent':1})
 @unittest.skipUnless(shutil.which('openssl'),'openssl required for local TLS SMTP integration test')
 def test_actual_tls_smtp_exchange(self):
  # Real loopback socket and certificate validation; no external mail or account.
  root=Path(self.tmp.name);cert=root/'cert.pem';key=root/'key.pem'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  server=socket.socket();server.bind(('127.0.0.1',0));server.listen(1);server.settimeout(10);port=server.getsockname()[1]
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);messages=[];errors=[]
  def receive():
   try:
    raw,_=server.accept()
    with ctx.wrap_socket(raw,server_side=True) as s:
     s.settimeout(10)
     with s.makefile('rb') as f:
      s.sendall(b'220 localhost test SMTP\r\n');body=False;lines=[]
      while True:
       line=f.readline()
       if not line:break
       if body:
        if line==b'.\r\n':messages.append(b''.join(lines));body=False;s.sendall(b'250 accepted\r\n')
        else:lines.append(line)
       elif line.upper().startswith(b'EHLO'):s.sendall(b'250 localhost\r\n')
       elif line.upper().startswith(b'DATA'):body=True;s.sendall(b'354 end with dot\r\n')
       elif line.upper().startswith(b'QUIT'):s.sendall(b'221 bye\r\n');break
       else:s.sendall(b'250 OK\r\n')
   except Exception as e:errors.append(repr(e))
   finally:server.close()
  th=threading.Thread(target=receive,daemon=True);th.start();self.alert()
  with patch.dict(os.environ,{'SSL_CERT_FILE':str(cert),'VISTA_SMTP_HOST':'localhost','VISTA_SMTP_PORT':str(port),'VISTA_SMTP_MODE':'ssl','VISTA_EMAIL_FROM':'vista@example.test','VISTA_SMTP_USER':'','VISTA_SMTP_PASS':''}):n.process(self.v)
  th.join(10);self.assertFalse(errors,errors);self.assertEqual(self.status()['counts'],{'sent':1});self.assertEqual(len(messages),1);self.assertIn(b'UPSTREAM_ORIGIN_NOT_VERIFIED',messages[0])
 def test_starttls_requires_upgrade_before_auth(self):
  from unittest.mock import MagicMock
  smtp=MagicMock();smtp.__enter__.return_value=smtp;smtp.send_message.return_value={}
  with patch.dict(os.environ,{'VISTA_SMTP_HOST':'smtp.example.test','VISTA_SMTP_MODE':'starttls','VISTA_SMTP_PORT':'587','VISTA_SMTP_USER':'sender@example.test','VISTA_SMTP_PASS':'secret','VISTA_EMAIL_FROM':'sender@example.test'}),patch.object(n.smtplib,'SMTP',return_value=smtp):
   n.send_email('ops@example.test',{'alert_kind':'test'},1)
  names=[x[0] for x in smtp.mock_calls];self.assertLess(names.index('starttls'),names.index('login'));self.assertLess(names.index('login'),names.index('send_message'))
 def test_dashboard_settings_queue_and_stats_api(self):
  from fastapi.testclient import TestClient
  import sys,importlib
  with patch.dict(os.environ,{'VISTA_DATA_DIR':self.tmp.name,'VISTA_INTEL_AUTO':'0'}):
   sys.modules.pop('app',None);app=importlib.import_module('app')
   with TestClient(app.app,base_url="http://127.0.0.1:8766",client=("127.0.0.1",50000)) as client:
    response=client.post('/api/notifications/settings',json={'recipients':['new@example.test'],'suppression':['192.0.2.1'],'enabled':True})
    self.assertEqual(response.status_code,200);self.assertEqual(response.json()['suppression'],['192.0.2.1/32'])
    self.assertEqual(client.post('/api/notifications/test').status_code,202)
    self.assertEqual(client.get('/api/notifications').json()['counts'],{'pending':1})
    self.assertEqual(client.get('/api/operations').status_code,200)
    self.assertEqual(client.post('/api/notifications/test',headers={'Origin':'https://untrusted.example'}).status_code,403)
