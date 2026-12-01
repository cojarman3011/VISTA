import json, os, socket, struct, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
from vista_core import Vista
import native_sensor as n
import notifications as notify

def tcp(port=443,flags=2,src='192.0.2.10',dst='198.51.100.20'):
    eth=b'\0'*12+b'\x08\x00'
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,0,64,6,0,socket.inet_aton(src),socket.inet_aton(dst))
    return eth+ip+struct.pack('!HHIIBBHHH',43210,port,0,0,0x50,flags,4096,0,0)

class NativeTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.store=Vista(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def test_decoder(self):
    d=n.decode(tcp());self.assertEqual(d['destination_port'],443);self.assertTrue(d['details']['tcp_syn']);self.assertFalse(d['details']['tcp_ack']);self.assertEqual(d['details']['header_bytes'],54)
    self.assertIsNone(n.decode(b'bad'));self.assertIsNone(n.decode(tcp()[:20]))
 def test_ipv6_and_vlan(self):
    raw=b'\0'*12+b'\x86\xdd'+struct.pack('!IHBB16s16s',6<<28,8,17,64,socket.inet_pton(socket.AF_INET6,'2001:db8::1'),socket.inet_pton(socket.AF_INET6,'2001:db8::2'))+struct.pack('!HHHH',3333,53,8,0)
    self.assertEqual(n.decode(raw)['destination_port'],53)
    f=tcp();self.assertEqual(n.decode(f[:12]+b'\x81\x00\x00\x01'+f[12:])['destination_port'],443)
 def test_heuristics_and_outbox(self):
    d=n.Detector()
    with self.store.connect() as c:notify.save(c,['ops@example.test'],[],True)
    alerts=[]
    for p in range(8):alerts.extend(d.observe(n.decode(tcp(8000+p)),120+p))
    self.assertEqual(len(alerts),1);self.assertEqual(alerts[0]['details']['rule'],'port-sweep')
    self.store._insert_event(alerts[0]);self.assertEqual(self.store.stats()['breakdown']['heuristic'],1)
    with self.store.connect() as c:self.assertEqual(notify.status(c)['counts'],{'pending':1})
    for i in range(92):alerts.extend(d.observe(n.decode(tcp()),130))
    self.assertEqual([a['details']['rule'] for a in alerts],['port-sweep','syn-burst'])
 def test_normal_traffic_and_flow(self):
    d=n.Detector()
    for i in range(20):
        p=n.decode(tcp(443,16));self.assertEqual(d.observe(p,120+i),[]);d.flow(p,120+i)
    self.assertEqual(d.flush_flows(self.store,145)['created'],1)
    row=self.store.list_events()[0];self.assertEqual(row['sensor'],'vista-native-flow');self.assertEqual(row['details']['flow']['pkts_toserver'],20)
 def test_import_without_tshark(self):
    p=Path(self.tmp.name)/'capture.pcap'
    with p.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(8):
            b=tcp(8000+i);f.write(struct.pack('<IIII',120+i,0,len(b),len(b))+b)
    with patch('vista_core.shutil.which',return_value=None):
        result=self.store.import_pcap(p);self.assertEqual(result['packet_records_created'],8);self.assertEqual(result['heuristic_alerts_created'],1)
        self.assertEqual(self.store.import_pcap(p)['packet_records_created'],0)
    self.assertTrue((self.store.root/'pcap'/(result['capture_sha256']+'.pcap')).is_file())
 def test_native_baseline_opt_in(self):
    d=n.Detector()
    for i in range(40):d.flow(n.decode(tcp(8000+i,16)),120+i)
    d.flush_flows(self.store,170)
    self.assertFalse(self.store.ml.model);self.assertTrue(n.train_native(self.store)['training']['ready'])
 def test_permission_error_reported(self):
    with patch('native_sensor.socket.if_nameindex',return_value=[(1,'eth0')]),patch('native_sensor.socket.socket',side_effect=PermissionError('denied')):
        with self.assertRaisesRegex(RuntimeError,'CAP_NET_RAW'):n.run(self.store,'eth0',1)
    with self.store.connect() as c:self.assertIn('ERROR',c.execute("SELECT detail FROM service_status WHERE name='native'").fetchone()[0])

 def test_auth_log_independent(self):
    text='2026-12-01T11:23:45+00:00 host sshd[123]: Failed password for invalid user nobody from 192.0.2.10 port 43210 ssh2'
    self.assertEqual(n.import_auth(self.store,text)['created'],1)
    self.assertEqual(n.import_auth(self.store,text)['created'],0)
    self.assertEqual(self.store.operational_stats()['counts']['auth-failure'],1)
    self.assertEqual(n.import_auth(self.store,'unrelated Failed password for nobody from 192.0.2.10 port 43210')['created'],0)
