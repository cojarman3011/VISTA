"""VISTA Sentinel: passive evidence ingestion, anomaly triage, and binary preparation.

No live scanning, file execution, credential extraction, or autonomous containment.
"""
from __future__ import annotations
import collections
from contextlib import contextmanager
import csv
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import shutil
import ssl
import smtplib
from email.message import EmailMessage
import sqlite3
import subprocess
import time
import uuid
from datetime import datetime, timezone
from urllib import request as urllib_request
from urllib.parse import urlparse

MAX_UPLOAD = 32 * 1024 * 1024
MAX_EVE_LINES = 30000
MAX_PCAP_PACKETS = 4000
MIN_BASELINE = 40


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def parse_ip(value):
    try:
        v=ipaddress.ip_address(str(value or ''))
        return str(v)
    except ValueError:
        return None


def ip_information(ip):
    try:
        v=ipaddress.ip_address(ip)
    except ValueError:
        return {"ip":ip,"valid":False}
    attrs={'is_global':v.is_global,'is_private':v.is_private,'is_loopback':v.is_loopback,
           'is_link_local':v.is_link_local,'is_multicast':v.is_multicast,'is_reserved':v.is_reserved}
    return {"ip":str(v),"valid":True,"version":v.version,**attrs,
            "caveat":"Network-observed address only; not the verified original host or actor."}


def safe_int(val, default=0):
    try: return int(val)
    except (ValueError, TypeError, OverflowError): return default


def safe_float(val, default=0.):
    try: return float(val)
    except (ValueError, TypeError, OverflowError): return default


def _lognum(v):
    return math.log1p(max(0.,safe_float(v)))


def flow_features(eve):
    """Fixed feature schema for Suricata EVE flow entries. No labels are inferred."""
    f=eve.get('flow') or {}
    return [_lognum(f.get('bytes_toserver')), _lognum(f.get('bytes_toclient')),
            _lognum(f.get('pkts_toserver')), _lognum(f.get('pkts_toclient')),
            _lognum(f.get('age')), _lognum(eve.get('dest_port')),
            1. if eve.get('proto') == 'TCP' else 0.,
            1. if eve.get('proto') == 'UDP' else 0.]


class BaselineModel:
    """Unsupervised ML trained exclusively on operator-designated baseline flow data."""
    def __init__(self):
        self.model=None
        self.count=0
    def train(self, matrix):
        if len(matrix)<MIN_BASELINE:
            self.model=None;self.count=len(matrix)
            return {"ready":False,"baseline_rows":self.count,"minimum":MIN_BASELINE}
        from sklearn.ensemble import IsolationForest
        self.model=IsolationForest(n_estimators=160, max_samples=min(256,len(matrix)),
                                   contamination=0.03, random_state=42, n_jobs=1)
        self.model.fit(matrix)
        self.count=len(matrix)
        return {"ready":True,"baseline_rows":self.count,"minimum":MIN_BASELINE,
                "notice":"Model flags deviations from operator-supplied baseline; anomaly is not proof of attack."}
    def evaluate(self, vector):
        if self.model is None:
            return {"ready":False,"anomaly":None,"score":None}
        value=float(self.model.decision_function([vector])[0])
        return {"ready":True,"anomaly":bool(self.model.predict([vector])[0]==-1),
                "score":round(value,6)}


SCHEMA='''
CREATE TABLE IF NOT EXISTS evidence (
 id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL UNIQUE,
 observed_at TEXT, sensor TEXT NOT NULL, kind TEXT NOT NULL,
 source_ip TEXT, destination_ip TEXT, source_port INTEGER, destination_port INTEGER,
 protocol TEXT, title TEXT, severity INTEGER, ml_score REAL, details_json TEXT NOT NULL,
 added_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_source ON evidence(source_ip);
CREATE INDEX IF NOT EXISTS evidence_destination ON evidence(destination_ip);
CREATE INDEX IF NOT EXISTS evidence_kind ON evidence(kind);
CREATE TABLE IF NOT EXISTS baseline (uid TEXT PRIMARY KEY, vector_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS samples (
 id TEXT PRIMARY KEY, original_name TEXT NOT NULL, size INTEGER, sha256 TEXT,
 format TEXT, entropy REAL, created_at TEXT NOT NULL, manifest_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id INTEGER NOT NULL,
 sent_at TEXT NOT NULL, status TEXT NOT NULL, result TEXT NOT NULL
);
'''


class Vista:
    def __init__(self,data_dir):
        self.root=Path(data_dir).expanduser().resolve()
        self.root.mkdir(parents=True,exist_ok=True)
        (self.root/'binaries').mkdir(exist_ok=True)
        (self.root/'pcap').mkdir(exist_ok=True)
        self.db=self.root/'evidence.sqlite3'
        with self.connect() as conn: conn.executescript(SCHEMA)
        from adaptive import Adaptive
        self.adaptive=Adaptive(self.root)
        self.ml=BaselineModel()
        self.retrain()
    @contextmanager
    def connect(self):
        c=sqlite3.connect(self.db,timeout=20)
        c.row_factory=sqlite3.Row
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()
    def retrain(self):
        with self.connect() as c:
            arr=[json.loads(x['vector_json']) for x in c.execute('SELECT vector_json FROM baseline ORDER BY uid')]
        return self.ml.train(arr)
    def ingest_baseline(self,text):
        total=0;invalid=0;seen=0
        with self.connect() as c:
            for line in text.splitlines():
                if not line.strip():continue
                if total+invalid>=MAX_EVE_LINES:break
                try:
                    obj=json.loads(line)
                    if obj.get('event_type')!='flow' or not isinstance(obj.get('flow'),dict):
                        invalid+=1;continue
                    feats=flow_features(obj)
                    uid=hashlib.sha256(line.encode()).hexdigest()
                    c.execute('INSERT OR IGNORE INTO baseline(uid,vector_json) VALUES(?,?)',(uid,json.dumps(feats)))
                    total+=1
                except (ValueError,TypeError):invalid+=1
            seen=c.execute('SELECT COUNT(*) FROM baseline').fetchone()[0]
        return {"accepted_lines":total,"skipped_lines":invalid,"baseline_records":seen,"training":self.retrain()}
    def _insert_event(self,ev):
        with self.connect() as c:
            cur=c.execute('''INSERT OR IGNORE INTO evidence
            (uid,observed_at,sensor,kind,source_ip,destination_ip,source_port,destination_port,
            protocol,title,severity,ml_score,details_json,added_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',(
                ev['uid'],ev.get('observed_at'),ev['sensor'],ev['kind'],ev.get('source_ip'),
                ev.get('destination_ip'),ev.get('source_port'),ev.get('destination_port'),
                ev.get('protocol'),ev.get('title'),ev.get('severity'),ev.get('ml_score'),
                json.dumps(ev.get('details',{}),separators=(',',':')),utc_now()))
            if cur.rowcount:
                rowid=cur.lastrowid
            else:
                rowid=None
        if rowid and ev['kind'] in ('signature','ml-anomaly','heuristic'):
            self._notify(rowid,ev)
        return rowid
    def _notify(self,id,ev):
        endpoint=os.getenv('VISTA_WEBHOOK_URL','').strip()
        recipient=os.getenv('VISTA_EMAIL_TO','').strip()
        payload={"app":"VISTA Sentinel","alert_kind":ev['kind'],
                 "observed_source_ip":ev.get('source_ip'),
                 "destination_ip":ev.get('destination_ip'),"timestamp":ev.get('observed_at'),
                 "title":ev.get('title'),"evidence_id":id,
                 "origin_status":"UPSTREAM_ORIGIN_NOT_VERIFIED"}
        outcomes=[]
        if endpoint:
            parsed=urlparse(endpoint)
            if parsed.scheme!='https' or not parsed.hostname:
                outcomes.append(('webhook','configuration-error','Webhook URL must use HTTPS'))
            else:
                token=os.getenv('VISTA_WEBHOOK_TOKEN','')
                data=json.dumps(payload).encode()
                headers={'Content-Type':'application/json','User-Agent':'VISTA-Sentinel/1.0'}
                if token: headers['Authorization']='Bearer '+token
                try:
                    req=urllib_request.Request(endpoint,data=data,headers=headers,method='POST')
                    with urllib_request.urlopen(req,timeout=3) as resp:
                        outcomes.append(('webhook',f'http-{resp.status}',''))
                except Exception as exc:
                    outcomes.append(('webhook','failed',str(exc)[:240]))
        if recipient:
            host=os.getenv('VISTA_SMTP_HOST','').strip()
            user=os.getenv('VISTA_SMTP_USER','').strip()
            password=os.getenv('VISTA_SMTP_PASS','')
            sender=os.getenv('VISTA_EMAIL_FROM',user).strip()
            port=safe_int(os.getenv('VISTA_SMTP_PORT','465'),465)
            if not host or not sender or not user or not password or not 1<=port<=65535:
                outcomes.append(('email','configuration-error','SMTP host, from, user, pass, or port not set'))
            else:
                msg=EmailMessage()
                msg['From']=sender
                msg['To']=recipient
                msg['Subject']='VISTA Sentinel alert — observed source IP '+str(ev.get('source_ip'))
                msg.set_content('An observation requires review. Open your authorized VISTA dashboard and select Allow or Do Not Allow. This is not actor attribution.\n\n'+
                                json.dumps(payload,indent=2))
                try:
                    with smtplib.SMTP_SSL(host,port,context=ssl.create_default_context(),timeout=5) as smtp:
                        smtp.login(user,password)
                        smtp.send_message(msg)
                    outcomes.append(('email','sent',''))
                except Exception as exc:
                    outcomes.append(('email','failed',str(exc)[:240]))
        if outcomes:
            with self.connect() as c:
                for channel,status,error in outcomes:
                    c.execute('INSERT INTO notifications(evidence_id,sent_at,status,result) VALUES(?,?,?,?)',
                              (id,utc_now(),channel+':'+status,error))
    def import_eve(self,text,sensor='suricata-eve'):
        created=0;skipped=0;alerts=0;anomalies=0
        for ln,line in enumerate(text.splitlines(),1):
            if not line.strip():continue
            if ln>MAX_EVE_LINES:skipped+=1;continue
            try: item=json.loads(line)
            except json.JSONDecodeError:skipped+=1;continue
            if not isinstance(item,dict):skipped+=1;continue
            typ=item.get('event_type')
            if typ not in ('flow','alert'):skipped+=1;continue
            src=parse_ip(item.get('src_ip'));dest=parse_ip(item.get('dest_ip'))
            if not src or not dest:skipped+=1;continue
            uid=hashlib.sha256((sensor+'\0'+line).encode()).hexdigest()
            ml=None; adaptive=None
            kind='signature' if typ=='alert' else 'flow'
            if typ=='flow':
                ml=self.ml.evaluate(flow_features(item))
                if ml['anomaly']:kind='ml-anomaly'
                if sensor!='demo-synthetic':
                    with self.connect() as c:
                        if c.execute('SELECT 1 FROM evidence WHERE uid=?',(uid,)).fetchone():continue
                    adaptive=self.adaptive.assess(item)
                    if adaptive['status'] in ('known-attack-candidate','unknown-threat-candidate','previously-rejected-candidate','local-deviation-candidate'):kind='ml-anomaly'
                    elif adaptive.get('familiar') and adaptive['status'] in ('untrained','normal-candidate'):kind='flow'
            alert=item.get('alert',{}) if isinstance(item.get('alert'),dict) else {}
            title=(str(alert.get('signature','Suricata IDS alert')) if typ=='alert'
                   else ('ML network-flow deviation' if kind=='ml-anomaly' else 'Network flow'))
            ev={'uid':uid,'sensor':sensor,'kind':kind,'observed_at':str(item.get('timestamp','')),
                'source_ip':src,'destination_ip':dest,'source_port':safe_int(item.get('src_port')),
                'destination_port':safe_int(item.get('dest_port')),
                'protocol':str(item.get('proto',''))[:16], 'title':title[:240],
                'severity':safe_int(alert.get('severity')) if kind=='signature' else (3 if kind=='ml-anomaly' else 0),
                'ml_score':ml.get('score') if ml else None,
                'details':{'event_type':typ,'suricata_flow_id':item.get('flow_id'),
                           'category':alert.get('category'), 'signature_id':alert.get('signature_id'),
                           'action':alert.get('action'), 'flow':item.get('flow') if typ=='flow' else None,
                           'ml':ml, 'adaptive':adaptive, 'source_caveat':'Observed network source, not verified upstream origin'}}
            if self._insert_event(ev):
                created+=1;alerts+=int(kind=='signature');anomalies+=int(kind=='ml-anomaly')
        return {'created':created,'skipped':skipped,'signature_alerts':alerts,'ml_anomalies':anomalies,
                'ml_ready':self.ml.model is not None}
    def import_pcap(self,file_path):
        if not shutil.which('tshark'):
            raise RuntimeError('TShark not found. Install tshark with your OS package manager before PCAP import.')
        fields=['frame.number','frame.time_epoch','ip.src','ip.dst','ipv6.src','ipv6.dst',
                'tcp.srcport','tcp.dstport','udp.srcport','udp.dstport','tcp.flags.syn','tcp.flags.ack']
        cmd=['tshark','-n','-r',str(file_path),'-c',str(MAX_PCAP_PACKETS),'-T','fields',
             '-E','separator=/t','-E','quote=d']
        for field in fields: cmd+=['-e',field]
        result=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=45)
        if result.returncode:
            raise RuntimeError(('TShark failed: '+result.stderr.strip())[:380])
        count=0
        sweeps=collections.defaultdict(lambda:{'ports':set(),'frames':[],'first':None,'last':None})
        capture_sha=hash_file(file_path)
        for row in csv.reader(result.stdout.splitlines(),delimiter='\t',quotechar='"'):
            if len(row)!=len(fields): continue
            frame,stamp,s4,d4,s6,d6,sp,dp,usp,udp,syn,ack=row
            src=parse_ip(s4 or s6);dst=parse_ip(d4 or d6)
            if not src or not dst:continue
            dest_port=safe_int(dp or udp)
            ev={'uid':f'pcap:{capture_sha}:{frame}','sensor':'tshark-offline','kind':'packet',
                'observed_at':stamp,'source_ip':src,'destination_ip':dst,
                'source_port':safe_int(sp or usp),'destination_port':dest_port,
                'protocol':'TCP' if dp else ('UDP' if udp else 'IP'),
                'title':'Observed packet','severity':0,
                'details':{'frame':safe_int(frame),'capture_sha256':capture_sha,
                           'tcp_syn':syn=='1','tcp_ack':ack=='1'}}
            if self._insert_event(ev):count+=1
            if syn=='1' and ack!='1' and dest_port:
                s=sweeps[(src,dst)]
                s['ports'].add(dest_port);s['frames'].append(safe_int(frame))
                t=safe_float(stamp)
                s['first']=t if s['first'] is None else min(s['first'],t)
                s['last']=t if s['last'] is None else max(s['last'],t)
        raised=0
        for (src,dst),v in sweeps.items():
            if len(v['ports'])>=8 and v['last']-v['first']<=120:
                ev={'uid':f'sweep:{capture_sha}:{src}:{dst}', 'sensor':'tshark-rule',
                    'kind':'heuristic','observed_at':str(v['last']),
                    'source_ip':src,'destination_ip':dst,'protocol':'TCP',
                    'title':f'Possible port sweep: {len(v["ports"])} destination ports / 120s',
                    'severity':3,'details':{'frames':v['frames'][:50],
                    'distinct_ports':len(v['ports']), 'capture_sha256':capture_sha,
                    'qualification':'Heuristic; benign network scanning can match this pattern.'}}
                raised+=int(self._insert_event(ev) is not None)
        return {'packet_records_created':count,'heuristic_alerts_created':raised,
                'total_packets_analyzed_limit':MAX_PCAP_PACKETS,'capture_sha256':capture_sha}
    def list_events(self,limit=150,only_alerts=False,ip=None):
        clauses=[];args=[]
        if only_alerts:clauses.append("kind in ('signature','ml-anomaly','heuristic')")
        if ip:
            if not parse_ip(ip):return []
            clauses.append('(source_ip=? OR destination_ip=?)');args.extend([ip,ip])
        where=(' WHERE '+' AND '.join(clauses)) if clauses else ''
        with self.connect() as c:
            rows=c.execute('SELECT * FROM evidence'+where+' ORDER BY id DESC LIMIT ?',(*args,min(limit,500))).fetchall()
        result=[]
        for r in rows:
            o=dict(r);o['details']=json.loads(o.pop('details_json'));result.append(o)
        return result
    def stats(self):
        with self.connect() as c:
            group={r['kind']:r['n'] for r in c.execute('SELECT kind,COUNT(*) n FROM evidence GROUP BY kind')}
            total_samples=c.execute('SELECT COUNT(*) FROM samples').fetchone()[0]
        return {'evidence':sum(group.values()),'breakdown':group,'samples':total_samples,
                'ml':{'ready':self.ml.model is not None,'baseline_rows':self.ml.count,'minimum_rows':MIN_BASELINE}}
    def seed_demo(self):
        """Demonstration uses exclusively synthetic addresses and generated benign baselines."""
        import random
        rng=random.Random(8)
        base=[]
        for i in range(120):
            x={'timestamp':f'2026-12-01T09:{(i//60):02d}:{i%60:02d}Z','event_type':'flow',
               'src_ip':f'10.20.0.{i%40+5}','dest_ip':'10.20.0.2','src_port':21000+i,
               'dest_port':443 if i%3 else 53,'proto':'TCP' if i%3 else 'UDP',
               'flow':{'bytes_toserver':int(rng.uniform(300,1200)),
                       'bytes_toclient':int(rng.uniform(300,2500)),
                       'pkts_toserver':rng.randint(4,12),'pkts_toclient':rng.randint(4,15),
                       'age':rng.randint(1,8)}}
            base.append(json.dumps(x,separators=(',',':')))
        baseline=self.ingest_baseline('\n'.join(base))
        suspicious={'timestamp':'2026-12-01T11:13:00Z','event_type':'flow',
                    'src_ip':'198.51.100.23','dest_ip':'10.20.0.2',
                    'src_port':60000,'dest_port':22,'proto':'TCP',
                    'flow':{'bytes_toserver':8000000,'bytes_toclient':2,
                            'pkts_toserver':300000,'pkts_toclient':1,'age':80000}}
        signature={'timestamp':'2026-12-01T11:13:01Z','event_type':'alert',
                   'src_ip':'198.51.100.23','dest_ip':'10.20.0.2','src_port':60000,'dest_port':22,
                   'proto':'TCP','flow_id':900123,
                   'alert':{'signature':'DEMO: laboratory suspicious SSH connection',
                            'signature_id':990001,'category':'Synthetic training example',
                            'severity':2,'action':'allowed'}}
        imports=self.import_eve('\n'.join([json.dumps(suspicious),json.dumps(signature)]),'demo-synthetic')
        return {'baseline':baseline,'events':imports,'notice':'Entire demo is synthetic. No real attack, source, or host is claimed.'}


def hash_file(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()


def classify(data):
    if data[:4]==b'\x7fELF':return 'ELF header signature (format not fully validated)'
    if data[:2]==b'MZ':
        offset=int.from_bytes(data[0x3c:0x40],'little') if len(data)>=0x40 else 0
        return 'Windows PE candidate' if 0<offset<len(data)-4 and data[offset:offset+4]==b'PE\x00\x00' else 'MZ/DOS or unverified PE'
    if data[:4] in (b'\xfe\xed\xfa\xce',b'\xce\xfa\xed\xfe',b'\xfe\xed\xfa\xcf',b'\xcf\xfa\xed\xfe'):
        return 'Mach-O header signature (format not fully validated)'
    if data[:4]==b'\xca\xfe\xba\xbe':return 'Java class or Mach-O fat (inspect header)'
    if data.startswith(b'PK\x03\x04'):return 'ZIP/JAR/archive (not a native executable)'
    if data.startswith(b'%PDF-'):return 'PDF document (not a native executable)'
    if data.startswith(b'\x89PNG\r\n\x1a\n'):return 'PNG image (not a native executable)'
    if data.startswith(b'GIF8'):return 'GIF image (not a native executable)'
    return 'Unidentified raw bytes (manual Ghidra settings may be needed)'


def shannon(data):
    if not data:return 0.
    counts=collections.Counter(data);n=len(data)
    return round(-sum((v/n)*math.log2(v/n) for v in counts.values()),4)


def printable_strings(blob,minimum=6,limit=40):
    # ASCII printable string previews only. No dynamic execution or disassembly.
    found=[];current=[]
    for b in blob:
        if 32<=b<=126:current.append(chr(b))
        else:
            if len(current)>=minimum:found.append(''.join(current[:140]))
            current=[]
        if len(found)>=limit:break
    if len(current)>=minimum and len(found)<limit:found.append(''.join(current[:140]))
    return found


def stage_binary(vista,temp_file,original_name):
    original_name=(original_name or 'uploaded-file').replace('\\','/').split('/')[-1][:180]
    size=Path(temp_file).stat().st_size
    if size>MAX_UPLOAD:raise ValueError('File exceeds 32 MiB maximum.')
    uuid_value=uuid.uuid4().hex
    directory=vista.root/'binaries'/uuid_value
    directory.mkdir(mode=0o700)
    binary=directory/'sample.bin'
    shutil.copyfile(temp_file,binary)
    with open(binary,'rb') as f:
        preview=f.read(256)
        f.seek(0);extract=f.read(min(size,2*1024*1024))
    hexdump=' '.join(f'{b:02x}' for b in preview)
    digest=hash_file(binary)
    fmt=classify(extract[:8192])
    guidance=('Import sample.bin into Ghidra. Select the detected loader; for raw binary '
              'specify CPU architecture, endianness and base address based on external evidence. '
              'Do not execute uploaded artifacts. File extension is not proof of format.')
    if any(s in fmt for s in ('PDF document','PNG image','GIF image','ZIP/JAR/archive')):
        guidance=('Uploaded content is not directly a native machine-code executable. '
                  'Its bytes can be inspected, but renaming it .bin does not turn it into executable code. '
                  'Use a suitable format-specific investigation workflow.')
    manifest={'id':uuid_value,'filename':original_name,'size':size,'sha256':digest,'format':fmt,
              'entropy_first_2mib':shannon(extract),'strings_preview':printable_strings(extract),
              'hex_first_256_bytes':hexdump,'guidance':guidance,
              'staging_method':'Byte-for-byte copy; original file not executed or transformed.',
              'created_at':utc_now()}
    (directory/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    with vista.connect() as c:
        c.execute('INSERT INTO samples(id,original_name,size,sha256,format,entropy,created_at,manifest_json) VALUES(?,?,?,?,?,?,?,?)',
                  (uuid_value,original_name,size,digest,fmt,manifest['entropy_first_2mib'],manifest['created_at'],json.dumps(manifest)))
    return manifest


def get_sample(vista,id):
    with vista.connect() as c:
        r=c.execute('SELECT manifest_json FROM samples WHERE id=?',(id,)).fetchone()
    return json.loads(r[0]) if r else None


def list_samples(vista):
    with vista.connect() as c:
        return [json.loads(x[0]) for x in c.execute('SELECT manifest_json FROM samples ORDER BY created_at DESC LIMIT 50')]
