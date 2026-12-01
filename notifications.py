"""Durable, local SMTP alert outbox. No mail credentials exposed through the UI."""
import os, json, time, ssl, smtplib, ipaddress, re, fcntl, uuid
from email.message import EmailMessage
from contextlib import contextmanager
from pathlib import Path
from urllib import request
from urllib.parse import urlparse

ALERTS=('signature','ml-anomaly','heuristic','ban')
SCHEMA='''CREATE TABLE IF NOT EXISTS notify_config(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, evidence_id INTEGER, channel TEXT NOT NULL, target TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '', created REAL NOT NULL, UNIQUE(evidence_id,channel,target));
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(state,next_at);
CREATE TABLE IF NOT EXISTS service_status(name TEXT PRIMARY KEY, updated REAL, detail TEXT);
CREATE TABLE IF NOT EXISTS log_cursor(path TEXT PRIMARY KEY, device INTEGER,inode INTEGER, offset INTEGER);
'''
def config(c):
    saved={r[0]:json.loads(r[1]) for r in c.execute('SELECT key,value FROM notify_config')}
    return {'recipients':saved.get('recipients',[x.strip() for x in os.getenv('VISTA_EMAIL_TO','').split(',') if x.strip()]),'suppression':saved.get('suppression',[]),'enabled':saved.get('enabled',True)}
def valid_email(x):return isinstance(x,str) and len(x)<=254 and bool(re.fullmatch(r'[^\s@,;<>\r\n]+@[^\s@,;<>\r\n]+\.[^\s@,;<>\r\n]+',x))
def save(c,recipients,suppression,enabled):
    if len(recipients)>20 or any(not valid_email(x) for x in recipients):raise ValueError('Enter valid email addresses (maximum 20).')
    if len(suppression)>100:raise ValueError('Maximum 100 IP addresses or CIDR ranges.')
    try: nets=list(dict.fromkeys(str(ipaddress.ip_network(x,strict=False)) for x in suppression))
    except ValueError:raise ValueError('Suppression requires valid IPv4/IPv6 addresses or CIDR ranges.')
    for key,value in {'recipients':list(dict.fromkeys(recipients)),'suppression':nets,'enabled':enabled}.items():
        c.execute('INSERT OR REPLACE INTO notify_config VALUES(?,?)',(key,json.dumps(value)))
    return config(c)
def suppressed(cfg,ip):
    try: addr=ipaddress.ip_address(ip)
    except (TypeError,ValueError):return False
    return any(addr in ipaddress.ip_network(n) for n in cfg['suppression'])
def enqueue(c,eid,ev):
    if str(ev.get('sensor','')).startswith('demo-'):return
    cfg=config(c)
    payload={'app':'VISTA Sentinel','alert_kind':ev['kind'],'observed_source_ip':ev.get('source_ip'),'destination_ip':ev.get('destination_ip'),'timestamp':ev.get('observed_at'),'title':ev.get('title'),'evidence_id':eid,'origin_status':'UPSTREAM_ORIGIN_NOT_VERIFIED','delivery_id':uuid.uuid4().hex}
    state='suppressed' if suppressed(cfg,ev.get('source_ip')) else 'pending'
    if not cfg['enabled']:state='suppressed'
    targets=[('email',x) for x in cfg['recipients']]
    endpoint=os.getenv('VISTA_WEBHOOK_URL','').strip()
    if endpoint:targets.append(('webhook',endpoint))
    for channel,target in targets:
        c.execute('INSERT OR IGNORE INTO outbox(evidence_id,channel,target,payload,state,created) VALUES(?,?,?,?,?,?)',(eid,channel,target,json.dumps(payload),state,time.time()))
def enqueue_test(c):
    cfg=config(c)
    if not cfg['recipients']:raise ValueError('Save at least one email recipient first.')
    if not cfg['enabled']:raise ValueError('Enable notifications first.')
    ids=[]
    for target in cfg['recipients']:
        ids.append(c.execute('INSERT INTO outbox(channel,target,payload,created) VALUES(?,?,?,?)',('email',target,json.dumps({'app':'VISTA Sentinel','alert_kind':'test','title':'TEST — notification delivery check','origin_status':'NO_INTRUSION_CLAIMED','delivery_id':uuid.uuid4().hex}),time.time())).lastrowid)
    return ids
def smtp_ready():
    return bool(os.getenv('VISTA_SMTP_HOST') and os.getenv('VISTA_EMAIL_FROM',os.getenv('VISTA_SMTP_USER','')) and (not os.getenv('VISTA_SMTP_USER') or os.getenv('VISTA_SMTP_PASS')))
def send_email(target,payload,jobid):
    host=os.environ.get('VISTA_SMTP_HOST',''); user=os.getenv('VISTA_SMTP_USER',''); password=os.getenv('VISTA_SMTP_PASS',''); sender=os.getenv('VISTA_EMAIL_FROM',user)
    if not smtp_ready():raise RuntimeError('SMTP host/from or credentials missing')
    mode=os.getenv('VISTA_SMTP_MODE','ssl').lower()
    if mode not in ('ssl','starttls'):raise RuntimeError('SMTP mode must be ssl or starttls')
    port=int(os.getenv('VISTA_SMTP_PORT','465' if mode=='ssl' else '587'))
    ctx=ssl.create_default_context(); msg=EmailMessage();msg['From']=sender;msg['To']=target
    msg['Subject']='VISTA Sentinel TEST' if payload['alert_kind']=='test' else 'VISTA Sentinel alert — observed source IP '+str(payload.get('observed_source_ip'))
    msg['Message-ID']=f'<vista-{payload.get("delivery_id",jobid)}@{sender.rsplit("@",1)[-1]}>'
    msg.set_content('Review the observation; this is not actor attribution.\n\n'+json.dumps(payload,indent=2))
    if mode=='ssl': client=smtplib.SMTP_SSL(host,port,context=ctx,timeout=15)
    else:client=smtplib.SMTP(host,port,timeout=15)
    with client as smtp:
        if mode=='starttls':smtp.ehlo();smtp.starttls(context=ctx);smtp.ehlo()
        if user:smtp.login(user,password)
        refused=smtp.send_message(msg)
        if refused:raise RuntimeError('SMTP recipient refused')
def send_webhook(target,payload):
    if urlparse(target).scheme!='https':raise RuntimeError('HTTPS webhook required')
    headers={'Content-Type':'application/json'}
    token=os.getenv('VISTA_WEBHOOK_TOKEN')
    if token:headers['Authorization']='Bearer '+token
    with request.urlopen(request.Request(target,data=json.dumps(payload).encode(),headers=headers,method='POST'),timeout=10) as r:
        if not 200<=r.status<300:raise RuntimeError('Webhook rejected')
def heartbeat(c,name,detail):c.execute('INSERT OR REPLACE INTO service_status VALUES(?,?,?)',(name,time.time(),detail))
@contextmanager
def worker_lock(root):
    with (Path(root)/'notification-worker.lock').open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def process(store,limit=20):
    # One worker lock for all processes. At-least-once delivery if interrupted after SMTP accepts.
    with worker_lock(store.root):
        with store.connect() as c:
            heartbeat(c,'notifications','running')
            jobs=[dict(r) for r in c.execute("SELECT * FROM outbox WHERE state='pending' AND next_at<=? ORDER BY id LIMIT ?",(time.time(),limit))]
        for job in jobs:
            payload=json.loads(job['payload']); state='sent';result='Accepted by relay'; attempts=job['attempts']+1
            with store.connect() as c:cfg=config(c)
            if not cfg['enabled'] or suppressed(cfg,payload.get('observed_source_ip')) or (job['channel']=='email' and job['target'] not in cfg['recipients']):
                state='suppressed';result='Notification disabled, recipient removed, or source suppressed'
            else:
                try:
                    if job['channel']=='email':send_email(job['target'],payload,job['id'])
                    else:send_webhook(job['target'],payload)
                except Exception as e:
                    state='pending';result=type(e).__name__+' — delivery failed; inspect SMTP configuration/network'
            with store.connect() as c:
                c.execute('UPDATE outbox SET state=?,attempts=?,next_at=?,result=? WHERE id=?',(state,attempts,time.time()+min(3600,30*2**min(attempts,7)),result,job['id']))
                if job['evidence_id'] is not None:c.execute('INSERT INTO notifications(evidence_id,sent_at,status,result) VALUES(?,?,?,?)',(job['evidence_id'],time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),job['channel']+':'+('failed' if state=='pending' else state),result))
                heartbeat(c,'notifications','running')
        return len(jobs)
def status(c):
    return {'config':config(c),'smtp_configured':smtp_ready(),'counts':{r[0]:r[1] for r in c.execute('SELECT state,count(*) FROM outbox GROUP BY state')},'services':[dict(r) for r in c.execute('SELECT * FROM service_status')],'recent':[dict(r) for r in c.execute('SELECT id,evidence_id,channel,CASE WHEN channel=\'email\' THEN target ELSE \'configured webhook\' END target,state,attempts,result,created FROM outbox ORDER BY id DESC LIMIT 30')]}
