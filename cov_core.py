"""VISTA demonstration: deterministic, provenance-preserving incident evidence store.

Prototype, not validated attribution software. Does not scan, capture traffic or issue blocks.
"""
from __future__ import annotations

from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import csv
import ipaddress
import json
import os
import sqlite3
import subprocess
import time
from typing import Any

ALLOWED_KINDS = {'packet','web','gateway','endpoint','firewall','auth','other'}
DATA_DIR = Path(os.environ.get('VISTA_DATA_DIR', str(Path(__file__).parent / 'data'))).expanduser()
DB = DATA_DIR / 'cov.sqlite3'


@contextmanager
def conn():
    DATA_DIR.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(DB,timeout=10)
    db.row_factory=sqlite3.Row
    try:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA journal_mode=WAL')
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def setup():
    with conn() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS incident (
          id TEXT PRIMARY KEY, title TEXT NOT NULL, lab_complete INTEGER NOT NULL DEFAULT 0,
          expected_origin TEXT, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence (
          id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incident(id),
          observed_at TEXT, kind TEXT NOT NULL, trust_domain TEXT NOT NULL, source TEXT NOT NULL,
          src_ip TEXT, dst_ip TEXT, client_ip TEXT, host_id TEXT, request_id TEXT,
          xff_claim TEXT, outcome TEXT NOT NULL DEFAULT 'unknown', details TEXT NOT NULL DEFAULT '',
          packet_frame INTEGER, imported_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS e_incident ON evidence(incident_id);
        CREATE INDEX IF NOT EXISTS e_src ON evidence(src_ip);
        CREATE INDEX IF NOT EXISTS e_client ON evidence(client_ip);
        CREATE TABLE IF NOT EXISTS edge (src TEXT NOT NULL, dst TEXT NOT NULL,
          evidence_id TEXT NOT NULL REFERENCES evidence(id), PRIMARY KEY(src,dst,evidence_id));
        CREATE INDEX IF NOT EXISTS edge_dst ON edge(dst);
        ''')


def ip_or_none(raw: Any) -> str | None:
    if raw is None or not str(raw).strip(): return None
    return str(ipaddress.ip_address(str(raw).strip()))


def create_incident(id:str, title:str, lab_complete:bool=False, expected_origin:str|None=None, description:str=''):
    if len(id)>100 or not id or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-' for c in id):
        raise ValueError('incident ID must contain only letters, numbers, dot, dash, or underscore')
    with conn() as db:
        db.execute('INSERT OR IGNORE INTO incident VALUES (?,?,?,?,?,?)',
            (id,title,int(lab_complete),ip_or_none(expected_origin),description,datetime.now(timezone.utc).isoformat()))


def add_event(e:dict[str,Any]):
    item={k:(str(e.get(k,'')).strip() if e.get(k) is not None else '') for k in
        ('id','incident_id','observed_at','kind','trust_domain','source','src_ip','dst_ip','client_ip','host_id','request_id','xff_claim','outcome','details')}
    if not item['id'] or len(item['id'])>150: raise ValueError('event id required (max 150)')
    if item['kind'] not in ALLOWED_KINDS: raise ValueError('unsupported event kind')
    if not item['incident_id'] or not item['trust_domain'] or not item['source']: raise ValueError('incident, trust domain and source required')
    for k in ('src_ip','dst_ip','client_ip'):
        item[k]=ip_or_none(item[k])
    for k in ('id','incident_id','observed_at','trust_domain','source','host_id','request_id','xff_claim','outcome','details'):
        if len(item[k])>2048: raise ValueError(f'{k} exceeds length limit')
    try: packet_frame=int(e['packet_frame']) if e.get('packet_frame') not in ('',None) else None
    except (ValueError,TypeError): packet_frame=None
    with conn() as db:
        db.execute('''INSERT OR IGNORE INTO evidence
           (id,incident_id,observed_at,kind,trust_domain,source,src_ip,dst_ip,client_ip,host_id,request_id,xff_claim,outcome,details,packet_frame,imported_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
           (*[item[k] for k in ('id','incident_id','observed_at','kind','trust_domain','source','src_ip','dst_ip','client_ip','host_id','request_id','xff_claim','outcome','details')],packet_frame,datetime.now(timezone.utc).isoformat()))
        if db.execute('SELECT changes()').fetchone()[0]==0: return False
        event_node='e:'+item['id']
        nodes=['i:'+item['incident_id']]
        for k in ('src_ip','dst_ip','client_ip'):
            if item[k]: nodes.append('ip:'+item[k])
        if item['host_id']: nodes.append('host:'+item['host_id'])
        if item['request_id']: nodes.append('req:'+item['request_id'])
        for n in set(nodes):
            db.executemany('INSERT OR IGNORE INTO edge VALUES (?,?,?)',[(event_node,n,item['id']),(n,event_node,item['id'])])
    return True


def events(incident_id:str):
    with conn() as db:
        return [dict(r) for r in db.execute('SELECT * FROM evidence WHERE incident_id=? ORDER BY observed_at, id',(incident_id,)).fetchall()]


def incidents():
    with conn() as db:
        return [dict(r) for r in db.execute('SELECT i.*,count(e.id) as evidence_count FROM incident i LEFT JOIN evidence e ON e.incident_id=i.id GROUP BY i.id ORDER BY i.created_at,i.id').fetchall()]


def incident_record(incident_id:str):
    with conn() as db:
        r=db.execute('SELECT * FROM incident WHERE id=?',(incident_id,)).fetchone()
        return dict(r) if r else None


def verify(incident_id:str) -> dict:
    """Conservative demo rule: closed-world lab gateway AND endpoint must agree.

    This isn't probabilistic confidence or a published validated COV algorithm.
    """
    t0=time.perf_counter()
    incident=incident_record(incident_id)
    if not incident: raise KeyError(incident_id)
    ev=events(incident_id)
    visible=sorted({e['src_ip'] for e in ev if e['kind']=='packet' and e['src_ip']})
    claimed=sorted({e['xff_claim'] for e in ev if e['xff_claim']})
    gateway=defaultdict(set)
    endpoint=defaultdict(set)
    for e in ev:
        if not e['request_id']: continue
        # Distinct collection trust domains must be supplied by configured adapters; labels alone are NOT authentication.
        if e['kind']=='gateway' and e['client_ip']:
            gateway[e['request_id']].add((e['client_ip'],e['trust_domain']))
        if e['kind']=='endpoint' and e['src_ip']:
            endpoint[e['request_id']].add((e['src_ip'],e['trust_domain']))
    candidates=[]
    conflicts=[]
    for rid in sorted(set(gateway)|set(endpoint)):
        g=gateway[rid]; h=endpoint[rid]
        gips={ip for ip,_ in g}; hips={ip for ip,_ in h}
        agreed=gips & hips
        if g and h and (gips!=hips):
            conflicts.append({'request_id':rid,'gateway':sorted(gips),'endpoint':sorted(hips)})
        for ip in agreed:
            domains={d for i,d in g if i==ip}|{d for i,d in h if i==ip}
            if len(domains)>=2:
                candidates.append({'ip':ip,'request_id':rid,'domains':sorted(domains),
                    'evidence_ids':[e['id'] for e in ev if e['request_id']==rid and ((e['kind']=='gateway' and e['client_ip']==ip) or (e['kind']=='endpoint' and e['src_ip']==ip))]})
    unique=sorted({c['ip'] for c in candidates})
    is_complete=bool(incident['lab_complete'])
    if is_complete and len(unique)==1 and not conflicts:
        status='CORROBORATED_LAB_ORIGIN'; chosen=unique[0]
        reason='Matching gateway and endpoint observations from distinct declared trust domains; closed controlled-lab coverage assumption.'
    else:
        status='UNRESOLVED'; chosen=None
        if conflicts: reason='Independent observations conflict; the origin cannot be selected safely.'
        elif len(unique)>1: reason='Multiple technically supported candidates remain; further evidence is required.'
        elif not is_complete: reason='The observation set is not certified complete for a controlled lab; upstream technical origin is unresolved.'
        else: reason='No independently corroborated origin. Packet peers and HTTP headers do not establish upstream origin.'
    potential=[{'ip':ip,'basis':'gateway-endpoint corroboration'} for ip in unique]
    potential.extend({'ip':ip,'basis':'visible packet peer, not necessarily origin'} for ip in visible if ip not in unique)
    missing=[]
    if not gateway: missing.append('Authorized intermediary/gateway request-to-client mapping')
    if not endpoint: missing.append('Independent endpoint audit event linked to the same request ID')
    if not is_complete: missing.append('Controlled lab completeness assertion or external evidence for unresolved upstream hops')
    if conflicts: missing.append('Resolve conflicting gateway/endpoint records and check clocks, integrity and sensor independence')
    outcomes=defaultdict(int)
    for e in ev: outcomes[e['outcome']]+=1
    return {'incident':incident,'status':status,'technical_origin':chosen,'visible_peers':visible,
            'untrusted_xff_claims':claimed,'candidate_hypotheses':potential,
            'corroborating_evidence':candidates,'contradictions':conflicts,'missing_evidence':missing,
            'outcomes':dict(outcomes),'reason':reason,
            'limitations':'Only a controlled-lab technical host may be corroborated. This is not human attribution. The prototype does not cryptographically authenticate its log adapters, calibrate confidence, or prove sensor independence.',
            'verify_cpu_ms':round((time.perf_counter()-t0)*1000,3),'evidence':ev}


def search_ip(ip:str, limit:int=120):
    ip=ip_or_none(ip)
    if not ip: raise ValueError('IP required')
    with conn() as db:
        rows=db.execute('''SELECT * FROM evidence WHERE src_ip=? OR dst_ip=? OR client_ip=? LIMIT ?''',(ip,ip,ip,min(limit,500))).fetchall()
    return {'ip':ip,'events':[dict(r) for r in rows],'incident_ids':sorted({r['incident_id'] for r in rows}),
            'note':'These are observed appearances of the IP, not proof of an attacking host or its owner.'}


def graph(ip:str, max_depth:int=3):
    ip=ip_or_none(ip)
    if not ip: raise ValueError('IP required')
    max_depth=max(1,min(int(max_depth),5))
    with conn() as db:
        rows=db.execute('''WITH RECURSIVE walk(node,depth) AS (
              SELECT ?,0 UNION SELECT edge.dst,walk.depth+1
              FROM walk JOIN edge ON edge.src=walk.node WHERE walk.depth<?
            ) SELECT node,MIN(depth) AS hops FROM walk GROUP BY node ORDER BY hops,node LIMIT 150''',
            ('ip:'+ip,max_depth)).fetchall()
    return {'seed':'ip:'+ip,'nodes':[dict(r) for r in rows], 'depth':max_depth,
            'note':'SQLite recursive CTE follows evidence links. A shared IP does not establish shared actor identity.'}


def import_csv(file_path:Path, incident_id:str, max_events:int=5000):
    if not incident_record(incident_id): create_incident(incident_id,f'Imported log: {incident_id}')
    if incident_record(incident_id)['lab_complete']: raise ValueError('Protected synthetic benchmark incident: import into a separate incident ID')
    count=0
    with file_path.open(newline='',encoding='utf-8-sig') as f:
        reader=csv.DictReader(f)
        if not {'id','kind','trust_domain','source'}.issubset(set(reader.fieldnames or [])):
            raise ValueError('CSV requires id,kind,trust_domain,source columns')
        for item in reader:
            if count>=max_events: raise ValueError('Event limit reached (5000)')
            item['incident_id']=incident_id
            if add_event(item): count+=1
    return count


def import_pcap(file_path:Path, incident_id:str):
    if not incident_record(incident_id): create_incident(incident_id,f'Capture: {incident_id}')
    if incident_record(incident_id)['lab_complete']: raise ValueError('Protected synthetic benchmark incident: import into a separate incident ID')
    columns=['frame.number','frame.time_epoch','ip.src','ipv6.src','ip.dst','ipv6.dst','ip.proto','tcp.srcport','tcp.dstport','udp.srcport','udp.dstport','tcp.stream']
    cmd=['tshark','-n','-r',str(file_path),'-T','fields','-E','header=y','-E','separator=,','-E','quote=d','-E','occurrence=f']
    for c in columns: cmd+=['-e',c]
    try:
        result=subprocess.run(cmd,capture_output=True,text=True,check=True,timeout=25)
    except FileNotFoundError as ex: raise RuntimeError('TShark not installed. Install with sudo apt install tshark.') from ex
    except subprocess.CalledProcessError as ex: raise RuntimeError('TShark rejected capture file: '+ex.stderr[:240]) from ex
    except subprocess.TimeoutExpired as ex: raise RuntimeError('TShark analysis timed out (25s)') from ex
    created=0
    for row in csv.DictReader(result.stdout.splitlines()):
        if created>=5000: break
        src=row.get('ip.src') or row.get('ipv6.src')
        dst=row.get('ip.dst') or row.get('ipv6.dst')
        if not src or not dst: continue
        frame=row.get('frame.number') or str(created+1)
        desc=f"IP protocol {row.get('ip.proto') or 'unknown'}, ports {row.get('tcp.srcport') or row.get('udp.srcport') or '?'} → {row.get('tcp.dstport') or row.get('udp.dstport') or '?'}; TCP stream {row.get('tcp.stream') or '-'}"
        try:
            added=add_event({'id':f'{incident_id}:frame:{frame}','incident_id':incident_id,'kind':'packet',
                   'observed_at':row.get('frame.time_epoch',''),'trust_domain':'pcap_sensor',
                   'source':'tshark','src_ip':src,'dst_ip':dst,'details':desc,
                   'outcome':'unknown','packet_frame':frame})
        except ValueError: continue
        if added: created+=1
    return created


def load_demo():
    # Static controlled scenarios. These are demonstrations, never real threat-actor attribution.
    samples=Path(__file__).parent/'samples'/'demo_evidence.csv'
    scen=[('lab-complete','Controlled lab — matching evidence',True,'10.0.0.42','An intermediary disguises the visible source; two sensor domains identify the controlled test host.'),
          ('lab-missing','Unverifiable proxy-origin claim',True,'10.0.0.42','Only visible proxy address and untrusted forwarded header are present.'),
          ('lab-conflict','Conflicting sensor observations',True,'10.0.0.42','Gateway and endpoint observations disagree, so the verifier abstains.'),
          ('capture-open','Open-world incident (no lab assumptions)',False,None,'An imported capture alone cannot establish the upstream origin.')]
    for s in scen: create_incident(*s)
    totals=defaultdict(int)
    with samples.open(newline='',encoding='utf-8') as f:
        for e in csv.DictReader(f):
            if add_event(e): totals[e['incident_id']]+=1
    return dict(totals)


def benchmark():
    rows=[]
    for x in incidents():
        if x['lab_complete']:
            v=verify(x['id'])
            expect='CORROBORATED_LAB_ORIGIN' if x['id']=='lab-complete' else 'UNRESOLVED'
            rows.append({'incident':x['id'],'expected_status':expect,'observed_status':v['status'],
                         'passes':v['status']==expect,'expected_lab_host':x['expected_origin'],
                         'corroborated_host':v['technical_origin'],'verify_cpu_ms':v['verify_cpu_ms']})
    return {'synthetic_only':True,'results':rows,'all_pass':bool(rows) and all(x['passes'] for x in rows)}
