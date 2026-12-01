"""Linux passive packet capture using AF_PACKET, with bounded in-process IDS rules.
No external sensor, no active probing, no blocking. Live packet payloads are not saved.
"""
import collections
import hashlib
import ipaddress
import json
import os
import socket
import struct
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

MAX_TRACKED=4096
WINDOW=60
SAMPLE_LIMIT=100

def stamp(t):return datetime.fromtimestamp(t,timezone.utc).isoformat()
def decode(frame):
    """Ethernet, VLAN, IPv4/IPv6 and TCP/UDP/ICMP header metadata only."""
    if len(frame)<14:return None
    et=int.from_bytes(frame[12:14],'big'); off=14
    for _ in range(2):
        if et not in (0x8100,0x88a8):break
        if len(frame)<off+4:return None
        et=int.from_bytes(frame[off+2:off+4],'big');off+=4
    ttl=hlim=None; fragmented=False
    if et==0x0800:
        if len(frame)<off+20 or frame[off]>>4!=4:return None
        ihl=(frame[off]&15)*4;total=int.from_bytes(frame[off+2:off+4],'big')
        if ihl<20 or total<ihl or len(frame)<off+ihl:return None
        end=min(len(frame),off+total);proto=frame[off+9];ttl=frame[off+8]
        src=str(ipaddress.ip_address(frame[off+12:off+16]));dst=str(ipaddress.ip_address(frame[off+16:off+20]));fragmented=bool(int.from_bytes(frame[off+6:off+8],'big')&0x3fff);off+=ihl
    elif et==0x86dd:
        if len(frame)<off+40 or frame[off]>>4!=6:return None
        end=min(len(frame),off+40+int.from_bytes(frame[off+4:off+6],'big'));proto=frame[off+6];hlim=frame[off+7]
        src=str(ipaddress.ip_address(frame[off+8:off+24]));dst=str(ipaddress.ip_address(frame[off+24:off+40]));off+=40
        # Skip bounded IPv6 extension headers. Fragmented packets are not scored as TCP handshakes.
        for _ in range(8):
            if proto not in (0,43,44,51,60):break
            if off+2>end:return None
            old=proto;proto=frame[off];size=8 if old==44 else ((frame[off+1]+2)*4 if old==51 else (frame[off+1]+1)*8)
            if off+size>end:return None
            fragmented |= old==44;off+=size
            if fragmented:break
    else:return None
    sp=dp=None;flags=None;tcp_len=udp_len=None
    protocol={6:'TCP',17:'UDP',1:'ICMP',58:'ICMPv6'}.get(proto,f'IP-{proto}')
    if not fragmented and proto==6 and off+20<=end:
        hdr=(frame[off+12]>>4)*4
        if hdr<20 or off+hdr>end:return None
        sp,dp=struct.unpack_from('!HH',frame,off);flags=frame[off+13];tcp_len=end-off-hdr;off+=hdr
    elif not fragmented and proto==17 and off+8<=end:
        sp,dp,udp_len=struct.unpack_from('!HHH',frame,off);off+=8
    elif not fragmented and proto in (1,58) and off+8<=end:off+=8
    return {'source_ip':src,'destination_ip':dst,'source_port':sp,'destination_port':dp,'protocol':protocol,
            'details':{'frame_length':len(frame),'ipv4_ttl':ttl,'ipv6_hop_limit':hlim,'tcp_flags':hex(flags) if flags is not None else None,
            'tcp_syn':bool(flags is not None and flags&2),'tcp_ack':bool(flags is not None and flags&16),'tcp_rst':bool(flags is not None and flags&4),
            'tcp_payload_length':tcp_len,'udp_length':udp_len,'fragmented':fragmented,'header_bytes':off}}

def packet_event(p,t,uid,frame=None,sha=None):
    return {**p,'uid':uid,'sensor':'vista-native','kind':'packet','observed_at':stamp(t),'title':'Native observed packet','severity':0,
            'details':{**p['details'],'frame':frame,'capture_sha256':sha,'qualification':'Observed at local interface; not verified upstream origin.'}}

class Detector:
    def __init__(self):self.windows={};self.flows={};self.emitted=set();self.epoch=None;self.flow_epoch=None;self.skipped=0
    def observe(self,p,t):
        bucket=int(t//WINDOW); alerts=[];d=p['details'];src=p['source_ip'];dst=p['destination_ip'];sp=p['source_port'];dp=p['destination_port']
        if bucket!=self.epoch:self.windows.clear();self.emitted.clear();self.epoch=bucket
        key=(src,dst)
        if key not in self.windows and len(self.windows)>=MAX_TRACKED:self.skipped+=1;return alerts
        w=self.windows.setdefault(key,{'ports':set(),'syn':0,'packets':0});w['packets']+=1
        if d['tcp_syn'] and not d['tcp_ack'] and dp is not None:
            w['syn']+=1
            if len(w['ports'])<256:w['ports'].add(dp)
        for rule,hit,title in [('port-sweep',len(w['ports'])>=8,'Possible TCP port sweep'),('syn-burst',w['syn']>=100,'Unusual TCP SYN burst')]:
            if hit and (key,rule) not in self.emitted:
                self.emitted.add((key,rule));alerts.append({**p,'uid':uuid.uuid4().hex,'sensor':'vista-native','kind':'heuristic','observed_at':stamp(t),'title':title,'severity':3,'details':{'rule':rule,'distinct_ports':len(w['ports']),'syn_packets':w['syn'],'window_seconds':WINDOW,'qualification':'Threshold observation, not proof of intrusion; retransmissions and authorized scans can trigger.'}})
        return alerts
    def flow(self,p,t):
        if p['source_port'] is None:return
        a=(p['source_ip'],p['source_port']);b=(p['destination_ip'],p['destination_port']);proto=p['protocol'];key=(a,b,proto);rev=(b,a,proto)
        reverse=rev in self.flows
        key=rev if reverse else key
        if key not in self.flows and len(self.flows)>=MAX_TRACKED:self.skipped+=1;return
        f=self.flows.setdefault(key,{'first':t,'last':t,'bytes_toserver':0,'bytes_toclient':0,'pkts_toserver':0,'pkts_toclient':0});f['last']=t
        suffix='toclient' if reverse else 'toserver';f['bytes_'+suffix]+=p['details']['frame_length'];f['pkts_'+suffix]+=1
    def flush_flows(self,store,t):
        rows=[]
        for (a,b,proto),f in self.flows.items():
            rows.append(json.dumps({'timestamp':stamp(t),'event_type':'flow','src_ip':a[0],'src_port':a[1],'dest_ip':b[0],'dest_port':b[1],'proto':proto,'flow_id':uuid.uuid4().hex,'flow':{**f,'age':max(0,f['last']-f['first'])}}))
        self.flows.clear()
        return store.import_eve('\n'.join(rows),'vista-native-flow') if rows else {'created':0}

def default_interface():
    # Linux route table; prefer the lowest metric active default IPv4 route.
    routes=[]
    for row in Path('/proc/net/route').read_text().splitlines()[1:]:
        a=row.split()
        if len(a)>=8 and a[1]=='00000000' and int(a[3],16)&1:routes.append((int(a[6]),a[0]))
    if not routes:raise RuntimeError('No default IPv4 route. Specify --interface explicitly.')
    return min(routes)[1]

def run(store,interface=None,duration=None):
    import notifications as notify
    import fcntl
    interface=interface or default_interface()
    if interface not in dict((name,index) for index,name in socket.if_nameindex()):raise RuntimeError('Unknown network interface: '+interface)
    with (store.root/'native-sensor.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        sock=None
        try:sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));sock.bind((interface,0));sock.settimeout(.5)
        except OSError as e:
            if sock is not None:sock.close()
            with store.connect() as c:notify.heartbeat(c,'native','ERROR: '+str(e))
            raise RuntimeError('Native capture requires Linux CAP_NET_RAW on the sensor process: '+str(e)) from e
        det=Detector();started=time.monotonic();last=started;last_flow=started;last_model=started;seen=parsed=sampled=0;batch=[];dropped=0;session=uuid.uuid4().hex
        with sock:
            while duration is None or time.monotonic()-started<duration:
                try:raw=sock.recv(65535)
                except socket.timeout:raw=None
                now=time.time();mono=time.monotonic()
                if raw is not None:
                    seen+=1;p=decode(raw)
                    if p:
                        parsed+=1;det.flow(p,now);batch.extend(det.observe(p,now))
                        if sampled<SAMPLE_LIMIT:batch.append(packet_event(p,now,f'{session}:{seen}',seen));sampled+=1
                if mono-last>=5 or len(batch)>=500:
                    # Store sample metadata only, not payload. Bounded detail and flow retention.
                    for ev in batch:store._insert_event(ev)
                    batch.clear();sampled=0;last=mono
                    try:dropped+=struct.unpack('II',sock.getsockopt(263,6,8))[1]
                    except OSError:pass
                    with store.connect() as c:
                        c.execute("DELETE FROM evidence WHERE sensor='vista-native' AND kind='packet' AND id < COALESCE((SELECT id FROM evidence WHERE sensor='vista-native' AND kind='packet' ORDER BY id DESC LIMIT 1 OFFSET 49999),0)")
                        c.execute("DELETE FROM evidence WHERE sensor='vista-native-flow' AND kind='flow' AND id < COALESCE((SELECT id FROM evidence WHERE sensor='vista-native-flow' AND kind='flow' ORDER BY id DESC LIMIT 1 OFFSET 49999),0)")
                        notify.heartbeat(c,'native',f'Listening on {interface}; session frames {seen}, decoded IP {parsed}, kernel drops {dropped}, tracking limit skips {det.skipped}; live metadata sampled (no payload)')
                if mono-last_flow>=30:
                    det.flush_flows(store,now);last_flow=mono
                if mono-last_model>=60:
                    with store.connect() as c:count=c.execute('SELECT count(*) FROM baseline').fetchone()[0]
                    if count!=store.ml.count:store.retrain()
                    last_model=mono
            for ev in batch:store._insert_event(ev)
            det.flush_flows(store,time.time())
        with store.connect() as c:notify.heartbeat(c,'native',f'Stopped; session frames {seen}, decoded IP {parsed}, kernel drops {dropped}')
        return {'interface':interface,'frames':seen,'decoded_ip':parsed,'kernel_drops':dropped}

def train_native(store,limit=2000):
    """Operator explicitly approves captured native flows as a benign baseline."""
    with store.connect() as c:rows=c.execute("SELECT uid,source_ip,destination_ip,destination_port,protocol,details_json FROM evidence WHERE sensor='vista-native-flow' AND kind IN ('flow','ml-anomaly') ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    return store.ingest_baseline('\n'.join(json.dumps({'event_type':'flow','src_ip':r['source_ip'],'dest_ip':r['destination_ip'],'dest_port':r['destination_port'],'proto':r['protocol'],'flow_id':r['uid'],'flow':json.loads(r['details_json'])['flow']}) for r in rows))

def import_classic_pcap(store,path):
    from vista_core import hash_file,MAX_PCAP_PACKETS
    import shutil
    sha=hash_file(path);det=Detector();events=[];alerts=[]
    with open(path,'rb') as f:
        header=f.read(24)
        formats={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
        if len(header)!=24 or header[:4] not in formats:raise RuntimeError('Native importer supports classic Ethernet PCAP; PCAPNG requires optional TShark.')
        endian,scale=formats[header[:4]];link=struct.unpack_from(endian+'I',header,20)[0]&0xffff
        if link!=1:raise RuntimeError('Native PCAP importer requires Ethernet link type (1).')
        for i in range(1,MAX_PCAP_PACKETS+1):
            h=f.read(16)
            if not h:break
            if len(h)!=16:raise RuntimeError('Truncated PCAP packet header')
            sec,sub,cap,orig=struct.unpack(endian+'IIII',h)
            if cap>262144 or cap>orig:raise RuntimeError('Invalid PCAP captured length')
            raw=f.read(cap)
            if len(raw)!=cap:raise RuntimeError('Truncated PCAP packet data')
            p=decode(raw)
            if not p:continue
            p['details']['frame_length']=orig;p['details']['captured_length']=cap;t=sec+sub/scale
            events.append(packet_event(p,t,f'native-pcap:{sha}:{i}',i,sha))
            events[-1]['sensor']='vista-native-pcap'
            for a in det.observe(p,t):
                a['sensor']='vista-native-pcap';a['uid']=f"native-rule:{sha}:{i}:{a['details']['rule']}";a['details']['capture_sha256']=sha;alerts.append(a)
    target=store.root/'pcap'/(sha+'.pcap')
    if not target.exists():
        tmp=target.with_suffix('.'+uuid.uuid4().hex+'.tmp')
        try:shutil.copyfile(path,tmp);tmp.chmod(0o600);os.replace(tmp,target)
        finally:tmp.unlink(missing_ok=True)
    return {'packet_records_created':sum(store._insert_event(e) is not None for e in events),'heuristic_alerts_created':sum(store._insert_event(e) is not None for e in alerts),'capture_sha256':sha,'total_packets_analyzed_limit':MAX_PCAP_PACKETS,'parser':'native Ethernet PCAP'}

def import_auth(store,text):
    """Read explicit OpenSSH failure messages; do not infer password failures from packets."""
    import re
    from vista_core import parse_ip
    count=0
    for line in text.splitlines():
        if not re.search(r'\bsshd(?:-session|-auth)?\[\d+\]:',line):continue
        m=re.search(r'\bFailed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?\S+ from (\S+) port (\d+)\b',line)
        if not m:continue
        addr=parse_ip(m.group(1))
        if not addr:continue
        ev={'uid':hashlib.sha256(('native-auth\0'+line).encode()).hexdigest(),'sensor':'vista-native-auth','kind':'auth-failure','observed_at':line.split(' ',1)[0] if 'T' in line[:20] else line[:15],'source_ip':addr,'source_port':int(m.group(2)),'protocol':'SSH','title':'OpenSSH authentication failure','severity':3,'details':{'qualification':'Explicit OS log observation; not inferred from encrypted traffic.'}}
        count+=int(store._insert_event(ev) is not None)
    return {'created':count}
