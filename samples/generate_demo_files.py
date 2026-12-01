"""Generate explicitly synthetic Suricata EVE records and a minimal TCP SYN sweep PCAP.
No connections are opened and no real network traffic is transmitted.
"""
import json
import random
import struct
import socket
from pathlib import Path

OUT=Path(__file__).resolve().parent

def checksum(data):
    if len(data)%2:data+=b'\x00'
    words=struct.unpack('!%dH'%(len(data)//2),data)
    val=sum(words)
    while val>>16:val=(val&0xffff)+(val>>16)
    return (~val)&0xffff

def pkt(destport,seq):
    src=socket.inet_aton('198.51.100.23');dst=socket.inet_aton('10.20.0.2')
    eth=bytes.fromhex('021122334455021234567899')+b'\x08\x00'
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40,seq,0,64,6,0,src,dst)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    tcp=struct.pack('!HHIIHHHH',52333,destport,seq+100,0,0x5002,1024,0,0)
    pseudo=src+dst+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
    return eth+ip+tcp

def main():
    rng=random.Random(18)
    baseline=[]
    for i in range(100):
        baseline.append({'timestamp':f'2026-12-01T10:{i//60:02d}:{i%60:02d}Z',
          'event_type':'flow','src_ip':f'10.20.0.{i%35+10}', 'dest_ip':'10.20.0.2',
          'src_port':13000+i,'dest_port':443 if i%3 else 53,'proto':'TCP' if i%3 else 'UDP',
          'flow':{'bytes_toserver':rng.randint(200,900),'bytes_toclient':rng.randint(500,2400),
                  'pkts_toserver':rng.randint(3,16),'pkts_toclient':rng.randint(3,17),'age':rng.randint(1,9)}})
    alert={'timestamp':'2026-12-01T11:12:03Z','event_type':'alert',
       'src_ip':'198.51.100.23','src_port':52333,'dest_ip':'10.20.0.2','dest_port':22,
       'proto':'TCP','flow_id':2026120101,'alert':{
         'signature':'DEMO SYN port sweep - synthetic test only', 'signature_id':998871,
         'category':'Synthetic lab event','severity':2,'action':'allowed'}}
    flow={'timestamp':'2026-12-01T11:12:04Z','event_type':'flow',
          'src_ip':'198.51.100.23','src_port':52333,'dest_ip':'10.20.0.2',
          'dest_port':22,'proto':'TCP','flow':{'bytes_toserver':9000000,
          'bytes_toclient':0,'pkts_toserver':100000,'pkts_toclient':0,'age':90000}}
    (OUT/'baseline_benign_synthetic.jsonl').write_text('\n'.join(json.dumps(x) for x in baseline)+'\n')
    (OUT/'incident_synthetic_eve.jsonl').write_text('\n'.join(json.dumps(x) for x in [alert,flow])+'\n')
    target=OUT/'port_sweep_synthetic.pcap'
    with target.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(12):
            frame=pkt(1000+i,i+1)
            f.write(struct.pack('<IIII',1764587600+i,0,len(frame),len(frame)))
            f.write(frame)
    (OUT/'sample_elf_header.bin').write_bytes(b'\x7fELF\x02\x01\x01\x00'+b'\x00'*48+b'VISTA DEMO NON-EXECUTABLE HEADER ONLY')
    print('Generated:',*[p.name for p in OUT.glob('*')],sep='\n  ')

if __name__=='__main__':main()
