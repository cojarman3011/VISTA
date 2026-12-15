"""Passive Linux capture with bounded bidirectional IPv4 TCP/UDP flow windows."""
import socket,struct,time,json,datetime,sys

def decode(b):
    if len(b)<34:return
    off=14;typ=int.from_bytes(b[12:14],'big')
    if typ in (0x8100,0x88a8) and len(b)>=38:typ=int.from_bytes(b[16:18],'big');off=18
    if typ!=0x0800 or len(b)<off+20:return
    h=(b[off]&15)*4; proto=b[off+9];length=int.from_bytes(b[off+2:off+4],'big')
    if h<20 or length<h+4 or len(b)<off+h+4 or proto not in (6,17) or int.from_bytes(b[off+6:off+8],'big')&0x3fff:return
    src=socket.inet_ntoa(b[off+12:off+16]);dst=socket.inet_ntoa(b[off+16:off+20]);sp,dp=struct.unpack_from('!HH',b,off+h)
    return src,dst,sp,dp,'TCP' if proto==6 else 'UDP',length

def capture(store,interface,duration=0):
    if sys.platform == 'win32':
        from scapy.all import conf
        conf.use_pcap = True
        if not conf.use_pcap:
            raise RuntimeError('Install Npcap before capturing traffic.')
        sock = conf.L2listen(iface=interface, promisc=False)
        if getattr(sock, 'linktype', 1) != 1:
            sock.close()
            raise RuntimeError('Only Ethernet interfaces are supported.')
        def receive():
            if sock.select([sock], .5):
                packet = sock.recv()
                return decode(bytes(packet)) if packet is not None else None
            return None
    else:
        sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));sock.bind((interface,0));sock.settimeout(.5)
        def receive():
            return decode(sock.recv(65535))
    start=time.monotonic();last=start;flows={};dropped=0
    def flush():
        if flows:
            now=datetime.datetime.now(datetime.timezone.utc).isoformat();records=[]
            for (src,dst,sp,dp,proto),v in flows.items():
                records.append(json.dumps({'timestamp':now,'event_type':'flow','src_ip':src,'dest_ip':dst,'src_port':sp,'dest_port':dp,'proto':proto,'flow':dict(zip(('bytes_toserver','bytes_toclient','pkts_toserver','pkts_toclient','age'),v[:4]+[max(0,v[5]-v[4])]))}))
            for i in range(0,len(records),1000):store.import_eve('\n'.join(records[i:i+1000]),'native:'+interface)
            flows.clear()
    try:
        while not duration or time.monotonic()-start<duration:
            try:item=receive()
            except socket.timeout:item=None
            now=time.monotonic()
            if item:
                src,dst,sp,dp,proto,n=item;k=(src,dst,sp,dp,proto);rev=(dst,src,dp,sp,proto)
                if rev in flows:k=rev;direction=1
                else:direction=0
                if k not in flows:
                    if len(flows)>=10000:flush();last=now
                    flows[k]=[0,0,0,0,now,now]
                v=flows[k];v[direction]+=n;v[2+direction]+=1;v[5]=now
            if now-last>=10:flush();last=now
    finally:
        sock.close();flush();print(json.dumps({'overflow_packets':dropped,'notice':'IPv4 TCP/UDP only; first observed direction; capture gaps possible during scoring'}))
