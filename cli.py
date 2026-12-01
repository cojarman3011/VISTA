"""VISTA Sentinel command-line entry point."""
import argparse
import os
from pathlib import Path
import sys
import time
import json
from vista_core import Vista

def require_root():
    root=os.getenv('VISTA_DATA_DIR')
    if not root:
        raise SystemExit('Set VISTA_DATA_DIR to a verified SSD-backed directory before starting.')
    return root

def monitor(store,path,interval,kind='eve',from_start=False):
    """Follow complete log records with persistent offsets. No scanning or blocking."""
    import notifications as n
    filename=Path(path).resolve(); name='monitor-'+kind
    last_baseline_check=0
    while True:
        try:
            if kind=='eve' and time.monotonic()-last_baseline_check>30:
                with store.connect() as c:count=c.execute('SELECT COUNT(*) FROM baseline').fetchone()[0]
                if count!=store.ml.count:store.retrain()
                last_baseline_check=time.monotonic()
            with filename.open('rb') as source:
                st=os.fstat(source.fileno()); marker=(st.st_dev,st.st_ino)
                with store.connect() as c: cursor=c.execute('SELECT * FROM log_cursor WHERE path=?',(str(filename),)).fetchone()
                if cursor is None:offset=0 if from_start else st.st_size
                elif (cursor['device'],cursor['inode'])!=marker or st.st_size<cursor['offset']:offset=0
                else:offset=cursor['offset']
                source.seek(offset); chunk=source.read(2*1024*1024); end=chunk.rfind(b'\n')
                if end>=0:
                    text=chunk[:end+1].decode('utf-8','replace')
                    if kind=='eve':
                        rows=text.splitlines();result={'created':0}
                        for i in range(0,len(rows),30000):result['created']+=store.import_eve('\n'.join(rows[i:i+30000]))['created']
                    elif kind=='auth':
                        from native_sensor import import_auth
                        result=import_auth(store,text)
                    else:result=store.import_fail2ban(text)
                    offset+=end+1
                    if result['created']:print(json.dumps(result),flush=True)
                elif len(chunk)==2*1024*1024:offset+=len(chunk)
                with store.connect() as c:
                    c.execute('INSERT OR REPLACE INTO log_cursor VALUES(?,?,?,?)',(str(filename),*marker,offset));n.heartbeat(c,name,'following '+str(filename))
        except (OSError,ValueError) as e:
            with store.connect() as c:n.heartbeat(c,name,'ERROR '+type(e).__name__+' '+str(filename))
            print(str(e),file=sys.stderr,flush=True)
        time.sleep(interval)

def notify_worker(store,once=False):
    import notifications as n
    while True:
        try:n.process(store)
        except BlockingIOError:pass
        if once:return
        time.sleep(3)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='VISTA Sentinel — passive IDS and file triage')
    subs=parser.add_subparsers(dest='action',required=True)
    subs.add_parser('serve')
    subs.add_parser('demo')
    subs.add_parser('status')
    p=subs.add_parser('native');p.add_argument('--interface');p.add_argument('--duration',type=float)
    subs.add_parser('native-discover')
    subs.add_parser('train-native-baseline')
    subs.add_parser('sync-intel')
    subs.add_parser('intel-status')
    p=subs.add_parser('notify-worker');p.add_argument('--once',action='store_true')
    p=subs.add_parser('monitor-fail2ban');p.add_argument('eve_file');p.add_argument('--interval',type=float,default=2.0);p.add_argument('--from-start',action='store_true')
    p=subs.add_parser('monitor-auth');p.add_argument('eve_file');p.add_argument('--interval',type=float,default=2.0);p.add_argument('--from-start',action='store_true')
    p=subs.add_parser('import-fail2ban');p.add_argument('eve_file')
    p=subs.add_parser('monitor');p.add_argument('eve_file');p.add_argument('--interval',type=float,default=2.0);p.add_argument('--from-start',action='store_true')
    p=subs.add_parser('import-eve');p.add_argument('eve_file')
    p=subs.add_parser('train-baseline');p.add_argument('eve_file')
    p=subs.add_parser('import-pcap');p.add_argument('pcap_file')
    args=parser.parse_args()
    if args.action=='native-discover':
        import native_sensor as native, socket
        try:default=native.default_interface()
        except RuntimeError:default=None
        print(json.dumps({'interfaces':[name for _,name in socket.if_nameindex()],'default_interface':default},indent=2));return
    root=require_root()
    if args.action=='serve':
        import uvicorn
        uvicorn.run('app:app',host='127.0.0.1',port=8766,reload=False,
                    proxy_headers=False,log_level='info')
        return
    store=Vista(root)
    if args.action in ('sync-intel','intel-status'):
        import intelligence as intel
        if args.action=='sync-intel':intel.sync(store.root)
        print(json.dumps(intel.status(store.root),indent=2));return
    if args.action=='demo':
        import cov_core as cov
        cov.DATA_DIR=store.root;cov.DB=store.root/'cov.sqlite3';cov.setup();cov.load_demo()
        result=store.seed_demo()
    elif args.action=='status':result=store.stats()
    elif args.action=='native':
        import native_sensor as native
        if args.duration is not None and args.duration<=0:raise SystemExit('Duration must be positive')
        result=native.run(store,args.interface,args.duration)
    elif args.action=='train-native-baseline':
        import native_sensor as native
        result=native.train_native(store)
    elif args.action=='notify-worker':notify_worker(store,args.once);return
    elif args.action=='import-fail2ban':result=store.import_fail2ban(Path(args.eve_file).read_text(encoding='utf-8'))
    elif args.action in ('monitor','monitor-fail2ban','monitor-auth'):
        if args.interval<0.5:raise SystemExit('Minimum polling interval 0.5 seconds')
        monitor(store,args.eve_file,args.interval,{'monitor':'eve','monitor-fail2ban':'fail2ban','monitor-auth':'auth'}[args.action],args.from_start);return
    elif args.action=='train-baseline':
        result=store.ingest_baseline(Path(args.eve_file).read_text(encoding='utf-8'))
    elif args.action=='import-eve':
        result=store.import_eve(Path(args.eve_file).read_text(encoding='utf-8'))
    elif args.action=='import-pcap':result=store.import_pcap(Path(args.pcap_file))
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
