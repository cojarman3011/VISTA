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

def monitor(store,path,interval):
    """Follow an explicitly configured local Suricata EVE log, without scanning."""
    filename=Path(path)
    offset=0; buffer=b'';previous_inode=None
    print(f'Monitoring {filename} locally. Press Ctrl-C to stop; app alerts are recorded in SQLite.')
    while True:
        try:
            stat=filename.stat()
            marker=(stat.st_dev,stat.st_ino)
            if previous_inode!=marker or stat.st_size<offset:
                offset=0;buffer=b'';previous_inode=marker
            with filename.open('rb') as source:
                source.seek(offset)
                chunk=source.read(2*1024*1024)
                offset=source.tell()
            buffer+=chunk
            if len(buffer)>2*1024*1024:
                print('Oversized or unterminated EVE record; discarding buffer',file=sys.stderr)
                buffer=b''
            if b'\n' in buffer:
                *lines,buffer=buffer.split(b'\n')
                text=b'\n'.join(lines).decode('utf-8','replace')
                result=store.import_eve(text)
                if result['created']:print(json.dumps(result))
        except FileNotFoundError:print('EVE path not present yet; monitoring...',file=sys.stderr)
        time.sleep(interval)

def main():
    parser=argparse.ArgumentParser(description='VISTA Sentinel — passive IDS and file triage')
    subs=parser.add_subparsers(dest='action',required=True)
    subs.add_parser('serve')
    subs.add_parser('demo')
    subs.add_parser('status')
    subs.add_parser('sync-intel')
    subs.add_parser('intel-status')
    p=subs.add_parser('monitor');p.add_argument('eve_file');p.add_argument('--interval',type=float,default=2.0)
    p=subs.add_parser('import-eve');p.add_argument('eve_file')
    p=subs.add_parser('train-baseline');p.add_argument('eve_file')
    p=subs.add_parser('import-pcap');p.add_argument('pcap_file')
    p=subs.add_parser('train-supervised');p.add_argument('train_csv');p.add_argument('test_csv');p.add_argument('--holdout',default='Worms')
    p=subs.add_parser('train-benchmark');p.add_argument('--dataset',choices=['unsw','cic2018'],required=True);p.add_argument('--train',nargs='+',required=True);p.add_argument('--test',nargs='+',required=True);p.add_argument('--holdout',required=True);p.add_argument('--max-rows',type=int,default=1000000)
    subs.add_parser('native-discover')
    p=subs.add_parser('native');p.add_argument('--interface',required=True);p.add_argument('--duration',type=int,default=0)
    args=parser.parse_args()
    root=require_root()
    if args.action=='serve':
        import uvicorn
        from app import app
        uvicorn.run(app,host='127.0.0.1',port=8766,reload=False,
                    proxy_headers=False,log_level='info')
        return
    if args.action=='train-supervised':
        from adaptive import train
        print(json.dumps(train(root,args.train_csv,args.test_csv,args.holdout),indent=2));return
    if args.action=='train-benchmark':
        from benchmark import train
        print(json.dumps(train(root,args.train,args.test,args.dataset,args.holdout,args.max_rows),indent=2));return
    if args.action=='native-discover':
        import socket
        if sys.platform == 'win32':
            from scapy.all import conf
            conf.use_pcap = True
            print(json.dumps([{'name': i.name, 'description': i.description, 'network_name': i.network_name} for i in conf.ifaces.values()],indent=2));return
        print(json.dumps(socket.if_nameindex()));return
    store=Vista(root)
    if args.action=='native':
        from native_capture import capture
        capture(store,args.interface,args.duration);return
    if args.action in ('sync-intel','intel-status'):
        import intelligence as intel
        if args.action=='sync-intel':intel.sync(store.root)
        print(json.dumps(intel.status(store.root),indent=2));return
    if args.action=='demo':
        import cov_core as cov
        cov.DATA_DIR=store.root;cov.DB=store.root/'cov.sqlite3';cov.setup();cov.load_demo()
        result=store.seed_demo()
    elif args.action=='status':result=store.stats()
    elif args.action=='monitor':
        if args.interval<0.5:raise SystemExit('Minimum polling interval 0.5 seconds')
        monitor(store,args.eve_file,args.interval);return
    elif args.action=='train-baseline':
        result=store.ingest_baseline(Path(args.eve_file).read_text(encoding='utf-8'))
    elif args.action=='import-eve':
        result=store.import_eve(Path(args.eve_file).read_text(encoding='utf-8'))
    elif args.action=='import-pcap':result=store.import_pcap(Path(args.pcap_file))
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
