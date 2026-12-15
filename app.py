"""Local-only VISTA Sentinel dashboard. Launch with `python cli.py serve`."""
from __future__ import annotations
import os
from pathlib import Path
import secrets
import tempfile
import threading
from contextlib import asynccontextmanager
import intelligence as intel
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from vista_core import (MAX_UPLOAD, Vista, get_sample, ip_information, list_samples,
                        parse_ip, stage_binary)

DATA_DIR=os.environ.get('VISTA_DATA_DIR')
if not DATA_DIR:
    raise RuntimeError('Set VISTA_DATA_DIR to a verified SSD-backed directory before starting VISTA.')
store=Vista(DATA_DIR)
ROOT=Path(__file__).parent
import cov_core as cov
cov.DATA_DIR=store.root
cov.DB=store.root/'cov.sqlite3'
cov.setup()
@asynccontextmanager
async def lifespan(app):
    stop=threading.Event()
    def worker():
        while not stop.is_set():
            intel.sync(store.root)
            if stop.wait(21600):break
    thread=None
    if os.getenv('VISTA_INTEL_AUTO','1')!='0':
        thread=threading.Thread(target=worker,daemon=True);thread.start()
    yield
    stop.set()
app=FastAPI(lifespan=lifespan,title='VISTA Sentinel',docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')

@app.middleware('http')
async def headers(request:Request,call_next):
    response=await call_next(request)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Cache-Control']='no-store'
    response.headers['Content-Security-Policy']=("default-src 'self'; img-src 'self' data:; "
       "script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    return response

@app.get('/')
def index():return FileResponse(ROOT/'static'/'index.html')

@app.get('/api/status')
def status():return store.stats()

@app.get('/api/whoami')
def whoami(request:Request):
    ip=request.client.host if request.client else None
    return {"observed_peer_ip":ip,"explanation":
        "Immediate connection peer at this application; forwarded headers are deliberately ignored. "
        "If behind a reverse proxy, this may be the proxy rather than the browser's original device."}

@app.get('/api/events')
def events(limit:int=Query(100,ge=1,le=500),alerts_only:bool=False,ip:str|None=None):
    if ip and not parse_ip(ip):raise HTTPException(422,'Provide a valid IPv4 or IPv6 address')
    rows=store.list_events(limit,alerts_only,ip)
    for row in rows: row['intelligence_matches']=intel.matches(store.root,row['title']+' '+str(row['details']))
    return {"events":rows}

@app.get('/api/ip/{ip}')
def ip_lookup(ip:str):
    addr=parse_ip(ip)
    if not addr:raise HTTPException(422,'Invalid IP address')
    return {"ip_information":ip_information(addr),"events":store.list_events(100,False,addr),"linked_origin_evidence":cov.search_ip(addr),"evidence_graph":cov.graph(addr),
            "origin_assessment":"Observed packet or log address only; upstream origin and human identity remain unknown unless independently corroborated."}

@app.post('/api/demo')
def demo():
    result=store.seed_demo();cov.load_demo();return result

async def receive_upload(upload:UploadFile,cap:int=MAX_UPLOAD)->Path:
    fd,name=tempfile.mkstemp(prefix='vista-upload-',suffix='.tmp',dir=store.root)
    os.close(fd)
    p=Path(name);size=0
    try:
        with p.open('wb') as dest:
            while True:
                chunk=await upload.read(1024*1024)
                if not chunk:break
                size+=len(chunk)
                if size>cap:
                    raise HTTPException(413,f'Upload exceeds {cap//1024//1024} MiB size limit')
                dest.write(chunk)
        if size==0:raise HTTPException(422,'Empty file')
        return p
    except BaseException:
        p.unlink(missing_ok=True)
        raise
    finally:
        await upload.close()

@app.post('/api/baseline')
async def baseline(file:UploadFile=File(...)):
    p=await receive_upload(file)
    try:
        try:t=p.read_text(encoding='utf-8')
        except UnicodeDecodeError:raise HTTPException(422,'EVE JSON must be UTF-8')
        return store.ingest_baseline(t)
    finally:p.unlink(missing_ok=True)

@app.post('/api/ingest/eve')
async def eve(file:UploadFile=File(...)):
    p=await receive_upload(file)
    try:
        try:t=p.read_text(encoding='utf-8')
        except UnicodeDecodeError:raise HTTPException(422,'EVE JSON must be UTF-8')
        return store.import_eve(t)
    finally:p.unlink(missing_ok=True)

@app.post('/api/ingest/pcap')
async def pcap(file:UploadFile=File(...)):
    p=await receive_upload(file)
    try:
        try:return store.import_pcap(p)
        except RuntimeError as error:raise HTTPException(422,str(error))
        except Exception as error:raise HTTPException(422,'Packet parser error: '+str(error)[:180])
    finally:p.unlink(missing_ok=True)

@app.post('/api/binaries')
async def binary(file:UploadFile=File(...)):
    name=file.filename or 'uploaded-file'
    p=await receive_upload(file)
    try:return stage_binary(store,p,name)
    finally:p.unlink(missing_ok=True)

@app.get('/api/binaries')
def binaries():return {"files":list_samples(store)}

@app.get('/api/binaries/{ident}')
def binary_info(ident:str):
    m=get_sample(store,ident)
    if not m:raise HTTPException(404,'Unknown file identifier')
    return m

@app.get('/api/binaries/{ident}/download')
def binary_download(ident:str):
    m=get_sample(store,ident)
    if not m:raise HTTPException(404,'Unknown file identifier')
    # Sample ID is a UUID hex string generated by the server, never a user-defined path.
    if len(ident)!=32 or not all(c in '0123456789abcdef' for c in ident):
        raise HTTPException(404,'Unknown file identifier')
    path=store.root/'binaries'/ident/'sample.bin'
    if not path.is_file():raise HTTPException(404,'Staged file missing')
    return FileResponse(path,media_type='application/octet-stream',filename=f'vista_{m["sha256"][:12]}.bin')

@app.get('/api/intel')
def intelligence_status():return intel.status(store.root)
@app.get('/api/intel/recent')
def intelligence_recent():return {'records':intel.recent(store.root)}
@app.get('/api/intel/lookup')
def intelligence_lookup(cve:str):
    try:return {'records':intel.lookup(store.root,cve)}
    except ValueError as error:raise HTTPException(422,str(error))
@app.post('/api/intel/sync',status_code=202)
def intelligence_sync():
    threading.Thread(target=intel.sync,args=(store.root,),daemon=True).start()
    return {'message':'Synchronization requested; inspect source status for results.'}
@app.get('/api/cov')
def cov_incidents():return {'incidents':cov.incidents()}
@app.get('/api/cov/{ident}')
def cov_verify(ident:str):
    try:return cov.verify(ident)
    except KeyError:raise HTTPException(404,'Unknown incident')
@app.post('/api/cov/import')
async def cov_import(file:UploadFile=File(...)):
    p=await receive_upload(file)
    try:
        ident='import-'+secrets.token_hex(8)
        return {'incident':ident,'imported':cov.import_csv(p,ident),'verification':cov.verify(ident)}
    except (ValueError,UnicodeError) as e:raise HTTPException(422,str(e))
    finally:p.unlink(missing_ok=True)

@app.get('/api/learning')
def learning():return store.adaptive.status()

@app.post('/api/review/{ident}')
def review(ident:int,decision:str,request:Request):
    # Dashboard is local-only; reject cross-origin browser mutations.
    origin=request.headers.get('origin')
    if origin and origin not in ('http://'+request.headers.get('host',''),'https://'+request.headers.get('host','')):raise HTTPException(403,'Origin mismatch')
    with store.connect() as c:r=c.execute('SELECT * FROM evidence WHERE id=?',(ident,)).fetchone()
    if not r:raise HTTPException(404,'Unknown event')
    import json
    event=dict(r);event['details']=json.loads(event['details_json'])
    try:store.adaptive.review(event,decision)
    except ValueError as e:raise HTTPException(422,str(e))
    return {'decision':decision,'event_id':ident,'notice':'Review saved; no firewall changes'}

@app.get('/api/binaries/{ident}/bytes')
def binary_bytes(ident:str,offset:int=Query(0,ge=0),length:int=Query(256,ge=1,le=4096)):
    if not get_sample(store,ident):raise HTTPException(404,'Unknown sample')
    path=store.root/'binaries'/ident/'sample.bin'
    with path.open('rb') as f:f.seek(offset);data=f.read(length)
    return {'offset':offset,'size':path.stat().st_size,'hex':data.hex(' '),'binary':' '.join(f'{x:08b}' for x in data),'ascii':''.join(chr(x) if 32<=x<127 else '.' for x in data)}

@app.post('/api/binaries/{ident}/ghidra')
def ghidra_analysis(ident:str,request:Request):
    origin=request.headers.get('origin')
    if origin and origin not in ('http://'+request.headers.get('host',''),'https://'+request.headers.get('host','')):raise HTTPException(403,'Origin mismatch')
    from ghidra_bridge import analyze
    try:return analyze(store,ident)
    except ValueError as e:raise HTTPException(422,str(e))


@app.get('/api/review/pending/list')
def pending_reviews():
    # Include ordinary flows so the administrator can teach benign patterns.
    with store.connect() as c:
        c.execute('ATTACH DATABASE ? AS learning',(str(store.adaptive.db),))
        rows=c.execute("SELECT e.* FROM evidence e LEFT JOIN learning.reviews r ON e.id=r.event_id WHERE r.event_id IS NULL AND e.sensor!='demo-synthetic' AND json_extract(e.details_json,'$.adaptive.vector') IS NOT NULL ORDER BY CASE WHEN e.kind='ml-anomaly' THEN 0 ELSE 1 END,e.id DESC LIMIT 100").fetchall()
    import json
    result=[]
    for row in rows:
        r=dict(row);r['details']=json.loads(r.pop('details_json'));result.append(r)
    return {'events':result}
