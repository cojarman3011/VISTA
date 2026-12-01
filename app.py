"""Local-only VISTA Sentinel dashboard. Launch with `python cli.py serve`."""
from __future__ import annotations
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
from contextlib import asynccontextmanager
import intelligence as intel
import offline_intel as offline
import notifications as notify
from pydantic import BaseModel, Field
from fastapi.responses import JSONResponse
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
            started=time.monotonic()
            intel.sync(store.root)
            if stop.wait(max(0,21600-(time.monotonic()-started))):break
    thread=None
    if os.getenv('VISTA_INTEL_AUTO','1')!='0':
        thread=threading.Thread(target=worker,daemon=True);thread.start()
    yield
    stop.set()
app=FastAPI(lifespan=lifespan,title='VISTA Sentinel',docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=ROOT/'static'),name='static')

@app.middleware('http')
async def headers(request:Request,call_next):
    # Local administration only; do not trust forwarded client or Host headers.
    if not request.client or request.client.host not in ('127.0.0.1','::1'):
        return JSONResponse({'detail':'Local access only'},status_code=403)
    host=request.headers.get('host','').lower()
    if host not in ('127.0.0.1:8766','localhost:8766'):
        return JSONResponse({'detail':'Untrusted dashboard host'},status_code=403)
    origin=request.headers.get('origin')
    if (origin and origin != 'http://'+host) or request.headers.get('sec-fetch-site') in ('cross-site','same-site'):
        return JSONResponse({'detail':'Cross-origin request rejected'},status_code=403)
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
def status():
    with store.connect() as c: count=c.execute('SELECT COUNT(*) FROM baseline').fetchone()[0]
    if count!=store.ml.count:store.retrain()
    return store.stats()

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
    return {"ip_information":ip_information(addr),"events":store.list_events(100,False,addr),"counts":store.operational_stats(addr)["counts"],"linked_origin_evidence":cov.search_ip(addr),"evidence_graph":cov.graph(addr),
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
    with intel.db(store.root) as c:
        if offline.paused(c):raise HTTPException(409,'Offline mode enabled')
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

@app.get('/api/intel/search')
def intel_search(q:str=Query(min_length=1,max_length=200)):
    with intel.db(store.root) as c:return {'records':offline.search(c,q),'coverage':offline.coverage(c)}
@app.get('/api/intel/detail/{cve}')
def intel_detail(cve:str):
    if not offline.ID.fullmatch(cve):raise HTTPException(422,'Invalid CVE ID')
    with intel.db(store.root) as c:return {'record':offline.detail(c,cve),'coverage':offline.coverage(c)}
@app.get('/api/intel/owasp')
def intel_owasp():return offline.reference()
@app.post('/api/intel/offline')
def intel_offline(enabled:bool):
    with intel.db(store.root) as c:
        offline.set_setting(c,'offline','1' if enabled else '0')
        return offline.coverage(c)

class AlertSettings(BaseModel):
    recipients:list[str]=Field(max_length=20)
    suppression:list[str]=Field(max_length=100)
    enabled:bool=True
@app.get('/api/notifications')
def notification_status():
    with store.connect() as c:return notify.status(c)
@app.post('/api/notifications/settings')
def notification_settings(body:AlertSettings):
    try:
        with store.connect() as c:return notify.save(c,body.recipients,body.suppression,body.enabled)
    except ValueError as e:raise HTTPException(422,str(e))
@app.post('/api/notifications/test',status_code=202)
def notification_test():
    try:
        with store.connect() as c:return {'queued':notify.enqueue_test(c),'message':'Queued, not yet delivered. Check delivery status.'}
    except ValueError as e:raise HTTPException(422,str(e))
@app.get('/api/operations')
def operations():return store.operational_stats()
@app.post('/api/ingest/fail2ban')
async def fail2ban_upload(file:UploadFile=File(...)):
    p=await receive_upload(file)
    try:return store.import_fail2ban(p.read_text(encoding='utf-8',errors='replace'))
    finally:p.unlink(missing_ok=True)

@app.get('/api/captures/{sha}')
def capture_download(sha:str):
    if len(sha)!=64 or any(ch not in '0123456789abcdef' for ch in sha):raise HTTPException(404,'Unknown capture')
    p=store.root/'pcap'/(sha+'.pcap')
    if not p.is_file():raise HTTPException(404,'Original capture not retained; older import or log-only event')
    return FileResponse(p,media_type='application/octet-stream',filename='vista_'+sha[:12]+'.pcap')
