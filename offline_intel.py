"""Offline NVD mirror and bundled analyst reference. No remote lookups on queries."""
import contextlib, gzip, hashlib, json, os, re, sqlite3, tempfile, urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path
BASE='https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'
SOURCE='NIST NVD'
ID=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
REF=Path(__file__).parent/'owasp_top10_2025.json'
def now():return datetime.now(timezone.utc).isoformat()
def setup(c):
    c.executescript('''CREATE TABLE IF NOT EXISTS nvd_full(id TEXT PRIMARY KEY,modified TEXT NOT NULL,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS nvd_mirror(feed TEXT PRIMARY KEY,sha TEXT,success TEXT,error TEXT,count INTEGER);
    CREATE TABLE IF NOT EXISTS intel_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);''')
def setting(c,key,default=''):
    r=c.execute('SELECT value FROM intel_settings WHERE key=?',(key,)).fetchone();return r[0] if r else default
def set_setting(c,key,value):
    with c:c.execute('INSERT OR REPLACE INTO intel_settings VALUES(?,?)',(key,value))
def paused(c):return os.getenv('VISTA_OFFLINE','0')=='1' or setting(c,'offline')=='1'
def coverage(c):
    years=[str(y) for y in range(2002,datetime.now(timezone.utc).year+1)]
    rows={r['feed']:dict(r) for r in c.execute('SELECT * FROM nvd_mirror')}
    done=sum(bool(rows.get(y,{}).get('success')) for y in years)
    last=rows.get('modified',{}).get('success'); baseline=setting(c,'baseline_complete')
    stale=True
    if last:
        stale=datetime.now(timezone.utc)-datetime.fromisoformat(last)>timedelta(hours=12)
    return {'offline_mode':paused(c),'years_expected':len(years),'years_imported':done,'complete':bool(baseline) and done==len(years),'last_delta':last,'stale':stale,'full_cve_count':c.execute('SELECT count(*) FROM nvd_full').fetchone()[0], 'feeds':list(rows.values())}
def meta(text):
    values=dict(line.split(':',1) for line in text.decode().splitlines() if ':' in line)
    sha=values.get('sha256','').strip().lower()
    if not re.fullmatch('[0-9a-f]{64}',sha):raise ValueError('NVD metadata missing SHA-256')
    return sha
@contextlib.contextmanager
def verified_file(root,feed,sha):
    # Stream onto SSD; verify decompressed bytes before importing. No untrusted executable content.
    with tempfile.TemporaryDirectory(prefix='nvd-',dir=root) as tmp:
        compressed=Path(tmp)/'feed.gz'; plain=Path(tmp)/'feed.json'
        req=urllib.request.Request(BASE+feed+'.json.gz',headers={'User-Agent':'VISTA-Sentinel/3.0'})
        with urllib.request.urlopen(req,timeout=60) as r,compressed.open('wb') as out:
            total=0
            while chunk:=r.read(1024*1024):
                total+=len(chunk)
                if total>300_000_000:raise ValueError('Compressed NVD feed exceeds 300 MB')
                out.write(chunk)
        h=hashlib.sha256();total=0
        with gzip.open(compressed,'rb') as src,plain.open('wb') as out:
            while chunk:=src.read(1024*1024):
                total+=len(chunk)
                if total>2_000_000_000:raise ValueError('Expanded NVD feed exceeds 2 GB')
                h.update(chunk);out.write(chunk)
        if h.hexdigest()!=sha:raise ValueError('NVD feed checksum mismatch; retry later')
        yield plain

def iter_records(path):
    try:import ijson
    except ImportError:
        if path.stat().st_size>20_000_000:raise RuntimeError('Install ijson for streaming full NVD feeds')
        with path.open('rb') as f:yield from json.load(f)['vulnerabilities']
    else:
        with path.open('rb') as f:yield from ijson.items(f,'vulnerabilities.item',use_float=True)
def import_file(c,path,feed,sha):
    count=0;t=now()
    with c:
        for item in iter_records(path):
            x=item['cve']; ident=x['id'].upper(); modified=x['lastModified']
            if not ID.fullmatch(ident):raise ValueError('Invalid CVE ID')
            body=json.dumps(x,ensure_ascii=False,separators=(',',':')); description=next((d['value'] for d in x.get('descriptions',[]) if d['lang']=='en'),'')
            title=('REJECTED | ' if x.get('vulnStatus','').lower()=='rejected' else '')+description
            cur=c.execute('INSERT INTO nvd_full VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET modified=excluded.modified,body=excluded.body WHERE excluded.modified>=nvd_full.modified',(ident,modified,body))
            if cur.rowcount:c.execute('INSERT INTO records VALUES(?,?,?,?,?,?) ON CONFLICT(source,id) DO UPDATE SET title=excluded.title,updated=excluded.updated,url=excluded.url',(SOURCE,ident,title,'vulnerability','https://nvd.nist.gov/vuln/detail/'+ident,t))
            count+=1
        if count==0:raise ValueError('Empty NVD feed')
        c.execute('INSERT OR REPLACE INTO nvd_mirror VALUES(?,?,?,?,?)',(feed,sha,t,None,count))
    return count

def sync_feed(c,root,feed,fetch):
    try:
        sha=meta(fetch(BASE+feed+'.meta'));old=c.execute('SELECT sha,success,count FROM nvd_mirror WHERE feed=?',(feed,)).fetchone()
        if old and old['sha']==sha and old['success']:
            with c:c.execute('UPDATE nvd_mirror SET success=?,error=NULL WHERE feed=?',(now(),feed))
            return 0
        with verified_file(root,feed,sha) as path:return import_file(c,path,feed,sha)
    except Exception as e:
        with c:c.execute('INSERT INTO nvd_mirror VALUES(?,NULL,NULL,?,0) ON CONFLICT(feed) DO UPDATE SET error=excluded.error',(feed,str(e)[:300]))
        raise

def sync(c,root,fetch):
    # NVD modified feed covers only a rolling window; repair long gaps by rechecking annual files.
    status=coverage(c);repair=not status['complete'] or not status['last_delta'] or datetime.now(timezone.utc)-datetime.fromisoformat(status['last_delta'])>timedelta(days=7)
    count=0
    if repair:
        set_setting(c,'baseline_complete','')
        # Capture current delta first, then historical data, then refresh delta again.
        count+=sync_feed(c,root,'modified',fetch)
        for year in range(2002,datetime.now(timezone.utc).year+1):
            if paused(c):raise RuntimeError('Offline mode enabled; mirror paused')
            count+=sync_feed(c,root,str(year),fetch)
    if paused(c):raise RuntimeError('Offline mode enabled; mirror paused')
    count+=sync_feed(c,root,'modified',fetch)
    if repair:set_setting(c,'baseline_complete',now())
    return count

def detail(c,ident):
    r=c.execute('SELECT body FROM nvd_full WHERE id=?',(ident.upper(),)).fetchone()
    return json.loads(r[0]) if r else None

def search(c,q,limit=50):
    tokens=q.split()[:8]
    if not tokens:return []
    clauses=[];params=[]
    for token in tokens:
        term='%'+token.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%';clauses.append("(id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')");params.extend([term,term])
    return [dict(r) for r in c.execute('SELECT * FROM records WHERE '+' AND '.join(clauses)+' ORDER BY updated DESC LIMIT ?',(*params,limit))]
def reference():return json.loads(REF.read_text(encoding='utf-8'))
