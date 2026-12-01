import sqlite3, re, json, urllib.request, gzip, hashlib, os, time, threading
from datetime import datetime, timezone
from pathlib import Path
from html.parser import HTMLParser
from xml.etree import ElementTree as ET
import public_feeds as pf
import offline_intel as offline
SOURCES={
 'Fortinet PSIRT':('rss','https://filestore.fortinet.com/fortiguard/rss/ir.xml','advisory'),
 'Fortinet Outbreak Alerts':('rss','https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml','threat report'),
 'Fortinet Threat Signals':('rss','https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml','threat report'),
 'Fortinet CSAF':('csaf',pf.PSIRT,'vendor structured advisory'),
 'NIST NVD':('nvd','https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz','vulnerability'),
 'CISA KEV':('kev','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','known exploited'),
 'Google Project Zero RCA':('rca','https://googleprojectzero.github.io/0days-in-the-wild/rca.html','documented zero-day'),
 'Google Project Zero CSV':('zero_csv',pf.SHEET,'documented zero-day'),
 'OSV (OWASP-style dependency intelligence)':('osv',pf.OSV+'modified_id.csv','dependency advisory'),
 'GitHub Advisory Database':('github',pf.GH,'dependency advisory'),
 'Zero Day Initiative':('rss','https://www.zerodayinitiative.com/rss/published/','advisory')}
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
def now(): return datetime.now(timezone.utc).isoformat()
def db(root):
 c=sqlite3.connect(Path(root)/'intelligence.sqlite',timeout=30); c.row_factory=sqlite3.Row
 c.execute('PRAGMA journal_mode=WAL')
 c.executescript('CREATE TABLE IF NOT EXISTS records(source TEXT, id TEXT, title TEXT, kind TEXT, url TEXT, updated TEXT, PRIMARY KEY(source,id)); CREATE TABLE IF NOT EXISTS status(source TEXT PRIMARY KEY, attempted TEXT, success TEXT, error TEXT, count INTEGER);');
 offline.setup(c)
 if not offline.setting(c,'legacy_cleanup'):
  with c:
   c.execute("DELETE FROM records WHERE kind='research' AND id='page' AND source IN ('OWASP','Fortinet Zero-Day Center')")
   c.execute("INSERT OR REPLACE INTO intel_settings VALUES('legacy_cleanup','1')")
 return c
def fetch(url):
 with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'VISTA-Sentinel/1.0'}),timeout=40) as r:
  b=r.read(40_000_001)
 if len(b)>40_000_000: raise ValueError('feed exceeds limit')
 if url.endswith('.gz'): 
  with gzip.GzipFile(fileobj=__import__("io").BytesIO(b)) as stream: b=stream.read(200_000_001)
 if len(b)>200_000_000: raise ValueError('expanded feed exceeds limit')
 return b

def parse(mode,b,url):
 if mode=='zero_csv':return pf.zero_csv(b,url)
 if mode=='kev':
  return [(x['cveID'],x['vulnerabilityName'],url) for x in json.loads(b)['vulnerabilities']]
 if mode=='nvd':
  return [(x['cve']['id'],next((d['value'] for d in x['cve']['descriptions'] if d['lang']=='en'),''), 'https://nvd.nist.gov/vuln/detail/'+x['cve']['id']) for x in json.loads(b)['vulnerabilities']]
 if mode=='rss':
  root=ET.fromstring(b); items=root.findall('.//item')
  if not items: raise ValueError('No RSS items')
  rows=[]
  for x in items:
   title=x.findtext('title') or ''
   detail=x.findtext('description') or ''
   link=x.findtext('link') or url
   if not link.startswith('https://'): link=url
   ident=x.findtext('guid') or link
   ids=set(CVE.findall(title+' '+detail))
   for i in sorted(ids) or [ident]: rows.append((i.upper() if CVE.fullmatch(i) else i,title+' '+detail[:1500],link))
  return rows
 s=b.decode('utf-8','replace')
 if mode=='rca':
  class Cells(HTMLParser):
   def __init__(self):super().__init__();self.inside=False;self.parts=[];self.cells=[]
   def handle_starttag(self,tag,attrs):
    if tag=='td':self.inside=True;self.parts=[]
   def handle_data(self,data):
    if self.inside:self.parts.append(data)
   def handle_endtag(self,tag):
    if tag=='td' and self.inside:self.cells.append(' '.join(self.parts).strip());self.inside=False
  parser=Cells();parser.feed(s)
  rows=[(m.upper(),cell[:1000],url) for cell in parser.cells for m in CVE.findall(cell)]
  if not rows:raise ValueError('No CVEs found in RCA table')
  return rows
 if mode=='markdown':
  rows=[(m.upper(),line.strip()[:1000],url) for line in s.splitlines() if line.lstrip().startswith('|') for m in CVE.findall(line)]
  if not rows: raise ValueError('No CVE table rows')
  return rows
 if mode=='page': return [('page','Research page snapshot SHA-256: '+hashlib.sha256(b).hexdigest(),url)]
 raise ValueError(mode)
lock=threading.Lock()
def sync(root):
 if not lock.acquire(blocking=False): return
 try:
  c=db(root)
  try:
   if offline.paused(c):return
  finally:c.close()
  for source,(mode,url,kind) in sorted(SOURCES.items(),key=lambda item:item[0]=="NIST NVD"):
   t=now(); c=db(root)
   try:
    previous=c.execute('SELECT success FROM status WHERE source=?',(source,)).fetchone()
    previous=previous[0] if previous else None
    warning=''
    if offline.paused(c):break
    if source=='NIST NVD' and mode=='nvd':
     count=offline.sync(c,root,fetch)
     with c:c.execute('INSERT OR REPLACE INTO status VALUES(?,?,?,?,?)',(source,t,now(),'',count))
     continue
    if mode=='osv':rows=pf.osv_updates(fetch,previous)
    elif mode=='github':rows=pf.github_updates(previous)
    elif mode=='csaf':rows,warning=pf.fortinet_csaf(fetch)
    else:rows=parse(mode,fetch(url),url)
    if not rows and mode not in ('osv','github'): raise ValueError('Empty feed')
    with c:
     c.executemany('INSERT INTO records VALUES(?,?,?,?,?,?) ON CONFLICT(source,id) DO UPDATE SET title=excluded.title,kind=excluded.kind,url=excluded.url,updated=excluded.updated WHERE records.title!=excluded.title OR records.kind!=excluded.kind OR records.url!=excluded.url',[(source,i,title,kind,link,t) for i,title,link in rows])
     c.execute('INSERT OR REPLACE INTO status VALUES(?,?,?,?,?)',(source,t,previous if warning else t,warning,len(rows)))
   except Exception as e:
    with c: c.execute('INSERT INTO status VALUES(?,?,NULL,?,0) ON CONFLICT(source) DO UPDATE SET attempted=excluded.attempted,error=excluded.error',(source,t,str(e)[:300]))
   finally: c.close()
 finally: lock.release()
def lookup(root,cve):
 if not CVE.fullmatch(cve): raise ValueError('Enter a CVE identifier')
 c=db(root)
 try: return [dict(r) for r in c.execute('SELECT * FROM records WHERE id=?',(cve.upper(),))]
 finally: c.close()


def status(root):
 c=db(root)
 try:
  old={r['source']:dict(r) for r in c.execute('SELECT * FROM status')}
  cached=dict(c.execute('SELECT source,count(*) FROM records GROUP BY source').fetchall())
  return {'mirror':offline.coverage(c),'running':lock.locked(),'interval_seconds':21600,'sources':[dict({'source':name,'url':url,'kind':kind,'mode':mode,'cached':cached.get(name,0),'count':0,'success':None,'attempted':None,'error':None},**old.get(name,{})) for name,(mode,url,kind) in SOURCES.items()], 'total':c.execute('SELECT count(*) FROM records').fetchone()[0]}
 finally:c.close()

def recent(root,limit=50):
 c=db(root)
 try:return [dict(r) for r in c.execute('SELECT * FROM records ORDER BY updated DESC,source,id LIMIT ?', (limit,))]
 finally:c.close()

def matches(root,text):
 return {i:lookup(root,i) for i in sorted(set(CVE.findall(text.upper())))[:20]}
