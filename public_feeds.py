"""Public, subscription-free advisory adapters. No exploit code or private telemetry."""
import csv, io, json, re, urllib.parse, urllib.request
from datetime import datetime, timezone, timedelta
from html.parser import HTMLParser
from xml.etree import ElementTree as ET
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
PSIRT='https://filestore.fortinet.com/fortiguard/rss/ir.xml'
OSV='https://storage.googleapis.com/osv-vulnerabilities/'
GH='https://api.github.com/advisories'
SHEET='https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY/export?format=csv&gid=1190662839'

def zero_csv(data,url):
    rows=[]
    for r in csv.DictReader(io.StringIO(data.decode('utf-8-sig'))):
        i=(r.get('CVE') or '').strip().upper()
        if not CVE.fullmatch(i):continue
        title=' | '.join(str(r.get(k) or '') for k in ('Vendor','Product','Description','Date Discovered','Date Patched'))
        rows.append((i,title,url))
    if not rows:raise ValueError('No valid CVEs in tracking CSV')
    return rows

def osv_record(raw):
    x=json.loads(raw); ident=x['id']; aliases=[a.upper() for a in x.get('aliases',[]) if CVE.fullmatch(a)]
    affected='; '.join(str(a.get('package',{}).get('ecosystem',''))+':'+str(a.get('package',{}).get('name','')) for a in x.get('affected',[]))
    title=('WITHDRAWN | ' if x.get('withdrawn') else '')+(x.get('summary') or x.get('details') or ident)+' | '+affected
    url='https://osv.dev/vulnerability/'+urllib.parse.quote(ident,safe='')
    return [(i,title[:4000],url) for i in sorted(set([ident]+aliases))]

def cutoff(previous, hours=24):
    current=datetime.now(timezone.utc)
    return datetime.fromisoformat(previous)-timedelta(hours=1) if previous else current-timedelta(hours=hours)

def osv_updates(fetch,previous):
    start=cutoff(previous); selected=[]; seen=False; last=None
    for row in csv.reader(io.StringIO(fetch(OSV+'modified_id.csv').decode('utf-8-sig'))):
        if len(row)!=2:raise ValueError('Unexpected OSV index row')
        stamp,path=row; modified=datetime.fromisoformat(stamp.replace('Z','+00:00'))
        if last and modified>last:raise ValueError('OSV index is not reverse chronological')
        last=modified;seen=True
        if modified<start:break
        if not re.fullmatch(r'[^/]+/[^/]+',path) or any(p in ('.','..') for p in path.split('/')):raise ValueError('Invalid OSV index path')
        selected.append(path)
        if len(selected)>2000:raise ValueError('OSV backlog exceeds 2000 records; manual bulk backfill required')
    if not seen:raise ValueError('Empty OSV index')
    rows=[]
    for path in dict.fromkeys(selected):rows.extend(osv_record(fetch(OSV+urllib.parse.quote(path,safe='/')+'.json')))
    return rows

def gh_rows(data):
    items=json.loads(data)
    if not isinstance(items,list):raise ValueError('Invalid GitHub advisory response')
    rows=[]
    for x in items:
        i=x['ghsa_id']; ids=[i]+([x['cve_id'].upper()] if x.get('cve_id') and CVE.fullmatch(x['cve_id']) else [])
        title=('WITHDRAWN | ' if x.get('withdrawn_at') else '')+str(x.get('severity',''))+' | '+str(x.get('summary',''))
        rows.extend((a,title,'https://github.com/advisories/'+urllib.parse.quote(i,safe='')) for a in ids)
    return rows

def github_updates(previous):
    q=urllib.parse.urlencode({'modified':'>='+cutoff(previous).date().isoformat(),'type':'reviewed','per_page':100,'sort':'updated','direction':'desc'})
    url=GH+'?'+q; rows=[]
    for _ in range(20):
        req=urllib.request.Request(url,headers={'User-Agent':'VISTA-Sentinel/2.0','Accept':'application/vnd.github+json'})
        with urllib.request.urlopen(req,timeout=40) as response:
            b=response.read(20_000_001); links=response.headers.get('Link','')
        if len(b)>20_000_000:raise ValueError('GitHub page exceeds limit')
        rows.extend(gh_rows(b)); nxt=re.search(r'<([^>]+)>;\s*rel="next"',links)
        if not nxt:return rows
        url=nxt.group(1)
        if urllib.parse.urlparse(url).netloc!='api.github.com':raise ValueError('Unexpected GitHub pagination host')
    raise ValueError('GitHub pagination cap; manual backfill required')

class CSAFLinks(HTMLParser):
    def __init__(self):super().__init__();self.links=[]
    def handle_starttag(self,tag,attrs):
        if tag!='a':return
        href=dict(attrs).get('href') or ''
        p=urllib.parse.urlparse(href)
        if p.scheme=='https' and p.netloc=='filestore.fortinet.com' and p.path.startswith('/fortiguard/psirt/') and p.path.endswith('.json') and 'csaf' in p.path.lower():self.links.append(href)

def csaf_rows(data,url):
    x=json.loads(data); document=x['document']; rows=[]
    for v in x['vulnerabilities']:
        i=str(v.get('cve','')).upper()
        if not CVE.fullmatch(i):continue
        title=' | '.join([document.get('title',''),v.get('title',''),str(v.get('product_status',{})),str(v.get('remediations',[]))])
        rows.append((i,title[:4000],url))
    if not rows:raise ValueError('No CVE entries in CSAF document')
    return rows

def fortinet_csaf(fetch):
    # RSS discovers official advisories; HTML is used only to locate actual CSAF JSON links.
    feed=ET.fromstring(fetch(PSIRT)); urls=set()
    for item in feed.findall('.//item'):
        link=(item.findtext('link') or '').strip(); p=urllib.parse.urlparse(link)
        if p.scheme=='https' and p.netloc in ('www.fortiguard.com','fortiguard.com','fortiguard.fortinet.com') and re.fullmatch(r'/psirt/FG-IR-\d+-\d+/?',p.path,re.I):urls.add(link)
    if not urls:raise ValueError('No Fortinet advisory links found in RSS')
    if len(urls)>100:raise ValueError('CSAF advisory batch exceeds limit')
    rows=[]; failures=[]
    for url in sorted(urls):
        try:
            parser=CSAFLinks();parser.feed(fetch(url).decode('utf-8','replace'))
            if not parser.links:raise ValueError('No CSAF link')
            for link in set(parser.links):rows.extend(csaf_rows(fetch(link),link))
        except Exception as e:failures.append(str(e)[:100])
    if not rows:raise ValueError('CSAF discovery failed: '+('; '.join(failures[:2]) or 'no records'))
    return rows, (f'Partial CSAF refresh: {len(failures)} advisory failures; '+ '; '.join(failures[:2]) if failures else '')
