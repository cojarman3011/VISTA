"""Offline supervised and operator-verified local flow learning."""
import csv, json, math, hashlib, sqlite3, threading, os
from pathlib import Path
import numpy as np
from sklearn.naive_bayes import GaussianNB
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from sklearn.model_selection import train_test_split
import joblib
from contextlib import contextmanager
@contextmanager
def connect(path):
    c=sqlite3.connect(path,timeout=20)
    try:
        with c:yield c
    finally:c.close()

FEATURES=('sbytes','dbytes','spkts','dpkts','dur','tcp','udp')
def vector(a,b,c,d,e,proto):
    nums=[float(x) for x in (a,b,c,d,e)]
    if any(not math.isfinite(x) or x<0 for x in nums):raise ValueError('Invalid flow')
    return [math.log1p(x) for x in nums]+[float(proto.lower()=='tcp'),float(proto.lower()=='udp')]
def from_eve(x):
    f=x['flow'];return vector(*(f[k] for k in ('bytes_toserver','bytes_toclient','pkts_toserver','pkts_toclient','age')),x['proto'])
def read_csv(path):
    rows=[]; labels=[]
    with open(path,encoding='utf-8-sig',newline='') as f:
        for raw in csv.DictReader(f):
            r={k.strip().lower():v for k,v in raw.items() if k}
            y=int(r['label']);cat=r['attack_cat'].strip() if y==1 else 'Normal'
            if y not in (0,1) or not cat or (y==1 and cat.lower()=='normal'):raise ValueError('Invalid label')
            rows.append(vector(*(r[k] for k in FEATURES[:5]),r['proto']));labels.append(cat)
    return np.array(rows),np.array(labels)
def metrics(y,p):
    a,b,c,_=precision_recall_fscore_support(y,p,average='binary',zero_division=0)
    return dict(precision=float(a),recall=float(b),f1=float(c),confusion=confusion_matrix(y,p,labels=[False,True]).tolist())
def digest(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def train(root,train_file,test_file,holdout='Worms'):
    x,y=read_csv(train_file);xt,yt=read_csv(test_file)
    if not (np.any(y==holdout) and np.any(yt==holdout)):raise ValueError('Holdout category must appear in both sets')
    mask=y!=holdout; x,y=x[mask],y[mask]
    if len(x)<100 or len(set(y))<2:raise ValueError('Insufficient labeled data')
    # Remove exact feature duplicates across training and test for a conservative evaluation.
    seen={tuple(r) for r in x}; keep=np.array([tuple(r) not in seen for r in xt]);xt,yt=xt[keep],yt[keep]
    if not len(xt) or not np.any(yt==holdout) or not np.any(yt=='Normal'):raise ValueError('Insufficient disjoint evaluation records')
    nb=GaussianNB().fit(x,y);rf=RandomForestClassifier(n_estimators=80,max_depth=18,min_samples_leaf=5,n_jobs=2,random_state=42,class_weight='balanced_subsample').fit(x,y)
    normal=x[y=='Normal']; anomaly=IsolationForest(n_estimators=100,contamination=.02,random_state=42,n_jobs=2).fit(normal)
    known=yt!=holdout; scores={}
    for name,m in [('naive_bayes',nb),('random_forest',rf)]:scores[name]=metrics(yt[known]!='Normal',m.predict(xt[known])!='Normal')
    p=rf.predict_proba(xt);pred=rf.classes_[p.argmax(axis=1)]; novel=(anomaly.predict(xt)==-1)&~((pred!='Normal')&(p.max(axis=1)>=.75))
    report={'dataset':'operator-supplied UNSW-NB15 format CSV','features':FEATURES,'train_rows':len(x),'test_rows':len(xt),'excluded_test_duplicates':int((~keep).sum()),'holdout':holdout,'metrics_known':scores,'unknown_recall':float(novel[yt==holdout].mean()),'heldout_any_alert_recall':float((novel|((pred!='Normal')&(p.max(axis=1)>=.75)))[yt==holdout].mean()),'unknown_false_positive_normal':float(novel[yt=='Normal'].mean()),'sha256':{k:digest(v) for k,v in [('train',train_file),('test',test_file)]}}
    root=Path(root);root.mkdir(parents=True,exist_ok=True);tmp=root/'adaptive-model.tmp';joblib.dump({'nb':nb,'rf':rf,'anomaly':anomaly,'report':report},tmp);os.chmod(tmp,0o600);os.replace(tmp,root/'adaptive-model.joblib');return report
class Adaptive:
    def __init__(self,root):
        self.root=Path(root);self.db=self.root/'adaptive.sqlite3';self.lock=threading.RLock();self.model=None;self.stamp=None;self.shadow=None;self.shadow_stamp=None
        with connect(self.db) as c:c.executescript('CREATE TABLE IF NOT EXISTS reviews (event_id INTEGER PRIMARY KEY, decision TEXT, vector TEXT, profile TEXT); CREATE TABLE IF NOT EXISTS observed (profile TEXT PRIMARY KEY, count INTEGER NOT NULL);')
    def load(self):
        p=self.root/'adaptive-model.joblib'
        if p.exists() and p.stat().st_mtime_ns!=self.stamp:
            self.model=joblib.load(p);self.stamp=p.stat().st_mtime_ns
        shadow=self.root/'benchmark-shadow.joblib'
        if not shadow.exists():self.shadow=None;self.shadow_stamp=None
        elif shadow.stat().st_mtime_ns!=self.shadow_stamp:
            self.shadow=joblib.load(shadow);self.shadow_stamp=shadow.stat().st_mtime_ns
    def assess(self,item):
        try:v=from_eve(item)
        except (KeyError,ValueError,TypeError):return {'status':'insufficient_features'}
        profile=json.dumps([item['src_ip'],item['dest_ip'],item.get('dest_port'),item['proto']],separators=(',',':'))
        with self.lock,connect(self.db) as c:
            self.load();c.execute('INSERT INTO observed VALUES (?,1) ON CONFLICT(profile) DO UPDATE SET count=count+1',(profile,))
            rows=c.execute("SELECT DISTINCT vector FROM reviews WHERE profile=? AND decision='allow' ORDER BY vector LIMIT 500",(profile,)).fetchall()
            denied=c.execute("SELECT vector FROM reviews WHERE profile=? AND decision='deny' LIMIT 500",(profile,)).fetchall()
            rejected=any(np.linalg.norm(np.array(v)-np.array(json.loads(r[0])))<=1.0 for r in denied)
            # Verified similar observations only, never blanket IP allowlisting.
            familiar=any(np.linalg.norm(np.array(v)-np.array(json.loads(r[0])))<=1.0 for r in rows)
            result={'status':'untrained','familiar':familiar and not rejected,'previously_rejected':rejected,'profile':profile,'vector':v,'reviewed_similar':len(rows)}
            # Fit a local, review-only probabilistic baseline from distinct approved flows.
            # Untrusted observations never update the baseline.
            local = np.array([json.loads(r[0]) for r in rows], dtype=float)
            local_ready = len(local)>=5
            local_score = None
            if local_ready:
                center=np.median(local,axis=0)
                scale=np.maximum(1.4826*np.median(np.abs(local-center),axis=0),0.25)
                local_score=float(np.max(np.abs(np.asarray(v)-center)/scale))
            result.update(local_ready=local_ready,local_score=local_score,local_samples=len(rows))
            if local_ready and local_score<=3 and not rejected:result['familiar']=True
            if local_ready and local_score>6 and not familiar:result['status']='local-deviation-candidate'
            if self.model:
                m=self.model; p=m['rf'].predict_proba([v])[0]; label=str(m['rf'].classes_[p.argmax()]); confidence=float(p.max()); unusual=bool(m['anomaly'].predict([v])[0]==-1)
                status='known-attack-candidate' if label!='Normal' and confidence>=.75 else ('unknown-threat-candidate' if unusual else 'uncertain' if confidence<.75 else 'normal-candidate')
                result.update(status=status,label=label,confidence=confidence,global_anomaly=unusual,naive_bayes=str(m['nb'].predict([v])[0]))
            if local_ready and local_score>6 and not familiar and result['status'] in ('normal-candidate','uncertain','untrained'):result['status']='local-deviation-candidate'
            if self.shadow:
                m=self.shadow; vv=[[v[i] for i in m['indices']]]; p=m['rf'].predict_proba(vv)[0]
                label=str(m['rf'].classes_[p.argmax()]); vote=float(p.max()); unusual=bool(m['anomaly'].predict(vv)[0]==-1)
                policy=m.get('report',{}).get('thresholds',{}).get('policy'); accepted=label!=m['normal_label'] and (policy=='rf_argmax_or_isolation_forest' or vote>=.75)
                candidate='known-attack-candidate' if accepted else ('unknown-threat-candidate' if unusual else 'no-benchmark-alert')
                result['benchmark_shadow']={'status':candidate,'label':label,'vote':vote,'anomaly':unusual,'naive_bayes':str(m['nb'].predict(vv)[0]),'alerting':False}
            if rejected:result['status']='previously-rejected-candidate' 
            return result
    def review(self,event,decision):
        if decision not in ('allow','deny'):raise ValueError('Invalid decision')
        d=event['details'].get('adaptive') or {};v=d.get('vector');profile=d.get('profile')
        if not v or not profile or event['sensor']=='demo-synthetic':raise ValueError('No eligible live/imported flow features')
        with connect(self.db) as c:c.execute('INSERT OR REPLACE INTO reviews VALUES (?,?,?,?)',(event['id'],decision,json.dumps(v),profile))
    def status(self):
        with self.lock,connect(self.db) as c:
            self.load();return {'trained':self.model is not None,'benchmark_shadow':self.shadow['report'] if self.shadow else None,'benchmark':self.model['report'] if self.model else None,'profiles_observed':c.execute('SELECT COUNT(*) FROM observed').fetchone()[0],'local_profiles_ready':c.execute("SELECT COUNT(*) FROM (SELECT profile FROM reviews WHERE decision='allow' GROUP BY profile HAVING COUNT(DISTINCT vector)>=5)").fetchone()[0],'reviews':dict(c.execute('SELECT decision,COUNT(*) FROM reviews GROUP BY decision')),'recent_profiles':[{'profile':json.loads(p),'count':n} for p,n in c.execute('SELECT profile,count FROM observed ORDER BY count DESC LIMIT 20') ]}
