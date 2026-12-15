"""Explicit benchmark adapters and reproducible held-out-family evaluation.
No datasets are bundled; train only on operator-provided, trusted CSVs.
"""
import csv, os, json, tempfile, time
from pathlib import Path
from collections import Counter
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.naive_bayes import GaussianNB
from adaptive import vector, digest, metrics

# Byte counters differ across extractors. Use only packet counts, duration and protocol.
INDICES=[2,3,4,5,6]
SCHEMA='packet-count-duration-protocol-v1'

def read(paths, dataset, limit=1000000):
    rows=[]; labels=[]; skipped=Counter(); manifest=[]
    for path in paths:
        path=Path(path); count=0
        with path.open(encoding='utf-8-sig',newline='') as stream:
            reader=csv.DictReader(stream)
            fields={k.strip().lower() for k in (reader.fieldnames or [])}
            needed={'spkts','dpkts','dur','proto','label','attack_cat'} if dataset=='unsw' else {'tot fwd pkts','tot bwd pkts','flow duration','protocol','label'}
            if not needed<=fields:raise ValueError(f'{path}: missing columns {sorted(needed-fields)}')
            for raw in reader:
                r={k.strip().lower():v for k,v in raw.items() if k}
                try:
                    if dataset=='unsw':
                        p=r['proto'].strip().lower(); y=int(r['label']); cat=r['attack_cat'].strip().casefold()
                        if y not in (0,1) or (y and (not cat or cat=='normal')):raise ValueError()
                        label=cat if y else 'normal'; a,b,d=r['spkts'],r['dpkts'],r['dur']
                    else:
                        p={'6':'tcp','17':'udp','6.0':'tcp','17.0':'udp'}.get(r['protocol'].strip(),'other');label=r['label'].strip().casefold()
                        if label=='label':skipped['repeated_header']+=1;continue
                        if not label:raise ValueError()
                        if label=='benign':label='normal'
                        a,b,d=r['tot fwd pkts'],r['tot bwd pkts'],float(r['flow duration'])/1e6
                    if p not in ('tcp','udp'):skipped['unsupported_protocol']+=1;continue
                    v=vector(0,0,a,b,d,p)
                    rows.append([v[i] for i in INDICES]);labels.append(label);count+=1
                except (ValueError,TypeError,AttributeError):skipped['invalid_row']+=1;continue
                if len(rows)>limit:raise ValueError('Row limit exceeded; supply smaller documented capture partitions or increase --max-rows')
        manifest.append({'name':path.name,'sha256':digest(path),'accepted':count})
    return np.asarray(rows,dtype=float),np.asarray(labels),{'files':manifest,'skipped':dict(skipped),'labels':dict(Counter(labels))}

def train(root, train_files, test_files, dataset, holdout, max_rows=1000000):
    holdout=holdout.strip().casefold()
    if holdout=='normal' or not holdout:raise ValueError('Hold out an attack family, not benign traffic')
    x,y,tr=read(train_files,dataset,max_rows);t,z,te=read(test_files,dataset,max_rows)
    if {f['sha256'] for f in tr['files']} & {f['sha256'] for f in te['files']}:raise ValueError('Train and test files overlap')
    if not len(x) or not len(t):raise ValueError('Empty usable partition')
    x,y=x[y!=holdout],y[y!=holdout]
    if len(x)<100 or sum(y=='normal')<20 or len(set(y))<2:raise ValueError('Need benign and known attacks in training')
    seen=set(map(tuple,x));mask=np.array([tuple(v) not in seen for v in t],dtype=bool);t,z=t[mask],z[mask]
    if not len(t) or not all(np.any(z==v) for v in ('normal',holdout)) or not np.any((z!='normal')&(z!=holdout)):raise ValueError('Need disjoint benign, known and held-out attack observations in test')
    rf=RandomForestClassifier(n_estimators=100,max_depth=18,min_samples_leaf=5,class_weight='balanced_subsample',random_state=42,n_jobs=2).fit(x,y)
    nb=GaussianNB().fit(x,y);iso=IsolationForest(n_estimators=100,contamination=.02,random_state=42,n_jobs=2).fit(x[y=='normal'])
    started=time.perf_counter();p=rf.predict_proba(t);pred=rf.classes_[p.argmax(axis=1)];a=iso.predict(t)==-1;nbpred=nb.predict(t);elapsed=time.perf_counter()-started
    known=pred!='normal';unknown=a&~known;alert=known|unknown;normal=z=='normal';held=z==holdout;notheld=~held
    report={'dataset':dataset,'schema':SCHEMA,'holdout':holdout,'train':tr,'test':te,'train_rows':len(x),'test_rows':len(t),'excluded_train_holdout':tr['labels'].get(holdout,0),'excluded_test_duplicates':int((~mask).sum()),'evaluation_labels':dict(Counter(z.tolist())), 'random_forest_all':metrics(~normal,pred!='normal'),'random_forest_heldout_recall':float((pred[held]!='normal').mean()),'random_forest_known':metrics(z[notheld]!='normal',pred[notheld]!='normal'),'naive_bayes_known':metrics(z[notheld]!='normal',nbpred[notheld]!='normal'),'fusion_all':metrics(~normal,alert),'false_positive_rate':float(alert[normal].mean()),'heldout_any_alert_recall':float(alert[held].mean()),'heldout_unknown_recall':float(unknown[held].mean()),'batch_inference_seconds':elapsed,'batch_inference_ms_per_flow':elapsed*1000/len(t),'thresholds':{'rf_vote':None,'policy':'rf_argmax_or_isolation_forest','isolation_contamination':.02},'limitations':['Offline dataset evaluation, not proof of zero-day detection','Exact feature duplicate exclusion is not session-level isolation; partition by capture/day independently','Live ten-second window and capture semantics may differ from benchmark flows','RF vote is not calibrated probability; inference time excludes acquisition and storage']}
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    model={'rf':rf,'nb':nb,'anomaly':iso,'report':report,'indices':INDICES,'normal_label':'normal'}
    fd,name=tempfile.mkstemp(dir=root,prefix='.benchmark-');os.close(fd)
    try:joblib.dump(model,name);os.replace(name,root/'benchmark-shadow.joblib')
    finally:
        if os.path.exists(name):os.unlink(name)
    (root/'benchmark-report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report
