#!/usr/bin/env python3
"""DARC research batch v1: read-only D1/D2; synthetic tests and local routing pilot.
No ground-truth files are read. No evidence is sent to a remote service.
Run from the ForensicAgent-TIFS project root using Python 3.10+.
"""
import argparse, csv, hashlib, json, math, random, sqlite3, statistics, subprocess, sys, time
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.request import Request, urlopen

VERSION = '1.0'
DATASETS = {'D1':'D1_NIST_Hacking','D2':'D2_NIST_DataLeakage'}
ALIASES = {'D1': {'prefetch':'prefetch_execution_metadata','shortcut':'shortcut_metadata','browser':'browser_record'}, 'D2': {'prefetch':'prefetch','shortcut':'shortcut','browser':'browser_legacy'}}

@dataclass(frozen=True)
class Obs:
    id: str
    artifact: str
    key: str
    support: float
    reliability: float = 1.0
    group: str = ''

def aggregate(records, dependency=0.0):
    """Batch reference implementation of dependency-adjusted scoring, not a probability."""
    if not 0 <= dependency <= 1: raise ValueError('dependency must be in [0,1]')
    canon = {}
    for r in records:
        if not -1 <= r.support <= 1 or not 0 <= r.reliability <= 1: raise ValueError('invalid observation')
        if r.key in canon:
            a = canon[r.key]
            if (a.support,a.reliability,a.group) != (r.support,r.reliability,r.group): raise ValueError('inconsistent canonical key')
            canon[r.key] = min(a,r,key=lambda x:(x.id,x.artifact))
        else: canon[r.key] = r
    rows = sorted(canon.values(),key=lambda x:x.key)
    counts = Counter(r.group for r in rows if r.group)
    weighted = [r.support*r.reliability/(1+dependency*(counts[r.group]-1)) if r.group else r.support*r.reliability for r in rows]
    pos = math.fsum(max(0,x) for x in weighted); neg = math.fsum(max(0,-x) for x in weighted)
    return {'score':pos-neg,'positive':pos,'negative':neg,'conflict':min(pos,neg),'canonical':len(rows),'raw':len(records)}

def decision(a, threshold=1.2, conflict_max=.55):
    if a['conflict']>conflict_max: return 0
    return 1 if a['score']>=threshold else -1 if a['score']<=-threshold else 0

def mean(x): return statistics.fmean(x) if x else None

def sha256(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(8*1024*1024),b''): h.update(block)
    return h.hexdigest()

def write_json(p,obj):
    tmp=p.with_suffix(p.suffix+'.tmp'); tmp.write_text(json.dumps(obj,indent=2,ensure_ascii=True,allow_nan=False),encoding='utf-8'); tmp.replace(p)

def write_csv(p,rows):
    if not rows: return
    tmp=p.with_suffix(p.suffix+'.tmp')
    with tmp.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    tmp.replace(p)

def conn_for(p):
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True); c.row_factory=sqlite3.Row; c.execute('PRAGMA query_only=ON'); return c

def fetch(c,event_type,limit=100):
    return c.execute('SELECT e.evidence_id,e.artifact_id,a.sha256 FROM evidence e JOIN artifacts a ON e.artifact_id=a.artifact_id WHERE e.event_type=? ORDER BY e.evidence_id LIMIT ?', (event_type,limit)).fetchall()

def graph_checks(paths, root):
    out=[]
    for ds,p in paths.items():
        print('CHECKING',ds,flush=True)
        with conn_for(p) as c:
            ec=c.execute('SELECT COUNT(*) FROM evidence').fetchone()[0]; ac=c.execute('SELECT COUNT(*) FROM artifacts').fetchone()[0]
            counts=dict(c.execute('SELECT event_type,COUNT(*) FROM evidence GROUP BY event_type').fetchall())
            orphan=c.execute('SELECT COUNT(*) FROM evidence e LEFT JOIN artifacts a ON e.artifact_id=a.artifact_id WHERE a.artifact_id IS NULL').fetchone()[0]
            integrity=c.execute('PRAGMA quick_check').fetchone()[0]
            assert ec>0 and ac>0 and not orphan and integrity=='ok',(ds,ec,ac,orphan,integrity)
            out.append(dict(dataset=ds,evidence=ec,artifacts=ac,orphan_records=orphan,quick_check=integrity,event_types=counts))
    test=root/'tests'/'test_darc_d.py'
    if not test.is_file(): raise FileNotFoundError(test)
    subprocess.run([sys.executable,'-m','unittest','discover','-s','tests','-p','test_darc_d.py','-v'],cwd=root,check=True)
    return {'datasets':out,'existing_darc_unit_test_exit_code':0,'read_only':True}

def acquisitions(n,seed,output):
    """Paired synthetic experiments. Planner observes only forecast and revealed observations."""
    rng=random.Random(seed); rows=[]
    actions=[('primary',.7,1.0),('corroboration',.8,1.3),('counter_search',.7,.9),('expensive',.88,2.2)]
    def proxy(a): return 1/(1+abs(a['score']))+min(1,a['conflict'])
    def pick(seen,done):
        before=proxy(aggregate(seen,.3)); best=None
        for name,quality,cost in actions:
            if name in done or sum(x[2] for x in actions if x[0] in done)+cost>4.5+1e-9: continue
            # Claim-neutral outcome forecast, heuristic; no access to current trial outcome.
            p=.5+(.5*math.tanh(aggregate(seen,.3)['score'])) if seen else .5
            forecast=[(.8,quality*p),(-.8,quality*(1-p)),(0.,1-quality)]
            after=sum(w*proxy(aggregate(seen+[Obs(name,name,name,v,1.,name)],.3)) for v,w in forecast)
            value=before-after-.03*cost+(0.35 if name=='counter_search' and len(done)>=1 else 0)
            candidate=(value,name)
            if best is None or candidate>best: best=candidate
        return best[1] if best else None
    for i in range(n):
        truth=rng.choice([-1,0,1]); hidden={}
        for name,q,cost in actions:
            if truth==0: v=rng.choices([-0.8,0.0,0.8],[.15,.7,.15])[0]
            else: v=rng.choices([truth*.8,-truth*.8,0.],[q*.85,(1-q)*.65,1-q*.85-(1-q)*.65])[0]
            hidden[name]=Obs(name,name,name,v,1.,name)
        for policy in ('fixed','adaptive'):
            seen=[]; done=[]; cost=0.; result=0
            while True:
                result=decision(aggregate(seen,.3))
                if result and 'counter_search' in done and len(done)>=2: break
                remaining=[a for a,q,c in actions if a not in done and cost+c<=4.5+1e-9]
                if not remaining: result=0 if 'counter_search' not in done else result; break
                name=remaining[0] if policy=='fixed' else pick(seen,done)
                if name is None: result=0; break
                done.append(name); cost+=next(c for a,q,c in actions if a==name); seen.append(hidden[name])
                assert len(done)==len(set(done)) and cost<=4.5+1e-9
            rows.append(dict(trial=i,policy=policy,truth=truth,decision=result,calls=len(done),cost=round(cost,6),counter_search='counter_search' in done,actions=';'.join(done)))
    write_csv(output/'acquisition_trials.csv',rows)
    summary={}
    for policy in ('fixed','adaptive'):
        r=[x for x in rows if x['policy']==policy]; accepted=[x for x in r if x['decision']!=0]
        summary[policy]=dict(trials=len(r),coverage=len(accepted)/len(r),selective_error=mean([x['truth']!=x['decision'] for x in accepted]),abstention=mean([x['decision']==0 for x in r]),mean_calls=mean([x['calls'] for x in r]),mean_cost=mean([x['cost'] for x in r]),counter_search_rate=mean([x['counter_search'] for x in r]))
    return {'synthetic':True,'budget':4.5,'forecast':'heuristic, not learned','summary':summary}

def robustness(paths,n,seed,out):
    rng=random.Random(seed); rows=[]
    for ds,p in paths.items():
        with conn_for(p) as c: data=fetch(c,ALIASES[ds]['prefetch'],50)
        assert len(data)>=1
        base=[Obs(str(x['evidence_id']),str(x['artifact_id']),str(x['evidence_id']),.8,1.,str(x['sha256'] or x['artifact_id'])) for x in data]
        worst=0.
        for i in range(n):
            count=rng.choice([1,5,20,50,100]); dep=rng.choice([0.,.25,.5,1.]); prior=aggregate(base,dep)
            copies=[replace(rng.choice(base),id=f'copy_{i}_{j}') for j in range(count)]; expanded=base+copies; rng.shuffle(expanded)
            post=aggregate(expanded,dep); delta=abs(prior['score']-post['score']); worst=max(worst,delta); assert delta<1e-10
            # Drop entire observations and inject contradictory independent evidence.
            removed=rng.sample(base,k=min(len(base),rng.choice([1,5,10,20]))); drop={r.key for r in removed}; reduced=[r for r in base if r.key not in drop]
            conflict=Obs('negative','new','negative',-.8,1.,'independent_negative')
            a=aggregate(reduced,dep); b=aggregate(reduced+[conflict],dep)
            assert b['score']<=a['score']+1e-10 and b['negative']>=a['negative']
            rows.append(dict(dataset=ds,trial=i,dependency=dep,replicas=count,removed=len(removed),naive_before=.8*len(base),naive_after=.8*len(expanded),darc_before=prior['score'],darc_after=post['score'],replication_delta=delta,drop_score=a['score'],contradiction_score=b['score'],conflict=b['conflict']))
        print(ds,'replication maximum delta',worst,flush=True)
    write_csv(out/'robustness_trials.csv',rows)
    return {'trials':len(rows),'max_replication_delta':max(r['replication_delta'] for r in rows),'source':'real Prefetch identifiers; synthetic injected support, duplicates and contradictions','dependency':'same-content groups with heuristic dependency','checks_passed':True}

def binom_cdf(k,n,p):
    if k>=n or p<=0: return 1.
    if p>=1: return 0.
    logs=[math.lgamma(n+1)-math.lgamma(i+1)-math.lgamma(n-i+1)+i*math.log(p)+(n-i)*math.log1p(-p) for i in range(k+1)]
    m=max(logs); return min(1.,math.exp(m)*math.fsum(math.exp(x-m) for x in logs))

def upper(k,n,alpha):
    if not n or k==n: return 1.
    lo,hi=0.,1.
    for _ in range(50):
        mid=(lo+hi)/2
        if binom_cdf(k,n,mid)>alpha: lo=mid
        else: hi=mid
    return hi

def calibration(n,seed,out):
    def sample(rng):
        truth=rng.choice([-1,0,1]); records=[]
        for j in range(4):
            v=max(-1.,min(1.,rng.gauss(.65*truth,.52)))
            records.append(Obs(str(j),str(j),str(j),v,1.,str(j)))
        return truth,aggregate(records)
    cal=[sample(random.Random(seed+i)) for i in range(n)]
    test=[sample(random.Random(seed+10000000+i)) for i in range(n)]
    grid=[.8,1.2,1.6,2.,2.4,2.8]; alpha=.05; target=.10; bounds=[]
    for t in grid:
        answers=[(y,decision(a,t)) for y,a in cal]; accepted=[(y,d) for y,d in answers if d]; errors=sum(y!=d for y,d in accepted)
        u=upper(errors,len(accepted),alpha/len(grid)); bounds.append(dict(threshold=t,accepted=len(accepted),errors=errors,coverage=len(accepted)/n,risk_upper=u,qualifies=bool(accepted) and u<=target))
    qualified=[r for r in bounds if r['qualifies']]; selected=max(qualified,key=lambda r:(r['coverage'],-r['threshold'])) if qualified else None
    final=[]
    for i,(y,a) in enumerate(test):
        d=decision(a,selected['threshold']) if selected else 0
        final.append(dict(trial=i,truth=y,decision=d,score=a['score'],conflict=a['conflict']))
    accepted=[r for r in final if r['decision']]; write_csv(out/'calibration_grid.csv',bounds); write_csv(out/'calibration_heldout.csv',final)
    return {'synthetic_only':True,'calibration_trials':n,'heldout_trials':n,'alpha':alpha,'target_risk':target,'fixed_grid':bounds,'selected':selected,'heldout_coverage':len(accepted)/n,'heldout_selective_error':mean([r['truth']!=r['decision'] for r in accepted]),'note':'One-sided exact binomial bound with Bonferroni across fixed thresholds, under independent calibration trials. Not a guarantee on D1/D2 or real-world forensic claims.'}

QUESTIONS={
 'prefetch':['Which executables have launch traces in Prefetch?','Find application execution metadata stored in Prefetch.','Locate recorded executable run counts.','Retrieve Prefetch last-run fields.'],
 'registry':['Find Windows registry value records.','Retrieve registry value names and associated metadata.','Locate parsed system registry settings.','Find records from registry hives.'],
 'eventlog':['Find parsed Windows event log records.','Retrieve host operating system event entries.','Locate Windows event identifiers and event sources.','Inspect records from the system event logging subsystem.'],
 'browser':['Find historical browser artifact records.','Locate parsed legacy browser history records.','Retrieve browser URLs from legacy history artifacts.','Inspect Internet browsing history artifacts.'],
 'shortcut':['Retrieve Windows shortcut metadata.','Find parsed LNK shortcut records.','Locate target path metadata from shortcuts.','Inspect shortcut file timestamps.'],
 'usb':['Find parsed USB device installation log lines.','Retrieve USB log entries.','Locate recorded removable device setup log records.','Inspect USB-related log lines.']}

def route_type(ds,tool):
    return ALIASES[ds].get(tool,{'registry':'registry_value','eventlog':'windows_event','usb':'usb_log_line'}.get(tool,tool))

def routing_tasks(paths,out):
    """An operational smoke test, not semantic correctness or official answer scoring."""
    rows=[]
    for ds,p in paths.items():
        with conn_for(p) as c:
            for tool,questions in QUESTIONS.items():
                et=route_type(ds,tool); count=c.execute('SELECT COUNT(*) FROM evidence WHERE event_type=?',(et,)).fetchone()[0]
                for q in questions:
                    if count==0: continue
                    ev=fetch(c,et,5); assert ev and len({x['evidence_id'] for x in ev})==len(ev)
                    rows.append(dict(task_id=f'{ds}-{tool}-{len(rows)+1}',dataset=ds,question=q,expected_tool=tool,record_count=count,retrieved=len(ev)))
    write_csv(out/'routing_tasks.csv',rows)
    return {'tasks':rows,'supported_tasks':len(rows),'nonempty_retrievals':sum(r['retrieved']>0 for r in rows),'note':'Hand-authored tool-routing prompts with database-existence checks. No official answers or correctness claims.'}

def llm_routing(tasks,args,out):
    """Only synthetic questions and tool names go to the user's local Ollama."""
    p=out/'llm_routing_raw.jsonl'; completed={}
    if args.resume and p.exists():
        for line in p.read_text(encoding='utf-8').splitlines():
            try:
                r=json.loads(line); completed[(r['task_id'],r['repeat'])]=r
            except (ValueError,KeyError): pass
    elif p.exists(): p.unlink()
    options=','.join(QUESTIONS); start=time.monotonic(); budget=args.max_llm_minutes*60
    jobs=[(t,i) for i in range(args.repeats) for t in tasks]
    for t,i in jobs:
        key=(t['task_id'],i)
        if key in completed and completed[key]['status'] in ('ok','invalid_response'): continue
        if time.monotonic()-start>=budget: break
        prompt='Select exactly one read-only forensic retrieval tool for the question. Return a JSON object with key tool only. Allowed tools: '+options+'. Question: '+t['question']
        payload={'model':args.model,'prompt':prompt,'stream':False,'format':'json','options':{'temperature':args.temperature,'seed':args.seed+i,'num_predict':64}}
        begin=time.monotonic(); status='ok'; tool=''; error=''
        try:
            req=Request('http://127.0.0.1:11434/api/generate',json.dumps(payload).encode(),{'Content-Type':'application/json'})
            with urlopen(req,timeout=max(1,min(120,budget-(begin-start)))) as resp: data=json.load(resp)
            try: tool=json.loads(data['response']).get('tool','')
            except (ValueError,TypeError,AttributeError,KeyError): status='invalid_response'; tool=''
            if not isinstance(tool,str) or tool not in QUESTIONS: status='invalid_response'; tool=''
        except Exception as e: status='request_failed'; error=type(e).__name__+': '+str(e)[:200]
        r=dict(task_id=key[0],repeat=i,dataset=t['dataset'],expected=t['expected_tool'],predicted=tool,status=status,correct=tool==t['expected_tool'],latency_s=round(time.monotonic()-begin,4),error=error)
        with p.open('a',encoding='utf-8') as f: f.write(json.dumps(r)+'\n'); f.flush()
        completed[key]=r; print('LLM',len(completed),'/',len(jobs),key,status,flush=True)
        if status=='request_failed': print('Ollama unavailable or request failed. Fix locally and rerun --resume.',flush=True); break
    valid=[r for r in completed.values() if r['status']!='request_failed']; by=defaultdict(list)
    for r in valid: by[r['task_id']].append(r['predicted'])
    full=[v for v in by.values() if len(v)==args.repeats and args.repeats>1]
    rows=sorted(completed.values(),key=lambda r:(r['task_id'],r['repeat'])); write_csv(out/'llm_routing.csv',rows)
    return {'planned':len(jobs),'completed':len(valid),'complete':len(valid)==len(jobs),'model':args.model,'repeats':args.repeats,'accuracy_on_completed_routing_prompts':mean([r['correct'] for r in valid]),'request_failures_in_latest_attempts':sum(r['status']=='request_failed' for r in rows),'full_repeat_tasks':len(full),'exact_repeat_agreement':mean([len(set(v))==1 and bool(v[0]) for v in full]),'mean_latency_s':mean([r['latency_s'] for r in valid]),'note':'Local LLM tool routing on hand-authored prompts, not official benchmark evaluation.'}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--root',type=Path,default=Path.cwd()); p.add_argument('--trials',type=int,default=1000); p.add_argument('--seed',type=int,default=20261218); p.add_argument('--resume',action='store_true'); p.add_argument('--llm',action='store_true'); p.add_argument('--model',default='qwen2.5:3b'); p.add_argument('--repeats',type=int,default=5); p.add_argument('--temperature',type=float,default=.2); p.add_argument('--max-llm-minutes',type=float,default=180); args=p.parse_args()
    if not 1<=args.trials<=10000 or not 1<=args.repeats<=50 or args.max_llm_minutes<=0: p.error('invalid trials/repeats/time budget')
    root=args.root.resolve(); paths={ds:root/'datasets'/folder/'processed'/'evidence_graph.sqlite' for ds,folder in DATASETS.items()}
    for path in paths.values():
        if not path.is_file(): raise FileNotFoundError(path)
    out=root/'results'/'darc_consolidated_v1'; out.mkdir(parents=True,exist_ok=True)
    print('Fingerprinting read-only evidence graphs...',flush=True)
    fingerprint={'script':sha256(Path(__file__)), 'db':{ds:sha256(p) for ds,p in paths.items()},'settings':{'trials':args.trials,'seed':args.seed,'llm':args.llm,'model':args.model,'repeats':args.repeats,'temperature':args.temperature},'existing_tests_sha256':sha256(root/'tests'/'test_darc_d.py'),'existing_dependency_model_sha256':sha256(root/'darc'/'dependency_model.py')}
    mf=out/'run_manifest.json'
    if mf.exists() and json.loads(mf.read_text())!=fingerprint: raise SystemExit('Inputs/configuration changed. Rename results/darc_consolidated_v1 before starting a new batch; do not mix trials.')
    write_json(mf,fingerprint); summary={}
    def stage(name,fn):
        path=out/(name+'.json')
        if args.resume and path.exists():
            old=json.loads(path.read_text());
            if old.get('status')=='PASS': print('RESUME: SKIPPING',name,flush=True); summary[name]=old; return old['result']
        print('\nSTART',name,flush=True); start=time.monotonic()
        try:
            result=fn(); status='PASS' if result.get('complete',True) else 'PARTIAL'; record={'status':status,'elapsed_seconds':round(time.monotonic()-start,4),'result':result}; write_json(path,record); summary[name]=record; print(status,name,flush=True); return result
        except Exception as e:
            write_json(path,{'status':'FAIL','elapsed_seconds':time.monotonic()-start,'error':repr(e)}); raise
    stage('4_4_graph_preflight',lambda:graph_checks(paths,root))
    stage('4_5_adaptive_acquisition',lambda:acquisitions(args.trials,args.seed,out))
    stage('4_6_dependency_robustness',lambda:robustness(paths,args.trials,args.seed+1,out))
    stage('4_7_selective_calibration',lambda:calibration(args.trials,args.seed+2,out))
    tasks=stage('4_8_real_graph_routing',lambda:routing_tasks(paths,out))['tasks']
    if args.llm: stage('4_8_llm_repeat_pilot',lambda:llm_routing(tasks,args,out))
    write_json(out/'batch_summary.json',{'version':VERSION,'stages':summary,'all_requested_stages_passed':all(s['status']=='PASS' for s in summary.values()),'benchmark_accuracy_measured':False,'ground_truth_read':False,'limits':['Two underlying forensic cases; synthetic trial counts do not increase case count','Batch scoring is a separate reference implementation, not an audited replacement of the existing DARC module','No independent evidence-to-answer mapping, no claim-generation evaluation, no case-level calibrated risk guarantee']})
    print('\nRESULTS:',out,flush=True); print('BATCH FINISHED:',{k:v['status'] for k,v in summary.items()},flush=True)

if __name__=='__main__': main()
