"""Machine-assisted graph-level annotation of fixed 30-question development subset.
No LLM, no network; no writes to evidence or human review journal.
Direct scalar exact matches are machine-checked, never human-verified automatically.
"""
import csv, hashlib, json, re, sqlite3
from collections import Counter, defaultdict
from pathlib import Path

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'evaluator_private'
OUT=BASE/'phase5_screening'/'automated30'
DS={'D1':'D1_NIST_Hacking','D2':'D2_NIST_DataLeakage'}
# Expected structure, not official answer values. Each question is fixed in shortlist.
FIELDS={
 'D1-Q02':['ProductName'],'D1-Q03':['InstallDate','ActiveTimeBias'],'D1-Q04':['DaylightName','StandardName','ActiveTimeBias','Bias'],
 'D1-Q05':['RegisteredOwner'],'D1-Q06':['ComputerName','Hostname'],'D1-Q07':['Domain','DefaultDomainName','Workgroup','NV Domain'],
 'D1-Q08':['ShutdownTime','ActiveTimeBias'],'D1-Q09':['Names'],'D1-Q10':['LastLoggedOnUser','DefaultUserName','LastUsedUsername'],
 'D1-Q11':['LastLoggedOnUser','DefaultUserName','LastUsedUsername'],'D1-Q13':['Description','DriverDesc','ServiceName'],
 'D1-Q16':['DisplayName','DisplayVersion'],'D1-Q17':['SMTP Email Address','Email','EmailAddress','Email Address','SMTP User Name'],
 'D1-Q18':['NNTP Server','NNTPServer','NNTP Server Name'],'D1-Q27':[],
 'D2-Q03':['ProductName','InstallDate','RegisteredOwner','CurrentVersion','CurrentBuildNumber'],
 'D2-Q04':['DaylightName','StandardName','ActiveTimeBias','Bias'],'D2-Q05':['ComputerName','Hostname'],
 'D2-Q07':['LastLoggedOnUser','DefaultUserName','LastUsedUsername'],'D2-Q08':['ShutdownTime','ActiveTimeBias'],
 'D2-Q09':['DhcpIPAddress','IPAddress','DhcpServer','Description','DriverDesc'],
 'D2-Q10':['DisplayName','InstallDate'],'D2-Q11':[],'D2-Q12':[],'D2-Q13':[],'D2-Q14':[],'D2-Q15':[],
 'D2-Q22':['FriendlyName','DeviceDesc','HardwareID'],'D2-Q24':['RemotePath','ProviderName','RemoteName'],'D2-Q26':[]
}
# Very conservative checks for single-value questions, without using answer
# to choose field or registry family.
SCALARS={'D1-Q02':('ProductName','software','currentversion'),
 'D1-Q05':('RegisteredOwner','software','currentversion'),
 'D1-Q06':('ComputerName','system','computername'),
 'D2-Q05':('ComputerName','system','computername')}
SQL="""SELECT e.evidence_id,e.artifact_id,e.event_type,e.locator,e.data_json,a.source_path,a.sha256
FROM evidence e JOIN artifacts a ON e.artifact_id=a.artifact_id"""
def sha(p):
    d=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''):d.update(b)
    return d.hexdigest()
def read_jsonl(p):
    if not p.exists():return []
    out=[]
    for line in p.read_text(encoding='utf-8-sig').splitlines():
        if line.strip():
            try:out.append(json.loads(line))
            except json.JSONDecodeError:
                if p.name!='review30_journal.jsonl':raise
    return out
def dump(p,x):
    t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(x,indent=2,ensure_ascii=False),encoding='utf-8');t.replace(p)
def safe(x):
    x=str(x if x is not None else '')
    return "'"+x if x.lstrip().startswith(('=','+','-','@')) else x
def table(p,rows,fields):
    t=p.with_suffix(p.suffix+'.tmp')
    with t.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for r in rows:w.writerow({k:safe(r.get(k,'')) for k in fields})
    t.replace(p)
def ro(p):
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)
    c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON');return c
def normalize(s):
    if not isinstance(s,(str,int,float)):return ''
    return ' '.join(re.findall(r'\w+',str(s).replace('=','').casefold()))
def parse(r):
    r=dict(r)
    try:d=json.loads(r['data_json'])
    except (ValueError,TypeError):d={}
    r['fields']=d if isinstance(d,dict) else {}
    return r
def source(r):return (r.get('source_path') or '').lower().replace('\\','/')
def active(r,h=''):
    path=source(r)
    return '/system32/config/' in '/'+path and (not h or path.endswith('/'+h))
def field(r):return str(r['fields'].get('value_name','')).casefold()
def value(r):return r['fields'].get('value')
def build_index(c):
    fields={f.casefold() for ls in FIELDS.values() for f in ls}
    result=defaultdict(list)
    for raw in c.execute(SQL+" WHERE e.event_type='registry_value'"):
        r=parse(raw);f=field(r)
        if f in fields and r.get('sha256'):result[f].append(r)
    return result
def scoped(qid,registry):
    picks=[]
    for f in FIELDS[qid]:
        matches=registry.get(f.casefold(),[])
        for r in matches:
            kp=str(r['fields'].get('key_path','')).casefold()
            if f.casefold()=='description' and not any(x in kp for x in ('networkcards','network','class\\{4d36e972')):continue
            if f.casefold()=='displayname' and 'uninstall' not in kp:continue
            if f.casefold()=='installdate' and qid in ('D1-Q03','D2-Q03') and not kp.endswith('windows nt\\currentversion'):continue
            if f.casefold() in ('productname','registeredowner') and not kp.endswith('windows nt\\currentversion'):continue
            if f.casefold()=='computername' and not kp.endswith('\\computername\\computername'):continue
            picks.append(r)
    picks.sort(key=lambda r:(not active(r),source(r),r.get('locator') or '',r['evidence_id']))
    return picks
def relation(r,reference):
    x=normalize(value(r));y=normalize(reference)
    if not x or not y:return 'NO_SCALAR_MATCH'
    if x==y:return 'EXACT_VALUE'
    if len(x)>=4 and (' '+x+' ') in (' '+y+' '):return 'VALUE_IN_REFERENCE'
    return 'NO_SCALAR_MATCH'
def scalar(qid,reference,reg):
    if qid not in SCALARS:return None,[]
    f,h,key=SCALARS[qid];p=[]
    for r in reg.get(f.casefold(),[]):
        kp=str(r['fields'].get('key_path','')).casefold()
        if not active(r,h):continue
        if key=='currentversion' and not kp.endswith('windows nt\\currentversion'):continue
        if key=='computername' and not kp.endswith('\\computername\\computername'):continue
        if normalize(value(r)):p.append(r)
    values={normalize(value(r)) for r in p}
    expected=normalize(reference)
    if qid=='D1-Q02':
        values={v.removeprefix('microsoft ') for v in values};expected=expected.removeprefix('microsoft ')
    if len(values)==1 and expected in values:
        return 'Single-value normalized equality in active hive; no conflicting value among matched parsed records.',p
    return None,p
def main():
    OUT.mkdir(parents=True,exist_ok=True)
    shortlist=BASE/'phase5_screening'/'shortlist_30_review.csv'
    with shortlist.open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    if len(rows)!=30 or {r['benchmark_id'] for r in rows}!=set(FIELDS):raise SystemExit('Unexpected fixed shortlist IDs')
    hist={r['benchmark_id']:r for r in read_jsonl(BASE/'phase5_screening'/'review30_journal.jsonl')}
    old=defaultdict(list)
    for version in ('phase5_v2','phase5'):
        for r in read_jsonl(BASE/version/'review_candidates.jsonl'):
            eid=r['evidence_id']
            if eid not in old[r['benchmark_id']]:old[r['benchmark_id']].append(eid)
    source_manifest=json.loads((BASE/'phase5'/'source_manifest.json').read_text())
    output=[];details=[]
    for ds,folder in DS.items():
        graph=ROOT/'datasets'/folder/'processed'/'evidence_graph.sqlite'
        if sha(graph)!=source_manifest[ds]['graph']:raise SystemExit('Source graph changed '+ds)
        print('INDEXING TARGET FIELDS',ds,flush=True)
        with ro(graph) as c:
            registry=build_index(c)
            for q in rows:
                if q['dataset']!=ds:continue
                qid=q['benchmark_id'];ref=q['official_answer'];human=hist.get(qid)
                m,exact=scalar(qid,ref,registry)
                # Rank structured fields and literal value matches; never treat
                # a match of one fragment as proof of a compound answer.
                rr=scoped(qid,registry)
                rr.sort(key=lambda r:(not active(r),{'EXACT_VALUE':0,'VALUE_IN_REFERENCE':1,'NO_SCALAR_MATCH':2}[relation(r,ref)],source(r),r['evidence_id']))
                ordered=exact+rr[:16]
                for eid in old[qid][:12]:
                    raw=c.execute(SQL+' WHERE e.evidence_id=?',(eid,)).fetchone()
                    if raw and raw['sha256']:ordered.append(parse(raw))
                dedup={r['evidence_id']:r for r in reversed(ordered)}
                selected=list(dict.fromkeys(r['evidence_id'] for r in ordered))[:24]
                for eid in selected:
                    x=dedup[eid]
                    details.append({'benchmark_id':qid,'evidence_id':eid,'artifact_id':x['artifact_id'],
                      'event_type':x['event_type'],'source_path':x['source_path'],'locator':x['locator'],
                      'record_json':x['data_json'][:4000] if x['data_json'] else '', 'reference_relation':relation(x,ref),'sha256':x['sha256']})
                if human:
                    state='AUTHOR_REVIEWED_GRAPH_LEVEL' if human.get('reviewer_role_declared')=='author' else 'HUMAN_REVIEW_DECLARED'
                    verdict=human['status'];mapping=human['evidence_ids'];reason=human['rationale'];check=human.get('source_check','')
                elif m:
                    state='AUTO_SCALAR_MATCH';verdict='MACHINE_MATCH_ONLY';mapping=[x['evidence_id'] for x in exact];reason=m;check='Graph-only automatic exact check, no independent human review.'
                else:
                    state='MANUAL_REVIEW_REQUIRED';verdict='PENDING';mapping=[];reason='Candidate suggestions only; cannot establish complete semantic coverage or distinguish conflicting historical states automatically.';check='Not human reviewed.'
                literal=[eid for eid in selected if relation(dedup[eid],ref)=='EXACT_VALUE']
                fragments=[eid for eid in selected if relation(dedup[eid],ref)=='VALUE_IN_REFERENCE']
                output.append(dict(benchmark_id=qid,dataset=ds,question=q['question'],reference_answer=ref,
                    mapping_state=state,verdict=verdict,mapped_evidence_ids='|'.join(mapping),
                    proposed_literal_match_ids='|'.join(literal),proposed_fragment_ids='|'.join(fragments),
                    candidate_count=len(selected),rationale=reason,source_check=check))
                print(qid,state,verdict,'candidates',len(selected),flush=True)
    table(OUT/'auto30_review_queue.csv',output,list(output[0]))
    table(OUT/'auto30_candidate_records.csv',details,['benchmark_id','evidence_id','artifact_id','event_type','source_path','locator','record_json','reference_relation','sha256'])
    counts=dict(Counter(r['mapping_state'] for r in output))
    summary={'fixed_subset_questions':30,'mapping_states':counts,'human_reviews_preserved':sum(r['mapping_state'] in ('AUTHOR_REVIEWED_GRAPH_LEVEL','HUMAN_REVIEW_DECLARED') for r in output),'automatic_scalar_matches':counts.get('AUTO_SCALAR_MATCH',0),'review_required':counts.get('MANUAL_REVIEW_REQUIRED',0),
      'candidate_record_rows':len(details),'questions_with_literal_value_matches':sum(bool(r['proposed_literal_match_ids']) for r in output),'questions_with_reference_fragments':sum(bool(r['proposed_fragment_ids']) for r in output),'automatic_independent_reviews':0,'benchmark_accuracy_measured':False,
      'note':'Evaluator-side exact checks use official reference text. They are not independent held-out answer accuracy, not raw artifact re-parsing, and do not approve entries in the human journal.'}
    dump(OUT/'auto30_summary.json',summary);print(json.dumps(summary,indent=2),flush=True)
if __name__=='__main__':main()
