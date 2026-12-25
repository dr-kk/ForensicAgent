"""Interactive human review of the fixed 30-question provisional subset.
No LLM calls. Candidate search is a convenience, not ground truth.
python phase5_review30.py review [--question D1-Q02]
python phase5_review30.py status
python phase5_review30.py freeze
"""
import argparse, hashlib, csv, json, sqlite3, re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'evaluator_private'
OUT=BASE/'phase5_screening'
SHORTLIST=OUT/'shortlist_30_review.csv'
JOURNAL=OUT/'review30_journal.jsonl'
DATASETS={'D1':'D1_NIST_Hacking','D2':'D2_NIST_DataLeakage'}
STATES={'VERIFIED','PARTIAL','UNANSWERABLE','INVALID'}

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''):h.update(b)
    return h.hexdigest()
def dump(p,o):
    t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(o,indent=2,ensure_ascii=False),encoding='utf-8');t.replace(p)
def jsonl(p,rows):
    t=p.with_suffix(p.suffix+'.tmp')
    with t.open('w',encoding='utf-8') as f:
        for r in rows:f.write(json.dumps(r,ensure_ascii=False)+'\n')
    t.replace(p)
def ro(p):
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True);c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON');return c
def load():
    with SHORTLIST.open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    if len(rows)!=30 or len({r['benchmark_id'] for r in rows})!=30 or Counter(r['dataset'] for r in rows)!={'D1':15,'D2':15}:raise ValueError('Expected fixed 30 unique questions, 15 per case')
    for r in rows:
        if not re.fullmatch(r['dataset']+'-Q[0-9]{2}',r['benchmark_id']):raise ValueError('Invalid question ID')
    return rows
def manifest():
    source=json.loads((BASE/'phase5'/'source_manifest.json').read_text(encoding='utf-8'))
    paths={ds:ROOT/'datasets'/folder/'processed'/'evidence_graph.sqlite' for ds,folder in DATASETS.items()}
    h={'shortlist_sha256':sha(SHORTLIST),'graphs':{ds:sha(p) for ds,p in paths.items()}}
    for ds in paths:
        if h['graphs'][ds]!=source[ds]['graph']:raise RuntimeError('Graph changed: '+ds)
    mf=OUT/'review30_manifest.json'
    if mf.exists() and json.loads(mf.read_text())!=h:raise RuntimeError('Shortlist/graph changed after review started. Preserve the previous review and do not mix labels.')
    dump(mf,h);return paths,h
def history(rows):
    eligible={r['benchmark_id'] for r in rows};d={}
    if JOURNAL.exists():
        with JOURNAL.open(encoding='utf-8') as f:
            for line in f:
                if not line.strip():continue
                try:r=json.loads(line)
                except ValueError:continue
                if r.get('benchmark_id') in eligible:d[r['benchmark_id']]=r
    return d
def evidence(c,eid):
    r=c.execute("""SELECT e.evidence_id,e.artifact_id,e.event_type,e.parser,e.locator,e.data_json,
      a.source_path,a.sha256,a.metadata_address
      FROM evidence e JOIN artifacts a ON e.artifact_id=a.artifact_id WHERE e.evidence_id=?""",(eid,)).fetchone()
    return dict(r) if r else None
def candidate_ids():
    result=defaultdict(list)
    for version in ('phase5_v2','phase5'):
        p=BASE/version/'review_candidates.jsonl'
        if not p.exists():continue
        for line in p.read_text(encoding='utf-8').splitlines():
            if not line.strip():continue
            r=json.loads(line)
            if r['evidence_id'] not in result[r['benchmark_id']]:result[r['benchmark_id']].append(r['evidence_id'])
    return result
def list_items(hits):
    for i,r in enumerate(hits,1):
        preview=' '.join(str(r.get('data_json') or '').split())[:240]
        print(f"{i:2d}. {r['event_type']} | {r['source_path']} | {r['locator']}\n    {preview}")
def search(c,term):
    parts=re.findall(r'[\w]+',term)
    if not parts:return []
    q='"'+' '.join(parts).replace('"','""')+'"'
    x=c.execute('SELECT evidence_id FROM idx WHERE idx MATCH ? ORDER BY bm25(idx),evidence_id LIMIT 20',(q,)).fetchall()
    return [r[0] for r in x]
def status(rows,hist):
    counts=Counter(hist.get(r['benchmark_id'],{}).get('status','PENDING') for r in rows)
    report={'shortlisted':30,'reviewed':len(hist),'status_counts':dict(counts),'pending_ids':[r['benchmark_id'] for r in rows if r['benchmark_id'] not in hist]}
    dump(OUT/'review30_status.json',report);print(json.dumps(report,indent=2))
def review(rows,hist,paths,one=None):
    reviewer=input('Actual analyst name: ').strip()
    if not reviewer:raise SystemExit('Reviewer required')
    role=input('Reviewer role (author or independent_analyst): ').strip().lower()
    if role not in ('author','independent_analyst'):raise SystemExit('Select author or independent_analyst accurately')
    ids=candidate_ids()
    for r in rows:
        key=r['benchmark_id']
        if (one and key!=one) or (not one and key in hist):continue
        with ro(paths[r['dataset']]) as c,ro(BASE/'phase5'/(r['dataset']+'_review_index.sqlite')) as idx:
            print('\n'+'='*72+'\n'+key+' | '+r['expected_artifact'])
            print('QUESTION:',r['question']);print('OFFICIAL REFERENCE:',r['official_answer'])
            hits=[]
            for eid in ids[key][:16]:
                x=evidence(c,eid)
                if x:hits.append(x)
            list_items(hits)
            while True:
                print('\nCommands: show 3 | find ProductName | list | save 1,3 | save | skip | quit')
                cmd=input('Review> ').strip()
                if cmd=='quit':status(rows,hist);return
                if cmd=='skip':break
                if cmd=='list':list_items(hits);continue
                if cmd.startswith('show '):
                    try:
                        n=int(cmd[5:]);assert 1<=n<=len(hits)
                        print(json.dumps(hits[n-1],indent=2,ensure_ascii=True))
                    except (ValueError,AssertionError):print('Invalid number')
                    continue
                if cmd.startswith('find '):
                    for eid in search(idx,cmd[5:]):
                        if not any(x['evidence_id']==eid for x in hits):
                            ev=evidence(c,eid)
                            if ev:hits.append(ev)
                    list_items(hits);continue
                if cmd=='save' or cmd.startswith('save '):
                    try:
                        nums=[int(x.strip()) for x in cmd[4:].strip().split(',') if x.strip()]
                        if any(not 1<=n<=len(hits) for n in nums):raise ValueError
                    except ValueError:print('Invalid citation numbers');continue
                    chosen=list(dict.fromkeys(hits[n-1]['evidence_id'] for n in nums))
                    st=input('Status VERIFIED / PARTIAL / UNANSWERABLE / INVALID: ').strip().upper()
                    if st not in STATES:print('Invalid status');continue
                    if st in ('VERIFIED','PARTIAL') and not chosen:print('Select at least one evidence record');continue
                    q=input('Corrected question (Enter to retain displayed original): ').strip() or r['question']
                    a=input('Corrected reference answer (Enter to retain displayed original): ').strip() or r['official_answer']
                    if not q.strip() or (st in ('VERIFIED','PARTIAL') and not a.strip()):print('Missing question/answer');continue
                    rationale=input('Explain verified facts / missing evidence: ').strip()
                    source_check=input('Describe source-artifact check performed, or state graph-only / not checked: ').strip()
                    if not rationale or not source_check:print('Rationale and truthful source-check description required');continue
                    confirm=input('Confirm question/answer boundaries and your own review? Type YES: ').strip()
                    if confirm!='YES':continue
                    item={'benchmark_id':key,'dataset':r['dataset'],'question':q,'reference_answer':a,
                        'status':st,'evidence_ids':chosen,'rationale':rationale,'source_check':source_check,
                        'reviewer':reviewer,'reviewer_role_declared':role,'review_date':date.today().isoformat()}
                    if JOURNAL.exists() and JOURNAL.stat().st_size:
                        with JOURNAL.open('rb+') as f:
                            f.seek(-1,2)
                            if f.read(1)!=b'\n':
                                f.seek(0,2);f.write(b'\n')
                    with JOURNAL.open('a',encoding='utf-8') as f:
                        f.write(json.dumps(item,ensure_ascii=True)+'\n');f.flush()
                    hist[key]=item;print('SAVED',key,st);break
                print('Unknown command')
    status(rows,hist)
def freeze(rows,hist,paths,fp):
    status(rows,hist)
    if len(hist)!=30:raise SystemExit('Not frozen: complete human review of all 30 fixed questions.')
    gold=[];agent=[];errors=[]
    conns={ds:ro(p) for ds,p in paths.items()}
    try:
        for r in rows:
            e=hist[r['benchmark_id']];status_e=e.get('status')
            if status_e not in STATES or not all(e.get(k) for k in ('reviewer','rationale','source_check','question','review_date')):errors.append(r['benchmark_id']+': incomplete review');continue
            records=[]
            for eid in e['evidence_ids']:
                hit=evidence(conns[r['dataset']],eid)
                if not hit or not hit['sha256']:errors.append(r['benchmark_id']+': missing provenance');continue
                hit.pop('data_json',None);records.append(hit)
            if status_e in ('VERIFIED','PARTIAL') and (not records or not e.get('reference_answer')):errors.append(r['benchmark_id']+': missing evidence/answer');continue
            gold.append(dict(e,evidence=records))
            if status_e!='INVALID':agent.append(dict(benchmark_id=e['benchmark_id'],dataset=e['dataset'],question=e['question']))
    finally:
        for c in conns.values():c.close()
    if errors:raise SystemExit('Not frozen: '+json.dumps(errors))
    folder=ROOT/'benchmarks'/'phase5_30_agent';folder.mkdir(parents=True,exist_ok=True)
    gp=OUT/'frozen_review30_gold.jsonl';qp=folder/'questions.jsonl'
    if gp.exists() or qp.exists():raise SystemExit('Frozen output already exists; preserve it and do not overwrite after evaluation starts.')
    jsonl(gp,gold);jsonl(qp,agent)
    report={'fixed_subset':30,'other_official_questions_not_selected':61,'counts':dict(Counter(x['status'] for x in gold)),
      'question_only_count':len(agent),'reviewer_roles_declared':dict(Counter(x['reviewer_role_declared'] for x in gold)),
      'gold_sha256':sha(gp),'question_sha256':sha(qp),'sources':fp,
      'note':'Purposive development subset, not random or held-out. Review labels are human declarations, not validated by software. Source-check descriptions must be audited. Enforce agent access isolation before running.'}
    dump(OUT/'freeze30_summary.json',report);print(json.dumps(report,indent=2))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['review','status','freeze']);p.add_argument('--question')
    a=p.parse_args();rows=load();hist=history(rows)
    if a.question and a.question not in {r['benchmark_id'] for r in rows}:p.error('Unknown question')
    if a.command=='status':status(rows,hist);return
    paths,fp=manifest()
    if a.command=='review':review(rows,hist,paths,a.question)
    else:freeze(rows,hist,paths,fp)
if __name__=='__main__':main()
