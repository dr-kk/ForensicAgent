"""Phase 5: analyst-reviewed NIST benchmark preparation; Python 3.10+, stdlib only.
Usage: python phase5_benchmark.py prepare
       python phase5_benchmark.py lookup D1 "search terms"
       python phase5_benchmark.py freeze
All reference-guided search and annotation files are evaluator-only.
No model calls, network use or modifications of source evidence databases.
"""
import argparse, csv, hashlib, json, re, sqlite3
from pathlib import Path
from collections import Counter

DATASETS = {'D1': ('D1_NIST_Hacking', 31), 'D2': ('D2_NIST_DataLeakage', 60)}
FIELDS = ['benchmark_id','dataset','question_number','source_question','source_answer','answer_marker_found','reviewed_question','reviewed_answer','review_status','evidence_ids','rationale','reviewer','review_date']
STATES = {'VERIFIED','PARTIAL','UNANSWERABLE','INVALID'}
STOP = set('the this that those then and from with what where were when which who why how have been was are list identify find explain information about related including detail details computer user suspect files file records data question answer used using all any should could there their these into for can may does did name path windows system'.split())

def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''): h.update(b)
    return h.hexdigest()

def dump(p, obj):
    t=p.with_suffix(p.suffix+'.tmp'); t.write_text(json.dumps(obj,indent=2,ensure_ascii=False),encoding='utf-8'); t.replace(p)

def jsonl(p, rows):
    t=p.with_suffix(p.suffix+'.tmp')
    with t.open('w',encoding='utf-8') as f:
        for r in rows: f.write(json.dumps(r,ensure_ascii=False)+'\n')
    t.replace(p)

def csv_safe(s):
    s=str(s if s is not None else '')
    # Prevent spreadsheet formulas in imported text, without altering the JSONL source.
    return "'"+s if s.lstrip().startswith(('=','+','-','@','\t','\r')) else s

def table(p, rows, fields):
    t=p.with_suffix(p.suffix+'.tmp')
    with t.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for r in rows: w.writerow({k:csv_safe(r.get(k,'')) for k in fields})
    t.replace(p)

def ro(p):
    c=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)
    c.execute('PRAGMA query_only=ON'); c.row_factory=sqlite3.Row
    return c

def get_sources(root):
    sources={}
    for ds,(folder,n) in DATASETS.items():
        base=root/'datasets'/folder
        files={'graph':base/'processed/evidence_graph.sqlite','qa':base/'ground_truth/official_reference_qa.jsonl'}
        for f in files.values():
            if not f.is_file(): raise FileNotFoundError(f)
        sources[ds]=files
    return sources

def references(ds,path):
    rows=[]
    for i,line in enumerate(path.read_text(encoding='utf-8-sig').splitlines(),1):
        if not line.strip(): continue
        x=json.loads(line)
        number=x.get('question_number',x.get('number',x.get('question_id',i)))
        if not isinstance(number,int):
            match=re.search(r'(\d+)$',str(number))
            if not match: raise ValueError(('Unrecognized question number',ds,i))
            number=int(match.group(1))
        q=x.get('question',x.get('question_text',''))
        a=next((x[k] for k in ('official_reference_text','official_answer','official_reference_answer','reference_answer','answer','answer_text','reference_text','reference','expected_answer','reference_answer_text','official_answer_text') if k in x and x[k] is not None),None)
        if (not q or a is None) and "official_qa_text" in x:
            block = str(x["official_qa_text"]).strip()
            block = re.sub(r"^\s*\d+[.)]\s*", "", block, count=1)
            lines = [v.strip() for v in block.splitlines() if v.strip()]

            if lines:
                q = lines[0]
                a = "\n".join(lines[1:])

                if not a and "?" in q:
                    q, _, a = q.rpartition("?")
                    q = q + "?"

                if not a:
                    a = block

                x["answer_marker_found"] = "MANUAL_REVIEW_REQUIRED"

        if not isinstance(q,str) or not q.strip() or a is None:
            raise ValueError(f'{ds} row {i}: inspect source field names: {sorted(x)}')
        if not isinstance(a,str): a=json.dumps(a,ensure_ascii=False)
        rows.append(dict(benchmark_id=f'{ds}-Q{number:02}',dataset=ds,question_number=number,source_question=q,source_answer=a,answer_marker_found=x.get('answer_marker_found','UNKNOWN'),reviewed_question=q,reviewed_answer=a,review_status='PENDING',evidence_ids='',rationale='',reviewer='',review_date=''))
    rows.sort(key=lambda r:r['question_number'])
    assert [r['question_number'] for r in rows]==list(range(1,DATASETS[ds][1]+1)),f'{ds}: unexpected question IDs'
    return rows

def index_graph(source,target,fingerprint):
    if target.exists():
        with ro(target) as c:
            current=c.execute('SELECT value FROM manifest WHERE key=?',('source_sha256',)).fetchone()[0]
        if current!=fingerprint: raise ValueError(f'Source graph changed: {target}')
        return
    tmp=target.with_suffix('.build.sqlite')
    if tmp.exists(): tmp.unlink() # only stale temporary index, not original evidence
    c=sqlite3.connect(tmp,uri=True)
    try:
        c.execute('ATTACH DATABASE ? AS source',(source.resolve().as_uri()+'?mode=ro',))
        c.execute('CREATE TABLE manifest(key TEXT PRIMARY KEY,value TEXT)')
        c.execute("INSERT INTO manifest VALUES('source_sha256',?)",(fingerprint,))
        c.execute('CREATE VIRTUAL TABLE idx USING fts5(evidence_id UNINDEXED,artifact_id UNINDEXED,event_type UNINDEXED,source_path,locator,body)')
        c.execute("""INSERT INTO idx SELECT e.evidence_id,e.artifact_id,e.event_type,a.source_path,e.locator,substr(e.data_json,1,32768)
          FROM source.evidence e JOIN source.artifacts a ON e.artifact_id=a.artifact_id""")
        n=c.execute('SELECT COUNT(*) FROM idx').fetchone()[0]
        total=c.execute('SELECT COUNT(*) FROM source.evidence').fetchone()[0]
        if n!=total: raise ValueError(f'{n} indexed, {total} expected')
        c.commit()
    finally: c.close()
    tmp.replace(target)

def query_terms(text):
    vals=list(dict.fromkeys(re.findall(r'[A-Za-z0-9_]{3,}',text.lower())))
    vals=[v for v in vals if v not in STOP and not v.isdigit() and len(v)<=100]
    vals.sort(key=lambda v:(not any(ch.isdigit() for ch in v),-len(v),v))
    return vals[:12]

def lookup(index,text,limit=8):
    terms=query_terms(text)
    if not terms: return []
    query=' OR '.join('"'+t+'"' for t in terms)
    with ro(index) as c:
        rows=c.execute("""SELECT evidence_id,artifact_id,event_type,source_path,locator,
                          snippet(idx,5,'[',']',' ... ',30) AS excerpt
                          FROM idx WHERE idx MATCH ? ORDER BY bm25(idx),evidence_id LIMIT ?""",(query,limit)).fetchall()
    return [dict(r) for r in rows]

def prepare(root,out,limit):
    sources=get_sources(root);out.mkdir(parents=True,exist_ok=True)
    source_manifest={ds:{k:digest(p) for k,p in files.items()} for ds,files in sources.items()}
    manifest=out/'source_manifest.json'
    if manifest.exists() and json.loads(manifest.read_text(encoding='utf-8'))!=source_manifest: raise RuntimeError('Inputs changed. Preserve old annotations; use a new evaluator workspace.')
    dump(manifest,source_manifest)
    rows=[]
    for ds,files in sources.items(): rows.extend(references(ds,files['qa']))
    jsonl(out/'reference_source_snapshot.jsonl',rows)
    worksheet=out/'annotation_review.csv'
    if not worksheet.exists(): table(worksheet,rows,FIELDS)
    elif len(list(csv.DictReader(worksheet.open(encoding='utf-8-sig',newline=''))))!=len(rows): raise RuntimeError('Existing worksheet row count changed.')
    candidates=[]
    for ds,files in sources.items():
        index=out/(ds+'_review_index.sqlite')
        print('INDEXING / CHECKING',ds,flush=True)
        index_graph(files['graph'],index,source_manifest[ds]['graph'])
        for r in rows:
            if r['dataset']!=ds: continue
            # Reference-guided candidates are solely for the human evaluator.
            # They are never an input to the agent or treated as ground truth.
            for mode,txt in [('question_only',r['source_question']),('reference_guided',r['source_answer'])]:
                for rank,hit in enumerate(lookup(index,txt,limit),1):
                    candidates.append(dict(benchmark_id=r['benchmark_id'],search_mode=mode,rank=rank,**hit))
            print('CANDIDATES',r['benchmark_id'],flush=True)
    cols=['benchmark_id','search_mode','rank','evidence_id','artifact_id','event_type','source_path','locator','excerpt']
    table(out/'review_candidates.csv',candidates,cols);jsonl(out/'review_candidates.jsonl',candidates)
    info={'official_questions':len(rows),'per_dataset':dict(Counter(r['dataset'] for r in rows)), 'candidate_rows':len(candidates),'questions_with_candidates':len({r['benchmark_id'] for r in candidates}),'reference_boundary_review_required':len(rows),'manual_mapping_complete':False,'agent_ready':False,'note':'Candidate IDs are search suggestions only; label accuracy and raw artifact provenance require analyst review. No access isolation is enforced by directory placement.'}
    dump(out/'prepare_summary.json',info);print(json.dumps(info,indent=2),flush=True)

def freeze(root,out):
    sources=get_sources(root)
    before=json.loads((out/'source_manifest.json').read_text(encoding='utf-8'))
    now={ds:{k:digest(p) for k,p in f.items()} for ds,f in sources.items()}
    if now!=before: raise ValueError('Inputs changed after review preparation')
    with (out/'annotation_review.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    expected={f'{ds}-Q{i:02}':ds for ds,(_,n) in DATASETS.items() for i in range(1,n+1)}
    if len(rows)!=len(expected) or {r['benchmark_id']:r['dataset'] for r in rows}!=expected: raise ValueError('Unexpected or duplicate question IDs')
    pending=[]; errors=[]; gold=[]; agent=[]; counts=Counter()
    connections={ds:ro(f['graph']) for ds,f in sources.items()}
    try:
        for r in rows:
            qid=r['benchmark_id'];st=r['review_status'].strip().upper()
            if st not in STATES:
                pending.append(qid);continue
            ids=list(dict.fromkeys(x.strip() for x in r['evidence_ids'].split('|') if x.strip()))
            if not r['reviewer'].strip() or not r['review_date'].strip() or not r['rationale'].strip() or not r['reviewed_question'].strip() or (st in ('VERIFIED','PARTIAL') and (not ids or not r['reviewed_answer'].strip())):
                errors.append(qid+': missing required annotation');continue
            mapped=[]
            for eid in ids:
                hit=connections[r['dataset']].execute("""SELECT e.evidence_id,e.artifact_id,e.event_type,e.locator,a.source_path,a.sha256 FROM evidence e JOIN artifacts a ON e.artifact_id=a.artifact_id WHERE e.evidence_id=?""",(eid,)).fetchone()
                if not hit or not hit['sha256']:
                    errors.append(qid+': unresolved provenance for '+eid)
                else: mapped.append(dict(hit))
            counts[st]+=1
            gold.append({'benchmark_id':qid,'dataset':r['dataset'],'status':st,'reference_answer':r['reviewed_answer'],'evidence':mapped,'rationale':r['rationale'],'reviewer':r['reviewer'],'review_date':r['review_date']})
            if st!='INVALID': agent.append({'benchmark_id':qid,'dataset':r['dataset'],'question':r['reviewed_question']})
    finally:
        for c in connections.values(): c.close()
    summary={'official_questions':len(expected),'annotation_status_counts':dict(counts),'pending':pending,'errors':errors,'frozen':not pending and not errors,'note':'Human-supplied labels; program verifies identifiers and provenance fields, not semantic correctness or analyst independence.'}
    dump(out/'freeze_summary.json',summary);print(json.dumps(summary,indent=2))
    if pending or errors: raise SystemExit('Not frozen: complete all boundary and evidence reviews first.')
    agentdir=root/'benchmarks'/'phase5_agent';agentdir.mkdir(parents=True,exist_ok=True)
    jsonl(out/'frozen_evaluator_gold.jsonl',gold)
    jsonl(agentdir/'questions.jsonl',agent)
    dump(out/'freeze_manifest.json',{'gold_sha256':digest(out/'frozen_evaluator_gold.jsonl'),'questions_sha256':digest(agentdir/'questions.jsonl'),'annotation_sha256':digest(out/'annotation_review.csv'),'sources':before,'counts':dict(counts)})
    print('FROZEN: question-only agent inputs and separate evaluator labels. Enforce access isolation before running agents.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=['prepare','freeze','lookup'])
    p.add_argument('dataset',nargs='?',choices=DATASETS)
    p.add_argument('terms',nargs='?')
    p.add_argument('--root',type=Path,default=Path.cwd())
    p.add_argument('--limit',type=int,default=8)
    a=p.parse_args();root=a.root.resolve();out=root/'evaluator_private'/'phase5'
    if not 1<=a.limit<=50: p.error('--limit must be 1â€“50')
    if a.command=='prepare': prepare(root,out,a.limit)
    elif a.command=='freeze': freeze(root,out)
    else:
        if not a.dataset or not a.terms: p.error('lookup requires dataset and search terms')
        print(json.dumps(lookup(out/(a.dataset+'_review_index.sqlite'),a.terms,a.limit),indent=2,ensure_ascii=True))
if __name__=='__main__': main()

