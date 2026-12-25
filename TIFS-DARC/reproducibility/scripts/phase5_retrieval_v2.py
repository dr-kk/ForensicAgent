"""Evaluator-side field-aware candidate retrieval V2. Does not approve labels.
Run python -u phase5_retrieval_v2.py --draft after Phase 5.1 and 5.3.
Reuses read-only FTS indexes, retains all V1 files, writes phase5_v2.
"""
import argparse, csv, hashlib, json, re, shutil, sqlite3
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parent
V1=ROOT/'evaluator_private'/'phase5'
V2=ROOT/'evaluator_private'/'phase5_v2'
STOP=set('a an the of on to at by in from as and or is are was were what which who where how when why did do does had has have been be it its this that these those used using list find identify explain all any more such information related detail details suspect computer user system file files data record records'.split())
# Generic domain-to-field expansions, independent of official answer values.
# Developed after inspecting D1-Q02; that case is a development diagnostic.
RULES=[
 (r'operating system|\bos (name|information|version|edition)|installed os', ['CurrentVersion ProductName','ProductName','CurrentVersion CurrentVersion','CurrentBuildNumber','InstallDate','RegisteredOwner']),
 (r'install(ation)? date|when was.*install', ['InstallDate','CurrentVersion InstallDate']),
 (r'time.?zone|daylight|gmt|utc offset', ['TimeZoneInformation','StandardName','DaylightName','ActiveTimeBias','TimeZoneKeyName']),
 (r'registered owner|registered organization', ['RegisteredOwner','RegisteredOrganization']),
 (r'computer (account )?name|host ?name', ['ComputerName','ActiveComputerName','Hostname']),
 (r'primary domain|domain name|workgroup', ['DefaultDomainName','Domain','Workgroup']),
 (r'shutdown|shut down|system on/off', ['ShutdownTime','Power','EventLog']),
 (r'last user|logon|logoff|login|accounts? in os|number of accounts|many accounts', ['LastLoggedOnUser','DefaultUserName','LastUsedUsername','Winlogon','UserList','ProfileList']),
 (r'network (card|interface|adapter)|\bdhcp\b|ip address|mac address', ['NetworkCards','Tcpip Parameters Interfaces','DhcpIPAddress','IPAddress','DhcpServer','NetworkAddress']),
 (r'installed (program|application)|applications? were installed|software.*installed', ['Uninstall DisplayName','DisplayName','InstallDate','Installed Applications']),
 (r'execution logs|executables?.*execut|application execution', ['Prefetch','executable_filename','run_count']),
 (r'browsers?|websites?|search keywords|web based|webmail', ['browser_record','browser_urls','browser_visits','History','index.dat','URL']),
 (r'e.mail|smtp|nntp|mail account', ['mail_container','Outlook','SMTP','NNTP','Email']),
 (r'usb|external storage|removable|rm#', ['USBSTOR','MountedDevices','usb_log_line','USB']),
 (r'google drive|cloud service|synchroniz', ['Google Drive','sync','cloud']),
 (r'recycle bin|deleted files|deleted.*file', ['Recycle Bin','RECYCLER','Recycle.Bin','allocation_status']),
 (r'shortcut|files.*opened|directories.*traversed', ['LNK','shortcut','JumpList','local_path','relative_path']),
 (r'thumbcache|sticky note|windows search|indexing', ['Thumbcache','StickyNotes','Windows.edb','Windows Search']),
 (r'network drive|shared network|company.*drive', ['MountPoints2','Network','network_path']),
 (r'print|burn.*cd|cd-r', ['Print','Spool','IMAPI','CD Burning']),
 (r'shadow cop', ['Volume Shadow Copy','VSS']),
 (r'irc|newsgroup|\bmirc\b', ['mIRC','NNTP','newsgroups']),
]
FIELDS=['benchmark_id','search_mode','rank','evidence_id','artifact_id','event_type','source_path','locator','excerpt']

def read_jsonl(p):
    return [json.loads(x) for x in p.read_text(encoding='utf-8-sig').splitlines() if x.strip()]
def dump(p,obj):
    t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(obj,indent=2,ensure_ascii=False),encoding='utf-8');t.replace(p)
def filehash(p):
    d=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''):d.update(b)
    return d.hexdigest()
def tokens(s):
    return list(dict.fromkeys(w.lower() for w in re.findall(r'[A-Za-z0-9]{2,}',s) if w.lower() not in STOP and len(w)<=100))
def phrase(s):
    return '"'+s.replace('"','""')+'"'
def terms_for(q):
    out=[]
    for pattern,fields in RULES:
        if re.search(pattern,q,re.I): out.extend(fields)
    return list(dict.fromkeys(out))[:16]
def search(c,query,limit):
    if not query:return []
    return [dict(r) for r in c.execute("""SELECT evidence_id,artifact_id,event_type,source_path,locator,
        snippet(idx,5,'[',']',' ... ',40) AS excerpt
        FROM idx WHERE idx MATCH ?
        ORDER BY bm25(idx,0,0,0,1.2,3.0,1.0), evidence_id LIMIT ?""",(query,limit)).fetchall()]
def active(r):
    path=(r.get('source_path') or '').lower().replace('\\','/')
    return ('/system32/config/' in '/'+path,'/repair/' not in '/'+path)
def field_query(term):
    # Match locator first, then artifact paths or field/body content.
    p=phrase(term)
    return f'(locator : {p} OR source_path : {p} OR body : {p})'
def collect(c,q,a=None,limit=8):
    fields=terms_for(q); query_hits=[]
    at=tokens(a or '')[:12]
    # Reference answers are used ONLY for evaluator candidate proposals.
    # Keep short tokens (e.g. XP), rather than discarding them.
    exact=phrase(a.strip()) if a and 2<=len(at)<=7 and len(a.strip())<=100 and '\n' not in a.strip() else ''
    for term in fields:
        expr=field_query(term)
        if exact: query_hits.extend(search(c,expr+' AND body : '+exact,4))
        rr=search(c,expr,5)
        # Prefer active hive over repair copy, and exact locator endings.
        norm=term.lower().split()[-1]
        rr.sort(key=lambda r:((r.get('locator') or '').lower().endswith('/'+norm),*active(r)),reverse=True)
        query_hits.extend(rr[:3])
    if exact: query_hits.extend(search(c,'body : '+exact,limit*2))
    ts=at if a is not None else tokens(q)
    if ts: query_hits.extend(search(c,' OR '.join(phrase(w) for w in ts[:12]),limit*3))
    out=[];seen=set()
    for r in query_hits:
        eid=r['evidence_id']
        if eid in seen:continue
        seen.add(eid);out.append(r)
        if len(out)>=limit:break
    return out,fields

def main():
    p=argparse.ArgumentParser();p.add_argument('--draft',action='store_true');p.add_argument('--limit',type=int,default=8)
    args=p.parse_args()
    if not 1<=args.limit<=20:p.error('--limit must be 1..20')
    V2.mkdir(parents=True,exist_ok=True)
    inputs=['reference_source_snapshot.jsonl','source_manifest.json']
    fingerprint={'script_sha256':filehash(Path(__file__)), 'inputs':{n:filehash(V1/n) for n in inputs},'limit':args.limit}
    mf=V2/'retrieval_manifest.json'
    if mf.exists() and json.loads(mf.read_text())!=fingerprint:raise SystemExit('V2 inputs/config changed. Archive V2 folder before a new run.')
    dump(mf,fingerprint)
    for name in inputs+['annotation_review.csv']:
        if not (V2/name).exists():shutil.copy2(V1/name,V2/name)
    refs=read_jsonl(V2/inputs[0]); assert len(refs)==91
    candidates=[];stats=[]
    frozen=json.loads((V2/'source_manifest.json').read_text())
    for ds in ('D1','D2'):
        idx=V1/(ds+'_review_index.sqlite')
        with sqlite3.connect(idx.resolve().as_uri()+'?mode=ro',uri=True) as c:
            c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON')
            manifest=c.execute("SELECT value FROM manifest WHERE key='source_sha256'").fetchone()[0]
            if manifest!=frozen[ds]['graph']:raise SystemExit('Index/source mismatch '+ds)
            for r in refs:
                if r['dataset']!=ds:continue
                qid=r['benchmark_id'];q=r['source_question'];a=r['source_answer'];counts={}
                for mode,answer in [('question_only',None),('reference_guided',a)]:
                    results,fields=collect(c,q,answer,args.limit)
                    counts[mode]=len(results)
                    for rank,x in enumerate(results,1):candidates.append({'benchmark_id':qid,'search_mode':mode,'rank':rank,**x})
                stats.append(dict(benchmark_id=qid,field_expansions=fields,**counts))
                print(qid,counts,flush=True)
    fp=V2/'review_candidates.jsonl'
    tmp=fp.with_suffix('.tmp')
    with tmp.open('w',encoding='utf-8') as f:
        for r in candidates:f.write(json.dumps(r,ensure_ascii=True)+'\n')
    tmp.replace(fp)
    with (V2/'review_candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader()
        for r in candidates:
            w.writerow({k:("'"+str(r[k]) if str(r.get(k,'')).lstrip().startswith(('=','+','-','@')) else r.get(k,'')) for k in FIELDS})
    q2=[r for r in candidates if r['benchmark_id']=='D1-Q02' and r['search_mode']=='question_only' and
        (r.get('locator') or '').lower().endswith('currentversion/productname') and active(r)[0]]
    summary={'questions':len(refs),'retrieval_rows':len(candidates),'question_only_coverage':sum(s['question_only']>0 for s in stats),
      'reference_guided_coverage':sum(s['reference_guided']>0 for s in stats),
      'questions_with_field_expansions':sum(bool(s['field_expansions']) for s in stats),
      'D1_Q02_active_ProductName_retrieved':bool(q2),'D1_Q02_active_ProductName_rank':q2[0]['rank'] if q2 else None,
      'independent_labels':0,'agent_ready':False,
      'note':'Evaluator-only draft retrieval. D1-Q02 was a known development diagnostic; not held-out evidence of generalization.'}
    dump(V2/'retrieval_summary.json',summary);print(json.dumps(summary,indent=2),flush=True)
    if args.draft:
        # Import existing script: use new evaluator folder, not V1 journals or labels.
        import phase5_preannotate as pre
        pre.ROOT=ROOT;pre.OUT=V2;pre.main()
if __name__=='__main__':main()
