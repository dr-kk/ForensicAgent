#!/usr/bin/env python3
r"""ForensicAgent-TIFS: final development remediation and failure audit.
Usage: cd C:\ForensicAgent-TIFS
       python -u phase14_16_forensic_recovery.py all
No Ollama calls. Existing Phase 6 question packet, Phase 10C–13 outputs,
phase6_qa_pilot.py and parsed D1/D2 graphs are required. Source graphs read-only.
Restricted typed registry extraction; no automatic independent gold labels.
"""
import argparse, collections, contextlib, csv, datetime as dt, hashlib
import json, math, re, sqlite3, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"results"/"phase14_16_forensic_recovery"
PREV=ROOT/"results"/"phase10c_13_consolidated"
POLICIES=("FixedRank","Random","Feedback","DARC-Feedback")
FIELDS=("ProductName","RegisteredOwner","InstallDate","CurrentVersion","CurrentBuildNumber",
        "ComputerName","Current","Bias","ActiveTimeBias","StandardBias","DaylightBias",
        "StandardName","DaylightName","TimeZoneKeyName","ShutdownTime")
FSET={f.casefold() for f in FIELDS}
UTC=dt.timezone.utc

def stable(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(",",":"))
def shaobj(x):return hashlib.sha256(stable(x).encode()).hexdigest()
def read(path):return json.loads(path.read_text(encoding="utf-8-sig"))
def write(path,x):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+".tmp");tmp.write_text(json.dumps(x,indent=2,ensure_ascii=True,allow_nan=False)+"\n",encoding="utf-8");tmp.replace(path)
def frozen(path,x):
    if path.exists():
        if read(path)!=x:raise RuntimeError("Frozen input/configuration changed: "+str(path))
    else:write(path,x)
def write_csv(path,rows,fields=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    fields=fields or list(dict.fromkeys(k for row in rows for k in row))
    tmp=path.with_name(path.name+".tmp")
    def cell(x):
        if isinstance(x,(list,dict)):x=stable(x)
        if isinstance(x,str) and x.lstrip().startswith(("=","+","-","@","\t","\r")):return "'"+x
        return x
    with tmp.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for row in rows:w.writerow({k:cell(row.get(k,"")) for k in fields})
    tmp.replace(path)
def jsonl(path,rows):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        for row in rows:f.write(stable(row)+"\n")
    tmp.replace(path)
def read_jsonl(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8-sig").splitlines() if x.strip()]
def normpath(x):
    return str(x or "").replace("\\","/").strip("/").casefold()
def keyparts(x):
    return [v for v in re.split(r"[\\/]+",str(x or "").casefold()) if v]
def typ(v):
    if isinstance(v,(str,int,bool)) or (type(v) is float and math.isfinite(v)):return stable([type(v).__name__,v])
    return None
def scalar(v):
    return typ(v) is not None and (not isinstance(v,str) or bool(v.strip())) and not isinstance(v,bool)
def signed_dword(v):
    if type(v) is not int or not -(2**31)<=v<2**32:return None
    return v-2**32 if v>=2**31 else v
def hap(rec,hive):
    # Only exact active-path pattern; no repair, backup, shadow copy, or nested profiles.
    return normpath(rec["source_path"])==f"windows/system32/config/{hive}"
def group(rec):
    h=str(rec.get("sha256") or "").lower()
    return h if re.fullmatch(r"[0-9a-f]{64}",h) else "artifact:"+str(rec["artifact_id"])
def data(rec):
    try:
        x=json.loads(rec["data_json"])
        return x if isinstance(x,dict) else {}
    except (TypeError,ValueError):return {}
def field(rec):
    return str(rec.get("parsed",{}).get("value_name","")).casefold()
def key(rec):
    return keyparts(rec.get("parsed",{}).get("key_path"))
def val(rec):return rec.get("parsed",{}).get("value")

def route(q):
    """Generic question routing, not answer-key guided. Compound OS info stays partial."""
    q=q.casefold()
    # Compound fields must not be collapsed into a scalar.
    if re.search(r"installed os information|os information in detail|operating system information in detail",q):return "os_detail"
    if re.search(r"\b(?:operating system|os)\b.*(?:used|name|version)|what.*operating system",q) and not re.search(r"accounts|install date|detail|owner",q):return "os_name"
    if re.search(r"(?:install(?:ation)? date|when was .*install)",q) and not re.search(r"application|program|look@lan|software|setup",q):return "os_install"
    if re.search(r"time\s*zone|timezone",q) and not re.search(r"timestamp.*convert|all timestamp",q):return "timezone"
    if re.search(r"registered owner",q) and not re.search(r"install date|os information|operating system information|and",q):return "owner"
    if re.search(r"computer (?:account )?name|what.*hostname",q) and not re.search(r"and|account.*count",q):return "hostname"
    if re.search(r"last (?:recorded )?(?:computer )?shutdown",q) and not re.search(r"system on/off|logon|and",q):return "shutdown"
    return "unsupported"

NEEDED={
 "os_name":["ProductName"],"os_install":["InstallDate"],
 "timezone":["TimeZoneKeyName","StandardName","DaylightName","Bias","ActiveTimeBias","StandardBias","DaylightBias"],
 "owner":["RegisteredOwner"],"hostname":["ComputerName"],"shutdown":["ShutdownTime"],
 "os_detail":["ProductName","InstallDate","RegisteredOwner","CurrentVersion","CurrentBuildNumber"],
 "unsupported":[]}

def scan(conn):
    cols={x[1] for x in conn.execute("PRAGMA table_info(artifacts)")}
    volume="a.volume_id" if "volume_id" in cols else "''"
    sql=f"""SELECT e.evidence_id,e.artifact_id,e.event_type,e.locator,e.data_json,
                  a.source_path,a.sha256,{volume} AS volume_id
           FROM evidence e JOIN artifacts a ON e.artifact_id=a.artifact_id
           WHERE e.event_type='registry_value'"""
    found=[];n=0;malformed=0
    for row in conn.execute(sql):
        n+=1;rec=dict(row);obj=data(rec)
        if not obj:malformed+=1;continue
        if str(obj.get("value_name","")).casefold() in FSET:
            rec["parsed"]=obj;found.append(rec)
        if n%200000==0:print("  registry records scanned:",n,flush=True)
    target_count=len(found)
    # Inventory all hive artifact paths, even a hive that yielded no matching field.
    # These markers are not evidence records and cannot support any fact.
    for row in conn.execute(f"SELECT a.artifact_id,a.source_path,a.sha256,{volume} AS volume_id FROM artifacts a"):
        rec=dict(row)
        if hap(rec,"software") or hap(rec,"system"):
            rec["parsed"]={}
            found.append(rec)
    return found,{"registry_records_scanned":n,"malformed_or_empty":malformed,
                  "target_field_records":target_count,"active_hive_artifact_markers":len(found)-target_count}

def source_scope(reg,hive):
    rs=[x for x in reg if hap(x,hive)]
    # Distinct physical hive identity and volume must be resolved, not just
    # same-name or equal bytes. No arbitrary selection if multiple candidates.
    ids={(x["artifact_id"],str(x.get("volume_id",""))) for x in rs}
    if len(ids)!=1:
        return None,("active_"+hive+"_missing" if not ids else "multiple_active_"+hive+"_hives"),[]
    return next(iter(ids)),None,rs

def pick(rs,f,match=lambda rec: True):
    candidates=[x for x in rs if field(x)==f.casefold() and match(x)]
    def binary(v):
        return isinstance(v,list) and len(v)==8 and all(type(y) is int and 0<=y<=255 for y in v)
    usable=[x for x in candidates if scalar(val(x)) or (f.casefold()=="shutdowntime" and binary(val(x)))]
    values={stable(["bytes",val(x)]) if isinstance(val(x),list) else typ(val(x)) for x in usable}
    if len(values)!=1 or len(usable)!=len(candidates):
        return None,("missing" if not candidates else "conflicting_or_invalid"),candidates
    # Equal typed values, all provenance preserved.
    return val(usable[0]),None,usable

def fact(name,value,records,interpretation="parsed_field"):
    return {"field":name,"value":value,"interpretation":interpretation,
            "evidence_ids":list(dict.fromkeys(x["evidence_id"] for x in records)),
            "distinct_content_groups":len({group(x) for x in records}),
            "source_artifact_ids":list(dict.fromkeys(x["artifact_id"] for x in records))}

def conv_install(value,rs):
    # Legacy DWORD Unix seconds only; no assumption about local historical timezone.
    if type(value) is not int or not 0<value<2**32:return None
    if not all(x["parsed"].get("value_type")==4 for x in rs):return None
    try:
        stamp=dt.datetime.fromtimestamp(value,UTC)
        return stamp.isoformat() if 1970<=stamp.year<=2106 else None
    except (OverflowError,OSError,ValueError):return None

def conv_shutdown(value,rs):
    # Strict REG_BINARY eight-byte little-endian FILETIME. The parsed JSON may
    # encode bytes as an array; other encodings are not guessed.
    if not all(x["parsed"].get("value_type")==3 for x in rs):return None
    if not isinstance(value,list) or len(value)!=8 or any(type(x) is not int or not 0<=x<=255 for x in value):return None
    ticks=int.from_bytes(bytes(value),"little")
    try:
        stamp=dt.datetime(1601,1,1,tzinfo=UTC)+dt.timedelta(microseconds=ticks//10)
        if not 1970<=stamp.year<=2106:return None
        # Precision truncation below a microsecond is explicit.
        return stamp.isoformat()
    except (OverflowError,ValueError):return None

def software_field(reg,name):
    _,err,rs=source_scope(reg,"software")
    if err:return None,err,[]
    return pick(rs,name,lambda x:len(key(x))<=4 and key(x)[-3:]==["microsoft","windows nt","currentversion"])

def system_scope(reg):
    _,err,rs=source_scope(reg,"system")
    if err:return None,err,[],[]
    current,err,sel=pick(rs,"Current",lambda x:len(key(x))<=2 and key(x)[-1:]==["select"])
    if err or type(current) is not int or not 1<=current<=999:
        return None,"active_controlset_not_resolved",rs,sel
    if not all(x["parsed"].get("value_type")==4 for x in sel):
        return None,"invalid_select_current_type",rs,sel
    return f"controlset{current:03d}",None,rs,sel

def exact_controlset(rec,cs,tail):
    k=key(rec)
    return len(tail)+1<=len(k)<=len(tail)+2 and k[-len(tail):]==tail and k[-len(tail)-1]==cs

def system_field(reg,name,tail):
    cs,err,rs,sel=system_scope(reg)
    if err:return None,err,[],sel
    v,err,records=pick(rs,name,lambda x:exact_controlset(x,cs,tail))
    return v,err,records,sel

def result(question,reg):
    kind=route(question)
    facts=[];issues=[];answer="";complete=False
    if kind=="unsupported":
        return {"route":kind,"status":"UNSUPPORTED_ROUTE","answer":"","facts":[],"issues":["No safe typed extractor for this question class"]}
    def soft(name,convert=False):
        v,err,rs=software_field(reg,name)
        if err:issues.append(name+":"+err);return None
        if convert:
            stamp=conv_install(v,rs)
            facts.append(fact(name,v,rs))
            if stamp is None:issues.append(name+":unsupported_timestamp_encoding");return None
            facts.append(fact(name+"_UTC",stamp,rs,"DWORD_Unix_seconds_UTC"));return stamp
        facts.append(fact(name,v,rs));return v
    def syst(name,tail,convert=False):
        v,err,rs,sel=system_field(reg,name,tail)
        if err:issues.append(name+":"+err);return None
        all_rs=sel+rs
        if convert:
            stamp=conv_shutdown(v,rs)
            facts.append(fact(name,v,all_rs))
            if stamp is None:issues.append(name+":unsupported_timestamp_encoding");return None
            facts.append(fact(name+"_UTC",stamp,all_rs,"FILETIME_UTC_microsecond_truncation"));return stamp
        facts.append(fact(name,v,all_rs,"selected_controlset_parsed_field"));return v
    if kind in ("os_name","owner"):
        v=soft("ProductName" if kind=="os_name" else "RegisteredOwner")
        if isinstance(v,str):answer=v;complete=True
        elif v is not None:issues.append("unexpected_scalar_type")
    elif kind=="os_install":
        v=soft("InstallDate",True)
        if v:answer=v;complete=True
    elif kind=="hostname":
        v=syst("ComputerName",["control","computername","computername"])
        if isinstance(v,str):answer=v;complete=True
    elif kind=="shutdown":
        v=syst("ShutdownTime",["control","windows"],True)
        if v:answer=v;complete=True
    elif kind=="os_detail":
        for name in NEEDED[kind]:
            soft(name,name=="InstallDate")
        # "in detail" is open-ended; don't call extraction exhaustive.
        issues.append("Open-ended OS details; evidence-derived fields only")
    elif kind=="timezone":
        for n in NEEDED["timezone"]:
            syst(n,["control","timezoneinformation"])
        by={x["field"]:x for x in facts}
        # Current offset, not a claim about offset at any historical event.
        if "ActiveTimeBias" in by:
            bias=signed_dword(by["ActiveTimeBias"]["value"])
            if bias is not None and -1440<bias<1440:
                offset=-bias; sign="+" if offset>=0 else "-"
                text=f"UTC{sign}{abs(offset)//60:02d}:{abs(offset)%60:02d}"
                src=by["ActiveTimeBias"]
                facts.append({**src,"field":"Recorded_UTC_offset","value":text,
                              "interpretation":"negative_of_ActiveTimeBias_minutes"})
        # Avoid claiming DST state based solely on label or bias. Reference may
        # ask configured timezone, exact current DST or historical offset.
        issues.append("Timezone fields are reported; historical DST state and full answer not established.")
    return {"route":kind,"status":"TYPED_COMPLETE_CANDIDATE" if complete else ("TYPED_PARTIAL_FACTS" if facts else "ABSTAIN"),
            "answer":answer,"facts":facts,"issues":issues}

def audit_old(tasks,graphreg):
    rows=read_jsonl(PREV/"final_predictions.jsonl")
    expected={(t["benchmark_id"],policy) for t in tasks for policy in POLICIES}
    if len(rows)!=len(expected) or {(x["question_id"],x["policy"]) for x in rows}!=expected:
        raise RuntimeError("Prior 120 prediction grid is incomplete")
    qmap={x["benchmark_id"]:x for x in tasks}
    count=collections.Counter();out=[]
    for x in rows:
        qid=x["question_id"];t=qmap[qid];dr=x["draft"];ver=x["verification"]
        raw=dr.get("raw_response")
        if not dr.get("schema_valid"):reason="draft_invalid_schema"
        elif dr.get("status")!="ANSWER":
            if isinstance(raw,dict) and raw.get("status")=="ANSWER":reason="model_answer_without_valid_nonempty_citation"
            else:reason="model_reported_abstain"
        elif not ver.get("semantic_gate"):reason="verifier_"+str(ver.get("reason","unknown"))
        else:reason="strict_accepted"
        count[(x["policy"],reason)]+=1
        selected=set(x["selected_ids"]);routekind=route(t["question"])
        # Exact typed fields and source-scope matches are diagnostic, not a gold retrieval set.
        allfacts=result(t["question"],graphreg[t["dataset"]])["facts"]
        support=set(i for f in allfacts for i in f["evidence_ids"])
        needles={n.casefold() for n in NEEDED[routekind]}
        exact=[r["evidence_id"] for r in graphreg[t["dataset"]] if field(r) in needles]
        out.append({"question_id":qid,"dataset":t["dataset"],"policy":x["policy"],
                    "route":routekind,"draft_status":dr["status"],"terminal_reason":reason,
                    "records_shown":len(selected),"draft_schema_valid":dr.get("schema_valid"),
                    "model_reported_gaps":dr.get("gaps",[]),
                    "exact_target_name_records_in_full_graph":len(exact),
                    "exact_target_name_records_selected":len(selected&set(exact)),
                    "typed_fact_provenance_ids_full_graph":len(support),
                    "typed_fact_provenance_ids_selected":len(selected&support),
                    "typed_fact_provenance_all_selected":bool(support and support<=selected)})
    return out,[{"policy":p,"reason":r,"count":n} for (p,r),n in sorted(count.items())]

def metric(rows,refs,dev):
    # Only score after frozen question-only outputs exist.
    import phase6_qa_pilot as p
    out=[]
    for x in rows:
        qid=x["question_id"];ref=refs[qid]["source_answer"]
        em,f1=p.lexical(x["answer"],ref)
        # lexical diagnostics only; never use reference to pick or correct typed values.
        out.append({"question_id":qid,"dataset":x["dataset"],"subset":"prior30" if qid in dev else "other61_exploratory",
                    "route":x["route"],"status":x["status"],"answer":x["answer"],"reference":ref,
                    "exact_match":em,"token_f1":f1,"facts":len(x["facts"]),
                    "citation_ids":list(dict.fromkeys(i for f in x["facts"] for i in f["evidence_ids"])),
                    "issues":x["issues"]})
    groups=[]
    for subset in ("ALL","prior30","other61_exploratory"):
        xx=[r for r in out if subset=="ALL" or r["subset"]==subset]
        n=len(xx);answered=[r for r in xx if r["status"]=="TYPED_COMPLETE_CANDIDATE"]
        groups.append({"subset":subset,"questions":n,"complete_candidates":len(answered),
            "partial_fact_questions":sum(r["status"]=="TYPED_PARTIAL_FACTS" for r in xx),
            "unsupported_routes":sum(r["status"]=="UNSUPPORTED_ROUTE" for r in xx),
            "other_abstentions":sum(r["status"]=="ABSTAIN" for r in xx),
            "exact_matches":sum(r["exact_match"] for r in xx),
            "exact_match_pct_all_questions":round(100*sum(r["exact_match"] for r in xx)/n,4) if n else None,
            "mean_token_f1_all_questions":round(sum(r["token_f1"] for r in xx)/n,6) if n else None,
            "exact_match_pct_among_complete_candidates":round(100*sum(r["exact_match"] for r in answered)/len(answered),4) if answered else None})
    return out,groups

def run():
    import phase6_qa_pilot as p
    tasks,packet=p.load_packet();dev={t["benchmark_id"] for t in tasks}
    prior=read(PREV/"phase10c_13_summary.json")
    if prior.get("status")!="CONSOLIDATED_DEVELOPMENT_COMPLETE":raise RuntimeError("Prior batch incomplete")
    priorcfg=read(PREV/"run_manifest.json")
    if priorcfg["packet_sha256"]!=packet["packet_sha256"]:raise RuntimeError("Phase 6 packet mismatch")
    complete=read(PREV/"run_complete.json")
    if not complete.get("complete") or complete.get("manifest_sha256")!=p.sha(PREV/"run_manifest.json"):
        raise RuntimeError("Prior batch completion manifest mismatch")
    # Project the full official question list once; answer values not supplied to extractor.
    reference_path=p.PRIVATE/"phase5"/"reference_source_snapshot.jsonl"
    refs0=read_jsonl(reference_path)
    projected=[{"benchmark_id":x["benchmark_id"],"dataset":x["dataset"],"question":x["source_question"].strip()} for x in refs0]
    del refs0
    if len(projected)!=91 or len({x["benchmark_id"] for x in projected})!=91:
        raise RuntimeError("Expected 91 official question IDs")
    if any(not str(x["question"]).strip() or x["dataset"] not in ("D1","D2") for x in projected):
        raise RuntimeError("Bad question packet")
    for t in tasks:
        if not any(t["benchmark_id"]==x["benchmark_id"] and t["question"]==x["question"] for x in projected):
            raise RuntimeError("Fixed and full question packets differ")
    paths=p.graph_paths();hashes={ds:p.sha(path) for ds,path in paths.items()}
    if hashes!=priorcfg["graph_sha256"]:raise RuntimeError("Prior graph hash mismatch")
    manifest={"script_sha256":p.sha(Path(__file__)),"graph_sha256":hashes,
              "prior_manifest_sha256":p.sha(PREV/"run_manifest.json"),
              "prior_predictions_sha256":p.sha(PREV/"final_predictions.jsonl"),
              "question_projection_sha256":shaobj(projected),
              "reference_snapshot_sha256":p.sha(reference_path),
              "mode":"posthoc_typed_development_remediation"}
    frozen(OUT/"manifest.json",manifest)
    frozen(OUT/"questions_only.json",projected)
    reg={};stats={};start=time.perf_counter()
    for ds,path in paths.items():
        print("SCANNING FULL REGISTRY",ds,flush=True)
        with contextlib.closing(p.ro(path)) as conn:
            reg[ds],stats[ds]=scan(conn)
            print(ds,stats[ds],flush=True)
    audit,counts=audit_old(tasks,reg)
    write_csv(OUT/"phase14_failure_audit.csv",audit)
    write_csv(OUT/"phase14_failure_counts.csv",counts)
    pred=[]
    for q in projected:
        x=result(q["question"],reg[q["dataset"]])
        pred.append({"question_id":q["benchmark_id"],"dataset":q["dataset"],**x})
        print(q["benchmark_id"],x["route"],x["status"],"facts",len(x["facts"]),flush=True)
    frozen(OUT/"phase15_typed_predictions.json",pred)
    for ds,path in paths.items():
        if p.sha(path)!=hashes[ds]:raise RuntimeError("Graph changed during remediation")
    # Evaluator-only: read unreviewed references AFTER prediction file frozen.
    if p.sha(reference_path)!=manifest["reference_snapshot_sha256"]:raise RuntimeError("Reference snapshot changed")
    refs={x["benchmark_id"]:x for x in read_jsonl(reference_path)}
    scores,metrics=metric(pred,refs,dev)
    write_csv(OUT/"phase16_lexical_diagnostics.csv",scores)
    write_csv(OUT/"phase16_comparison.csv",metrics)
    jsonl(OUT/"typed_fact_provenance.jsonl",[{"question_id":x["question_id"],"dataset":x["dataset"],**f} for x in pred for f in x["facts"]])
    # Provide an additional reviewer worksheet, never fill review judgments.
    review=ROOT/"analyst_review"/"phase14_16_forensic_recovery"
    sheet=review/"typed_answer_review.csv"
    if not sheet.exists():
        write_csv(sheet,[{**r,"reviewer_semantic_label":"","reviewer_citation_label":"",
                         "raw_artifact_checked":"","reviewer_rationale":""} for r in scores if r["facts"]])
    summary={"status":"READ_ONLY_DEVELOPMENT_REMEDIATION_COMPLETE","llm_calls":0,
             "prior_120_failure_counts":counts,"graph_inventory":stats,
             "prior_fixed_questions":len(dev),"full_official_questions":len(pred),
             "typed_outcomes":metrics,
             "typed_routes":dict(collections.Counter(x["route"] for x in pred)),
             "scope_issues":dict(collections.Counter(i for x in pred for i in x["issues"])),
             "review_sheet":str(sheet),"independent_review_completed":False,
             "semantic_accuracy_measured":False,"held_out_evaluation":False,
             "elapsed_s_excluding_initial_hashes":round(time.perf_counter()-start,3),
             "notes":["Failure attribution is descriptive, not a causal diagnosis.",
                       "Questions were exposed in earlier development; other61 is NOT held-out.",
                       "Full graph scan and prior 8-record budgets are unmatched; do not claim matched-budget superiority.",
                       "Typed source-path, key-path, registry field and active controlset checks use parsed data only. No raw hive reparse.",
                       "Only narrow scalar routes may produce complete candidates; open-ended, multi-fact and unsupported questions remain partial or abstain.",
                       "Registry timestamp conversions only for explicitly recognized encodings; UTC is not historical local time.",
                       "Exact match and token F1 against unreviewed references are lexical diagnostics, not forensic semantic accuracy.",
                       "No threshold tuning or answer-key-driven selection. Do not merge these diagnostics with independent test results."]}
    write(OUT/"phase14_16_summary.json",summary)
    print(json.dumps(summary,indent=2),flush=True)
    print("PHASE 14–16 COMPLETE",flush=True)

def selftest():
    def rec(i,hive,k,name,v,t=1,aid=None,path=None):
        x={"evidence_id":str(i),"artifact_id":aid or hive,"event_type":"registry_value",
           "source_path":path or f"WINDOWS/system32/config/{hive}",
           "sha256":"a"*64,"volume_id":"PC","locator":k+"/"+name}
        x["parsed"]={"key_path":k,"value_name":name,"value_type":t,"value":v}
        x["data_json"]=stable(x["parsed"]);return x
    prefix=r"HIVE\Microsoft\Windows NT\CurrentVersion"
    active=rec(1,"software",prefix,"ProductName","Synthetic OS")
    backup=rec(2,"software",prefix,"ProductName","Wrong",aid="backup",path="Windows/repair/software")
    select=rec(3,"system",r"HIVE\Select","Current",1,4)
    host=rec(4,"system",r"HIVE\ControlSet001\Control\ComputerName\ComputerName","ComputerName","HOST-A")
    other=rec(5,"system",r"HIVE\ControlSet002\Control\ComputerName\ComputerName","ComputerName","HOST-B")
    install=rec(6,"software",prefix,"InstallDate",1092955707,4)
    assert result("What operating system was used on the computer?",[active,backup])["answer"]=="Synthetic OS"
    assert result("What is the computer account name?",[select,host,other])["answer"]=="HOST-A"
    assert result("What is the computer account name?",[host,other])["status"]=="ABSTAIN"
    assert result("What operating system was used?",[active,rec(7,"software",prefix,"ProductName","Other",aid="second")])["status"]=="ABSTAIN"
    assert result("When was the install date?",[install])["answer"]=="2004-08-19T22:48:27+00:00"
    assert result("What is the registered owner?",[active])["status"]=="ABSTAIN"
    assert route("Explain installed OS information in detail. (OS name, install date, registered owner…)")=="os_detail"
    assert result("List application execution logs.",[host])["status"]=="UNSUPPORTED_ROUTE"
    stamp=dt.datetime(2004,8,27,15,46,33,tzinfo=UTC)
    ticks=int((stamp-dt.datetime(1601,1,1,tzinfo=UTC)).total_seconds())*10_000_000
    shutdown=rec(8,"system",r"HIVE\ControlSet001\Control\Windows","ShutdownTime",list(ticks.to_bytes(8,"little")),3)
    assert result("When was the last recorded computer shutdown date/time?",[select,shutdown])["answer"]==stamp.isoformat()
    assert signed_dword(2**32-60)==-60
    print("PASS: typed scalar scope, backup exclusion, selected controlset, multi-hive abstention, UTC conversion, unsupported routes. Synthetic only.",flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",nargs="?",default="all",choices=("all","selftest"))
    a=parser.parse_args();selftest()
    if a.command=="all":run()
if __name__=="__main__":main()
