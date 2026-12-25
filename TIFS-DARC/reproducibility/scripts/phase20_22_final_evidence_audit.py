#!/usr/bin/env python3
r"""Final source-evidence census, registry reconciliation and review readiness.
Run on Windows: python -u phase20_22_final_evidence_audit.py all
Requires phase17_19_raw_provenance.py and its completed outputs.
Reuses 54 prior checked artifact checkpoints only after validating image and
graph fingerprints; re-extracts the remaining eligible artifacts read-only.
No LLMs; no automatic human labels; no modification of original graphs/images.
"""
import argparse, collections, contextlib, csv, hashlib, importlib, json, math
import os, re, sys, tempfile, time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"results"/"phase20_22_final_evidence_audit"
PREV=ROOT/"results"/"phase17_19_raw_provenance"
PHASE14=ROOT/"results"/"phase14_16_forensic_recovery"
PHASE10=ROOT/"results"/"phase10c_13_consolidated"

def load_module():
    global a
    import phase17_19_raw_provenance as a
    a.OUT=OUT

def type_code(v):
    """Strict aliases of documented Windows registry type names and numeric codes.
    No inference from the raw value or expected type."""
    if type(v) is int:return v if 0<=v<=11 else None
    if not isinstance(v,str):return None
    z=v.strip().casefold()
    if re.fullmatch(r"[0-9]+",z):
        n=int(z);return n if 0<=n<=11 else None
    if re.fullmatch(r"0x[0-9a-f]+",z):
        n=int(z,16);return n if 0<=n<=11 else None
    z=re.sub(r"[^a-z0-9]","",z)
    aliases={"none":0,"sz":1,"expandsz":2,"binary":3,"dword":4,"dwordlittleendian":4,
             "dwordbigendian":5,"link":6,"multisz":7,"resourcelist":8,
             "fullresourcedescriptor":9,"resourcerequirementslist":10,"qword":11,"qwordlittleendian":11}
    for prefix in ("registrytype","registryvalue","regtype","reg"):
        if z.startswith(prefix):z=z[len(prefix):];break
    return aliases.get(z)

def normalize_graph_type(obj):
    # Only explicit typed metadata; a generic "type" field is reported but
    # not accepted unless it expresses a recognized REG_* or RegistryType name.
    explicit=("value_type","registry_type","registry_value_type","data_type","type_name")
    found=[]
    for k in explicit:
        if k in obj:
            found.append((k,obj[k],type_code(obj[k])))
    if "type" in obj and isinstance(obj["type"],str) and re.match(r"(?i)^reg",obj["type"].strip()):
        found.append(("type",obj["type"],type_code(obj["type"])))
    valid={x[2] for x in found if x[2] is not None}
    if len(valid)>1:return None,"CONFLICTING_EXPLICIT_TYPES",found
    if len(valid)==1:
        if any(x[2] is None for x in found):return None,"UNRESOLVED_EXPLICIT_TYPE",found
        return next(iter(valid)),"EXPLICIT_NORMALIZED_TYPE",found
    return None,"MISSING_OR_UNRECOGNIZED_TYPE",found

def reconcile_value(raw,g,rt):
    # Keep value equality separate from the graph's explicit type.
    if isinstance(raw,dict) and raw.get("encoding")=="hex":
        import base64,binascii
        expected=raw.get("data","").casefold()
        try:
            if isinstance(g,list) and all(type(v) is int and 0<=v<=255 for v in g):
                value=bytes(g).hex()
            elif isinstance(g,dict):
                enc=str(g.get("encoding","")).casefold();payload=g.get("data")
                if enc=="hex" and isinstance(payload,str):value=bytes.fromhex(payload).hex()
                elif enc=="base64" and isinstance(payload,str):value=base64.b64decode(payload,validate=True).hex()
                else:return "UNRESOLVED_VALUE_ENCODING"
            elif isinstance(g,str):
                s=g.strip()
                if s.lower().startswith("0x"):s=s[2:]
                if re.fullmatch(r"(?:[0-9a-fA-F]{2})*",s):value=s.casefold()
                # Recognize separated literal hex bytes, not ambiguous decimal strings.
                elif re.fullmatch(r"[0-9a-fA-F]{2}(?:[ :\-][0-9a-fA-F]{2})+",s):value=re.sub(r"[ :\-]","",s).casefold()
                else:return "UNRESOLVED_VALUE_ENCODING"
            else:return "UNRESOLVED_VALUE_ENCODING"
        except (ValueError,binascii.Error):return "UNRESOLVED_VALUE_ENCODING"
        return "MATCH" if value==expected else "MISMATCH"
    if isinstance(raw,dict):return "UNRESOLVED_VALUE_ENCODING"
    if rt in (4,11) and type(raw) is int:
        if type(g) is int:value=g
        elif isinstance(g,str) and re.fullmatch(r"[+-]?[0-9]+",g.strip()):value=int(g.strip())
        elif isinstance(g,str) and re.fullmatch(r"0[xX][0-9a-fA-F]+",g.strip()):value=int(g.strip(),16)
        else:return "UNRESOLVED_VALUE_ENCODING"
        # Do not silently cast signed and unsigned values into agreement.
        if value==raw:return "MATCH"
        if rt in (4,11) and value%(2**(32 if rt==4 else 64))==raw%(2**(32 if rt==4 else 64)):
            return "SIGNEDNESS_EQUIVALENCE_ONLY"
        return "MISMATCH"
    if type(raw)!=type(g):return "UNRESOLVED_VALUE_ENCODING"
    return "MATCH" if raw==g else "MISMATCH"

def all_candidates(ds):
    with contextlib.closing(a.ro(a.graph(ds))) as c:
        cols={r[1] for r in c.execute("PRAGMA table_info(artifacts)")}
        required={"artifact_id","source_path","metadata_address","sha256"}
        if not required<=cols:raise RuntimeError("Missing required artifact provenance fields "+ds)
        vol="volume_id" if "volume_id" in cols else "'D1'"
        alloc="allocation_status" if "allocation_status" in cols else "'not_recorded'"
        size="size_bytes" if "size_bytes" in cols else "NULL"
        records=[dict(r) for r in c.execute(f"""SELECT artifact_id,source_path,sha256,metadata_address,
                     {vol} AS volume_id,{alloc} AS allocation_status,{size} AS size_bytes FROM artifacts ORDER BY artifact_id""")]
        types=collections.defaultdict(set)
        for row in c.execute("SELECT DISTINCT artifact_id,event_type FROM evidence"):types[row[0]].add(row[1])
    chosen=[];excluded=[]
    for x in records:
        x["dataset"]=ds
        if ds=="D1":x["volume_id"]="D1"
        reason=None
        if x["volume_id"] not in a.SOURCES[ds]:reason="unmapped_volume"
        elif not re.fullmatch(r"[0-9]+(?:-[0-9]+){0,2}",str(x["metadata_address"])):reason="unrecognized_metadata_address"
        elif not a.valid_hash(x["sha256"]):reason="missing_or_invalid_sha256"
        elif ds=="D2" and str(x["allocation_status"]).lower()!="allocated":reason="not_allocated_or_unknown"
        elif x["size_bytes"] is not None and (not isinstance(x["size_bytes"],int) or x["size_bytes"]>256*1024*1024):reason="size_limit"
        if reason:
            excluded.append({**x,"reason":reason});continue
        x["event_types"]=sorted(types[x["artifact_id"]])
        x["hive"]=None
        x["sample_family"]="eligible_census"
        chosen.append(x)
    for hive in ("software","system"):
        hits=[x for x in chosen if a.normpath(x["source_path"])==f"windows/system32/config/{hive}"]
        if len(hits)==1:hits[0]["hive"]=hive
    # Active hives first; deterministic order for everything else.
    chosen.sort(key=lambda x:(x["hive"] is None,x["artifact_id"]))
    return chosen,excluded

def prior_checkpoints():
    config=a.read(PREV/"manifest.json")
    summary=a.read(PREV/"phase17_19_summary.json")
    if summary.get("status")!="RAW_PROVENANCE_AUDIT_COMPLETE":raise RuntimeError("Prior raw audit incomplete")
    rows={}
    for path in sorted((PREV/"checkpoints").glob("*.json")):
        row=a.read(path)
        ar=row["artifact"];k=(ar["dataset"],ar["artifact_id"])
        if k in rows:raise RuntimeError("Duplicate prior checkpoint")
        rows[k]=row
    expected=sum(r["sampled"] for r in summary["artifact_hash_audit"])
    if len(rows)!=expected:raise RuntimeError("Prior checkpoint count does not match prior summary")
    return config,summary,rows

def same_source(old,new):
    keys=("dataset","artifact_id","source_path","sha256","metadata_address","volume_id","allocation_status","size_bytes","hive")
    return all(old.get(k)==new.get(k) for k in keys)

def reconcile_field(row):
    ds=row["dataset"];aid=row["artifact_id"];ids=row["graph_evidence_ids"]
    result={**row,"original_comparison":row["comparison"]}
    if row["raw_status"]!="OK":
        result["reconciled_comparison"]="RAW_FIELD_MISSING_OR_ERROR";return result
    if not ids:
        result["reconciled_comparison"]="GRAPH_FIELD_MISSING";return result
    rr=[]
    with contextlib.closing(a.ro(a.graph(ds))) as c:
        for eid in ids:
            r=c.execute("SELECT artifact_id,data_json FROM evidence WHERE evidence_id=?",(eid,)).fetchone()
            if not r or r["artifact_id"]!=aid:raise RuntimeError("Source scope or graph record changed")
            obj=json.loads(r["data_json"])
            if not isinstance(obj,dict):raise RuntimeError("Unexpected non-object registry record")
            gt,ts,meta=normalize_graph_type(obj);rt=row["raw_value_type"]
            v=reconcile_value(row["raw_value"],obj.get("value"),rt)
            rr.append({"evidence_id":eid,"explicit_type_metadata":meta,"graph_type":gt,"type_resolution":ts,
                       "type_match":gt==rt if gt is not None else None,"value_result":v,
                       "graph_keys":sorted(obj)})
    result["reconciliation_checks"]=rr
    if all(x["type_match"] is True and x["value_result"]=="MATCH" for x in rr):
        status="TYPE_AND_VALUE_MATCH"
    elif any(x["type_match"] is False or x["value_result"]=="MISMATCH" for x in rr):
        status="TYPE_OR_VALUE_MISMATCH"
    elif all(x["value_result"]=="MATCH" for x in rr):
        status="VALUE_MATCH_TYPE_UNRESOLVED"
    elif all(x["value_result"] in ("MATCH","SIGNEDNESS_EQUIVALENCE_ONLY") for x in rr):
        status="SIGNEDNESS_OR_TYPE_UNRESOLVED"
    else:status="ENCODING_OR_TYPE_UNRESOLVED"
    result["reconciled_comparison"]=status
    return result

def source_defined_claims(fields):
    """Prepare atomic claims backed by raw re-parsed fields, not NIST answers.
    These are review items, not independent evaluation labels."""
    rows=[]
    for i,x in enumerate(fields,1):
        if x["raw_status"]!="OK":continue
        rows.append({"claim_id":f"RAW-{i:03d}","dataset":x["dataset"],"artifact_id":x["artifact_id"],
                     "hive":x["hive"],"key_path":x["key_path"],"value_name":x["value_name"],
                     "raw_type":x.get("raw_value_type"),"raw_value":x.get("raw_value"),
                     "graph_evidence_ids":x.get("graph_evidence_ids"),"machine_reconciliation":x["reconciled_comparison"],
                     "reviewer_raw_value_verified":"","reviewer_graph_citation_entails":"","reviewer_rationale":""})
    return rows

def run(opt):
    if os.name!="nt":raise RuntimeError("Run all on the Windows ForensicAgent-TIFS workstation.")
    OUT.mkdir(parents=True,exist_ok=True)
    start=time.perf_counter();deadline=time.monotonic()+opt.max_minutes*60 if opt.max_minutes else float("inf")
    prior_cfg,prior_summary,prev=prior_checkpoints()
    gh={d:a.digest(a.graph(d)) for d in a.DATASETS}
    if gh!=prior_cfg["graph_sha256"]:raise RuntimeError("Graph hash mismatch relative to raw audit")
    # Actual WSL version/installation checks again before potentially lengthy work.
    versions={}
    for name,args in {"sleuthkit":["/usr/bin/icat","-V"],
                      "python_registry":[opt.wsl_python,"-c","from Registry import Registry; import importlib.metadata; print(importlib.metadata.version('python-registry'))"]}.items():
        x=a.wsl(args,opt,capture_output=True,check=True,timeout=30)
        versions[name]=x.stdout.decode("utf-8",errors="replace").strip()
    if versions!=prior_cfg["versions"]:raise RuntimeError("Forensic tool versions changed; cannot mix prior checkpoint evidence")
    config={"script_sha256":a.digest(Path(__file__)),"prior_script_sha256":a.digest(Path(a.__file__)),
            "graph_sha256":gh,"prior_manifest_sha256":a.digest(PREV/"manifest.json"),
            "prior_sample_sha256":a.digest(PREV/"sample_manifest.json"),
            "prior_result_sha256":a.digest(PREV/"phase17_19_summary.json"),
            "distro":opt.distro,"wsl_python":opt.wsl_python,"versions":versions,"timeout":opt.timeout}
    if config["prior_script_sha256"]!=prior_cfg["script_sha256"]:raise RuntimeError("Phase17 script changed since prior audit")
    a.frozen(OUT/"manifest.json",config)
    rawpaths=[a.base(ds)/"raw"/name for ds in a.DATASETS for name in a.RAW_NAMES[ds]]
    rawstate={str(x):[x.stat().st_size,x.stat().st_mtime_ns] for x in rawpaths}
    images=a.image_integrity()
    prev_images=a.read(PREV/"phase17_image_integrity.json")
    def segment_hashes(s):return {(r["dataset"],r["filename"]):r["sha256"] for r in s["segments"]}
    if segment_hashes(images)!=segment_hashes(prev_images):raise RuntimeError("Raw images differ from prior audit")
    full=[];excluded=[]
    for ds in a.DATASETS:
        rr,ee=all_candidates(ds);full+=rr;excluded+=ee
    a.frozen(OUT/"eligible_census_manifest.json",full)
    a.table(OUT/"excluded_artifacts.csv",excluded,
            fields=None if excluded else ["dataset","artifact_id","reason"])
    worker=OUT/"registry_reparse_worker.py"
    a.frozen(OUT/"worker_fingerprint.json",{"sha256":hashlib.sha256(a.REPARSE.encode()).hexdigest()})
    worker.write_text(a.REPARSE,encoding="utf-8")
    allrows=[];allfields=[];reused=0;resumed=0;new=0
    with tempfile.TemporaryDirectory(dir=OUT,prefix="temporary_census_") as td:
        temp=Path(td)
        for i,art in enumerate(full,1):
            key=(art["dataset"],art["artifact_id"]);rid=a.h(a.stable(list(key)))
            cp=OUT/"checkpoints"/(rid+".json")
            if cp.exists():
                rec=a.read(cp)
                if not same_source(rec["artifact"],art):raise RuntimeError("Census checkpoint source changed")
                reused+=int(rec["origin"]=="prior_verified_sample");resumed+=1
            elif key in prev and same_source(prev[key]["artifact"],art) and prev[key]["artifact"]["status"]=="HASH_MATCH":
                # Prior bytes were extracted from the identical hash-pinned image.
                rec={**prev[key],"origin":"prior_verified_sample"}
                a.write(cp,rec);reused+=1
            else:
                if time.monotonic()>=deadline:
                    print("PAUSED: completed checkpoints saved; rerun same command.",flush=True);return
                row,fields=a.extract(art,temp,opt,worker)
                rec={"artifact":row,"fields":fields,"origin":"new_reextraction"}
                a.write(cp,rec);new+=1
            allrows.append({**rec["artifact"],"origin":rec["origin"]})
            allfields+=rec["fields"]
            if (i%20==0 or i==len(full) or art["hive"]):
                print(f"{i}/{len(full)} {art['dataset']} {rec['artifact']['status']} {rec['origin']}",flush=True)
    if rawstate!={str(x):[x.stat().st_size,x.stat().st_mtime_ns] for x in rawpaths}:
        raise RuntimeError("Raw segment size/modification time changed during audit")
    if {d:a.digest(a.graph(d)) for d in a.DATASETS}!=gh:raise RuntimeError("Graph changed during census")
    a.table(OUT/"phase20_artifact_census.csv",allrows)
    resolved=[reconcile_field(r) for r in allfields]
    a.table(OUT/"phase21_registry_reconciliation.csv",resolved,
            fields=None if resolved else ["dataset","artifact_id","reconciled_comparison"])
    transitions=collections.Counter((r["original_comparison"],r["reconciled_comparison"]) for r in resolved)
    a.table(OUT/"registry_comparison_transitions.csv",
            [{"original":k[0],"reconciled":k[1],"count":v} for k,v in sorted(transitions.items())],
            fields=["original","reconciled","count"])
    claims=source_defined_claims(resolved)
    review=ROOT/"analyst_review"/"phase20_22_final_evidence_audit"
    worksheet=review/"raw_backed_atomic_claim_review.csv"
    if not worksheet.exists():
        a.table(worksheet,claims,fields=None if claims else ["claim_id"])
    # Existing semantic review is a separate task; do not create reviewer names
    # or approve any labels. Preserve previous experiment evidence.
    old10=a.read(PHASE10/"phase10c_13_summary.json")
    old14=a.read(PHASE14/"phase14_16_summary.json")
    per=[]
    for ds in a.DATASETS:
        records=[r for r in allrows if r["dataset"]==ds];ee=[r for r in excluded if r["dataset"]==ds]
        counts=collections.Counter(r["status"] for r in records)
        per.append({"dataset":ds,"graph_artifacts":len(records)+len(ee),"eligible_audited":len(records),
                    "excluded":len(ee),"status_counts":dict(counts),
                    "hash_match_pct_eligible":round(100*counts["HASH_MATCH"]/len(records),4) if records else None,
                    "hash_match_pct_all_graph_artifacts":round(100*counts["HASH_MATCH"]/(len(records)+len(ee)),4) if records or ee else None,
                    "excluded_reasons":dict(collections.Counter(r["reason"] for r in ee))})
    summary={"status":"FINAL_EVIDENCE_AUDIT_COMPLETE","llm_calls":0,
             "raw_segments_verified":images["local_manifest_matches"],"D1_md5_match":images["D1_md5_match"],
             "D2_saved_publisher_sha1_matches":images["D2_saved_publisher_sha1_matches"],
             "eligible_artifact_census":per,"total_eligible":len(full),"total_excluded":len(excluded),
             "prior_sample_reused":reused,"new_reextractions_this_invocation":new,"checkpoints_resumed_this_invocation":resumed,
             "registry_reconciled_field_counts":dict(collections.Counter(x["reconciled_comparison"] for x in resolved)),
             "registry_fields":len(resolved),"raw_backed_atomic_claim_review_rows":len(claims),
             "raw_claim_review_sheet":str(worksheet),
             "qa_development_comparison":old10["matched_budget_comparison"],
             "typed_development_outcomes":old14["typed_outcomes"],
             "independent_analyst_validation":False,"independent_parser_validation":False,
             "semantic_answer_accuracy_measured":False,"held_out_evaluation":False,
             "decision":"SOURCE_INTEGRITY_EVIDENCE_ONLY_SEMANTIC_QA_VALIDATION_REQUIRED",
             "elapsed_s_this_invocation":round(time.perf_counter()-start,3),
             "notes":["Census includes all eligible graph artifacts, not all files in disk images. Excluded artifacts are counted separately.",
                      "Prior verified samples reused only with matching image digests, graph hashes, tool versions and artifact provenance.",
                      "Registry reconciliation uses explicit metadata and recognized encodings; missing graph type is never inferred from the raw value.",
                      "Signedness equivalence remains separate from exact typed field match. No reference answer values used.",
                      "Raw-backed atomic claim review items are not independent labels; same-parser raw reparse is not an independent parser.",
                      "Historical QA metrics remain post-hoc development results; no new QA accuracy or superiority is claimed.",
                      "Independent human validation and meaningful held-out claim/QA evaluation remain prerequisites for strong TIFS claims."]}
    a.write(OUT/"phase20_22_summary.json",summary)
    print(json.dumps(summary,indent=2),flush=True)
    print("FINAL EVIDENCE AUDIT COMPLETE",flush=True)

def selftest():
    assert type_code("REG_DWORD")==4
    assert type_code("RegDword")==4
    assert type_code("REG_DWORD_LITTLE_ENDIAN")==4
    assert type_code("REG_QWORD")==11 and type_code("REG_MULTI_SZ")==7
    assert type_code("string")==None
    assert normalize_graph_type({"value_type":"RegDword"})[0]==4
    assert normalize_graph_type({"value_type":"REG_SZ","data_type":"REG_DWORD"})[0] is None
    assert normalize_graph_type({"value":4})[0] is None
    assert normalize_graph_type({"type":"REG_SZ"})[0]==1
    assert reconcile_value(3,"0x3",4)=="MATCH"
    assert reconcile_value(2**32-60,-60,4)=="SIGNEDNESS_EQUIVALENCE_ONLY"
    assert reconcile_value({"encoding":"hex","data":"01ff"},{"encoding":"base64","data":"Af8="},3)=="MATCH"
    assert reconcile_value({"encoding":"hex","data":"01ff"},"01 FF",3)=="MATCH"
    assert reconcile_value("hello","HELLO",1)=="MISMATCH"
    assert reconcile_value(1,True,4)=="UNRESOLVED_VALUE_ENCODING"
    print("PASS: explicit registry type aliases, conflicting type abstention, exact value normalization, signedness separation. Synthetic only.",flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",nargs="?",default="all",choices=("all","selftest"))
    p.add_argument("--distro",default="Ubuntu")
    p.add_argument("--wsl-python",default="/home/abc/forensicagent-tifs-venv/bin/python")
    p.add_argument("--timeout",type=int,default=240)
    p.add_argument("--max-minutes",type=float,default=0,help="0 = unlimited; safe pause between artifact trials")
    args=p.parse_args()
    if args.timeout<30 or args.max_minutes<0:p.error("Invalid limits")
    selftest()
    if args.command=="all":
        load_module()
        run(args)
if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:
        print("Interrupted. Completed checkpoints retained.",file=sys.stderr);sys.exit(130)
