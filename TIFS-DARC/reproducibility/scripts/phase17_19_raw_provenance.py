#!/usr/bin/env python3
r"""Read-only raw-source integrity and provenance audit for ForensicAgent-TIFS.
Run from C:\ForensicAgent-TIFS:
    python -u phase17_19_raw_provenance.py all
Uses WSL Ubuntu, Sleuth Kit icat and the installed python-registry virtualenv.
Raw images are never mounted or executed; temporary extracted files are deleted
after hashing/re-parsing. No network, LLM or NIST reference answers.
The re-parse is a source-byte consistency check, not independent analyst truth.
"""
import argparse, collections, contextlib, csv, datetime as dt, hashlib
import html, json, os, re, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"results"/"phase17_19_raw_provenance"
DATASETS={"D1":"D1_NIST_Hacking","D2":"D2_NIST_DataLeakage"}
SOURCES={
 "D1":{"D1":("raw",63,[f"SCHARDT.{i:03d}" for i in range(1,9)])},
 "D2":{"PC_P1":("ewf",2048,["cfreds_2015_data_leakage_pc.E01"]),
       "PC_P2":("ewf",206848,["cfreds_2015_data_leakage_pc.E01"]),
       "RM1":("ewf",32,["cfreds_2015_data_leakage_rm#1.E01"]),
       "RM2":("ewf",128,["cfreds_2015_data_leakage_rm#2.E01"])}
}
RAW_NAMES={
 "D1":[f"SCHARDT.{i:03d}" for i in range(1,9)],
 "D2":[f"cfreds_2015_data_leakage_pc.E{i:02d}" for i in range(1,5)]+
      ["cfreds_2015_data_leakage_rm#1.E01","cfreds_2015_data_leakage_rm#2.E01","cfreds_2015_data_leakage_rm#3_type3.E01"]
}
# User-supplied NIST D1 reference checksum from the prior case documentation.
D1_MD5="aee4fcd9301c03b3b054623ca261959a"
SEED=42
FAMILIES={"registry":("registry_key","registry_value"),
          "prefetch":("prefetch","prefetch_execution_metadata"),
          "eventlog":("windows_event",),
          "browser":("browser_record","browser_legacy","browser_urls","browser_visits","browser_downloads"),
          "shortcuts":("shortcut","shortcut_metadata","jumplist_stream"),
          "usb":("usb_log_line",),"mail":("mail_container",),
          "presence":("artifact_presence",)}
FIELD_SET={"productname","registeredowner","installdate","currentversion","currentbuildnumber",
           "current","computername","shutdowntime","bias","activebias","activetimebias","standardbias",
           "daylightbias","standardname","daylightname","timezonekeyname"}

def stable(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(",",":"))
def h(s):return hashlib.sha256(s.encode()).hexdigest()
def digest(path,algo="sha256"):
    d=hashlib.new(algo)
    with path.open("rb") as f:
        for b in iter(lambda:f.read(8*1024*1024),b""):d.update(b)
    return d.hexdigest()
def read(path):return json.loads(path.read_text(encoding="utf-8-sig"))
def write(path,x):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+".tmp");tmp.write_text(json.dumps(x,indent=2,ensure_ascii=True,allow_nan=False)+"\n",encoding="utf-8");tmp.replace(path)
def frozen(path,x):
    if path.exists():
        if read(path)!=x:raise RuntimeError("Frozen inputs changed: "+str(path)+". Preserve old results; use a new directory.")
    else:write(path,x)
def table(path,rows,fields=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    fields=fields or list(dict.fromkeys(k for x in rows for k in x))
    tmp=path.with_name(path.name+".tmp")
    def safe(v):
        if isinstance(v,(list,dict)):v=stable(v)
        if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@","\t","\r")):return "'"+v
        return v
    with tmp.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for row in rows:w.writerow({k:safe(row.get(k,"")) for k in fields})
    tmp.replace(path)
def ro(path):
    if not path.is_file():raise FileNotFoundError(path)
    c=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True);c.row_factory=sqlite3.Row;c.execute("PRAGMA query_only=ON");return c
def base(ds):return ROOT/"datasets"/DATASETS[ds]
def graph(ds):return base(ds)/"processed"/"evidence_graph.sqlite"
def normpath(x):return str(x or "").replace("\\","/").strip("/").casefold()
def keypath(x):return str(x or "").replace("/","\\").strip("\\")
def valid_hash(x):return bool(re.fullmatch("[0-9a-f]{64}",str(x or "").lower()))
def wsl(args,options,**kw):
    return subprocess.run(["wsl.exe","-d",options.distro,"--exec",*map(str,args)],**kw)
def wpath(path,opt):
    r=wsl(["wslpath","-a","-u",str(path.resolve())],opt,capture_output=True,check=True,timeout=30)
    return r.stdout.decode("utf-8").strip()
def local_manifest(ds):
    path=base(ds)/"metadata"/"sha256_manifest.csv"
    with path.open(encoding="utf-8-sig",newline="") as f:
        rows=[{k.casefold():v for k,v in r.items()} for r in csv.DictReader(f)]
    result={}
    for r in rows:
        name=r.get("filename","");value=r.get("sha256","").lower()
        if not name or not valid_hash(value) or name in result:raise RuntimeError("Bad local image digest manifest "+ds)
        result[name]=value
    if any(name not in result for name in RAW_NAMES[ds]):raise RuntimeError("Missing expected segment in local manifest "+ds)
    return result

def publisher_sha1():
    # Read saved NIST HTML document only, not a new authenticated retrieval.
    path=base("D2")/"metadata"/"hash_values.html"
    if not path.exists():return {}
    text=html.unescape(re.sub(r"<[^>]+>"," ",path.read_text(encoding="utf-8-sig",errors="replace")))
    out={}
    for name in RAW_NAMES["D2"]:
        m=re.search(re.escape(name)+r"\s+([A-Fa-f0-9]{40})\b",text)
        if m:out[name]=m.group(1).lower()
    return out

def image_integrity():
    result=[];full=hashlib.md5();pub=publisher_sha1()
    for ds in DATASETS:
        expected=local_manifest(ds)
        for name in RAW_NAMES[ds]:
            path=base(ds)/"raw"/name
            print("HASHING",ds,name,flush=True)
            s256=hashlib.sha256();s1=hashlib.sha1();n=0
            with path.open("rb") as f:
                for chunk in iter(lambda:f.read(8*1024*1024),b""):
                    s256.update(chunk);s1.update(chunk);n+=len(chunk)
                    if ds=="D1":full.update(chunk)
            got=s256.hexdigest();sha1=s1.hexdigest();reference=pub.get(name) if ds=="D2" else None
            result.append({"dataset":ds,"filename":name,"bytes":n,"sha256":got,
                           "local_manifest_match":got==expected[name],"sha1":sha1,
                           "saved_publisher_sha1":reference,"saved_publisher_sha1_match":sha1==reference if reference else None})
    status={"segments":result,"D1_concat_md5":full.hexdigest(),"D1_reference_md5":D1_MD5,
            "D1_md5_match":full.hexdigest()==D1_MD5,
            "D2_saved_publisher_sha1_entries":len(pub),
            "D2_saved_publisher_sha1_matches":sum(r["saved_publisher_sha1_match"] is True for r in result),
            "local_manifest_matches":sum(r["local_manifest_match"] for r in result)}
    write(OUT/"phase17_image_integrity.json",status)
    if not status["D1_md5_match"] or any(not r["local_manifest_match"] or r["saved_publisher_sha1_match"] is False for r in result):
        raise RuntimeError("Raw image integrity mismatch: stop before extraction.")
    return status

def candidates(ds,per_family):
    with contextlib.closing(ro(graph(ds))) as c:
        columns={r[1] for r in c.execute("PRAGMA table_info(artifacts)")}
        if not {"artifact_id","source_path","sha256","metadata_address"}<=columns:
            raise RuntimeError("Missing provenance columns "+ds)
        vol="volume_id" if "volume_id" in columns else "'D1'"
        alloc="allocation_status" if "allocation_status" in columns else "'not_recorded'"
        size="size_bytes" if "size_bytes" in columns else "NULL"
        allrows=[dict(r) for r in c.execute(f"""SELECT artifact_id,source_path,sha256,metadata_address,
                         {vol} AS volume_id,{alloc} AS allocation_status,{size} AS size_bytes FROM artifacts""")]
        types=collections.defaultdict(set)
        for row in c.execute("SELECT DISTINCT artifact_id,event_type FROM evidence"):
            types[row[0]].add(row[1])
    eligible=[];excluded=collections.Counter()
    for x in allrows:
        x["dataset"]=ds
        if ds=="D1":x["volume_id"]="D1"
        if x["volume_id"] not in SOURCES[ds]:excluded["unmapped_volume"]+=1;continue
        if not re.fullmatch(r"[0-9]+(?:-[0-9]+){0,2}",str(x["metadata_address"])):excluded["unrecognized_metadata_address"]+=1;continue
        if not valid_hash(x["sha256"]):excluded["missing_or_invalid_sha256"]+=1;continue
        if ds=="D2" and str(x["allocation_status"]).lower()!="allocated":excluded["not_allocated_or_unknown"]+=1;continue
        if x["size_bytes"] is not None and (not isinstance(x["size_bytes"],int) or x["size_bytes"]>256*1024*1024):excluded["size_limit"]+=1;continue
        x["event_types"]=sorted(types[x["artifact_id"]])
        eligible.append(x)
    chosen={};active=[]
    for hive in ("software","system"):
        matched=[x for x in eligible if normpath(x["source_path"])==f"windows/system32/config/{hive}"]
        if len(matched)==1:
            x=matched[0];chosen[x["artifact_id"]]={**x,"sample_family":"active_hive", "hive":hive};active.append(hive)
        else:excluded[f"active_{hive}_candidate_count_{len(matched)}"]+=1
    # Deterministic family-stratified sample. Prefer distinct content within each
    # family, not random claims of representativeness. Include all selected hives.
    for family,event_types in FAMILIES.items():
        options=[x for x in eligible if set(x["event_types"])&set(event_types) and x["artifact_id"] not in chosen]
        options.sort(key=lambda x:h(f"{SEED}|{ds}|{family}|{x['artifact_id']}"))
        seen=set();n=0
        for x in options:
            if x["sha256"].lower() in seen:continue
            seen.add(x["sha256"].lower());chosen[x["artifact_id"]]={**x,"sample_family":family,"hive":None};n+=1
            if n>=per_family:break
    return list(chosen.values()),{"artifact_count":len(allrows),"eligible":len(eligible),
              "selected":len(chosen),"excluded_or_scope_diagnostics":dict(excluded),"active_hives_selected":active}

# Run under the existing WSL Python environment. Registry values are parsed
# from the newly re-extracted bytes, not copied from the evidence database.
REPARSE = r"""
import json,sys,importlib.metadata
from Registry import Registry
from pathlib import Path
from datetime import datetime
def encode(x):
    if isinstance(x,(bytes,bytearray)):return {"encoding":"hex","data":bytes(x).hex()}
    if isinstance(x,datetime):return {"encoding":"iso_datetime","data":x.isoformat()}
    if isinstance(x,(list,tuple)):return [encode(v) for v in x]
    if isinstance(x,(str,int,float,bool)) or x is None:return x
    return {"encoding":"unsupported_type","type":type(x).__name__}
def get(hive,key,name):
    try:
        v=hive.open(key).value(name)
        return {"key_path":key,"value_name":name,"value_type":int(v.value_type()),"value":encode(v.value()),"status":"OK"}
    except Exception as e:
        return {"key_path":key,"value_name":name,"status":"MISSING_OR_PARSE_ERROR","error_type":type(e).__name__}
h=Registry.Registry(sys.argv[1])
kind=sys.argv[2]
out=[]
if kind=="software":
    k=r"Microsoft\Windows NT\CurrentVersion"
    for n in ("ProductName","RegisteredOwner","InstallDate","CurrentVersion","CurrentBuildNumber"):out.append(get(h,k,n))
else:
    current=get(h,"Select","Current");out.append(current)
    if current["status"]=="OK" and current["value_type"]==4 and type(current["value"]) is int and 1<=current["value"]<=999:
        cs=f"ControlSet{current['value']:03d}"
        out.append(get(h,cs+r"\Control\ComputerName\ComputerName","ComputerName"))
        out.append(get(h,cs+r"\Control\Windows","ShutdownTime"))
        for n in ("Bias","ActiveTimeBias","StandardBias","DaylightBias","StandardName","DaylightName","TimeZoneKeyName"):
            out.append(get(h,cs+r"\Control\TimeZoneInformation",n))
print(json.dumps({"parser":importlib.metadata.version("python-registry"),"fields":out},ensure_ascii=True))
"""

TYPE_MAP={"reg_none":0,"reg_sz":1,"reg_expand_sz":2,"reg_binary":3,"reg_dword":4,
          "reg_dword_little_endian":4,"reg_dword_big_endian":5,"reg_link":6,
          "reg_multi_sz":7,"reg_qword":11,"reg_qword_little_endian":11,
          "reg_sz_type":1,"reg_dword_type":4}
def numeric_type(t):
    if type(t) is int and 0<=t<=11:return t
    if isinstance(t,str):
        x=t.strip().casefold()
        if x.isdecimal() and 0<=int(x)<=11:return int(x)
        return TYPE_MAP.get(x)
    return None

def compare_value(raw,g,raw_type):
    # Interpret only explicit, auditable representations. Unknown encodings
    # remain uncomparable, rather than being guessed to produce a match.
    if isinstance(raw,dict) and raw.get("encoding")=="hex":
        expected=raw["data"]
        if isinstance(g,list) and all(type(v) is int and 0<=v<=255 for v in g):
            return "MATCH" if bytes(g).hex()==expected else "MISMATCH"
        if isinstance(g,str):
            s=g.strip().lower()
            if s.startswith("0x"):s=s[2:]
            if len(s)%2==0 and re.fullmatch(r"[0-9a-f]*",s):
                return "MATCH" if s==expected else "MISMATCH"
        if isinstance(g,dict) and g.get("encoding")=="hex" and isinstance(g.get("data"),str):
            return "MATCH" if g["data"].lower()==expected else "MISMATCH"
        return "UNCOMPARABLE_ENCODING"
    if isinstance(raw,dict):return "UNCOMPARABLE_ENCODING"
    if raw_type in (4,11) and type(raw) is int and isinstance(g,str) and re.fullmatch(r"[0-9]+",g.strip()):
        return "MATCH" if raw==int(g.strip()) else "MISMATCH"
    return "MATCH" if type(raw)==type(g) and raw==g else "MISMATCH"

def graph_fields(ds,aid):
    out=[]
    with contextlib.closing(ro(graph(ds))) as c:
        for row in c.execute("SELECT evidence_id,locator,data_json FROM evidence WHERE artifact_id=? AND event_type='registry_value'",(aid,)):
            try:x=json.loads(row["data_json"])
            except (ValueError,TypeError):continue
            if not isinstance(x,dict) or str(x.get("value_name","")).casefold() not in FIELD_SET:continue
            out.append({**dict(row),"parsed":x})
    return out

def align_raw(ds,art,raw):
    graphrows=graph_fields(ds,art["artifact_id"])
    output=[]
    for f in raw["fields"]:
        target=keypath(f["key_path"]).casefold()
        matches=[]
        for r in graphrows:
            obj=r["parsed"];kp=keypath(obj.get("key_path")).casefold()
            # A parser root name may prefix the relative raw key; no arbitrary
            # suffix matches with multiple path components.
            valid=(kp==target or ("\\" in kp and kp.split("\\",1)[1]==target))
            if valid and str(obj.get("value_name","")).casefold()==f["value_name"].casefold():matches.append(r)
        row={"dataset":ds,"artifact_id":art["artifact_id"],"hive":art["hive"],
             "key_path":f["key_path"],"value_name":f["value_name"],"raw_status":f["status"],
             "raw_value_type":f.get("value_type"),"raw_value":f.get("value"),
             "graph_candidate_count":len(matches),"graph_evidence_ids":[r["evidence_id"] for r in matches],
             "graph_value_types":[r["parsed"].get("value_type") for r in matches],
             "graph_values":[r["parsed"].get("value") for r in matches]}
        if f["status"]!="OK":row["comparison"]="RAW_FIELD_MISSING_OR_ERROR"
        elif not matches:row["comparison"]="GRAPH_FIELD_MISSING"
        else:
            rt=f["value_type"];checks=[]
            for r in matches:
                x=r["parsed"];gt=numeric_type(x.get("value_type"))
                v=compare_value(f["value"],x.get("value"),rt)
                checks.append({"evidence_id":r["evidence_id"],"type_match":gt==rt if gt is not None else None,"value_match":v})
            row["per_record_checks"]=checks
            if all(x["type_match"] is True and x["value_match"]=="MATCH" for x in checks):
                row["comparison"]="TYPE_AND_VALUE_MATCH"
            elif any(x["type_match"] is False or x["value_match"]=="MISMATCH" for x in checks):
                row["comparison"]="TYPE_OR_VALUE_MISMATCH"
            else:row["comparison"]="ENCODING_OR_TYPE_UNRESOLVED"
        output.append(row)
    return output

def extract(art,temp,opt,reparse_path):
    ds=art["dataset"];fmt,offset,segments=SOURCES[ds][art["volume_id"]]
    dest=temp/"artifact.bin";start=time.perf_counter()
    args=["/usr/bin/icat","-i",fmt,"-o",str(offset)]
    args.extend(wpath(base(ds)/"raw"/n,opt) for n in segments)
    args.append(str(art["metadata_address"]))
    row={**art,"image_format":fmt,"partition_offset_sectors":offset,"image_segments":segments,"elapsed_s":None}
    parsed=[]
    try:
        with dest.open("wb") as f:
            proc=wsl(args,opt,stdout=f,stderr=subprocess.PIPE,timeout=opt.timeout)
        row["icat_exit_code"]=proc.returncode;row["stderr"]=proc.stderr.decode("utf-8",errors="replace")[:1000]
        if proc.returncode:row["status"]="EXTRACTION_FAILED";return row,parsed
        row["actual_bytes"]=dest.stat().st_size
        row["actual_sha256"]=digest(dest)
        row["status"]="HASH_MATCH" if row["actual_sha256"]==art["sha256"].lower() else "HASH_MISMATCH"
        if row["status"]=="HASH_MATCH" and art["hive"]:
            # Reparse exactly the verified extracted bytes. No active hive mounted.
            res=wsl([opt.wsl_python,wpath(reparse_path,opt),wpath(dest,opt),art["hive"]],opt,capture_output=True,timeout=opt.timeout)
            if res.returncode:
                row["reparse_status"]="FAILED";row["reparse_stderr"]=res.stderr.decode("utf-8",errors="replace")[:1000]
            else:
                try:
                    raw=json.loads(res.stdout.decode("utf-8"))
                    parsed=align_raw(ds,art,raw)
                    row["reparse_status"]="OK";row["reparse_parser_version"]=raw["parser"]
                except (ValueError,UnicodeError,KeyError,TypeError) as exc:
                    row["reparse_status"]="FAILED";row["reparse_stderr"]="Invalid reparse output: "+type(exc).__name__
    except subprocess.TimeoutExpired:
        row["status"]="TIMEOUT"
    finally:
        row["elapsed_s"]=round(time.perf_counter()-start,4)
        dest.unlink(missing_ok=True)
    return row,parsed

def run(opt):
    if os.name!="nt":raise RuntimeError("Run all on the Windows ForensicAgent-TIFS workstation. selftest works elsewhere.")
    OUT.mkdir(parents=True,exist_ok=True)
    # Validate previous graph hashes before reading any files.
    old=read(ROOT/"results"/"phase10c_13_consolidated"/"run_manifest.json")
    gh={d:digest(graph(d)) for d in DATASETS}
    if gh!=old["graph_sha256"]:raise RuntimeError("Graph hash mismatch relative to prior batch")
    t0=time.perf_counter()
    print("Checking WSL forensic tools and registry parser",flush=True)
    versions={}
    for key,args in {"sleuthkit":["/usr/bin/icat","-V"],
                     "python_registry":[opt.wsl_python,"-c","from Registry import Registry; import importlib.metadata; print(importlib.metadata.version('python-registry'))"]}.items():
        x=wsl(args,opt,capture_output=True,timeout=30,check=True)
        versions[key]=x.stdout.decode("utf-8",errors="replace").strip()
    config={"script_sha256":digest(Path(__file__)),"graph_sha256":gh,
            "distro":opt.distro,"wsl_python":opt.wsl_python,"per_family":opt.per_family,
            "timeout":opt.timeout,"versions":versions,
            "local_manifests":{d:digest(base(d)/"metadata"/"sha256_manifest.csv") for d in DATASETS},
            "seed":SEED,"selection":"deterministic stratified allocated/eligible artifacts plus active hives"}
    frozen(OUT/"manifest.json",config)
    rawpaths=[base(ds)/"raw"/name for ds in DATASETS for name in RAW_NAMES[ds]]
    rawstate={str(path):[path.stat().st_size,path.stat().st_mtime_ns] for path in rawpaths}
    image=image_integrity()
    sample=[];inventory={}
    for ds in DATASETS:
        rr,inventory[ds]=candidates(ds,opt.per_family);sample+=rr
    frozen(OUT/"sample_manifest.json",sample)
    reparse_path=OUT/"registry_reparse_worker.py"
    if reparse_path.exists() and reparse_path.read_text(encoding="utf-8")!=REPARSE:
        raise RuntimeError("Worker changed")
    reparse_path.write_text(REPARSE,encoding="utf-8")
    rows=[];fields=[]
    with tempfile.TemporaryDirectory(dir=OUT,prefix="temporary_raw_") as td:
        temp=Path(td)
        for i,art in enumerate(sample,1):
            rid=h(stable([art["dataset"],art["artifact_id"]]))
            ckpt=OUT/"checkpoints"/(rid+".json")
            if ckpt.exists() and not opt.retry_failed:
                x=read(ckpt);row,ff=x["artifact"],x["fields"]
            elif ckpt.exists() and read(ckpt)["artifact"]["status"]=="HASH_MATCH" and read(ckpt)["artifact"].get("reparse_status") not in ("FAILED",):
                x=read(ckpt);row,ff=x["artifact"],x["fields"]
            else:
                row,ff=extract(art,temp,opt,reparse_path)
                write(ckpt,{"artifact":row,"fields":ff})
            rows.append(row);fields+=ff
            print(f"{i}/{len(sample)} {art['dataset']} {art['sample_family']} {row['status']} {row.get('reparse_status','')}",flush=True)
    for ds in DATASETS:
        if digest(graph(ds))!=gh[ds]:raise RuntimeError("Graph changed during experiment")
    if rawstate!={str(path):[path.stat().st_size,path.stat().st_mtime_ns] for path in rawpaths}:
        raise RuntimeError("A raw image segment changed size or modification time during this audit")
    table(OUT/"phase18_raw_hash_audit.csv",rows)
    table(OUT/"phase19_registry_field_audit.csv",fields,
          fields=None if fields else ["dataset","artifact_id","comparison"])
    per=[]
    for ds in DATASETS:
        xx=[x for x in rows if x["dataset"]==ds]
        cc=collections.Counter(x["status"] for x in xx)
        per.append({"dataset":ds,"sampled":len(xx),"status_counts":dict(cc),
                    "hash_match_pct_all_sampled":round(100*cc["HASH_MATCH"]/len(xx),4) if xx else None,
                    "hive_reparse_statuses":{x["hive"]:x.get("reparse_status","NOT_RUN") for x in xx if x["hive"]}})
    summary={"status":"RAW_PROVENANCE_AUDIT_COMPLETE","llm_calls":0,
             "image_segments_checked":len(image["segments"]),"local_manifest_matches":image["local_manifest_matches"],
             "D1_md5_match":image["D1_md5_match"],"D2_saved_publisher_sha1_entries":image["D2_saved_publisher_sha1_entries"],
             "D2_saved_publisher_sha1_matches":image["D2_saved_publisher_sha1_matches"],
             "sampling_inventory":inventory,"artifact_hash_audit":per,
             "reparsed_field_counts":dict(collections.Counter(x["comparison"] for x in fields)),
             "reparsed_fields":len(fields),"elapsed_s":round(time.perf_counter()-t0,3),
             "raw_images_written":False,"independent_analyst_validation":False,
             "independent_parser_validation":False,"semantic_answer_accuracy_measured":False,
             "notes":["Digest comparisons against the local recorded manifest and saved NIST documentation, not a newly authenticated download.",
                      "Artifact sample is deterministic and purposive; not a population-level estimate.",
                      "No deleted, unknown-allocation D2, or RM3 claims. D1 allocation status is not recorded in this graph.",
                      "Direct icat output hashes compare recovered bytes to original extracted artifact hashes; hash mismatches or extraction errors are retained.",
                      "Registry reparse uses python-registry and may be the same parser as original; not an independent parser validation.",
                      "Field comparison is explicit type/value equivalence, not forensic semantic answer correctness.",
                      "No answer keys accessed. Raw-source fields may be private; share only the summary initially."]}
    write(OUT/"phase17_19_summary.json",summary)
    print(json.dumps(summary,indent=2),flush=True);print("PHASE 17–19 COMPLETE",flush=True)

def selftest():
    assert numeric_type("REG_DWORD")==4 and numeric_type("4")==4 and numeric_type("unknown") is None
    assert compare_value({"encoding":"hex","data":"010200ff"},[1,2,0,255],3)=="MATCH"
    assert compare_value({"encoding":"hex","data":"0102"},"0x0102",3)=="MATCH"
    assert compare_value({"encoding":"hex","data":"0102"},"unrecognized bytes",3)=="UNCOMPARABLE_ENCODING"
    assert compare_value(1,"1",4)=="MATCH" and compare_value(1,True,4)=="MISMATCH"
    assert normpath(r"WINDOWS\system32\config\SYSTEM")=="windows/system32/config/system"
    compile(REPARSE,"registry_reparse_worker.py","exec")
    print("PASS: scoped path normalization, registered type/value representation comparisons, worker compilation. Synthetic only.",flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",nargs="?",default="all",choices=("all","selftest"))
    parser.add_argument("--distro",default="Ubuntu")
    parser.add_argument("--wsl-python",default="/home/abc/forensicagent-tifs-venv/bin/python")
    parser.add_argument("--per-family",type=int,default=4)
    parser.add_argument("--timeout",type=int,default=240)
    parser.add_argument("--retry-failed",action="store_true")
    opt=parser.parse_args()
    if not 1<=opt.per_family<=20 or opt.timeout<30:parser.error("Invalid sample or timeout")
    selftest()
    if opt.command=="all":run(opt)
if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:
        print("Interrupted. Completed checkpoints preserved.",file=sys.stderr);sys.exit(130)
