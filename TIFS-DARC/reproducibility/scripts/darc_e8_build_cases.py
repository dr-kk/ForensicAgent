#!/usr/bin/env python3
"""D4/D5 read-only graph projection for DARC E8. Run in Ubuntu WSL.
Uses Sleuth Kit, stdlib, optional python-registry and tshark. No answers.
The graph is a bounded parsed projection, not an exhaustive disk examination.
"""
import argparse, csv, hashlib, json, os, re, shutil, sqlite3, subprocess
import tempfile, time, zipfile, resource
from pathlib import Path
from collections import Counter
from contextlib import closing

ROOT=Path("/mnt/d/ForensicAgent_E8")
SOURCE={
 "D4":("D4_RhinoHunt",{"DFRWS2005-RODEO.zip":"e83459a800baed6a3c37551d413ab59fe8dac54c879ed5408001cfed171a0aaa"}),
 "D5":("D5_M57Jean",{"nps-2008-jean.E01":"df3a995c7a594e0ba6d95b9aae735a444313fae435a87e7536f9dad3db2769ce",
                       "nps-2008-jean.E02":"07f1f78c857d5b5809ac7a68e1467d36872fa74f047ee2c799d37b18aad4f5aa"})}
MEMBERS={"RHINOUSB.dd","rhino.log","rhino2.log","rhino3.log"}
MAX_FILE=64*1024**2
MAX_BYTES=1024**3
MAX_COUNT=1600
MAX_TEXT_CHUNKS=4000
MAX_REGISTRY_RECORDS=250000
ENV=dict(os.environ,TZ="UTC",LC_ALL="C")
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for b in iter(lambda:f.read(1024**2),b""):h.update(b)
    return h.hexdigest()
def jd(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(",",":"),default=str)
def hid(x):return hashlib.sha256(jd(x).encode()).hexdigest()
def write(p,x):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);t=p.with_name(p.name+".tmp")
    t.write_text(json.dumps(x,indent=2,ensure_ascii=True,default=str)+"\n",encoding="utf-8");t.replace(p)
def command(args,target,limit=128*1024**2,timeout=1800):
    """Read-only tool command, bounded stdout; no shell, never executes evidence."""
    target=Path(target);target.parent.mkdir(parents=True,exist_ok=True)
    def cap():resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    error=target.with_name(target.name+".stderr")
    try:
        with target.open("wb") as f,error.open("wb") as e:
            r=subprocess.run([str(x) for x in args],stdout=f,stderr=e,stdin=subprocess.DEVNULL,
                timeout=timeout,env=ENV,preexec_fn=cap,check=False)
        return r.returncode
    except subprocess.TimeoutExpired:return 124
def source_check(root,ds):
    folder,expected=SOURCE[ds];files=[]
    for name,want in expected.items():
        p=root/folder/name
        need(p.is_file(),"Missing source "+str(p))
        got=sha(p);need(got==want,"SHA256 differs from previously reported fingerprint: "+str(p))
        files.append(dict(name=name,path=str(p),bytes=p.stat().st_size,sha256=got))
    return files
def unpack_d4(src,dest):
    dest.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(src) as z:
        names={i.filename for i in z.infolist()}
        need(names==MEMBERS and len(z.infolist())==4,"Unexpected D4 archive structure")
        for item in z.infolist():
            need(0<=item.file_size<=300*1024**2,"Unexpected archive member size")
            p=dest/item.filename
            with z.open(item) as f,p.open("wb") as g:shutil.copyfileobj(f,g,1024**2)
            need(p.stat().st_size==item.file_size,"Archive length mismatch")
    return sorted(dest/name for name in MEMBERS)
def fls_row(line):
    # TSK fls -r -p -l: record type, optional deleted marker, inode, path,
    # four time columns then size/uid/gid. Preserve literal line and values.
    m=re.match(r"^\s*([a-z?\-]/[a-z?\-])\s+(\*\s+)?(\d+(?:-\d+){0,2})(?:\(realloc\))?\s*:\s*(.*)$",line,re.I)
    if not m:return None
    kind,deleted,inode,tail=m.groups()
    p=tail.split("\t")
    size=None
    if len(p)>=8 and p[-3].isdigit():size=int(p[-3])
    return dict(kind=kind,inode=inode,path=p[0],allocation="deleted_marker" if deleted else "no_deleted_marker",
                size=size,raw_fields=p[1:],raw_line=line,
                time_columns_note="TSK long listing; UTC environment; no historical local conversion")
def offsets(text):
    ret=[]
    for line in text.splitlines():
        x=re.match(r"^\s*\d+:\s+(?:\d+:\d+|\d+)\s+(\d+)\s+\d+\s+\d+\s+(.+)$",line)
        if x and not any(t in x[2].lower() for t in ("unallocated","partition table","extended")):ret.append(int(x[1]))
    return sorted(set(ret))
def file_class(path):
    p=path.replace("\\","/").lower();name=p.rsplit("/",1)[-1]
    ext=Path(name).suffix
    if name in ("software","system","sam","security","default","ntuser.dat","usrclass.dat"):return 0,"registry"
    if ext in (".lnk",".pf",".evt",".evtx",".eml",".msg",".mbox",".pst",".ost",".sqlite",".db",".dat",".csv",".txt",".log",".xml",".ini",".url",".htm",".html",".json"):return 1,"activity_or_text"
    if ext in (".jpg",".jpeg",".png",".gif",".bmp",".tif",".tiff",".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",".zip"):return 2,"document_or_image"
    return 3,"other"
def binary_kind(b):
    for sig,name in [(b"\xff\xd8\xff","JPEG"),(b"\x89PNG\r\n\x1a\n","PNG"),(b"GIF8","GIF"),
                     (b"%PDF-","PDF"),(b"PK\x03\x04","ZIP"),(b"regf","REGISTRY"),(b"SQLite format 3\0","SQLITE"),
                     (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1","OLE"),
                     (b"\xd4\xc3\xb2\xa1","PCAP"),(b"\xa1\xb2\xc3\xd4","PCAP"),
                     (b"\x4d\x3c\xb2\xa1","PCAP"),(b"\xa1\xb2\x3c\x4d","PCAP"),
                     (b"\x0a\x0d\x0d\x0a","PCAPNG")]:
        if b.startswith(sig):return name
    return "UNKNOWN"
def decode_text(b):
    if not b:return ""
    for codec in (("utf-16",) if b[:2] in (b"\xff\xfe",b"\xfe\xff") else ("utf-8-sig","cp1252")):
        try:s=b.decode(codec)
        except UnicodeError:continue
        if sum(c.isprintable() or c in "\r\n\t" for c in s)/max(1,len(s))>=.96 and "\x00" not in s:return s
    return None
class Graph:
    def __init__(self,p,ds):
        self.ds=ds;self.db=sqlite3.connect(p);self.count=Counter()
        self.db.executescript("""PRAGMA foreign_keys=ON;
        CREATE TABLE artifacts(artifact_id TEXT PRIMARY KEY,source_path TEXT NOT NULL,sha256 TEXT NOT NULL,
            retained_file TEXT NOT NULL,provenance_json TEXT NOT NULL);
        CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,artifact_id TEXT NOT NULL REFERENCES artifacts,
            event_type TEXT NOT NULL,locator TEXT NOT NULL,data_json TEXT NOT NULL);
        CREATE INDEX ev_artifact ON evidence(artifact_id);""")
    def art(self,path,file,prov,digest=None):
        digest=digest or sha(file);aid=self.ds+"-A-"+hid([path,prov,digest])[:32]
        self.db.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",(aid,path,digest,str(file),jd(prov)))
        return aid
    def ev(self,aid,event,loc,data):
        val=jd(data);eid=self.ds+"-EV-"+hid([aid,event,loc,val])
        cur=self.db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?)",(eid,aid,event,loc,val))
        self.count[event]+=cur.rowcount
    def close(self):self.db.commit();self.db.close()
def regparse(g,aid,f,counters):
    try:from Registry import Registry
    except ImportError:counters["registry_dependency_missing"]+=1;return
    try:reg=Registry.Registry(str(f));stack=[reg.root()]
    except Exception:counters["registry_open_failed"]+=1;return
    while stack:
        if g.count["registry_value"]>=MAX_REGISTRY_RECORDS:
            counters["registry_budget_exhausted"]+=1;return
        key=stack.pop()
        try:
            k=key.path()
            g.ev(aid,"registry_key",k,dict(key_path=k,last_write=key.timestamp().isoformat()))
            stack.extend(reversed(key.subkeys()))
            for v in key.values():
                if g.count["registry_value"]>=MAX_REGISTRY_RECORDS:break
                val=v.value()
                if isinstance(val,bytes):val={"binary_length":len(val),"hex":val.hex() if len(val)<=128 else None,
                    "sha256":hashlib.sha256(val).hexdigest(),"large_binary_not_decoded":len(val)>128}
                g.ev(aid,"registry_value",k+"/"+v.name(),dict(key_path=k,value_name=v.name(),
                         value_type=v.value_type(),value=val))
        except Exception:counters["registry_key_or_value_error"]+=1
    counters["registry_parsed"]+=1
def parse_retained(g,aid,file,loc,kind,counters):
    with open(file,"rb") as f:head=f.read(16)
    magic=binary_kind(head)
    g.ev(aid,"file_signature",loc,dict(signature=magic,header_hex=head.hex(),bytes=file.stat().st_size,
                                    note="Observed bytes; signature alone does not establish contents or execution"))
    if magic=="REGISTRY":
        regparse(g,aid,file,counters);return
    if magic in ("PCAP","PCAPNG"):
        if not shutil.which("tshark"):
            counters["pcap_parser_missing"]+=1;return
        dest=file.with_name(file.name+".packets.tsv")
        fields=["frame.number","frame.time_epoch","ip.src","ip.dst","ipv6.src","ipv6.dst","tcp.srcport","tcp.dstport","udp.srcport","udp.dstport","frame.len","dns.qry.name"]
        args=["tshark","-n","-r",file,"-T","fields","-E","separator=/t","-E","occurrence=f"]
        for k in fields:args+=["-e",k]
        rc=command(args,dest,limit=32*1024**2,timeout=600)
        if rc:counters["pcap_parse_failed"]+=1;return
        pa=g.art(loc+" [derived packet fields]",dest,dict(parent_artifact=aid,tool="tshark",fields=fields))
        with dest.open(encoding="utf-8",errors="replace") as f:
            for i,line in enumerate(f,1):
                if i>30000:counters["packet_row_budget"]+=1;break
                values=line.rstrip("\r\n").split("\t")
                g.ev(pa,"network_packet",loc+" frame "+str(i),dict(zip(fields,values)))
        counters["pcap_parsed"]+=1;return
    # Only bounded, plausibly textual material. No macro, executable or HTML execution.
    if file.stat().st_size>4*1024**2 or magic!="UNKNOWN":return
    if kind not in ("activity_or_text","archive_log","other"):return
    s=decode_text(file.read_bytes())
    if not s:return
    for i in range(0,min(len(s),MAX_TEXT_CHUNKS*400),400):
        g.ev(aid,"text_excerpt",loc+" char "+str(i),dict(char_offset=i,text=s[i:i+400],
                 note="Decoded text fragment; not a complete document"))
    if len(s)>MAX_TEXT_CHUNKS*400:counters["text_budget_exhausted"]+=1
    counters["text_parsed"]+=1
def build_index(graph,index):
    with closing(sqlite3.connect(index,uri=True)) as c:
        c.execute("ATTACH DATABASE ? AS src",(graph.resolve().as_uri()+"?mode=ro",))
        c.execute("CREATE TABLE manifest(key TEXT PRIMARY KEY,value TEXT)")
        c.execute("INSERT INTO manifest VALUES('source_sha256',?)",(sha(graph),))
        c.execute("CREATE VIRTUAL TABLE idx USING fts5(evidence_id UNINDEXED,artifact_id UNINDEXED,event_type UNINDEXED,source_path,locator,body)")
        c.execute("""INSERT INTO idx SELECT e.evidence_id,e.artifact_id,e.event_type,a.source_path,e.locator,substr(e.data_json,1,32768)
        FROM src.evidence e JOIN src.artifacts a ON e.artifact_id=a.artifact_id""")
        n=c.execute("SELECT COUNT(*) FROM idx").fetchone()[0]
        need(n==c.execute("SELECT COUNT(*) FROM src.evidence").fetchone()[0],"FTS count mismatch")
        c.commit();return n
def filesystem(g,image,itype,stage,counters):
    tool=stage/"tool";tool.mkdir(exist_ok=True)
    mml=tool/"mmls.txt";rc=command(["mmls","-i",itype,image],mml,limit=4*1024**2)
    candidates=offsets(mml.read_text(errors="replace")) if rc==0 else []
    if not candidates:candidates=[0]
    found=0;used=0;count=0
    for o in candidates:
        fs=tool/("fsstat_"+str(o)+".txt")
        args=["-i",itype,"-o",str(o),image]
        rc=command(["fsstat",*args],fs,limit=8*1024**2)
        if rc:counters["filesystem_probe_failed"]+=1;continue
        found+=1
        a=g.art("volume_"+str(o)+"/filesystem_metadata",fs,dict(image=str(image),partition_sector=o,tool="fsstat"))
        g.ev(a,"filesystem_metadata","partition_sector="+str(o),dict(text=fs.read_text(errors="replace")[:2000]))
        listing=tool/("fls_"+str(o)+".txt")
        rc=command(["fls","-r","-p","-l",*args],listing)
        need(rc==0,"fls failed or bounded output exceeded: "+str(listing))
        a=g.art("volume_"+str(o)+"/filesystem_inventory",listing,dict(image=str(image),partition_sector=o,tool="fls -r -p -l"))
        eligible=[]
        with listing.open(encoding="utf-8",errors="replace") as f:
            for li,line in enumerate(f,1):
                z=fls_row(line.rstrip("\r\n"))
                if z is None:counters["unparsed_fls_line"]+=1;continue
                path="volume_"+str(o)+"/"+z["path"]
                g.ev(a,"filesystem_entry",path,dict(inode=z["inode"],kind=z["kind"],allocation=z["allocation"],
                     size=z["size"],listing_line=li,raw_fields=z["raw_fields"],path=z["path"]))
                counters["filesystem_entries"]+=1
                if not z["kind"].endswith("/r") or z["size"] is None or z["size"]<=0:continue
                pr,kind=file_class(z["path"])
                # D4 small challenge: arbitrary extensions permitted. D5:
                # prioritize recognized artifact classes, no executable launch.
                if pr==3 and g.ds=="D5":counters["unselected_type"]+=1;continue
                maxsize=MAX_FILE if kind=="registry" else 12*1024**2
                if z["size"]>maxsize:counters["file_over_bound"]+=1;continue
                eligible.append((pr,z["path"].lower(),li,z,kind))
        g.db.commit()
        print(g.ds,"volume",o,"entries",counters["filesystem_entries"],"eligible",len(eligible),flush=True)
        for pr,_,li,z,kind in sorted(eligible,key=lambda t:t[:3]):
            if count>=MAX_COUNT or used+z["size"]>MAX_BYTES:
                counters["global_extraction_budget"]+=1;continue
            path="volume_"+str(o)+"/"+z["path"]
            # Unique local name; do not trust a recovered path as a disk pathname.
            dest=stage/"extracted"/(hid([o,z["inode"],z["path"]])[:32]+".bin")
            rc=command(["icat","-i",itype,"-o",str(o),image,z["inode"]],dest,
                limit=min(MAX_FILE,z["size"]+1),timeout=120)
            count+=1
            if rc or dest.stat().st_size!=z["size"]:
                counters["icat_failure_or_size_mismatch"]+=1
                # Retain failure status, not a claim about exact recovered bytes.
                dest.unlink(missing_ok=True);continue
            used+=dest.stat().st_size
            aid=g.art(path,dest,dict(image=str(image),partition_sector=o,inode=z["inode"],allocation=z["allocation"],
                       inventory_line=li,tool="icat",deleted_recovery_not_asserted=True))
            g.ev(aid,"file_presence",path,dict(path=z["path"],inode=z["inode"],size=z["size"],
                  allocation=z["allocation"],note="Recovered byte stream, not proof of execution or user action"))
            parse_retained(g,aid,dest,path,kind,counters)
            counters["recovered_artifacts"]+=1
            if count%100==0:
                g.db.commit();print(g.ds,"extraction attempts",count,"recovered",counters["recovered_artifacts"],flush=True)
    need(found>0,"No readable filesystem; inspect mmls/fsstat logs. EWF support may be missing.")
    return dict(volumes=found,attempted=count,recovered_bytes=used)
def win(p):
    p=Path(p).resolve()
    m=re.match(r"^/mnt/([a-z])/(.*)$",str(p))
    return m[1].upper()+":\\"+m[2].replace("/","\\") if m else str(p)
def run_case(root,ds,out):
    source=source_check(root,ds)
    target=out/ds
    if (target/"summary.json").is_file():
        s=json.loads((target/"summary.json").read_text());need(s["source"]==source,"Source changed")
        for n,k in (("evidence_graph.sqlite","graph_sha256"),("review_index.sqlite","index_sha256"),("source_manifest.json","source_manifest_sha256")):
            need(sha(target/n)==s[k],"Completed output changed: "+n)
        print(ds,"existing verified products reused",flush=True);return s
    need(not target.exists(),"Incomplete output exists: preserve it and choose a new --output")
    stage=out/(ds+"_build_"+str(time.time_ns()));stage.mkdir(parents=True)
    start=time.monotonic()
    # Keep human-supplied verification result distinct from performed checks.
    manifest=dict(case=ds,source=source,verification_note="D4 archive CRC checked during unpack. D5 EWF internal MD5 PASS in supplied execution log; not re-run here.",
                  source_sha256_checked=True,raw_source_write=False)
    write(stage/"source_manifest.json",manifest)
    if ds=="D4":
        files=unpack_d4(source[0]["path"],stage/"archive_members")
        manifest["derived_archive_members"]=[dict(name=f.name,bytes=f.stat().st_size,sha256=sha(f)) for f in files]
        write(stage/"source_manifest.json",manifest)
        image=stage/"archive_members"/"RHINOUSB.dd";itype="raw"
    else:
        files=[];image=Path(source[0]["path"]);itype="ewf"
    g=Graph(stage/"evidence_graph.sqlite",ds);counters=Counter()
    try:
        for f in files:
            if f.suffix.lower()==".dd":continue
            aid=g.art("archive/"+f.name,f,dict(archive=source[0]["path"],member=f.name))
            parse_retained(g,aid,f,"archive/"+f.name,"archive_log",counters)
        fsm=filesystem(g,image,itype,stage,counters)
        # Retained paths and provenance refer to final locations, not staged paths.
        # Replace only literal leading stage paths in controlled provenance fields.
        for aid,path,prov in g.db.execute("SELECT artifact_id,retained_file,provenance_json FROM artifacts").fetchall():
            obj=json.loads(prov)
            for k,v in list(obj.items()):
                if isinstance(v,str) and v.startswith(str(stage)+"/"):obj[k]=str(target)+v[len(str(stage)):]
            newpath=str(target)+path[len(str(stage)):] if path.startswith(str(stage)+"/") else path
            g.db.execute("UPDATE artifacts SET retained_file=?,provenance_json=? WHERE artifact_id=?",(newpath,jd(obj),aid))
        evcount=dict(g.count)
        nart=g.db.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
    finally:g.close()
    graph=stage/"evidence_graph.sqlite";index=stage/"review_index.sqlite"
    n=build_index(graph,index)
    need(n==sum(evcount.values()),"Evidence count mismatch")
    need(source_check(root,ds)==source,"Source changed during run")
    s=dict(status="BOUNDED_GRAPH_PROJECTION_COMPLETE",dataset=ds,source=source,artifacts=nart,evidence_rows=n,
           event_counts=evcount,diagnostics=dict(counters),filesystem=fsm,
           graph_sha256=sha(graph),index_sha256=sha(index),source_manifest_sha256=sha(stage/"source_manifest.json"),
           llm_calls=0,raw_source_written=False,independent_validation=False,case_questions_authored=0,
           elapsed_s=round(time.monotonic()-start,3),notes=[
             "Projection, not original complete graph or exhaustive recovery; allocated/deleted marker is literal TSK output.",
             "Bounded extraction and parser availability affect coverage. No carving, deleted reconstruction, execution inference or full mail/link/eventlog decoding.",
             "Derived inventory and packet tables have their own hashes and parent provenance; recovered bytes have SHA256.",
             "No answer keys accessed, no actual analyst labels created."])
    write(stage/"summary.json",s);stage.rename(target);print(ds,json.dumps(s,indent=2),flush=True);return s
def candidate_manifest(out,results):
    fields=["case_id","family","source_file","source_sha256","graph","graph_sha256","index","independent_selector","unexposed_attestation"]
    family={"D4":"RhinoHunt-DFRWS2005","D5":"M57Jean-DigitalCorpora"}
    p=out/"case_manifest_candidates.csv"
    if p.exists():return p  # preserve any analyst edits
    rows=[]
    for ds,s in results.items():
        f=out/ds
        rows.append(dict(case_id=ds,family=family[ds],source_file=win(f/"source_manifest.json"),
             source_sha256=s["source_manifest_sha256"],graph=win(f/"evidence_graph.sqlite"),
             graph_sha256=s["graph_sha256"],index=win(f/"review_index.sqlite"),
             independent_selector="",unexposed_attestation=""))
    with p.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    return p
def selftest():
    x=fls_row("r/r * 123-128-1:\tFolder/test.txt\t2004-01-01\t2004-01-02\t2004-01-03\t2004-01-04\t57\t0\t0")
    assert x["size"]==57 and x["allocation"]=="deleted_marker" and x["inode"]=="123-128-1"
    assert offsets("002: 000:000 0000000063 0001000000 0000999938 NTFS / exFAT (0x07)") == [63]
    assert binary_kind(b"\xff\xd8\xff")== "JPEG" and decode_text(b"hello world")=="hello world"
    with tempfile.TemporaryDirectory() as d:
        d=Path(d);z=d/"a.zip"
        with zipfile.ZipFile(z,"w") as f:
            for name in MEMBERS:f.writestr(name,b"Fixture data")
        paths=unpack_d4(z,d/"unpack");assert len(paths)==4
        f=d/"fixture";f.write_text("Example OS")
        graph=d/"graph.sqlite";g=Graph(graph,"TEST");a=g.art("test",f,{"fixture":True})
        g.ev(a,"registry_value","Key/ProductName",{"value":"Example OS"});g.close()
        idx=d/"idx.sqlite";assert build_index(graph,idx)==1
        with sqlite3.connect(idx) as c:
            assert c.execute("SELECT count(*) FROM idx WHERE idx MATCH 'ProductName'").fetchone()[0]==1
            assert c.execute("SELECT value FROM manifest WHERE key='source_sha256'").fetchone()[0]==sha(graph)
    print("PASS: synthetic listing/partition parsing, explicit ZIP allowlist, graph and FTS schema. No real TSK execution tested.",flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("command",nargs="?",default="all",choices=("all","selftest"))
    p.add_argument("--root",type=Path,default=ROOT);p.add_argument("--output",type=Path)
    a=p.parse_args();selftest()
    if a.command=="selftest":return
    root=a.root.resolve();out=(a.output or root/"processed_e8").resolve();out.mkdir(parents=True,exist_ok=True)
    for t in ("mmls","fsstat","fls","icat"):need(shutil.which(t),"Required TSK tool missing: "+t)
    results={ds:run_case(root,ds,out) for ds in ("D4","D5")}
    p=candidate_manifest(out,results)
    write(out/"summary.json",dict(status="E8_GRAPH_CANDIDATES_READY_ANALYST_INPUT_PENDING",
         cases=results,candidate_manifest=win(p),independent_labels=0,questions_authored=0,
         note="Candidate manifest intentionally leaves attestations blank. Existing analyst files untouched."))
    print("E8 GRAPH CONSTRUCTION COMPLETE; independent references pending.",flush=True)
if __name__=="__main__":main()
