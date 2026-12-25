#!/usr/bin/env python3
"""Corpus-derived atomic field verification and controlled evidence stress test.

Uses the frozen D1/D2 SQLite parsed graphs, not NIST answer keys. No LLM calls.
Ground truth is defined by a target parsed record's typed field, not independent
verification of the original disk image or historical incident. Perturbations
are synthetic and grouped by target; these are not independent forensic cases.

Run from C:/ForensicAgent-TIFS: python -u phase7_evidence_stress.py
Requires phase6_qa_pilot.py and darc_consolidated.py in the same directory.
"""
import argparse
import collections
import csv
import hashlib
import json
import math
from pathlib import Path

import phase6_qa_pilot as p
import darc_consolidated as darc

OUT = p.ROOT / "results" / "phase7_evidence_stress"
FAMILIES = {
    "registry": ("registry_value", "registry_value"),
    "prefetch": ("prefetch_execution_metadata", "prefetch"),
    "eventlog": ("windows_event", "windows_event"),
    "browser": ("browser_record", "browser_legacy"),
    "shortcut": ("shortcut_metadata", "shortcut"),
    "usb": (None, "usb_log_line")
}
# Only scalar, parsed fields. Exclude free-form log lines and binary payloads.
FIELDS = {
    "registry": ("value_name", "value_type", "value"),
    "prefetch": ("run_count", "executable_filename", "format_version", "prefetch_hash", "filename"),
    "eventlog": ("event_identifier", "event_id", "event_category", "event_type", "source_name", "provider_name"),
    "browser": ("type", "cached_file_size", "filename", "location", "url", "title"),
    "shortcut": ("local_path", "relative_path", "file_size", "drive_serial_number", "working_directory", "target_path"),
    "usb": ("line_number", "line_no", "device_id", "event_type", "timestamp")
}
METHODS = ("Scope-blind vote", "Scoped vote", "Scoped unanimity", "DARC scoped")
SCENARIOS = ("target_only", "one_distractor", "distractor_x10", "target_x10",
             "target_missing", "conflicting_replica_x10")
LABELS = ("SUPPORTED", "CONTRADICTED", "ABSTAIN")
DUPLICATES = 10
SEED = 42

def h(x):
    return hashlib.sha256(str(x).encode("utf-8")).hexdigest()

def typed(v):
    # Preserve JSON scalar type; bool and int are not equivalent.
    return (type(v).__name__, json.dumps(v,sort_keys=True,ensure_ascii=True,allow_nan=False))

def permitted(v):
    return ((type(v) in (str,int,bool,float)) and
            (not isinstance(v,str) or (bool(v.strip()) and len(v)<=256)) and
            (not isinstance(v,float) or math.isfinite(v)))

def sample_graph(ds, path, maximum):
    print("SELECTING PARSED RECORDS:",ds,flush=True)
    found = []
    inventory = []
    with p.ro(path) as conn:
        for family,types in FAMILIES.items():
            event_type=types[0 if ds=="D1" else 1]
            if event_type is None:
                continue
            # Stable artifact-level sampling; no reference answers consulted.
            aids=[r[0] for r in conn.execute(
                "SELECT DISTINCT artifact_id FROM evidence WHERE event_type=?",
                (event_type,))]
            aids.sort(key=lambda aid:h(f"{SEED}|{ds}|{family}|{aid}"))
            candidates=[]
            for aid in aids:
                if len(candidates)>=maximum:
                    break
                rows=conn.execute("""
                    SELECT e.evidence_id,e.artifact_id,e.locator,e.data_json,
                           e.event_type,a.sha256
                    FROM evidence e JOIN artifacts a ON a.artifact_id=e.artifact_id
                    WHERE e.event_type=? AND e.artifact_id=?
                    ORDER BY e.evidence_id LIMIT 16
                    """,(event_type,aid)).fetchall()
                options=[]
                for r in rows:
                    try:
                        obj=json.loads(r["data_json"])
                    except (TypeError,ValueError):
                        continue
                    if not isinstance(obj,dict):
                        continue
                    vals={f:obj[f] for f in FIELDS[family]
                          if f in obj and permitted(obj[f])}
                    if not vals:
                        continue
                    options.append({
                        "dataset":ds,"family":family,"event_type":event_type,
                        "evidence_id":r["evidence_id"],"artifact_id":r["artifact_id"],
                        "source_hash":r["sha256"],"locator":r["locator"] or "",
                        "fields":vals
                    })
                if options:
                    candidates.append(min(options,key=lambda r:h(
                        f'{SEED}|{r["evidence_id"]}')))
            # Select one field with a different actual value from another artifact.
            byfield=collections.defaultdict(list)
            for r in candidates:
                for field,value in r["fields"].items():
                    byfield[field].append((r,value))
            pairs=[]
            for r in candidates:
                for field in FIELDS[family]:
                    if field not in r["fields"]:
                        continue
                    value=r["fields"][field]
                    alternatives=[(a,v) for a,v in byfield[field]
                                  if a["artifact_id"]!=r["artifact_id"]
                                  and typed(v)!=typed(value)]
                    if not alternatives:
                        continue
                    alt,v=min(alternatives,key=lambda av:h(
                        f'{SEED}|{r["evidence_id"]}|{field}|{av[0]["evidence_id"]}'))
                    def project(row,val):
                        return {k:x for k,x in row.items() if k!="fields"} | {
                            "field":field,"value":val}
                    pairs.append((project(r,value),project(alt,v)))
                    break
            found.extend(pairs)
            entry={"dataset":ds,"family":family,"event_type":event_type,
                   "available_artifacts":len(aids),"sampled_artifacts":len(candidates),
                   "eligible_targets":len(pairs)}
            inventory.append(entry)
            print(json.dumps(entry),flush=True)
    return found,inventory

def scope(r,claim):
    return all(r[k]==claim[k] for k in
               ("dataset","artifact_id","evidence_id","locator","field"))

def support(r,claim):
    return 1 if typed(r["value"])==typed(claim["expected_value"]) else -1

def vote(signs):
    return "SUPPORTED" if sum(signs)>0 else "CONTRADICTED" if sum(signs)<0 else "ABSTAIN"

def predict(method,claim,recs):
    eligible=[r for r in recs if r["dataset"]==claim["dataset"]
              and r["field"]==claim["field"]]
    if method=="Scope-blind vote":
        return vote([support(r,claim) for r in eligible])
    scoped=[r for r in eligible if scope(r,claim)]
    if not scoped:
        return "ABSTAIN"
    signals=[support(r,claim) for r in scoped]
    if method=="Scoped vote":
        return vote(signals)
    # Provenance-bound canonical identity cannot have two incompatible values.
    distinct_values={typed(r["value"]) for r in scoped}
    if method=="Scoped unanimity":
        return vote(signals) if len(distinct_values)==1 else "ABSTAIN"
    if method!="DARC scoped":
        raise ValueError(method)
    if len(distinct_values)!=1:
        return "ABSTAIN"
    obs=[]
    for i,r in enumerate(scoped):
        key=json.dumps([r["dataset"],r["artifact_id"],r["evidence_id"],
                        r["locator"],r["field"]],ensure_ascii=True)
        obs.append(darc.Obs(id=str(i),artifact=r["artifact_id"],key=key,
                            support=float(support(r,claim)),reliability=1.0,
                            group=r["source_hash"] or r["artifact_id"]))
    score=darc.aggregate(obs,dependency=0.5)
    # Predefined atomic query gate: one complete canonical field is sufficient.
    # This is not the synthetic calibrated DARC threshold of previous phases.
    if score["conflict"]>0:
        return "ABSTAIN"
    if score["score"]>=1.0-1e-12:
        return "SUPPORTED"
    if score["score"]<=-1.0+1e-12:
        return "CONTRADICTED"
    return "ABSTAIN"

def claims_and_cases(pairs):
    for target,decoy in pairs:
        for polarity,expected in (("positive",target["value"]),("negative",decoy["value"])):
            claim={k:target[k] for k in ("dataset","artifact_id","evidence_id","locator","field")}
            claim["expected_value"]=expected
            claim_id=h(json.dumps([target["dataset"],target["evidence_id"],target["field"],polarity],
                                  ensure_ascii=True))[:24]
            correct="SUPPORTED" if polarity=="positive" else "CONTRADICTED"
            mutated={**target,"value":decoy["value"]}
            examples={
                "target_only":([target],correct),
                "one_distractor":([target,decoy],correct),
                "distractor_x10":([target]+[decoy]*DUPLICATES,correct),
                "target_x10":([target]*DUPLICATES+[decoy],correct),
                "target_missing":([decoy],"ABSTAIN"),
                "conflicting_replica_x10":([target]*DUPLICATES+[mutated],"ABSTAIN")
            }
            for scenario,(records,label) in examples.items():
                yield {"case_id":f"{claim_id}-{scenario}","claim_id":claim_id,
                       "dataset":target["dataset"],"family":target["family"],
                       "polarity":polarity,"scenario":scenario,"claim":claim,
                       "records":records,"expected":label}

def summarize(rows):
    n=len(rows)
    decisive=[r for r in rows if r["predicted"]!="ABSTAIN"]
    unavailable=[r for r in rows if r["expected"]=="ABSTAIN"]
    answerable=[r for r in rows if r["expected"]!="ABSTAIN"]
    correct=sum(r["predicted"]==r["expected"] for r in rows)
    return {
        "cases":n,"correct_decisions":correct,
        "decision_accuracy_pct":round(100*correct/n,2) if n else None,
        "coverage_pct":round(100*len(decisive)/n,2) if n else None,
        "selective_error_pct":round(100*sum(r["predicted"]!=r["expected"] for r in decisive)/len(decisive),2) if decisive else None,
        "answerable_correct_pct":round(100*sum(r["predicted"]==r["expected"] for r in answerable)/len(answerable),2) if answerable else None,
        "false_decisive_on_unavailable_pct":round(100*sum(r["predicted"]!="ABSTAIN" for r in unavailable)/len(unavailable),2) if unavailable else None
    }

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets-per-family",type=int,default=20,choices=range(2,101))
    args=ap.parse_args()
    # Reuse graph fingerprints only. No official reference files are opened.
    packet=p.read_json(p.PACKET/"manifest.json")
    paths=p.graph_paths()
    print("Checking frozen read-only graph fingerprints...",flush=True)
    hashes={ds:p.sha(path) for ds,path in paths.items()}
    if hashes!=packet["graph_sha256"]:
        raise RuntimeError("Evidence graphs differ from frozen Phase 6 inputs.")
    OUT.mkdir(parents=True,exist_ok=True)
    p.frozen_json(OUT/"run_manifest.json",{
        "script_sha256":p.sha(Path(__file__)),
        "darc_reference_sha256":p.sha(Path(darc.__file__)),
        "graph_sha256":hashes,"seed":SEED,"targets_per_family":args.targets_per_family,
        "replication_factor":DUPLICATES,"fields":{k:list(v) for k,v in FIELDS.items()},
        "scenarios":list(SCENARIOS),"methods":list(METHODS),
        "labels":list(LABELS),"target_scope":"exact parsed record identity and typed field"
    })
    pairs=[];inventory=[]
    for ds,path in paths.items():
        samples,stats=sample_graph(ds,path,args.targets_per_family)
        pairs.extend(samples);inventory.extend(stats)
    if any(not any(t["dataset"]==ds for t,_ in pairs) for ds in paths):
        raise RuntimeError("No eligible targets in one or more datasets. Do not report a two-dataset result.")
    cases=list(claims_and_cases(pairs))
    assert len({c["case_id"] for c in cases})==len(cases)
    # Store only hashes/IDs and decisions in the exported CSV; no field values.
    # Reconstruct values deterministically from the frozen graphs if needed.
    rows=[]
    for c in cases:
        for method in METHODS:
            pred=predict(method,c["claim"],c["records"])
            rows.append({"case_id":c["case_id"],"claim_id":c["claim_id"],
                         "dataset":c["dataset"],"family":c["family"],
                         "evidence_id":c["claim"]["evidence_id"],
                         "artifact_id":c["claim"]["artifact_id"],
                         "field":c["claim"]["field"],
                         "scenario":c["scenario"],"polarity":c["polarity"],
                         "method":method,"expected":c["expected"],"predicted":pred,
                         "correct":int(pred==c["expected"]),
                         "candidate_records":len(c["records"])})
    case_digest=hashlib.sha256()
    for c in cases:
        case_digest.update(json.dumps(c,sort_keys=True,ensure_ascii=True).encode("utf-8")+b"\n")
    p.frozen_json(OUT/"case_manifest.json",{
        "case_fingerprint":case_digest.hexdigest(),"case_count":len(cases),
        "atomic_claim_count":len({c["claim_id"] for c in cases}),
        "unique_target_evidence_ids":len({(t["dataset"],t["evidence_id"]) for t,_ in pairs}),
        "unique_target_artifact_ids":len({(t["dataset"],t["artifact_id"]) for t,_ in pairs}),
        "target_inventory":inventory
    })
    all_metrics=[]
    for method in METHODS:
        method_rows=[x for x in rows if x["method"]==method]
        for ds in ("ALL","D1","D2"):
            for scenario in ("ALL",)+SCENARIOS:
                subset=[x for x in method_rows if (ds=="ALL" or x["dataset"]==ds)
                        and (scenario=="ALL" or x["scenario"]==scenario)]
                all_metrics.append({"method":method,"dataset":ds,"scenario":scenario,**summarize(subset)})
    lookup={(x["method"],x["claim_id"],x["scenario"]):x["predicted"] for x in rows}
    invariance=[]
    for method in METHODS:
        claims={c["claim_id"] for c in cases}
        for scenario in ("distractor_x10","target_x10"):
            changes=sum(lookup[(method,k,"one_distractor")]!=lookup[(method,k,scenario)]
                        for k in claims)
            invariance.append({"method":method,"paired_scenario":scenario,
                "atomic_claims":len(claims),"decision_changes":changes,
                "invariance_pct":round(100*(len(claims)-changes)/len(claims),2)})
    for name,data in (("decision_details.csv",rows),("comparison.csv",all_metrics),
                      ("replication_invariance.csv",invariance),("target_inventory.csv",inventory)):
        file=OUT/name
        tmp=file.with_suffix(".tmp")
        with tmp.open("w",newline="",encoding="utf-8-sig") as f:
            w=csv.DictWriter(f,fieldnames=list(data[0]))
            w.writeheader();w.writerows(data)
        tmp.replace(file)
    strong = {(r["case_id"]):r["predicted"] for r in rows if r["method"]=="Scoped unanimity"}
    drows=[r for r in rows if r["method"]=="DARC scoped"]
    summary={
        "status":"CORPUS_DERIVED_ATOMIC_STRESS_COMPLETE",
        "datasets":list(paths),
        "target_records":len(pairs),
        "distinct_target_artifacts":len({(t["dataset"],t["artifact_id"]) for t,_ in pairs}),
        "atomic_claims":len({c["claim_id"] for c in cases}),
        "paired_perturbation_cases":len(cases),
        "method_decisions":len(rows),
        "target_inventory":inventory,
        "comparison":[x for x in all_metrics if x["dataset"]=="ALL" and x["scenario"]=="ALL"],
        "replication_invariance":invariance,
        "darc_disagreements_with_scoped_unanimity":sum(r["predicted"]!=strong[r["case_id"]] for r in drows),
        "independent_forensic_accuracy_measured":False,
        "notes":[
            "Corpus-derived exact typed-field checks, not independent incident ground truth or open-ended forensic QA.",
            "Contradicted means the full scoped parsed field differs from the claim; abstention is expected when unavailable or corrupted.",
            "Distractors and original values come from real parsed records. Replication, omissions and conflicting replicas are synthetic stressors.",
            "Cases share claims, records and artifacts; case counts are not independent sample sizes. No statistical significance or generalization claimed.",
            "All methods receive the same records; scope-blind vote is an ablation, scoped unanimity a strong deterministic comparator.",
            "DARC reference aggregator uses exact canonical identity, dependency=0.5 and an uncalibrated threshold of 1.0 for one atomic field. No learned dependency or selective risk guarantee.",
            "A tie with scoped unanimity is expected for single-record atomic tasks; it does not establish DARC superiority.",
            "No official reference answers, raw images or LLM calls used."
        ]
    }
    p.dump(OUT/"phase7_summary.json",summary)
    print(json.dumps(summary,indent=2))
    print("Saved:",OUT/"phase7_summary.json")

if __name__=="__main__":
    main()
