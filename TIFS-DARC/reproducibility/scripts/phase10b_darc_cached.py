#!/usr/bin/env python3
r"""Phase 10B: offline DARC integration on cached Phase 10A.1 matrices.

Run on Windows in C:\ForensicAgent-TIFS:
    python phase10b_darc_cached.py selftest
    python -u phase10b_darc_cached.py all

No Ollama calls. No labels or official answers enter aggregation. Same frozen
30-question development subset, 16 original fixed drafts; 14 abstentions
unchanged. Read-only parsed evidence graphs supply artifact provenance.
The existing DARC aggregate() is reused unchanged. The semantic conjunction
and scope gates are retained, so scoring can filter acceptance, not manufacture
entailment. No real calibration, independent gold labels or full adaptive agent.
"""
import argparse
import collections
import dataclasses
import hashlib
import json
import math
import re
import time
from pathlib import Path

import phase6_qa_pilot as p
import phase9b_failure_recovery as b
import phase10a_atomic_verification as a
import phase10a1_span_scope as v2
import darc_consolidated as darc

OUT=p.ROOT/"results"/"phase10b_darc_cached"
PRIMARY_D=0.5
PRIMARY_THRESHOLD=1.0
PRIMARY_PARTIAL=0.5
DEPS=(0.0,0.25,0.5,0.75,1.0)
THRESHOLDS=(0.5,1.0,1.5)
PARTIAL_WEIGHTS=(0.25,0.5,0.75)
REPLICATIONS=(1,5,20)
EPS=1e-10
# Names are stable; parameters set before evaluating the provisional labels.
METHODS={
    "raw_instance_vote":("raw","content",0.0),
    "canonical_independent":("canonical","content",0.0),
    "darc_artifact_d05":("canonical","artifact",0.5),
    "darc_content_d05":("canonical","content",0.5),
    "canonical_group_balanced":("canonical","content",1.0),
}

def stable_key(parts):
    return json.dumps(parts,ensure_ascii=True,separators=(",",":"))

def metadata(ds,r):
    aid=str(r["artifact_id"])
    eid=str(r["evidence_id"])
    loc=str(r.get("locator") or "")
    event=str(r.get("event_type") or "")
    h=str(r.get("sha256") or "").strip().lower()
    valid_hash=bool(re.fullmatch(r"[0-9a-f]{64}",h))
    # Raw exact parsed payload hash is an integrity identity, not a semantic
    # equivalence test. Without a locator retain the evidence ID.
    data_hash=hashlib.sha256(str(r.get("data_json") or "").encode("utf-8")).hexdigest()
    artifact_group=stable_key(["artifact",ds,aid])
    content_group=stable_key(["sha256",h]) if valid_hash else artifact_group
    key=stable_key([ds,aid,event,loc if loc else ["evidence_id",eid],data_hash])
    return {"evidence_id":eid,"artifact_id":aid,"canonical_key":key,
            "artifact_group":artifact_group,"content_group":content_group,
            "source_hash_available":valid_hash}

def validate_cached_atom(atom,records):
    ids={m["evidence_id"] for m in records}
    st=atom["stances"]
    if not st:
        b.require(atom["status"]=="INSUFFICIENT","Empty matrix with non-insufficient verdict")
        return
    b.require(set(st)==ids,"Cached matrix differs from fixed candidate IDs")
    b.require(set(atom["record_scopes"])==ids and set(atom["raw_stances"])==ids,"Incomplete cached scope matrix")
    b.require(all(x in v2.STANCES for x in st.values()),"Unknown cached stance")
    b.require(all(x in v2.SCOPES for x in atom["record_scopes"].values()),"Unknown scope")
    for eid,stance in st.items():
        if stance in ("support","partial","contradict"):
            b.require(atom["record_scopes"][eid]=="same","Probative stance outside matching scope")
    for key,stance in (("support_evidence_ids","support"),("partial_evidence_ids","partial"),
                      ("contradict_evidence_ids","contradict")):
        b.require(set(atom[key])=={eid for eid,s in st.items() if s==stance},"Cached evidence-list mismatch")
    b.require(set(atom["unresolved_contradiction_ids"])<=ids,"Unmapped unresolved contradiction")

def observation_list(atom,m,group_by,partial):
    # Only probative same-scope records contribute mass. Irrelevant, uncertain
    # and missing observations contribute no support or contradiction.
    value={"support":1.0,"partial":partial,"contradict":-1.0}
    rows=[]
    for eid,stance in sorted(atom["stances"].items()):
        if stance not in value: continue
        r=m[eid]
        rows.append(darc.Obs(id=eid,artifact=r["artifact_id"],key=r["canonical_key"],
                             support=value[stance],reliability=1.0,
                             group=r["artifact_group" if group_by=="artifact" else "content_group"]))
    return rows

def aggregate(obs,mode,dep):
    """Use original DARC implementation for all canonical variants."""
    if mode=="raw":
        pos=math.fsum(max(0,r.support*r.reliability) for r in obs)
        neg=math.fsum(max(0,-r.support*r.reliability) for r in obs)
        return {"score":pos-neg,"positive":pos,"negative":neg,
                "conflict":min(pos,neg),"canonical":len({r.key for r in obs}),"raw":len(obs)}
    if mode!="canonical":raise ValueError("Unknown aggregation mode")
    return darc.aggregate(obs,dependency=dep)

def inconsistent(obs):
    keys={}
    for r in obs:
        signature=(r.support,r.reliability,r.group)
        if r.key in keys and keys[r.key]!=signature:return True
        keys[r.key]=signature
    return False

def assess_score(atom,stats,threshold,integrity_conflict=False):
    # Do not use a positive scalar to override any cached semantic/structural
    # insufficiency or same-scope contradiction.
    if atom["status"]=="CONTRADICTED":return "CONTRADICTED"
    if integrity_conflict or atom["status"]!="SUPPORTED":return "INSUFFICIENT"
    if atom["unresolved_contradiction_ids"] or atom["contradict_evidence_ids"]:return "INSUFFICIENT"
    if not atom["joint_entailment"] or not atom["scope_clear"]:return "INSUFFICIENT"
    if stats is None or stats["conflict"]>EPS:return "INSUFFICIENT"
    return "SUPPORTED" if stats["score"]>=threshold-EPS else "INSUFFICIENT"

def evaluate(atom,records,mode,group_by,dep,threshold,partial):
    meta={m["evidence_id"]:m for m in records}
    obs=observation_list(atom,meta,group_by,partial)
    conflict=inconsistent(obs)
    stats=None if conflict else aggregate(obs,mode,dep)
    verdict=assess_score(atom,stats,threshold,conflict)
    return obs,stats,verdict,conflict

def stats_row(stats):
    if stats is None:
        return {"score":None,"positive":None,"negative":None,"conflict":None,
                "canonical":None,"raw":None}
    return {k:round(v,10) if isinstance(v,float) else v for k,v in stats.items()}

def replay_inputs():
    tasks,packet,source,pred=b.inputs()
    manifest=p.read_json(v2.OUT/"run_manifest.json")
    b.require(manifest["script_sha256"]==p.sha(Path(v2.__file__)),"Phase 10A.1 implementation changed")
    b.require(manifest["source_predictions_sha256"]==p.sha(b.SOURCE/"predictions.jsonl"),"Predictions changed")
    b.require(manifest["packet_sha256"]==packet["packet_sha256"] and
              manifest["graph_sha256"]==packet["graph_sha256"] and
              manifest["model_digest"]==source["model_digest"],"Cached matrix source mismatch")
    cached=v2.checkpoint()
    expected={q["benchmark_id"] for q in tasks if pred[q["benchmark_id"],b.FIELD]["status"]=="ANSWER"}
    b.require(set(cached)==expected and len(expected)==16,"Need all 16 completed Phase 10A.1 drafts")
    return tasks,packet,pred,cached

def freeze_manifest(packet):
    return {"script_sha256":p.sha(Path(__file__)),
            "darc_aggregator_module_sha256":p.sha(Path(darc.__file__)),
            "cached_trace_sha256":p.sha(v2.OUT/"atomic_trace.jsonl"),
            "cached_manifest_sha256":p.sha(v2.OUT/"run_manifest.json"),
            "source_predictions_sha256":p.sha(b.SOURCE/"predictions.jsonl"),
            "packet_sha256":packet["packet_sha256"],"graph_sha256":packet["graph_sha256"],
            "methods":{k:list(v) for k,v in METHODS.items()},
            "primary_dependency":PRIMARY_D,"primary_threshold":PRIMARY_THRESHOLD,
            "primary_partial_weight":PRIMARY_PARTIAL,"dependence_grid":list(DEPS),
            "threshold_grid":list(THRESHOLDS),"partial_grid":list(PARTIAL_WEIGHTS),
            "replication_counts":list(REPLICATIONS),
            "semantics":"fixed cached judgments; all atoms must retain support; no contradiction override",
            "grouping":"same content hash heuristic; fallback artifact identity; no calibrated correlation",
            "weights":"unit reliability, support=1, contradiction=-1, partial=0.5 primary; sensitivity grid fixed",
            "development_only":True,"llm_calls":0}

def inject_exact(obs,target,n):
    return obs+[dataclasses.replace(target,id=f"synthetic_replica_{j}:{target.id}")
                for j in range(n)]

def inject_same_hash_new_identity(obs,target,n):
    # Synthetic stress: distinct provenance occurrences with the same group,
    # assumed same signed stance. Never presented as new case evidence.
    return obs+[dataclasses.replace(target,id=f"synthetic_new_{j}:{target.id}",
                                    artifact=f"synthetic_artifact_{j}:{target.artifact}",
                                    key=f"synthetic_key_{j}:{target.key}") for j in range(n)]

def stress(atom,records):
    results=[]
    for method in ("raw_instance_vote","canonical_independent","darc_content_d05","canonical_group_balanced"):
        mode,group,dep=METHODS[method]
        obs,base,decision,c= evaluate(atom,records,mode,group,dep,PRIMARY_THRESHOLD,PRIMARY_PARTIAL)
        if not obs or c: continue
        # One deterministic positive and negative target, when present.
        targets=[]
        for name,sign in (("positive",1),("negative",-1)):
            items=[r for r in obs if r.support*sign>0]
            if items:targets.append((name,min(items,key=lambda r:(r.key,r.id))))
        for sign,target in targets:
            for n in REPLICATIONS:
                for kind,inject in (("exact_presentation_replica",inject_exact),
                                    ("distinct_same_content_provenance",inject_same_hash_new_identity)):
                    if kind=="distinct_same_content_provenance" and not target.group.startswith('["sha256",'):
                        continue
                    pert=aggregate(inject(obs,target,n),mode,dep)
                    dec=assess_score(atom,pert,PRIMARY_THRESHOLD)
                    delta=pert["score"]-base["score"]
                    if kind=="exact_presentation_replica" and mode=="canonical":
                        b.require(abs(delta)<=EPS and dec==decision,"DARC exact replica invariance failed")
                    results.append({"method":method,"perturbation":kind,"target_sign":sign,
                                    "replicas":n,"base_score":round(base["score"],10),
                                    "perturbed_score":round(pert["score"],10),
                                    "score_delta":round(delta,10),"decision_changed":dec!=decision})
    return results

def run():
    tasks,packet,pred,cached=replay_inputs()
    paths=p.graph_paths()
    print("Checking unchanged read-only graph hashes...",flush=True)
    b.require({ds:p.sha(path) for ds,path in paths.items()}==packet["graph_sha256"],"Evidence graph changed")
    OUT.mkdir(parents=True,exist_ok=True)
    p.frozen_json(OUT/"run_manifest.json",freeze_manifest(packet))
    start=time.perf_counter()
    matrix=[];atom_rows=[];stress_rows=[];grid_atom=[];answer_rows=[]
    q_lookup={q["benchmark_id"]:q for q in tasks}
    conns={ds:p.ro(path) for ds,path in paths.items()}
    try:
        for qid,r in sorted(cached.items()):
            q=q_lookup[qid]
            draft=pred[qid,b.FIELD]
            b.require(r["fixed_answer"]==draft["answer"],"Fixed draft changed")
            b.require(r["candidate_ids"]==q["field_ids"] and r["original_cited_ids"]==draft["evidence_ids"],"Candidate IDs changed")
            b.require(r["answer_status"]==a.verdict(r["claims"],r["audit_pass"]),"Cached answer gate inconsistent")
            records=[metadata(q["dataset"],x) for x in p.records(conns[q["dataset"]],q["field_ids"])]
            b.require(len({x["evidence_id"] for x in records})==len(records),"Duplicate graph ID")
            rec_by_id={x["evidence_id"]:x for x in records}
            claims=r["claims"]
            matrix.append({"question_id":qid,"dataset":q["dataset"],"audit_pass":r["audit_pass"],
                           "original_verdict":r["answer_status"],"records":records,
                           "claims":[{k:x[k] for k in ("claim_id","kind","status","joint_entailment","scope_clear",
                                     "stances","record_scopes","support_evidence_ids","partial_evidence_ids",
                                     "contradict_evidence_ids","unresolved_contradiction_ids")} for x in claims]})
            per_method={key:[] for key in METHODS}
            per_grid={(d,t,w):[] for d in DEPS for t in THRESHOLDS for w in PARTIAL_WEIGHTS}
            for atom in claims:
                validate_cached_atom(atom,records)
                # Provenance context: distinct observed evidence vs groups.
                for method,(mode,group,dep) in METHODS.items():
                    obs,stats,decision,c=evaluate(atom,records,mode,group,dep,PRIMARY_THRESHOLD,PRIMARY_PARTIAL)
                    per_method[method].append(decision)
                    atom_rows.append({"question_id":qid,"claim_id":atom["claim_id"],"kind":atom["kind"],
                                      "method":method,"cached_semantic_status":atom["status"],
                                      "score_decision":decision,"canonical_conflict":c,"dependency":dep,
                                      "distinct_artifact_groups":len({rec_by_id[o.id]["artifact_group"] for o in obs}),
                                      "distinct_content_groups":len({rec_by_id[o.id]["content_group"] for o in obs}),
                                      "probative_record_count":len(obs),**stats_row(stats)})
                for (dep,t,w) in per_grid:
                    _,stat,decision,c=evaluate(atom,records,"canonical","content",dep,t,w)
                    per_grid[(dep,t,w)].append(decision)
                    grid_atom.append({"question_id":qid,"claim_id":atom["claim_id"],"dependency":dep,
                                      "threshold":t,"partial_weight":w,"decision":decision,
                                      "score":None if stat is None else round(stat["score"],10)})
                for row in stress(atom,records):
                    stress_rows.append({"question_id":qid,"claim_id":atom["claim_id"],**row})
            def full(v):
                return bool(r["audit_pass"] and v and all(x=="SUPPORTED" for x in v))
            baseline=r["answer_status"]=="SUPPORTED"
            for method,values in per_method.items():
                accepted=full(values)
                b.require(not accepted or baseline,"Aggregation overrode original semantic gate")
                answer_rows.append({"question_id":qid,"method":method,"accepted":accepted,
                                    "cached_accepted":baseline,"claim_count":len(claims),
                                    "dependency":METHODS[method][2],"threshold":PRIMARY_THRESHOLD,
                                    "partial_weight":PRIMARY_PARTIAL})
            for (dep,t,w),values in per_grid.items():
                accepted=full(values)
                b.require(not accepted or baseline,"Sensitivity sweep overrode original gate")
                answer_rows.append({"question_id":qid,"method":"sensitivity_grid","accepted":accepted,
                                    "cached_accepted":baseline,"claim_count":len(claims),
                                    "dependency":dep,"threshold":t,"partial_weight":w})
            print(qid,"atoms",len(claims),"cached",r["answer_status"],
                  "DARC accepted",full(per_method["darc_content_d05"]),flush=True)
    finally:
        for c in conns.values():c.close()
    b.require(len(matrix)==16 and len(answer_rows)==16*(len(METHODS)+len(DEPS)*len(THRESHOLDS)*len(PARTIAL_WEIGHTS)),
              "Incomplete aggregation grid")
    p.write_jsonl(OUT/"provenance_matrix.jsonl",matrix)
    p.write_jsonl(OUT/"answer_decisions.jsonl",answer_rows)
    if atom_rows:b.write_csv(OUT/"claim_scores.csv",atom_rows)
    if grid_atom:b.write_csv(OUT/"claim_sensitivity.csv",grid_atom)
    if stress_rows:b.write_csv(OUT/"replication_stress.csv",stress_rows)
    p.dump(OUT/"aggregation_run.json",{"status":"OFFLINE_AGGREGATION_COMPLETE",
                "elapsed_seconds":round(time.perf_counter()-start,3),"llm_calls":0,
                "answer_decision_count":len(answer_rows),"claim_score_rows":len(atom_rows),
                "replication_stress_rows":len(stress_rows),
                "inputs_sha256":p.sha(OUT/"run_manifest.json"),
                "decisions_sha256":p.sha(OUT/"answer_decisions.jsonl")})
    print("OFFLINE DARC AGGREGATION COMPLETE",flush=True)

def as_bool(v):return str(v).strip().lower()=="true"

def score():
    # Evaluator-only access to original, provisional, fixed-answer labels.
    tasks,packet,pred,cached=replay_inputs()
    manifest=p.read_json(OUT/"run_manifest.json")
    b.require(manifest==freeze_manifest(packet),"Aggregation fingerprint changed")
    run_info=p.read_json(OUT/"aggregation_run.json")
    b.require(run_info["decisions_sha256"]==p.sha(OUT/"answer_decisions.jsonl") and
              run_info["inputs_sha256"]==p.sha(OUT/"run_manifest.json"),"Cached decisions changed")
    labels=b.labels(pred)
    decisions=p.read_jsonl(OUT/"answer_decisions.jsonl")
    expected=set(cached)
    combinations=collections.defaultdict(dict)
    for row in decisions:
        key=(row["method"],row["dependency"],row["threshold"],row["partial_weight"])
        qid=row["question_id"]
        b.require(qid in expected and qid not in combinations[key],"Duplicate or unexpected evaluation row")
        combinations[key][qid]=row["accepted"]
    b.require(all(set(v)==expected for v in combinations.values()),"Incomplete paired grid")
    def stats(method,accepted):
        n=len(accepted)
        c=collections.Counter(labels[qid,b.FIELD]["semantic_status"] for qid in accepted)
        return {"method":method,"accepted":n,"correct_provisional":c["CORRECT"],
                "partial_provisional":c["PARTIAL"],"incorrect_provisional":c["INCORRECT"],
                "ungradable_provisional":c["UNGRADABLE"],"coverage_all_30_pct":b.pct(n,30),
                "correct_among_accepted_pct":b.pct(c["CORRECT"],n),
                "semantic_success_all_30_pct":b.pct(c["CORRECT"],30)}
    strict=b.checkpoint()
    v1=a.checkpoint()
    b.require(set(strict)==set(v1)==expected,"Original comparison incomplete")
    baseline={q for q,r in cached.items() if r["answer_status"]=="SUPPORTED"}
    comparison=[stats("field_aware_fixed_answers",expected),
                stats("strict_verify_replay",{q for q in expected if strict[q]["strict_replay"]["accepted"]}),
                stats("atomic_v1",{q for q in expected if v1[q]["answer_status"]=="SUPPORTED"}),
                stats("span_scope_semantic_gate",baseline)]
    grid=[];removed={}
    for key,values in combinations.items():
        name,d,t,w=key
        accepted={q for q,val in values.items() if val}
        b.require(accepted<=baseline,"Aggregation added acceptance without entailment")
        row=stats(name,accepted)
        row.update({"dependency":d,"threshold":t,"partial_weight":w})
        if name=="sensitivity_grid":
            grid.append(row)
        else:
            comparison.append(row)
            removed[name]=dict(collections.Counter(labels[q,b.FIELD]["semantic_status"] for q in baseline-accepted))
    # Separate table including identical rows rather than suppressing ties.
    cols=["method","accepted","correct_provisional","partial_provisional","incorrect_provisional",
          "ungradable_provisional","coverage_all_30_pct","correct_among_accepted_pct","semantic_success_all_30_pct",
          "dependency","threshold","partial_weight"]
    comparison=[{k:r.get(k) for k in cols} for r in comparison]
    b.write_csv(OUT/"comparison.csv",comparison)
    b.write_csv(OUT/"sensitivity_grid.csv",sorted(grid,key=lambda r:(r["dependency"],r["threshold"],r["partial_weight"])))
    claim_rows=b.read_csv(OUT/"claim_scores.csv") if (OUT/"claim_scores.csv").exists() else []
    primary=[r for r in claim_rows if r["method"]=="darc_content_d05"]
    indep={(r["question_id"],r["claim_id"]):r for r in claim_rows if r["method"]=="canonical_independent"}
    score_changes=[]
    for row in primary:
        base=indep[(row["question_id"],row["claim_id"])]
        if row["score"]!="" and base["score"]!="":
            score_changes.append(abs(float(row["score"])-float(base["score"])))
    stress_path=OUT/"replication_stress.csv"
    stress_rows=b.read_csv(stress_path) if stress_path.exists() else []
    stress_summary=[]
    for m in ("raw_instance_vote","canonical_independent","darc_content_d05","canonical_group_balanced"):
        for kind in ("exact_presentation_replica","distinct_same_content_provenance"):
            sub=[r for r in stress_rows if r["method"]==m and r["perturbation"]==kind]
            stress_summary.append({"method":m,"perturbation":kind,"trials":len(sub),
                "max_absolute_score_delta":max((abs(float(r["score_delta"])) for r in sub),default=None),
                "decision_changes":sum(as_bool(r["decision_changed"]) for r in sub)})
    b.write_csv(OUT/"replication_summary.csv",stress_summary)
    pm=next(r for r in comparison if r["method"]=="darc_content_d05")
    matrix=p.read_jsonl(OUT/"provenance_matrix.jsonl")
    summary={"status":"DARC_CACHED_INTEGRATION_DEVELOPMENT_COMPLETE",
             "questions":30,"fixed_field_drafts":16,"atomic_claims":len(primary),
             "claims_with_probative_evidence":sum(int(r["probative_record_count"])>0 for r in primary),
             "claims_with_same_content_dependency":sum(int(r["probative_record_count"])>int(r["distinct_content_groups"]) for r in primary),
             "claims_with_canonical_duplicate_record":sum(r["raw"]!="" and int(r["raw"])>int(r["canonical"]) for r in primary),
             "claims_with_canonical_stance_conflict":sum(as_bool(r["canonical_conflict"]) for r in primary),
             "claims_with_changed_score_vs_independent":sum(x>EPS for x in score_changes),
             "max_absolute_score_change_vs_independent":max(score_changes,default=None),
             "records_without_valid_content_hash":sum(not r["source_hash_available"] for q in matrix for r in q["records"]),
             "primary_darc_result":pm,"comparison":comparison,
             "removed_acceptances_by_method_provisional":removed,
             "fixed_sensitivity_configurations":len(grid),
             "replication_stress":stress_summary,
             "llm_calls":0,"offline_aggregation_seconds":run_info["elapsed_seconds"],
             "independent_human_validation":False,"held_out_evaluation":False,
             "calibrated_reliability_or_dependency":False,"adaptive_acquisition":False,
             "notes":[
                 "Original darc_consolidated.aggregate reused; primary d=.5, mass threshold=1, partial=.5, unit reliability fixed before label scoring.",
                 "Canonical key uses artifact provenance, event type, parser locator and exact parsed payload hash; missing locator retains evidence ID.",
                 "Content-hash groups are dependency proxies, not measured error correlation; same hash never collapses distinct provenance.",
                 "All methods share cached semantic/scope/integrity gate; DARC cannot rescue semantically rejected answers or establish true entailment.",
                 "DARC d=0 is canonical independent; d=1 is group-balanced mass. These are explicit ablations rather than separate claimed innovations.",
                 "Repeated presentation records are synthetic perturbations to real cached matrices; distinct same-content identities are also synthetic, not real new corroboration.",
                 "Exact-replica invariance is algebraic. Distinct same-content record addition need not be invariant for d=.5.",
                 "Sensitivity grid is descriptive on the same development cases; no best configuration is chosen and no risk guarantee is inferred.",
                 "Only unchanged fixed-answer provisional labels used. Claim accuracy and new evidence entailment remain unvalidated.",
                 "Not full end-to-end autonomous investigation; 14 original abstentions unchanged and no adaptive acquisition in this phase."
             ]}
    p.dump(OUT/"phase10b_summary.json",summary)
    print(json.dumps(summary,indent=2),flush=True)
    print("PHASE 10B COMPLETE",flush=True)

def selftest():
    atom={"status":"SUPPORTED","joint_entailment":True,"scope_clear":True,
          "unresolved_contradiction_ids":[],"contradict_evidence_ids":[],
          "stances":{"E1":"support","E2":"support","E3":"partial"}}
    def m(e,a,h,l):
        return metadata("D1",{"evidence_id":e,"artifact_id":a,"sha256":h,
                       "event_type":"registry_value","locator":l,"data_json":"{}"})
    ms=[m("E1","A","a"*64,"L1"),m("E2","A","a"*64,"L2"),m("E3","B","a"*64,"L1")]
    obs,s,dec,c=evaluate(atom,ms,"canonical","content",.5,1,.5)
    assert not c and abs(s["score"]-1.25)<EPS and dec=="SUPPORTED"
    _,zero,_,_=evaluate(atom,ms,"canonical","content",0,1,.5)
    _,one,_,_=evaluate(atom,ms,"canonical","content",1,1,.5)
    assert abs(zero["score"]-2.5)<EPS and abs(one["score"]-2.5/3)<EPS
    assert len({x.key for x in obs})==3
    for n in REPLICATIONS:
        assert abs(aggregate(inject_exact(obs,obs[0],n),"canonical",.5)["score"]-s["score"])<EPS
    assert aggregate(inject_exact(obs,obs[0],10),"raw",0)["score"]>zero["score"]
    assert assess_score({**atom,"status":"INSUFFICIENT"},s,1)=="INSUFFICIENT"
    assert assess_score({**atom,"status":"CONTRADICTED"},s,1)=="CONTRADICTED"
    assert assess_score({**atom,"unresolved_contradiction_ids":["E4"]},s,1)=="INSUFFICIENT"
    replica=dataclasses.replace(obs[0],id="new",support=-1)
    assert inconsistent(obs+[replica])
    assert m("E3","B","a"*64,"L1")["canonical_key"]!=m("E1","A","a"*64,"L1")["canonical_key"]
    assert m("E1","A","invalid","L1")["content_group"]==m("E1","A","invalid","L1")["artifact_group"]
    stressrows=stress(atom,ms)
    assert stressrows and all(r["score_delta"]==0 for r in stressrows if r["perturbation"]=="exact_presentation_replica" and r["method"]!="raw_instance_vote")
    print("PASS: DARC endpoints, replication invariance, source identity, scope/semantic veto and synthetic stress.")
    print("No LLM or actual graph execution in selftest.")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command",nargs="?",default="all",choices=("all","run","score","selftest"))
    opt=ap.parse_args()
    if opt.command=="selftest":selftest();return
    if opt.command in ("all","run"):run()
    if opt.command in ("all","score"):score()

if __name__=="__main__":main()
