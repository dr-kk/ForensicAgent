#!/usr/bin/env python3
"""Method-masked independent analyst assessment of existing 7B QA predictions.

No new inference, no label autopopulation, no alteration to prior data/results.
Reviewers evaluate the 30 existing development questions and all final answered
predictions, not abstentions. Review reference boundaries against original PDFs.
Two actual reviewers must complete their worksheets; method masking is partial
(evidence availability is visible). This is not a held-out forensic benchmark.
"""
import argparse
import collections
import csv
import hashlib
import json
import random
from pathlib import Path

import phase6_qa_pilot as p

SOURCE=p.ROOT/"results"/"phase6_qa_qwen7b"
PRIVATE=p.ROOT/"evaluator_private"/"phase9_analyst_review"
PACKS=p.ROOT/"analyst_review"/"phase9"
OUT=p.ROOT/"results"/"phase9_analyst_review"
SEED=42
Q_STATES={"VALID","INVALID","UNCERTAIN"}
A_STATES={"CORRECT","PARTIAL","INCORRECT","UNGRADABLE"}
C_STATES={"FULL","PARTIAL","NONE","UNCERTAIN","NOT_APPLICABLE"}
RAW_STATES={"CHECKED","NOT_CHECKED"}
ROLES={"independent_analyst","author"}

def text(v):
    return str(v if v is not None else "")

def safe(s):
    s=text(s)
    # Protect spreadsheets against interpretation of untrusted evidence as formulas.
    return "'"+s if s.lstrip().startswith(("=","+","-","@")) else s

def write_csv(path,rows):
    if not rows:
        raise ValueError("No review rows")
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(".tmp")
    with tmp.open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader();w.writerows(rows)
    tmp.replace(path)

def read_csv(path):
    with path.open(newline="",encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def inputs():
    p.OUT=SOURCE
    pred=p.load_predictions()
    if len(pred)!=120:
        raise RuntimeError("Need complete 120-prediction Qwen7B run.")
    if set(pred)!={(qid,m) for qid in p.FIXED for m in p.METHODS}:
        raise RuntimeError("Incomplete prediction grid")
    summary=p.read_json(SOURCE/"qwen7b_summary.json")
    run=p.read_json(SOURCE/"run_manifest.json")
    if summary["model"]!="qwen2.5:7b" or run["model"]!="qwen2.5:7b":
        raise RuntimeError("Expected Qwen7B model")
    refs=p.reference_rows()
    tasks,packet=p.load_packet()
    refhash=p.sha(p.PRIVATE/"phase5"/"reference_source_snapshot.jsonl")
    if refhash!=summary["reference_snapshot_sha256"] or packet["packet_sha256"]!=run["packet_sha256"]:
        raise RuntimeError("Reference or question packet changed")
    for task in tasks:
        if refs[task["benchmark_id"]]["source_question"].strip()!=task["question"]:
            raise RuntimeError("Question/reference boundary mismatch")
    manifest={
        "script_sha256":p.sha(Path(__file__)),
        "predictions_sha256":p.sha(SOURCE/"predictions.jsonl"),
        "reference_sha256":refhash,"packet_sha256":packet["packet_sha256"],
        "graph_sha256":packet["graph_sha256"],"model":summary["model"],
        "question_count":30,"prediction_count":120,
        "answered_count":sum(r["status"]=="ANSWER" for r in pred.values()),
        "development_subset":True,"masking_seed":SEED
    }
    return pred,refs,manifest

def prepare():
    pred,refs,manifest=inputs()
    print("Checking read-only evidence graph fingerprints...",flush=True)
    paths=p.graph_paths()
    if {ds:p.sha(path) for ds,path in paths.items()}!=manifest["graph_sha256"]:
        raise RuntimeError("Graph hashes changed")
    PRIVATE.mkdir(parents=True,exist_ok=True)
    p.frozen_json(PRIVATE/"freeze_manifest.json",manifest)
    answers=[(k,r) for k,r in sorted(pred.items()) if r["status"]=="ANSWER"]
    if not answers:raise RuntimeError("No answers to review")
    rng=random.Random(SEED)
    rng.shuffle(answers)
    qrows=[]
    for qid in sorted(refs):
        r=refs[qid]
        ds=qid[:2]
        pdf="TestAnswers.pdf" if ds=="D1" else "leakage-answers.pdf"
        qrows.append({"question_id":qid,"question":safe(r["source_question"]),
                      "official_reference":safe(r["source_answer"]),
                      "reference_pdf":f"datasets/{p.DATASETS[ds]}/ground_truth/{pdf}",
                      "boundary_status":"PENDING","notes":""})
    mapping={};arows=[];details=[]
    conns={ds:p.ro(path) for ds,path in paths.items()}
    try:
        for i,((qid,method),r) in enumerate(answers,1):
            rid=f"R{i:03}"
            ref=refs[qid]
            ids=r.get("evidence_ids",[])
            records=p.records(conns[qid[:2]],ids)
            # Full parsed rows, not truncated prompt snippets. No model ID or method.
            details.append({"review_id":rid,"question_id":qid,"cited_records":records})
            mapping[rid]={"question_id":qid,"method":method,"citation_count":len(records)}
            arows.append({
                "review_id":rid,"question_id":qid,
                "question":safe(ref["source_question"]),
                "official_reference":safe(ref["source_answer"]),
                "candidate_answer":safe(r["answer"]),
                "cited_record_count":str(len(records)),
                "cited_record_ids":safe("; ".join(ids)),
                "semantic_status":"PENDING","citation_status":"PENDING",
                "raw_source_status":"NOT_CHECKED","raw_source_note":"","notes":""
            })
    finally:
        for c in conns.values():
            c.close()
    p.frozen_json(PRIVATE/"method_mapping.json",mapping)
    # Freeze immutable display fields for checking worksheet edits at score time.
    p.frozen_json(PRIVATE/"original_questions.json",qrows)
    p.frozen_json(PRIVATE/"original_answers.json",arows)
    p.frozen_json(PRIVATE/"cited_records.json",details)
    for name,seed in (("reviewer_A",1001),("reviewer_B",1002)):
        folder=PACKS/name
        folder.mkdir(parents=True,exist_ok=True)
        aa=list(arows);random.Random(seed).shuffle(aa)
        files={"questions.csv":qrows,"answers.csv":aa,
               "reviewer_meta.csv":[{"reviewer_pseudonym":"","role":"PENDING",
                                     "review_date":"","independence_note":""}]}
        for filename,rows in files.items():
            if not (folder/filename).exists():
                write_csv(folder/filename,rows)
        if not (folder/"cited_records.jsonl").exists():
            p.write_jsonl(folder/"cited_records.jsonl",details)
        readme=(
            "METHOD-MASKED REVIEW INSTRUCTIONS\n\n"
            "Use this private institutional review packet only. Do not publish or share "
            "artifact contents outside the authorized review team.\n"
            "Do not view the predictions, method mapping, other reviewer worksheet or "
            "previous performance tables before completing the assessment.\n"
            "Fill reviewer_meta.csv with a distinct pseudonym, actual role "
            "(independent_analyst or author), review date and independence note.\n\n"
            "questions.csv: Compare the extracted question and reference answer with the "
            "original NIST PDF (source path given). Set boundary_status=VALID if the "
            "question/answer extraction is accurate and sufficient for assessment; "
            "INVALID if extraction is wrong; UNCERTAIN otherwise. Add a note if not VALID.\n\n"
            "answers.csv: Assess the candidate's SEMANTIC answer against the official "
            "reference, not string overlap. Set semantic_status=CORRECT only if all "
            "material requested facts are correct and complete; PARTIAL for a correct "
            "subset without a materially wrong factual assertion; INCORRECT for material "
            "error; UNGRADABLE if the reference is ambiguous or the boundary is invalid.\n"
            "For citation_status, open cited_records.jsonl and locate review_id. "
            "FULL if all material assertions are supported by the cited parsed evidence; "
            "PARTIAL if some but not all are supported; NONE if none are supported or a "
            "material assertion is contradicted; UNCERTAIN if unclear; NOT_APPLICABLE only "
            "when cited_record_count is zero. The mere existence of a citation is not entailment.\n"
            "raw_source_status defaults to NOT_CHECKED. Change to CHECKED only if you independently "
            "verified the cited source artifact(s) against raw evidence, with exact method/locator "
            "and result in raw_source_note. Do not infer a raw verification from parsed records.\n"
            "Use notes to document ambiguity, wrong answers and citation issues. "
            "Do not modify immutable columns or decide labels for the other reviewer. Save CSV files.\n\n"
            "Only answered predictions are shown. Abstentions are already recorded and "
            "remain in question denominators. Method masking is partial: lack of citation "
            "may reveal the closed-book condition. This development subset is not held-out.\n"
        )
        if not (folder/"README.txt").exists():
            p.atomic_text(folder/"README.txt",readme)
    print(json.dumps({
        "status":"REVIEW_PACKS_READY","questions_per_reviewer":len(qrows),
        "answers_per_reviewer":len(arows),"abstentions_not_manually_scored":120-len(arows),
        "reviewer_A":str(PACKS/"reviewer_A"),"reviewer_B":str(PACKS/"reviewer_B"),
        "note":"Only distribute individual reviewer folders, not evaluator_private. Existing labels remain blank."
    },indent=2))

def keyed(rows,key,expected,immutable,filename):
    actual={}
    for r in rows:
        i=r[key]
        if i in actual or i not in expected:
            raise RuntimeError("Duplicate or unknown ID in "+filename)
        for f in immutable:
            if text(r.get(f))!=text(expected[i].get(f)):
                raise RuntimeError(f"Immutable field edited: {filename} / {i} / {f}")
        actual[i]=r
    if set(actual)!=set(expected):
        raise RuntimeError("Missing rows in "+filename)
    return actual

def label(row,key,allowed):
    value=row.get(key,"").strip().upper()
    if value not in allowed:
        raise ValueError(f"{key} incomplete: {value or 'blank'}")
    return value

def load_reviewer(name,qr,ar):
    folder=PACKS/name
    meta=read_csv(folder/"reviewer_meta.csv")
    if len(meta)!=1:
        raise RuntimeError("Reviewer metadata must have exactly one row")
    meta=meta[0]
    role=meta.get("role","").strip().lower()
    if role not in ROLES or not all(meta.get(x,"").strip() for x in
                                    ("reviewer_pseudonym","review_date","independence_note")):
        raise RuntimeError(name+" reviewer metadata incomplete")
    q=keyed(read_csv(folder/"questions.csv"),"question_id",qr,
            ("question","official_reference","reference_pdf"),name+"/questions.csv")
    a=keyed(read_csv(folder/"answers.csv"),"review_id",ar,
            ("question_id","question","official_reference","candidate_answer",
             "cited_record_count","cited_record_ids"),name+"/answers.csv")
    for r in q.values():
        b=label(r,"boundary_status",Q_STATES)
        if b!="VALID" and not r.get("notes","").strip():
            raise ValueError("Explain non-valid question boundary: "+r["question_id"])
    for r in a.values():
        sem=label(r,"semantic_status",A_STATES)
        cit=label(r,"citation_status",C_STATES)
        raw=label(r,"raw_source_status",RAW_STATES)
        if (cit=="NOT_APPLICABLE") != (int(r["cited_record_count"])==0):
            raise ValueError("Citation applicability mismatch: "+r["review_id"])
        if raw=="CHECKED" and (not r.get("raw_source_note","").strip() or not int(r["cited_record_count"])):
            raise ValueError("Raw-source verification needs cited record(s) and a documented check")
        if sem!="CORRECT" and not r.get("notes","").strip():
            raise ValueError("Explain non-correct semantic rating: "+r["review_id"])
    return meta,q,a

def pct(n,d):
    return round(100*n/d,2) if d else None

def agreement(xs,ys):
    n=len(xs)
    if not n:return {"n":0,"agreement_pct":None,"cohen_kappa":None}
    po=sum(a==b for a,b in zip(xs,ys))/n
    c1,c2=collections.Counter(xs),collections.Counter(ys)
    pe=sum(c1[k]*c2[k] for k in set(c1)|set(c2))/(n*n)
    return {"n":n,"agreement_pct":round(100*po,2),
            "cohen_kappa":round((po-pe)/(1-pe),4) if pe<1 else None}

def score():
    pred,refs,manifest=inputs()
    if manifest!=p.read_json(PRIVATE/"freeze_manifest.json"):
        raise RuntimeError("Frozen assessment inputs changed")
    qr={r["question_id"]:r for r in p.read_json(PRIVATE/"original_questions.json")}
    ar={r["review_id"]:r for r in p.read_json(PRIVATE/"original_answers.json")}
    mapping=p.read_json(PRIVATE/"method_mapping.json")
    ma,qa,aa=load_reviewer("reviewer_A",qr,ar)
    mb,qb,ab=load_reviewer("reviewer_B",qr,ar)
    if ma["reviewer_pseudonym"].strip().casefold()==mb["reviewer_pseudonym"].strip().casefold():
        raise RuntimeError("Two distinct actual reviewers required")
    valid_q={qid for qid in qr if qa[qid]["boundary_status"].strip().upper()==
             qb[qid]["boundary_status"].strip().upper()=="VALID"}
    rows=[]
    for rid,r in mapping.items():
        qid=r["question_id"]
        a,b=aa[rid],ab[rid]
        sem=[x["semantic_status"].strip().upper() for x in (a,b)]
        cit=[x["citation_status"].strip().upper() for x in (a,b)]
        raw=[x["raw_source_status"].strip().upper() for x in (a,b)]
        rows.append({"review_id":rid,"question_id":qid,"method":r["method"],
            "valid_reference_boundary":qid in valid_q,
            "semantic_A":sem[0],"semantic_B":sem[1],
            "semantic_consensus":sem[0] if sem[0]==sem[1] else "DISAGREEMENT",
            "citation_A":cit[0],"citation_B":cit[1],
            "citation_consensus":cit[0] if cit[0]==cit[1] else "DISAGREEMENT",
            "raw_source_checked_by_both":raw==["CHECKED","CHECKED"]})
    comparison=[]
    for method in p.METHODS:
        subset=[r for r in rows if r["method"]==method and r["valid_reference_boundary"]]
        answered=len(subset);n=len(valid_q)
        correct=sum(r["semantic_consensus"]=="CORRECT" for r in subset)
        grounded=sum(r["semantic_consensus"]=="CORRECT" and r["citation_consensus"]=="FULL" for r in subset)
        comparison.append({
            "method":method,"valid_questions":n,"answered":answered,
            "abstained":n-answered,"coverage_pct":pct(answered,n),
            "consensus_semantically_correct":correct,"consensus_partial":sum(r["semantic_consensus"]=="PARTIAL" for r in subset),
            "consensus_incorrect":sum(r["semantic_consensus"]=="INCORRECT" for r in subset),
            "consensus_ungradable":sum(r["semantic_consensus"]=="UNGRADABLE" for r in subset),
            "semantic_disagreements":sum(r["semantic_consensus"]=="DISAGREEMENT" for r in subset),
            "conservative_semantic_success_pct":pct(correct,n),
            "conservative_correct_among_answered_pct":pct(correct,answered),
            "consensus_correct_and_fully_cited":grounded,
            "conservative_grounded_success_pct":pct(grounded,n) if method!="LLM-only" else None,
            "raw_source_checked_by_both":sum(r["raw_source_checked_by_both"] for r in subset)
        })
    evaluated=[r for r in rows if r["valid_reference_boundary"]]
    cited=[r for r in evaluated if mapping[r["review_id"]]["citation_count"]>0]
    OUT.mkdir(parents=True,exist_ok=True)
    write_csv(OUT/"review_agreement_details.csv",rows)
    write_csv(OUT/"comparison.csv",comparison)
    summary={
        "status":"ANALYST_REVIEW_COMPLETE",
        "model":manifest["model"],"reviewer_roles":[ma["role"],mb["role"]],
        "both_roles_declared_independent":all(m["role"].strip().lower()=="independent_analyst" for m in (ma,mb)),
        "independence_mechanically_verified":False,
        "questions_reviewed":len(qr),"answers_reviewed":len(ar),
        "valid_reference_questions_consensus":len(valid_q),
        "excluded_boundary_questions":sorted(set(qr)-valid_q),
        "boundary_agreement":agreement([qa[q]["boundary_status"].strip().upper() for q in qr],
                                         [qb[q]["boundary_status"].strip().upper() for q in qr]),
        "semantic_agreement_valid_boundaries":agreement([r["semantic_A"] for r in evaluated],
                                                        [r["semantic_B"] for r in evaluated]),
        "citation_agreement_cited_answers":agreement([r["citation_A"] for r in cited],
                                                      [r["citation_B"] for r in cited]),
        "comparison":comparison,
        "notes":[
            "Existing 30-question development subset; no new inference. Not held-out generalization.",
            "Two reviewer judgments are compared; disagreements retained and not automatically resolved.",
            "Conservative success uses all questions with both reference boundaries marked VALID; abstentions, disagreements and ungradable answers do not count as correct.",
            "Grounded success additionally requires both reviewers to rate citation entailment FULL.",
            "Raw-artifact verification is reviewer-declared only when documented, not independently checked by software.",
            "Reviewer role declaration cannot establish actual independence; no automatic approval.",
            "Method names masked but citation availability may reveal closed-book answers."
        ]
    }
    p.dump(OUT/"phase9_summary.json",summary)
    print(json.dumps(summary,indent=2))

def status():
    if not (PRIVATE/"freeze_manifest.json").exists():
        print("Run prepare first.");return
    for name in ("reviewer_A","reviewer_B"):
        folder=PACKS/name
        q=read_csv(folder/"questions.csv")
        a=read_csv(folder/"answers.csv")
        print(name,json.dumps({
            "questions_completed":sum(r.get("boundary_status","").strip().upper() in Q_STATES for r in q),
            "questions_total":len(q),
            "answers_completed":sum(r.get("semantic_status","").strip().upper() in A_STATES
                                     and r.get("citation_status","").strip().upper() in C_STATES for r in a),
            "answers_total":len(a)
        }))

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command",nargs="?",choices=("prepare","status","score"),default="prepare")
    args=ap.parse_args()
    if args.command=="prepare":prepare()
    elif args.command=="status":status()
    else:score()
if __name__=="__main__":
    main()
