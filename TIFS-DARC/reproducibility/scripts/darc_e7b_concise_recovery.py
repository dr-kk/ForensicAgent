#!/usr/bin/env python3
"""E7B: paired concise-answer recovery on frozen E7 packets.

Requires darc_e6_e7_e8.py in the same project directory.
No raw artifact modification, new retrieval, reference-conditioned prompt,
or automatic human labels. Reruns resume per-stage checkpoints.
"""
import argparse, csv, json, random, re, statistics, time
from collections import Counter
from pathlib import Path
import darc_e6_e7_e8 as m

ROOT=Path(__file__).resolve().parent
METHODS=("E7-Draft","E7-DARC-gated","E7B-Concise","E7B-Strict","E7B-GroupBalanced","E7B-DARC-fixed","E7B-DARC-gated","E7B-Citation-gated")

def schema(shown):
    return {"type":"object","additionalProperties":False,
            "properties":{"answer":{"type":"string","maxLength":300},
                          "citations":{"type":"array","items":{"type":"string","enum":[x["id"] for x in shown]},"maxItems":8}},
            "required":["answer","citations"]}

def direct_prompt(q,shown):
    return json.dumps({
      "task": "Give the shortest complete answer to the specific question, not a narrative about the evidence. "
        "For a single name, number, date, time, path, or version, return only the requested value. "
        "If multiple items are requested, list only those items. Do not append incidental details, backup entries, "
        "other registry fields, or an explanation to the answer. Cite only records that establish that answer. "
        "Copy literal values accurately; do not invent units or infer an event from file presence. "
        "Distinguish original and backup hives, active and inactive values, entities and historical timestamps. "
        "Convert time offsets only when the encoding and applicable time scope are established. "
        "If the requested answer is not established, output empty answer and empty citations. "
        "Do not answer a different question. Output the answer and citation IDs as separate JSON fields.",
      "question":q,"evidence":shown},ensure_ascii=True)

def parse(z,shown):
    if type(z)!=dict or set(z)!={"answer","citations"}:raise m.SchemaError()
    a=z["answer"];c=z["citations"];ids={r["id"] for r in shown}
    if type(a)!=str or len(a)>300 or type(c)!=list or len(c)>8 or any(type(x)!=str or x not in ids for x in c):raise m.SchemaError()
    if len(set(c))!=len(c):raise m.SchemaError()
    a=a.strip()
    if bool(a)!=bool(c):raise m.SchemaError()
    return a,c

def stage(path,input_hash,fn):
    if path.exists():
        z=m.read(path);m.require(z["input_hash"]==input_hash,"Stale checkpoint "+str(path));return z
    start=time.monotonic()
    try:z=fn()
    except m.RepeatLimit:z={"status":"repeat_limit","model_calls":1}
    except m.SchemaError:z={"status":"schema_failure","model_calls":1}
    # Infrastructure failures deliberately stop; completed earlier stages preserved.
    z.update(input_hash=input_hash,wall_s=time.monotonic()-start)
    m.write(path,z)
    return z

def one(old,out,model,caller=m.call_model):
    qid=old["question_id"];rows=old["records"];shown=old["shown"]
    m.require(shown==m.packet_rows(rows),"Packet mismatch: "+qid)
    base=out/"checkpoints"/qid
    inp=m.jhash({"q":old["question"],"shown":shown,"model":model})
    def draft():
        if not shown:return {"status":"no_evidence","model_calls":0}
        prompt=direct_prompt(old["question"],shown)
        if len(prompt.encode())>m.MAX_PROMPT:return {"status":"over_budget","model_calls":0}
        answer,citations=parse(caller(model,prompt,schema(shown)),shown)
        return dict(status="answered" if answer else "abstain",answer=answer,citations=citations,model_calls=1)
    d=stage(base/"draft.json",inp,draft)
    answer=d.get("answer","");cites=d.get("citations",[])
    def verify():
        if not answer:return {"status":"no_answer","model_calls":0}
        # The whole minimal answer is audited as one conjunction. A compound
        # answer requires full support; partial support is insufficient.
        prompt=m.prompt_judge({"question":old["question"]},[answer],shown)
        if len(prompt.encode())>m.MAX_PROMPT:return {"status":"over_budget","model_calls":0}
        matrix=m.valid_matrix(caller(model,prompt,m.judge_schema(1,shown)),1,len(shown))
        return dict(status="valid",matrix=matrix,model_calls=1)
    v=stage(base/"verify.json",m.jhash([inp,d]),verify)
    matrix=v.get("matrix")
    a,all_ids,gated_ids=m.acceptance([answer] if answer else [],matrix,rows,shown)
    # Citations from generation must be independently model-judged SAME/S,
    # nontruncated, and complete acceptance must pass. Existence is not entailment.
    idmap={s["id"]:r["evidence_id"] for r,s in zip(rows,shown)}
    cited_ids=[idmap[x] for x in cites]
    citation_gate=bool(a["DARC-gated"] and cited_ids and set(cited_ids)<=set(gated_ids))
    accepted={"E7-Draft":bool(old["accepted"]["Draft"]),
              "E7-DARC-gated":bool(old["accepted"]["DARC-gated"]),
              "E7B-Concise":a["Draft"],"E7B-Strict":a["Strict"],
              "E7B-GroupBalanced":a["GroupBalanced"],"E7B-DARC-fixed":a["DARC-fixed"],
              "E7B-DARC-gated":a["DARC-gated"],"E7B-Citation-gated":citation_gate}
    reason=("draft_"+d["status"] if not answer else
            "judge_"+v["status"] if matrix is None else
            "incomplete_answer" if not matrix["complete"] else
            "scope_or_entailment_rejected" if not a["DARC-gated"] else
            "citation_rejected" if not citation_gate else "accepted")
    return dict(question_id=qid,case_id=old["case_id"],question=old["question"],
                old_answer=old["answer"],answer=answer,draft_status=d["status"],judge_status=v["status"],
                model_calls=d["model_calls"]+v["model_calls"],wall_s=d["wall_s"]+v["wall_s"],
                matrix=matrix,accepted=accepted,reason=reason,generated_citations=cited_ids,
                supporting_ids=all_ids,scope_gated_ids=gated_ids)

def score(rows,refs,out):
    m.require(set(refs)=={r["question_id"] for r in rows},"Reference/packet IDs mismatch")
    per=[];results=[]
    for method in METHODS:
        for r in rows:
            answer=(r["old_answer"] if method.startswith("E7-") else r["answer"]) if r["accepted"][method] else ""
            ref=refs[r["question_id"]]
            a,b=m.normalize(answer),m.normalize(ref)
            per.append(dict(method=method,question_id=r["question_id"],dataset=r["case_id"],
                answered=bool(answer),exact=bool(a and b and a==b),reference_in_answer=bool(a and b and b in a),
                answer_in_reference=bool(a and b and a in b),token_f1=m.token_f1(answer,ref)))
    for subset in ("ALL","D1","D2"):
        for method in METHODS:
            p=[r for r in per if r["method"]==method and (subset=="ALL" or r["dataset"]==subset)]
            if not p:continue
            n=len(p);answered=sum(r["answered"] for r in p);em=sum(r["exact"] for r in p)
            results.append(dict(dataset=subset,method=method,n=n,answered=answered,coverage=answered/n,
               exact_matches=em,exact_match=em/n,exact_among_answered=em/answered if answered else None,
               mean_token_f1=statistics.mean(r["token_f1"] for r in p),
               reference_contained=sum(r["reference_in_answer"] for r in p),
               answer_contained=sum(r["answer_in_reference"] for r in p)))
    m.writecsv(out/"comparison.csv",results);m.writecsv(out/"per_question_lexical.csv",per)
    paired={}
    for before,after in [("E7-Draft","E7B-Concise"),("E7-DARC-gated","E7B-DARC-gated"),("E7-DARC-gated","E7B-Citation-gated")]:
        x={r["question_id"]:r for r in per if r["method"]==before}
        y={r["question_id"]:r for r in per if r["method"]==after}
        paired[before+" -> "+after]=dict(
            new_answers=sum(y[k]["answered"] and not x[k]["answered"] for k in x),
            lost_answers=sum(x[k]["answered"] and not y[k]["answered"] for k in x),
            new_exact=sum(y[k]["exact"] and not x[k]["exact"] for k in x),
            lost_exact=sum(x[k]["exact"] and not y[k]["exact"] for k in x))
    return results,paired

def review(root,out,old,new,refs):
    # Distinct method variants remain masked. Serious human judgments need
    # evidence and authoritative reference/raw source access.
    by={r["question_id"]:r for r in old}
    items=[];mapping=[]
    for r in new:
        variants={}
        src=by[r["question_id"]]
        for method in METHODS:
            if not r["accepted"][method]:continue
            isold=method.startswith("E7-")
            ans=r["old_answer"] if isold else r["answer"]
            if method=="E7-DARC-gated":ids=src["scope_gated_ids"]
            elif method=="E7-Draft":ids=src["supporting_ids"]
            elif method in ("E7B-Concise","E7B-Citation-gated"):ids=r["generated_citations"]
            elif method=="E7B-DARC-gated":ids=r["scope_gated_ids"]
            else:ids=r["supporting_ids"]
            variants.setdefault((ans,tuple(sorted(ids))),[]).append(method)
        for (ans,ids),methods in variants.items():
            blind=m.jhash([r["question_id"],ans,ids])[:24]
            items.append(dict(blind_id=blind,question_id=r["question_id"],question=r["question"],answer=ans,
                 reference_unreviewed=refs[r["question_id"]],citation_ids=";".join(ids),
                 semantic="",citation="",rationale="",raw_source_check=""))
            mapping.append(dict(blind_id=blind,methods=methods,question_id=r["question_id"],
                      cited_records=[x for x in src["records"] if x["evidence_id"] in ids]))
    random.Random(9307).shuffle(items)
    m.freeze(out/"review_mapping_private.json",mapping)
    m.freeze(out/"review_items_private.json",items)
    base=root/"analyst_review"/"darc_e7b_concise"
    for who in ("A","B"):
        folder=base/("reviewer_"+who);folder.mkdir(parents=True,exist_ok=True)
        fields=list(items[0]) if items else ["blind_id","question_id","question","answer","reference_unreviewed","citation_ids","semantic","citation","rationale","raw_source_check"]
        safe=[{k:m.csv_safe(v) for k,v in x.items()} for x in items]
        m.writecsv(folder/"reviews.csv",safe,fields,create_only=True)
        m.writecsv(folder/"metadata.csv",[],["reviewer","independence_note","date"],create_only=True)
        m.freeze(folder/"cited_records.json",[{k:x[k] for k in ("blind_id","cited_records")} for x in mapping])
        f=folder/"INSTRUCTIONS.txt"
        if not f.exists():f.write_text("Method-masked review by actual independent analysts. Check official question/answer boundaries and the authoritative source. Assess CORRECT/PARTIAL/INCORRECT/UNGRADABLE and FULL/PARTIAL/NONE/UNCERTAIN/NOT_APPLICABLE citation; explain the decision. Mark raw-source check CHECKED or NOT_CHECKED. Do not change input fields. No automatic labels. Separate adjudication required before reporting human accuracy.\n",encoding="utf-8")
    return {"status":"ACTUAL_INDEPENDENT_ANNOTATIONS_REQUIRED","items":len(items),"directory":str(base)}

def run(root,out,model):
    olddir=root/"results"/"darc_e6_e7_e8"/"E7"
    predfile=olddir/"predictions_private.json"
    old=m.read(predfile);prior=m.read(olddir/"manifest.json")
    m.require(len(old)==91 and len({r["question_id"] for r in old})==91,"Require complete E7 predictions")
    m.require(Counter(r["case_id"] for r in old)==Counter(D1=31,D2=60),"Wrong E7 dataset counts")
    digest=m.model_digest(model)
    m.require(model==prior["model"] and digest==prior["model_digest"],"Use exact model/digest from original E7 run")
    m.freeze(out/"manifest.json",dict(script=m.sha(Path(__file__)),parent_module=m.sha(Path(m.__file__)),
       old_predictions=m.sha(predfile),old_manifest=m.sha(olddir/"manifest.json"),
       model=model,digest=digest,question_count=91,reference_in_prompt=False,context=m.NUM_CTX,max_predict=m.MAX_PREDICT,
       protocol="Same frozen E7 shown packets. One revised concise draft plus one whole-answer matrix. No new retrieval."))
    results=[]
    for i,r in enumerate(old,1):
        m.require(re.fullmatch(r"D[12]-Q\d{2}",r["question_id"]),"Unexpected ID")
        z=one(r,out,model);results.append(z)
        print(f"E7B {i}/91 {r['question_id']} {z['draft_status']}/{z['judge_status']} {z['reason']}",flush=True)
    m.require(m.sha(predfile)==m.read(out/"manifest.json")["old_predictions"],"Cached predictions changed")
    m.freeze(out/"predictions_private.json",results)
    # Load reference answers ONLY after predictions are frozen.
    refpath=root/"evaluator_private"/"phase5"/"reference_source_snapshot.jsonl"
    source=m.jsonl(refpath)
    refs={r["benchmark_id"]:r["source_answer"] for r in source}
    m.freeze(out/"reference_fingerprint.json",{"sha256":m.sha(refpath)})
    comp,paired=score(results,refs,out);packs=review(root,out,old,results,refs)
    s=dict(status="E7B_PAIRED_DEVELOPMENT_COMPLETE",questions=91,
           draft_status=dict(Counter(r["draft_status"] for r in results)),
           terminal_reason=dict(Counter(r["reason"] for r in results)),
           model_calls=sum(r["model_calls"] for r in results),wall_s=sum(r["wall_s"] for r in results),
           comparison=[x for x in comp if x["dataset"]=="ALL"],paired=paired,review=packs,
           semantic_accuracy_measured=False,held_out=False,raw_reparse=False,independent_validation=False,
           notes=["Post-hoc generation remediation after E7 diagnostics; not held-out improvement.",
                  "Identical cached packets, same local model; different prompt and output schema, so no isolated effect of brevity alone.",
                  "Whole-answer matrix is conservative, not claim-level decomposition for compound answers.",
                  "Citation gate is model-judged entailment with scope and truncation checks. Not human entailment.",
                  "Exact and containment scores are lexical proxies. Reference boundaries remain unreviewed.",
                  "No answer keys in model prompts; references loaded after prediction freeze. Code separation, not OS isolation."])
    m.write(out/"summary.json",s)
    print(json.dumps(s,indent=2,allow_nan=False))

def selftest():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        row=dict(evidence_id="e1",artifact_id="a",event_type="registry_value",locator="Key/ProductName",
                 data_json='{"value":"Example OS"}',source_path="Windows/system32/config/software",sha256="a"*64)
        old=dict(question_id="D1-Q01",case_id="D1",question="What operating system?",records=[row],
                 shown=m.packet_rows([row]),accepted={"Draft":True,"DARC-gated":False},answer="Example OS; extra fact")
        calls=[]
        def mock(model,prompt,format_schema):
            calls.append(prompt)
            return {"answer":"Example OS","citations":["E01"]} if len(calls)==1 else {"complete":True,"matrix":[{"stance":["S"],"scope":["SAME"]}]}
        a=one(old,Path(d),"MOCK",mock);b=one(old,Path(d),"MOCK",mock)
        assert a==b and len(calls)==2 and a["accepted"]["E7B-Citation-gated"]
        assert a["accepted"]["E7-Draft"] and not a["accepted"]["E7-DARC-gated"]
        c,p=score([a],{"D1-Q01":"Example OS"},Path(d))
        assert p["E7-Draft -> E7B-Concise"]["new_exact"]==1
        assert review(Path(d),Path(d),[old|{"supporting_ids":[],"scope_gated_ids":[]}],[a],{"D1-Q01":"Example OS"})["items"]>=1
        try:parse({"answer":"X","citations":["E99"]},old["shown"])
        except m.SchemaError:pass
        else:raise AssertionError("Invalid citation not rejected")
    print("PASS: mock paired generation, verified citation, exact resume, scoring and review export. No real LLM tested.")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("command",nargs="?",default="all",choices=("selftest","all"))
    p.add_argument("--root",type=Path,default=ROOT);p.add_argument("--model",default=m.MODEL)
    a=p.parse_args();selftest()
    if a.command=="all":run(a.root.resolve(),a.root.resolve()/"results"/"darc_e7b_concise",a.model)
