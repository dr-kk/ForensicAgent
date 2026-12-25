#!/usr/bin/env python3
"""Phase 6.2: strictly constrained verifier output, original decision gate.
Requires phase6_qa_pilot.py and its completed Phase 6 directory beside this file.
Runs only 30 new Verify-RAG cases, reuses 90 original baseline predictions.
Original data, results and review labels are not changed. Standard library only.
"""
import argparse
import collections
import json
from pathlib import Path
import phase6_qa_pilot as p

ORIGINAL = p.ROOT / "results" / "phase6_qa_pilot"
NEW = p.ROOT / "results" / "phase6_qa_schemafix"
STANCES = ("support", "contradict", "irrelevant")

def schema(labels):
    return {
        "type": "object",
        "properties": {
            "entails_all": {"type": "boolean"},
            "contradiction": {"type": "boolean"},
            "stances": {
                "type": "object",
                "properties": {label: {"type": "string", "enum": list(STANCES)}
                               for label in labels},
                "required": list(labels),
                "additionalProperties": False
            }
        },
        "required": ["entails_all", "contradiction", "stances"],
        "additionalProperties": False
    }

def valid_response(obj, labels):
    if not isinstance(obj, dict):
        return False
    stances = obj.get("stances")
    return (set(obj) == {"entails_all","contradiction","stances"}
            and type(obj.get("entails_all")) is bool
            and type(obj.get("contradiction")) is bool
            and isinstance(stances, dict) and set(stances) == set(labels)
            and all(isinstance(v,str) and v in STANCES for v in stances.values()))

def constrained(model_name, prompt, labels):
    # Same local model, options and API as V1; only verifier format is changed.
    out = p.request_json("/api/generate", {
        "model": model_name, "system": p.SYS,
        "prompt": json.dumps(prompt, ensure_ascii=True),
        "stream": False, "format": schema(labels),
        "options": p.OPTIONS, "keep_alive": "10m"
    })
    try:
        return json.loads(out["response"])
    except (ValueError, TypeError, KeyError):
        return None

def verify(model, q, pred, recs):
    labels = pred["citation_labels"]
    if pred["status"] != "ANSWER" or not labels:
        return {"accepted": False, "score": 0.0, "reason": "no_grounded_draft",
                "called": False}
    prompt = {
        "task": "critically verify proposed answer",
        "question": q,
        "proposed_answer": pred["answer"],
        "cited_ids": labels,
        "evidence": p.shown(recs),
        "instruction": (
            "Act as a skeptical verifier, not an advocate. Check every material "
            "assertion against the cited evidence. Seek contradictions in all provided "
            "records. Do not infer completeness from a sample. Set entails_all true "
            "only if the full answer is supported; set contradiction true if any "
            "available record contradicts it. In stances, provide exactly one value "
            "for every cited ID as a JSON property. Values: support, contradict, or "
            "irrelevant. A supporting record must substantively support a material "
            "assertion. Use the response schema; do not add fields."
        )
    }
    obj = constrained(model.name, prompt, labels)
    valid = valid_response(obj, labels)
    byid = obj["stances"] if valid else {}
    # Identical dependency discount and acceptance predicate to phase6_qa_pilot.py.
    groups = collections.defaultdict(dict)
    if valid:
        for label, stance in byid.items():
            r = recs[int(label[1:])-1]
            key = (r["artifact_id"], r["locator"] or r["evidence_id"])
            groups[r["artifact_id"]][key] = stance
    score = sum(sum(s == "support" for s in g.values()) /
                (1 + 0.5*(len(g)-1)) for g in groups.values())
    accepted = (valid and obj["entails_all"] is True
                and obj["contradiction"] is False
                and all(x == "support" for x in byid.values()) and score >= 1.0)
    if not valid:
        reason = "schema_failure"
    elif obj["contradiction"]:
        reason = "contradiction"
    elif not obj["entails_all"]:
        reason = "incomplete_entailment"
    elif any(x != "support" for x in byid.values()):
        reason = "non_supporting_citation"
    elif score < 1.0:
        reason = "below_support_threshold"
    else:
        reason = "supported"
    return {
        "accepted": bool(accepted), "score": round(score, 6),
        "reason": reason, "called": True, "verifier_schema_valid": bool(valid),
        "stances": byid,
        "entails_all": obj["entails_all"] if valid else None,
        "contradiction": obj["contradiction"] if valid else None
    }

def preflight(model):
    # This is a synthetic API test, not a benchmark prediction.
    labels = ["E01", "E02"]
    prompt = {
        "task": "Synthetic schema smoke test only",
        "question": "What is the operating system?",
        "proposed_answer": "Windows XP",
        "cited_ids": labels,
        "evidence": [{"id":"E01","data":"ProductName: Windows XP"},
                     {"id":"E02","data":"Unrelated mouse configuration"}],
        "instruction": "Return entails_all, contradiction, and stances keyed by both cited IDs. Evaluate the supplied synthetic records."
    }
    obj = constrained(model, prompt, labels)
    if not valid_response(obj, labels):
        raise RuntimeError("Structured-output preflight failed. No verifier experiment started. Check local Ollama JSON-schema support.")
    p.dump(NEW/"schema_preflight.json", {
        "schema_valid": True, "synthetic_only": True,
        "semantic_smoke_test_pass": (obj["entails_all"] is True
            and obj["contradiction"] is False and obj["stances"] ==
            {"E01":"support", "E02":"irrelevant"}),
        "response": obj
    })
    print("PASS: JSON-schema output preflight (synthetic; not scored)", flush=True)

def old_data():
    p.OUT = ORIGINAL
    old = p.read_json(ORIGINAL/"run_manifest.json")
    old_predictions = p.load_predictions()
    if len(old_predictions) != 120:
        raise ValueError("Original Phase 6 must contain all 120 predictions.")
    return old, old_predictions

def run():
    old, old_preds = old_data()
    tasks, packet = p.load_packet()
    current = {
        "script_sha256": p.sha(Path(p.__file__)),
        "packet_sha256": packet["packet_sha256"],
        "graph_sha256": packet["graph_sha256"],
        "options": p.OPTIONS, "methods": list(p.METHODS),
        "initial_k": p.FIRST_K, "maximum_k": p.K,
        "max_data_characters": p.MAX_FIELD
    }
    for key, value in current.items():
        if old.get(key) != value:
            raise RuntimeError("Original experiment configuration mismatch: "+key)
    model_name = old["model"]
    paths = p.graph_paths()
    print("Checking unchanged model and evidence graph fingerprints...", flush=True)
    for ds,path in paths.items():
        if p.sha(path) != old["graph_sha256"][ds]:
            raise RuntimeError("Graph fingerprint changed: "+ds)
    if p.model_digest(model_name) != old["model_digest"]:
        raise RuntimeError("Local model digest changed; cannot reuse baseline predictions.")
    p.OUT = NEW
    NEW.mkdir(parents=True, exist_ok=True)
    manifest = {**old,
        "schemafix_script_sha256": p.sha(Path(__file__)),
        "original_predictions_sha256": p.sha(ORIGINAL/"predictions.jsonl"),
        "original_run_manifest_sha256": p.sha(ORIGINAL/"run_manifest.json"),
        "variant": "Verify-RAG JSON-schema keyed stances",
        "reused_baseline_predictions": 90,
        "new_verifier_questions": 30
    }
    p.frozen_json(NEW/"run_manifest.json", manifest)
    results = p.load_predictions()
    baselines = {k:r for k,r in old_preds.items() if k[1] != "Verify-RAG"}
    for k,r in baselines.items():
        if k in results and results[k] != r:
            raise RuntimeError("Baseline checkpoint mismatch: "+str(k))
        results[k] = r
    p.write_jsonl(NEW/"predictions.jsonl", results.values())
    remaining = [q for q in tasks if (q["benchmark_id"],"Verify-RAG") not in results]
    print(f"REUSED 90 baseline predictions; {len(remaining)} verifier questions pending.", flush=True)
    if remaining and not (NEW/"schema_preflight.json").exists():
        preflight(model_name)
    p.verify = verify
    model = p.LocalModel(model_name)
    conns = {ds:p.ro(path) for ds,path in paths.items()}
    try:
        for q in remaining:
            key = (q["benchmark_id"],"Verify-RAG")
            print(f"{len(results)-89}/30 {key[0]} Verify-RAG-SchemaFix", flush=True)
            try:
                r = p.attempt(model, "Verify-RAG", q, conns[q["dataset"]])
            except p.ModelError as exc:
                p.dump(NEW/"last_api_failure.json", {
                    "benchmark_id":key[0],"error":str(exc)[:500]})
                raise SystemExit("Local Ollama failed. Results checkpointed; rerun the same command.") from exc
            results[key] = r
            p.write_jsonl(NEW/"predictions.jsonl",results.values())
            print(f"  {r['status']} | calls={r['model_calls']} | {r['latency_s']:.2f}s", flush=True)
    finally:
        for conn in conns.values():
            conn.close()
    (NEW/"last_api_failure.json").unlink(missing_ok=True)
    print("30/30 verifier questions complete, original results preserved.", flush=True)

def diagnostics(predictions):
    c = collections.Counter()
    for (_,method),r in predictions.items():
        if method != "Verify-RAG":
            continue
        c["questions"] += 1
        c["answered_questions"] += int(r["status"]=="ANSWER")
        for t in r.get("trace",[]):
            c["draft_attempts"] += 1
            d,v = t["draft"],t.get("verification",{})
            c["invalid_draft_citations"] += int(bool(d.get("invalid_citations")))
            if d.get("status") != "ANSWER":
                c["draft_abstentions"] += 1
            elif not d.get("evidence_ids"):
                c["missing_citations"] += 1
            if v.get("called"):
                c["verifier_calls"] += 1
                if not v.get("verifier_schema_valid"):
                    c["verifier_schema_failures"] += 1
                else:
                    c["verifier_schema_valid"] += 1
                    c["accepted_attempts"] += int(bool(v.get("accepted")))
                    if not v.get("accepted"):
                        c["reject_"+v.get("reason","unknown")] += 1
    for key in ("verifier_calls","verifier_schema_failures","verifier_schema_valid",
                "accepted_attempts","answered_questions"):
        c.setdefault(key,0)
    result = dict(c)
    result["verifier_schema_compliance_pct"] = (
        round(100*c["verifier_schema_valid"]/c["verifier_calls"],2)
        if c["verifier_calls"] else None)
    return result

def score():
    old,old_preds = old_data()
    old_summary = p.read_json(ORIGINAL/"phase6_summary.json")
    p.OUT = NEW
    new_manifest = p.read_json(NEW/"run_manifest.json")
    if (p.sha(ORIGINAL/"predictions.jsonl") != new_manifest["original_predictions_sha256"]
        or p.sha(ORIGINAL/"run_manifest.json") != new_manifest["original_run_manifest_sha256"]):
        raise RuntimeError("Original predictions or manifest changed.")
    refsha = p.sha(p.PRIVATE/"phase5"/"reference_source_snapshot.jsonl")
    if refsha != old_summary["reference_snapshot_sha256"]:
        raise RuntimeError("Reference snapshot changed; comparison is not valid.")
    new_preds = p.load_predictions()
    if len(new_preds) != 120:
        raise RuntimeError("Incomplete new results.")
    expected_baselines = {k:r for k,r in old_preds.items() if k[1]!="Verify-RAG"}
    if any(new_preds.get(k)!=r for k,r in expected_baselines.items()):
        raise RuntimeError("Baseline predictions changed.")
    p.score()
    new_summary=p.read_json(NEW/"phase6_summary.json")
    old_ver=next(r for r in old_summary["methods"] if r["method"]=="Verify-RAG")
    new_ver=next(r for r in new_summary["methods"] if r["method"]=="Verify-RAG")
    summary = {
        "status":"SCHEMAFIX_DEVELOPMENT_PILOT_COMPLETE",
        "reused_baseline_predictions":90, "new_verifier_predictions":30,
        "model":old["model"],
        "original_verifier_diagnostics":diagnostics(old_preds),
        "schemafix_verifier_diagnostics":diagnostics(new_preds),
        "original_verify_rag":old_ver,
        "schemafix_verify_rag":{**new_ver,"method":"Verify-RAG-SchemaFix"},
        "comparison_methods":[r for r in new_summary["methods"] if r["method"]!="Verify-RAG"]+
            [{**new_ver,"method":"Verify-RAG-SchemaFix"}],
        "semantic_answer_accuracy_measured":False,
        "independent_benchmark_validated":False,
        "note":"Post-hoc format repair on the same development subset, not a held-out improvement. "
               "Acceptance formula unchanged. Drafts generated again with unchanged settings; "
               "90 original baselines reused. Lexical agreement is not correctness. "
               "Schema compliance is not evidence entailment; independent evaluation is still required."
    }
    p.dump(NEW/"schemafix_summary.json",summary)
    print("\nSCHEMA FIX COMPARISON")
    print(json.dumps(summary,indent=2))
    print("Saved:",NEW/"schemafix_summary.json")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",nargs="?",choices=("all","run","score"),default="all")
    args=parser.parse_args()
    if args.command in ("all","run"):
        run()
    if args.command in ("all","score"):
        score()
if __name__=="__main__":
    main()
