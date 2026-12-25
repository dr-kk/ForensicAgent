#!/usr/bin/env python3
"""Run all four development-pilot methods using the same local Qwen2.5:7B.
Keep the Phase 6 draft prompts, retrieval, budgets, and schema-fixed verifier.
No baseline predictions reused. Original Phase 6/SchemaFix outputs unchanged.

Run: python -u phase6_qwen7b.py
Requires phase6_qa_pilot.py, phase6_schemafix.py and previous benchmark packet.
"""
import argparse
import json
from pathlib import Path
import phase6_qa_pilot as p
import phase6_schemafix as s

MODEL = "qwen2.5:7b"
OUT = p.ROOT/"results"/"phase6_qa_qwen7b"

def configure():
    _,packet=p.load_packet()
    p.OUT=OUT
    p.verify=s.verify
    OUT.mkdir(parents=True,exist_ok=True)
    p.frozen_json(OUT/"variant_manifest.json",{
        "model":MODEL,
        "runner_sha256":p.sha(Path(__file__)),
        "pilot_module_sha256":p.sha(Path(p.__file__)),
        "schemafix_module_sha256":p.sha(Path(s.__file__)),
        "packet_sha256":packet["packet_sha256"],
        "graph_sha256":packet["graph_sha256"],
        "methods":list(p.METHODS),
        "options":p.OPTIONS,
        "initial_k":p.FIRST_K,
        "maximum_k":p.K,
        "draft_generation":"Original Phase 6 draft generator, unchanged",
        "verification":"SchemaFix keyed-stances constrained verifier, unchanged",
        "reused_predictions":0,
        "development_subset":True
    })

def score():
    # Reference check is evaluator-only; not used by generation.
    previous=p.read_json(p.ROOT/"results"/"phase6_qa_pilot"/"phase6_summary.json")
    actual=p.sha(p.PRIVATE/"phase5"/"reference_source_snapshot.jsonl")
    if actual!=previous["reference_snapshot_sha256"]:
        raise RuntimeError("Reference snapshot changed: comparison must not mix reference versions.")
    p.score()
    summary=p.read_json(OUT/"phase6_summary.json")
    predictions=p.load_predictions()
    summary["status"]="QWEN7B_DEVELOPMENT_PILOT_COMPLETE"
    summary["reused_predictions"]=0
    summary["new_predictions"]=len(predictions)
    summary["verifier_diagnostics"]=s.diagnostics(predictions)
    summary["notes"]+= [
        "All four methods freshly evaluated with the same Qwen 2.5 7B model and original draft settings.",
        "Verify-RAG uses the previously tested JSON-schema verifier without changing its decision predicate.",
        "7B selected after a small synthetic control test; this is an exploratory development comparison, not held-out model selection.",
        "Baseline draft schema remains unchanged; invalid citation attempts and abstentions are retained.",
        "No original 3B results, evidence graphs, or review labels were altered."
    ]
    p.dump(OUT/"qwen7b_summary.json",summary)
    print("\nQWEN7B COMPARISON")
    print(json.dumps(summary,indent=2))
    print("Saved:", OUT/"qwen7b_summary.json")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",nargs="?",choices=("all","run","score"),default="all")
    args=parser.parse_args()
    configure()
    if args.command in ("all","run"):
        p.run(MODEL)
    if args.command in ("all","score"):
        score()

if __name__=="__main__":
    main()
