#!/usr/bin/env python3
"""Check the archived result bundle and recover its published aggregate CSVs.

This operates on archived metrics, not raw evidence or independent ground truth.
Python standard library only; no LLM calls or source-image modification.
"""
from pathlib import Path
from hashlib import sha256
from statistics import mean
import argparse
import csv
import io
import json

def read_csv(blob):
    return list(csv.DictReader(io.StringIO(blob.lstrip("\ufeff"))))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle", type=Path, default=Path(__file__).with_name("publication_results.json"))
    p.add_argument("--export", type=Path, help="Optional NEW directory for recovered CSV/JSON")
    args = p.parse_args()
    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    files = bundle["files"]
    for name, obj in files.items():
        assert sha256(obj["text"].encode("utf-8")).hexdigest() == obj["sha256"], name
        path = Path(name)
        assert not path.is_absolute() and ".." not in path.parts, name
    def rows(name):
        return read_csv(files[name]["text"])
    e6 = rows("results/E6_Synthetic_Dependency/comparison.csv")
    scores = {r["method"]:float(r["accuracy"])*100 for r in e6 if r["regime"]=="ALL" and r["rho"]=="ALL" and r["scenario"]=="clean"}
    v2 = rows("results/E8_V2_Overall/overall_metrics.csv")
    hybrid = rows("results/E8_V2_Hybrid/overall_metrics.csv")
    e9 = rows("results/E9/metrics.csv")
    def acc(data, method):
        vals = [float(r["accuracy"])*100 for r in data if r["method"]==method]
        assert len(vals)==3, method
        return mean(vals)
    def e9acc(method):
        vals = [float(r["accuracy"]) for r in e9 if r["scenario"]=="replica20" and r["method"]==method]
        assert len(vals)==3, method
        return mean(vals)
    stats = {
        "E6_RawWeighted_accuracy_pct":scores["RawWeighted"],
        "E6_GroupBalanced_accuracy_pct":scores["GroupBalanced"],
        "E6_AdaptiveDARC_accuracy_pct":scores["AdaptiveDARC"],
        "V2_raw_mean_accuracy_pct":acc(v2,"RawVote"),
        "V2_gated_mean_accuracy_pct":acc(v2,"DARC-gated"),
        "V2_hybrid_A_mean_accuracy_pct":acc(hybrid,"Hybrid-A"),
        "E9_replica_raw_mean_accuracy_pct":e9acc("RawVote"),
        "E9_replica_canonical_mean_accuracy_pct":e9acc("Canonical"),
    }
    expected = [61.91,64.44,65.56,30.00,60.71,81.90,62.22,95.00]
    for (name, value), exp in zip(stats.items(),expected):
        assert abs(value-exp)<.015, (name,value,exp)
    if args.export:
        args.export.mkdir(parents=True,exist_ok=False)
        for name,obj in files.items():
            path = args.export/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(obj["text"].encode("utf-8"))
    print(json.dumps({"verified_files":len(files),"headline_metrics":stats,
        "new_llm_calls":0,"independent_validation":False,"status":"ARCHIVED_METRICS_CHECK_PASS"},indent=2))
if __name__ == "__main__":
    main()
