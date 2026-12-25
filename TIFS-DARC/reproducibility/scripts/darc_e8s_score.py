#!/usr/bin/env python3

import json
import csv
import math
import argparse
import hashlib
import statistics
from pathlib import Path
from collections import Counter

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v1"

LABELS = (-1, 0, 1)

METHODS = (
    "RawVote",
    "StrictUnanimity",
    "Canonical",
    "GroupBalanced",
    "DARC-fixed",
    "DARC-gated"
)

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1048576), b""):
            h.update(b)
    return h.hexdigest()

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def ratio(a, b):
    return a / b if b else None

def score(rows, method):

    C = Counter(
        (r["gold"], r["predictions"][method])
        for r in rows
    )

    n = len(rows)

    correct = sum(C[y, y] for y in LABELS)

    accepted = sum(
        v for (y, z), v in C.items()
        if z != 0
    )

    errors = sum(
        v for (y, z), v in C.items()
        if z != 0 and z != y
    )

    f1 = []
    recalls = {}

    for y in LABELS:

        tp = C[y, y]

        actual = sum(C[y, z] for z in LABELS)
        predicted = sum(C[z, y] for z in LABELS)

        f1.append(
            2 * tp / (actual + predicted)
            if actual + predicted else 0.0
        )

        recalls[str(y)] = ratio(tp, actual)

    scope = [
        r for r in rows
        if r["category"] == "SCOPE_CONFLICT"
    ]

    unsupported = [
        r for r in rows
        if r["gold"] != 1
    ]

    return {
        "method": method,
        "n": n,
        "correct": correct,
        "accuracy": correct / n,
        "macro_f1": statistics.mean(f1),
        "supported_recall": recalls["1"],
        "contradicted_recall": recalls["-1"],
        "insufficient_recall": recalls["0"],
        "scope_conflict_rejection": ratio(
            sum(r["predictions"][method] == 0
                for r in scope),
            len(scope)
        ),
        "false_support_rate": ratio(
            sum(r["predictions"][method] == 1
                for r in unsupported),
            len(unsupported)
        ),
        "coverage": accepted / n,
        "selective_risk": ratio(errors, accepted),
        "decisive_errors": errors,
        "total_errors": n - correct,
        "confusion_matrix": [
            [C[y, z] for z in LABELS]
            for y in LABELS
        ]
    }

def paired(rows, baseline):

    improved = 0
    worsened = 0

    for r in rows:

        y = r["gold"]

        a = r["predictions"][baseline] == y
        b = r["predictions"]["DARC-gated"] == y

        improved += int(b and not a)
        worsened += int(a and not b)

    n = improved + worsened

    p = min(
        1.0,
        2 * sum(
            math.comb(n, k)
            for k in range(min(improved, worsened) + 1)
        ) / (2 ** n)
    ) if n else 1.0

    return {
        "baseline": baseline,
        "gated_only_correct": improved,
        "baseline_only_correct": worsened,
        "accuracy_delta": (
            improved - worsened
        ) / len(rows),
        "mcnemar_exact_p": p
    }

def writecsv(p, rows):

    fields = [
        k for k in rows[0]
        if k != "confusion_matrix"
    ]

    with p.open("x", newline="", encoding="utf-8") as f:

        w = csv.DictWriter(
            f,
            fieldnames=fields,
            extrasaction="ignore"
        )

        w.writeheader()
        w.writerows(rows)

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--model",
        default="qwen2.5:7b"
    )

    args = parser.parse_args()

    RUN = (
        ROOT / "E8S_inference_v1"
        / args.model.replace(":", "_")
        / "full"
    )

    OUT = RUN / "scoring"

    summary = read(RUN / "summary.json")
    manifest = read(RUN / "manifest.json")
    benchmark = read(BENCH / "summary.json")

    need(
        summary["status"] == "PREDICTIONS_COMPLETE",
        "Incomplete inference"
    )

    need(
        sha(RUN / "predictions.json")
        == summary["predictions_sha256"],
        "Prediction hash mismatch"
    )

    need(
        sha(BENCH / "claims_no_gold.json")
        == benchmark["claims_sha256"]
        == manifest["public_claims_sha256"],
        "Public benchmark hash mismatch"
    )

    need(
        sha(BENCH / "references_private.json")
        == benchmark["references_sha256"],
        "Reference hash mismatch"
    )

    preds = read(RUN / "predictions.json")
    refs = read(BENCH / "references_private.json")

    by = {r["claim_id"]: r for r in refs}

    need(
        len(preds) == len(refs) == len(by) == 100,
        "Unexpected claim count"
    )

    need(
        len({r["claim_id"] for r in preds}) == 100,
        "Duplicate predictions"
    )

    need(
        {r["claim_id"] for r in preds} == set(by),
        "Prediction/reference mismatch"
    )

    rows = []

    for p in preds:

        r = by[p["claim_id"]]

        need(
            p["case_id"] == r["case_id"],
            "Case mismatch"
        )

        need(
            set(p["predictions"]) == set(METHODS),
            "Method mismatch"
        )

        need(
            all(type(z) is int and z in LABELS
                for z in p["predictions"].values()),
            "Invalid prediction"
        )

        rows.append({
            **p,
            "gold": r["gold"],
            "category": r["category"]
        })

    overall = [
        score(rows, m)
        for m in METHODS
    ]

    datasets = []

    for case in ("D4", "D5"):

        subset = [
            r for r in rows
            if r["case_id"] == case
        ]

        for m in METHODS:

            datasets.append({
                "case": case,
                **score(subset, m)
            })

    comparisons = [
        paired(rows, m)
        for m in METHODS
        if m != "DARC-gated"
    ]

    latencies = [
        o["wall_s"]
        for r in rows
        for o in r["observations"]
    ]

    latency = {
        "model_calls": len(latencies),
        "mean_s": statistics.mean(latencies),
        "median_s": statistics.median(latencies),
        "p95_s": sorted(latencies)[
            math.ceil(.95 * len(latencies)) - 1
        ],
        "total_model_wall_s": sum(latencies)
    }

    OUT.mkdir(exist_ok=False)

    writecsv(OUT / "overall_metrics.csv", overall)
    writecsv(OUT / "dataset_metrics.csv", datasets)
    writecsv(OUT / "paired_comparison.csv", comparisons)

    result = {
        "status": "E8S_SCORING_COMPLETE",
        "model": args.model,
        "overall": overall,
        "datasets": datasets,
        "paired": comparisons,
        "latency": latency,
        "prediction_sha256": sha(
            RUN / "predictions.json"
        ),
        "reference_sha256": sha(
            BENCH / "references_private.json"
        ),
        "independent_human_validation": False,
        "evaluation": "GRAPH_DEFINED_DIAGNOSTIC",
        "statistical_scope":
            "Exploratory claim-level comparison; "
            "only two case families."
    }

    (OUT / "summary.json").write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("\n===== OVERALL METRICS =====")

    for r in overall:

        print(
            r["method"],
            f"Accuracy={100*r['accuracy']:.2f}%",
            f"Macro-F1={100*r['macro_f1']:.2f}%",
            f"Coverage={100*r['coverage']:.2f}%"
        )

    print("\n===== PAIRED COMPARISON =====")

    print(json.dumps(comparisons, indent=2))

    print("\n===== LATENCY =====")

    print(json.dumps(latency, indent=2))

    print("OUTPUT:", OUT)
    print("E8_S6E_STATUS=PASS")

if __name__ == "__main__":
    main()
