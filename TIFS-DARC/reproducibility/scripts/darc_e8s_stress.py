#!/usr/bin/env python3

import json
import csv
import hashlib
from pathlib import Path
from collections import Counter

from darc_e8s_inference import aggregate, METHODS

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v1"

RUN = (
    ROOT / "E8S_inference_v1"
    / "qwen2.5_7b" / "full"
)

OUT = ROOT / "E8S_stress_v1"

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

def perturb(obs, scenario):

    original = [dict(x) for x in obs]

    if scenario == "clean":
        return original

    if scenario == "evidence_removal":
        return []

    if not original:
        return []

    first = original[0]

    if scenario.startswith("exact_replica_"):

        n = int(scenario.rsplit("_", 1)[1])

        return original + [
            dict(first) for _ in range(n)
        ]

    if scenario == "same_group_copy_20":

        return original + [
            {
                **first,
                "key": f"{first['key']}_copy_{i}"
            }
            for i in range(20)
        ]

    if scenario in (
        "conflicting_group",
        "conflict_replica_20",
        "conflict_same_group_20"
    ):

        # Synthetic opposing judgment.
        # Not a newly extracted forensic artifact.

        if first["stance"] not in ("S", "C"):
            return original

        conflict = {
            **first,
            "stance": (
                "C" if first["stance"] == "S"
                else "S"
            ),
            "key": first["key"] + "_conflict",
            "group": first["group"] + "_conflict"
        }

        base = original + [conflict]

        if scenario == "conflicting_group":
            return base

        if scenario == "conflict_replica_20":

            return base + [
                dict(conflict)
                for _ in range(20)
            ]

        return base + [
            {
                **conflict,
                "key": f"{conflict['key']}_{i}"
            }
            for i in range(20)
        ]

    raise RuntimeError("Unknown scenario")

SCENARIOS = (
    "clean",
    "exact_replica_5",
    "exact_replica_10",
    "exact_replica_20",
    "same_group_copy_20",
    "conflicting_group",
    "conflict_replica_20",
    "conflict_same_group_20",
    "evidence_removal"
)

def main():

    summary = read(RUN / "summary.json")
    bench = read(BENCH / "summary.json")

    need(
        sha(RUN / "predictions.json")
        == summary["predictions_sha256"],
        "Prediction hash mismatch"
    )

    need(
        sha(BENCH / "references_private.json")
        == bench["references_sha256"],
        "Reference hash mismatch"
    )

    predictions = read(RUN / "predictions.json")

    refs = {
        r["claim_id"]: r
        for r in read(
            BENCH / "references_private.json"
        )
    }

    need(len(predictions) == len(refs) == 100,
         "Unexpected benchmark size")

    need(
        {r["claim_id"] for r in predictions}
        == set(refs),
        "Claim ID mismatch"
    )

    need(not OUT.exists(),
         "Output exists; preserve previous run")

    results = []

    for p in predictions:

        cid = p["claim_id"]
        obs = p["observations"]

        clean_margin, clean = aggregate(obs)

        need(
            clean == p["predictions"],
            "Clean prediction mismatch: " + cid
        )

        conflict_eligible = bool(
            obs and obs[0]["stance"] in ("S", "C")
        )

        _, conflict_anchor = aggregate(
            perturb(obs, "conflicting_group")
        )

        for scenario in SCENARIOS:

            altered = perturb(obs, scenario)

            margins, decisions = aggregate(altered)

            anchor = (
                conflict_anchor
                if scenario in (
                    "conflict_replica_20",
                    "conflict_same_group_20"
                )
                else clean
            )

            for method in METHODS:

                results.append({
                    "claim_id": cid,
                    "case_id": p["case_id"],
                    "category": refs[cid]["category"],
                    "gold": refs[cid]["gold"],
                    "scenario": scenario,
                    "method": method,
                    "original_records": len(obs),
                    "perturbed_records": len(altered),
                    "nonempty": bool(obs),
                    "conflict_eligible":
                        conflict_eligible,
                    "clean_prediction": clean[method],
                    "anchor_prediction": anchor[method],
                    "prediction": decisions[method],
                    "margin": margins[method],
                    "clean_margin":
                        clean_margin[method],
                    "flipped_from_clean": int(
                        decisions[method] != clean[method]
                    ),
                    "flipped_from_anchor": int(
                        decisions[method] != anchor[method]
                    )
                })

    metrics = []

    for scenario in SCENARIOS:

        for method in METHODS:

            rows = [
                r for r in results
                if r["scenario"] == scenario
                and r["method"] == method
            ]

            # Avoid dilution by empty packets.
            eligible = [
                r for r in rows
                if (
                    r["conflict_eligible"]
                    if scenario.startswith("conflict")
                    else r["nonempty"]
                )
            ]

            n = len(eligible)

            decisive = [
                r for r in eligible
                if r["prediction"] != 0
            ]

            metrics.append({
                "scenario": scenario,
                "method": method,
                "all_claims": len(rows),
                "eligible_claims": n,
                "accuracy_all": sum(
                    r["prediction"] == r["gold"]
                    for r in rows
                ) / len(rows),
                "flip_rate_eligible": (
                    sum(
                        r["flipped_from_anchor"]
                        for r in eligible
                    ) / n if n else None
                ),
                "coverage_eligible": (
                    len(decisive) / n
                    if n else None
                ),
                "original_reference_agreement_eligible": (
                    sum(
                        r["prediction"] == r["gold"]
                        for r in eligible
                    ) / n if n else None
                )
            })

    OUT.mkdir()

    for filename, rows in [
        ("claim_level_stress.csv", results),
        ("stress_metrics.csv", metrics)
    ]:

        with (OUT / filename).open(
            "x", newline="", encoding="utf-8"
        ) as f:

            w = csv.DictWriter(
                f, fieldnames=list(rows[0])
            )

            w.writeheader()
            w.writerows(rows)

    final = {
        "status": "E8S_STRESS_COMPLETE",
        "claims": len(predictions),
        "scenarios": len(SCENARIOS),
        "methods": len(METHODS),
        "method_decisions": len(results),
        "new_llm_calls": 0,
        "prediction_sha256":
            sha(RUN / "predictions.json"),
        "reference_sha256":
            sha(BENCH / "references_private.json"),
        "stress_metrics_sha256":
            sha(OUT / "stress_metrics.csv"),
        "independent_human_validation": False,
        "synthetic_perturbations": True,
        "metrics": metrics,
        "limitations": [
            "Cached model judgments",
            "Synthetic dependency groups",
            "No new forensic artifacts",
            "Original labels may not describe "
            "altered conflicting evidence packets",
            "Conflict replication measured against "
            "the unreplicated conflict condition"
        ]
    }

    (OUT / "summary.json").write_text(
        json.dumps(final, indent=2),
        encoding="utf-8"
    )

    for r in metrics:

        print(
            r["scenario"],
            r["method"],
            "eligible=", r["eligible_claims"],
            "flip=", r["flip_rate_eligible"],
            "coverage=", r["coverage_eligible"]
        )

    print("\nCLAIMS:", len(predictions))
    print("SCENARIOS:", len(SCENARIOS))
    print("METHOD_DECISIONS:", len(results))
    print("NEW_LLM_CALLS=0")
    print("OUTPUT:", OUT)
    print("E8_S7A_STATUS=PASS")

if __name__ == "__main__":
    main()
