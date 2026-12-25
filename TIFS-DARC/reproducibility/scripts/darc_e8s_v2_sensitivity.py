import json
import csv
import math
import hashlib
import statistics
from pathlib import Path
from collections import Counter

import darc_e6_e7_e8 as m

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v2"
RUNS = ROOT / "E8S_inference_v2"
OUT = ROOT / "E8S_v2_sensitivity_v1"

MODELS = (
    "qwen2.5_7b",
    "qwen2.5_3b",
    "llama3.1_8b"
)

DELTAS = (0.0, 0.25, 0.5, 0.75, 1.0)
THRESHOLDS = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)
LABELS = (-1, 0, 1)

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1048576), b""):
            h.update(b)
    return h.hexdigest()

def write_csv(path, rows):
    with path.open("x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=list(rows[0].keys())
        )
        w.writeheader()
        w.writerows(rows)

def decision(value, tau):
    if value >= tau:
        return 1
    if value <= -tau:
        return -1
    return 0

def score(gold, pred):
    n = len(gold)

    correct = sum(
        a == b for a, b in zip(gold, pred)
    )

    decisive = sum(p != 0 for p in pred)

    errors = sum(
        p != 0 and p != g
        for g, p in zip(gold, pred)
    )

    f1s = []

    for label in LABELS:
        tp = sum(
            g == label and p == label
            for g, p in zip(gold, pred)
        )

        fp = sum(
            g != label and p == label
            for g, p in zip(gold, pred)
        )

        fn = sum(
            g == label and p != label
            for g, p in zip(gold, pred)
        )

        den = 2*tp + fp + fn

        f1s.append(2*tp/den if den else 0.0)

    return {
        "claims": n,
        "correct": correct,
        "accuracy": correct/n,
        "macro_f1": statistics.mean(f1s),
        "coverage": decisive/n,
        "selective_risk": (
            errors/decisive if decisive else None
        ),
        "decisive_errors": errors,
        "support": sum(p == 1 for p in pred),
        "contradict": sum(p == -1 for p in pred),
        "abstain": sum(p == 0 for p in pred)
    }

assert not OUT.exists(), f"Output exists: {OUT}"

bs = read(BENCH / "summary.json")

public_file = BENCH / "claims_no_gold.json"
private_file = BENCH / "references_private.json"

assert sha(public_file) == bs["claims_sha256"]
assert sha(private_file) == bs["references_sha256"]

assert sha(public_file) == (
    "58a674773935d61cdd15de849970bfb8b"
    "6845407a5d1898d703d425d24bf98db"
)

assert sha(private_file) == (
    "957de325554e794559baca1a40a5088fb"
    "78ca568f061a951d3ede88a9f342718"
)

public = {
    r["claim_id"]: r for r in read(public_file)
}

refs = {
    r["claim_id"]: r for r in read(private_file)
}

assert len(public) == len(refs) == 140
assert set(public) == set(refs)

ids = sorted(refs)
gold = [refs[i]["gold"] for i in ids]

assert Counter(gold) == {
    -1: 35, 0: 70, 1: 35
}

metrics = []
claim_rows = []
invariance = []
risk_coverage = []
baseline_checks = []
input_hashes = {}

for model in MODELS:

    run = RUNS / model / "full"
    pf = run / "predictions.json"

    summary = read(run / "summary.json")

    assert sha(pf) == summary["predictions_sha256"]
    input_hashes[model] = sha(pf)

    rows = read(pf)
    data = {r["claim_id"]: r for r in rows}

    assert len(rows) == len(data) == 140
    assert set(data) == set(refs)

    assert sum(
        len(r["observations"]) for r in rows
    ) == 847

    print("\n===== MODEL:", model, "=====")

    group_counts = Counter(
        len({o["group"] for o in r["observations"]})
        for r in rows
    )

    print("GROUP_COUNTS:", dict(group_counts))

    assert group_counts == {1: 140}

    for gated in (False, True):

        mode = "GATED" if gated else "UNGATED"
        margins = {}

        for delta in DELTAS:

            values = []

            for cid in ids:

                r = data[cid]
                observations = []

                assert {
                    o["evidence_id"]
                    for o in r["observations"]
                } == {
                    e["evidence_id"]
                    for e in public[cid]["packet"]
                }

                for o in r["observations"]:

                    assert o["schema_valid"]

                    stance = {
                        "S": 1,
                        "C": -1,
                        "I": 0
                    }[o["stance"]]

                    if gated and o["scope"] != "SAME":
                        stance = 0

                    observations.append(
                        m.Obs(
                            o["key"],
                            o["group"],
                            stance,
                            1.0
                        )
                    )

                values.append(
                    float(m.margin(observations, delta))
                )

            margins[delta] = values

        # Verify the cached original implementation.

        original = (
            "DARC-gated" if gated else "DARC-fixed"
        )

        margin_errors = [
            abs(
                margins[0.5][j] -
                float(data[cid]["margins"][original])
            )
            for j, cid in enumerate(ids)
        ]

        prediction_errors = sum(
            decision(margins[0.5][j], 0.5)
            != data[cid]["predictions"][original]
            for j, cid in enumerate(ids)
        )

        assert max(margin_errors) < 1e-10
        assert prediction_errors == 0

        baseline_checks.append({
            "model": model,
            "scope_mode": mode,
            "max_margin_error": max(margin_errors),
            "prediction_mismatches": prediction_errors
        })

        # Test delta invariance.

        max_diff = max(
            abs(a-b)
            for delta in DELTAS
            for a,b in zip(
                margins[0.0], margins[delta]
            )
        )

        invariant = max_diff < 1e-10

        invariance.append({
            "model": model,
            "scope_mode": mode,
            "max_margin_difference": max_diff,
            "delta_invariant": invariant
        })

        print(
            mode,
            "DELTA_INVARIANT:", invariant,
            "MAX_DIFFERENCE:", max_diff
        )

        for delta in DELTAS:
            for tau in THRESHOLDS:

                pred = [
                    decision(v, tau)
                    for v in margins[delta]
                ]

                result = {
                    "model": model,
                    "scope_mode": mode,
                    "delta": delta,
                    "tau": tau,
                    **score(gold, pred)
                }

                metrics.append(result)

                for j, cid in enumerate(ids):

                    claim_rows.append({
                        "model": model,
                        "scope_mode": mode,
                        "delta": delta,
                        "tau": tau,
                        "claim_id": cid,
                        "category": refs[cid]["category"],
                        "gold": gold[j],
                        "margin": margins[delta][j],
                        "prediction": pred[j],
                        "correct": int(pred[j] == gold[j])
                    })

                if delta == 0.5:

                    risk_coverage.append(result.copy())

                    print(
                        mode,
                        "TAU=", tau,
                        "ACC=", round(
                            100*result["accuracy"], 2
                        ),
                        "COV=", round(
                            100*result["coverage"], 2
                        ),
                        "RISK=", (
                            round(
                                100*result["selective_risk"], 2
                            )
                            if result["selective_risk"]
                            is not None else "NA"
                        )
                    )

assert len(metrics) == 210
assert len(claim_rows) == 29400
assert len(risk_coverage) == 42

# Confirm that original predictions remain unchanged.

for model in MODELS:
    assert sha(
        RUNS / model / "full/predictions.json"
    ) == input_hashes[model]

OUT.mkdir()

write_csv(
    OUT / "sensitivity_metrics.csv", metrics
)

write_csv(
    OUT / "claim_level_sensitivity.csv", claim_rows
)

write_csv(
    OUT / "delta_invariance.csv", invariance
)

write_csv(
    OUT / "risk_coverage.csv", risk_coverage
)

write_csv(
    OUT / "baseline_reproduction.csv", baseline_checks
)

report = {
    "status": "SENSITIVITY_COMPLETE",
    "models": 3,
    "claims": 140,
    "configurations": len(metrics),
    "total_decisions": len(claim_rows),
    "risk_coverage_points": len(risk_coverage),
    "delta_invariance": invariance,
    "baseline_reproduction": baseline_checks,
    "input_prediction_hashes": input_hashes,
    "new_llm_calls": 0,
    "original_predictions_modified": False,
    "independent_human_validation": False,
    "limitations": [
        "Single dependency group per claim",
        "Exploratory threshold sensitivity",
        "No threshold selected for independent testing",
        "Graph-derived diagnostic references",
        "No independent forensic validation"
    ]
}

with (OUT / "summary.json").open("x") as f:
    json.dump(report, f, indent=2)

print("\n===== FINAL SUMMARY =====")
print(json.dumps(report, indent=2))

print("\nOUTPUT:", OUT)
print("NEW_LLM_CALLS=0")
print("E8_S13B_STATUS=PASS")
print("E8_S13C_STATUS=PASS")
print("E8_S13D_STATUS=PASS")
