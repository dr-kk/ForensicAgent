import json
import csv
import hashlib
import math
import statistics
import re

from pathlib import Path
from collections import Counter

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v2"
RUNS = ROOT / "E8S_inference_v2"
OUT = ROOT / "E8S_v2_scoring_v1"

MODELS = (
    "qwen2.5:7b",
    "qwen2.5:3b",
    "llama3.1:8b"
)

METHODS = (
    "RawVote",
    "StrictUnanimity",
    "Canonical",
    "GroupBalanced",
    "DARC-fixed",
    "ScopeGatedCanonical",
    "ScopeGatedGroupBalanced",
    "DARC-gated"
)

LABELS = (-1, 0, 1)

EXPECTED_HASHES = {
    "qwen2.5:7b":
        "1b973289e09a7ba8f1c92b8cbe0bfe43608a3f7a0179c5d3dc16f53d5530fe88",
    "qwen2.5:3b":
        "bab908cb43da0f7253b4027c48624c19178ffb16905208ec1397db6a62e6490d",
    "llama3.1:8b":
        "32e4bd460cd29b0df53d6d794b0277b003f6605c02cf4aa079212eb65c0eb86c"
}

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def ratio(a, b):
    return a / b if b else None

def exact_mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    return min(
        1.0,
        2 * sum(
            math.comb(n, k)
            for k in range(min(b, c) + 1)
        ) / (2 ** n)
    )

def write_csv(path, rows):
    with path.open("x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=list(rows[0].keys())
        )
        w.writeheader()
        w.writerows(rows)

def score(gold, pred):
    n = len(gold)
    correct = sum(g == p for g, p in zip(gold, pred))

    cm = [
        [
            sum(g == a and p == b
                for g, p in zip(gold, pred))
            for b in LABELS
        ]
        for a in LABELS
    ]

    f1s = []

    for i in range(3):
        tp = cm[i][i]
        fp = sum(cm[j][i] for j in range(3) if j != i)
        fn = sum(cm[i][j] for j in range(3) if j != i)

        den = 2 * tp + fp + fn
        f1s.append(2 * tp / den if den else 0.0)

    decisive = sum(p != 0 for p in pred)

    decisive_errors = sum(
        p != 0 and p != g
        for g, p in zip(gold, pred)
    )

    return {
        "n": n,
        "correct": correct,
        "accuracy": correct / n,
        "macro_f1": statistics.mean(f1s),
        "support_recall": ratio(cm[2][2], sum(cm[2])),
        "contradiction_recall": ratio(cm[0][0], sum(cm[0])),
        "zero_class_recall": ratio(cm[1][1], sum(cm[1])),
        "false_support_rate": ratio(
            sum(g != 1 and p == 1
                for g, p in zip(gold, pred)),
            sum(g != 1 for g in gold)
        ),
        "coverage": decisive / n,
        "selective_risk": ratio(decisive_errors, decisive),
        "decisive_errors": decisive_errors,
        "total_errors": n - correct,
        "confusion_matrix": json.dumps(cm)
    }

assert not OUT.exists(), f"Output already exists: {OUT}"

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

public = read(public_file)
refs = read(private_file)

assert len(public) == len(refs) == 140

claims = {q["claim_id"]: q for q in public}
reference = {r["claim_id"]: r for r in refs}

assert len(claims) == len(reference) == 140
assert set(claims) == set(reference)

assert Counter(r["gold"] for r in refs) == {
    -1: 35, 0: 70, 1: 35
}

assert Counter(r["category"] for r in refs) == {
    "SUPPORTED": 35,
    "CONTRADICTED": 35,
    "INSUFFICIENT": 35,
    "SCOPE_CONFLICT": 35
}

overall = []
categories = []
paired = []
judgment_metrics = []
latencies = []
equivalence = []

pattern = re.compile(
    r"^In the filesystem inventory, "
    r"artifact (.+?), "
    r"locator (.+), "
    r"inode (.+?), "
    r"allocation marker (.+?), "
    r"the reported file size is (\d+) bytes\.$"
)

ids = sorted(reference)
gold = [reference[i]["gold"] for i in ids]

for model in MODELS:

    run = RUNS / model.replace(":", "_") / "full"

    summary = read(run / "summary.json")
    predfile = run / "predictions.json"

    assert sha(predfile) == EXPECTED_HASHES[model]
    assert sha(predfile) == summary["predictions_sha256"]

    assert summary["status"] == "PREDICTIONS_COMPLETE"
    assert summary["claims"] == 140
    assert summary["model_calls"] == 847
    assert summary["schema_valid"] == 847
    assert summary["schema_failures"] == 0
    assert summary["private_references_read"] is False

    rows = read(predfile)
    predictions = {r["claim_id"]: r for r in rows}

    assert len(rows) == len(predictions) == 140
    assert set(predictions) == set(reference)

    scope_cm = Counter()
    stance_cm = Counter()
    times = []

    for cid in ids:

        q = claims[cid]
        r = predictions[cid]

        assert set(r["predictions"]) == set(METHODS)
        assert all(
            p in LABELS
            for p in r["predictions"].values()
        )

        match = pattern.fullmatch(q["claim"])
        assert match is not None

        aid, loc, inode, alloc, expected = match.groups()
        expected = int(expected)

        target = (
            aid, loc, "filesystem_entry", inode, alloc
        )

        records = {
            e["evidence_id"]: e
            for e in q["packet"]
        }

        obs = r["observations"]

        assert len(obs) == len(records)
        assert {o["evidence_id"] for o in obs} == set(records)

        exact_votes = []

        for o in obs:

            assert o["schema_valid"]

            e = records[o["evidence_id"]]
            d = json.loads(e["data_json"])

            scope = (
                e["artifact_id"],
                e["locator"],
                e["event_type"],
                str(d["inode"]),
                str(d["allocation"])
            )

            true_scope = (
                "SAME" if scope == target else "OTHER"
            )

            true_stance = (
                "S" if d["size"] == expected else "C"
            )

            scope_cm[
                (true_scope, o["scope"])
            ] += 1

            stance_cm[
                (true_stance, o["stance"])
            ] += 1

            times.append(float(o["wall_s"]))

            if true_scope == "SAME":
                exact_votes.append(
                    1 if true_stance == "S" else -1
                )

        oracle = (
            exact_votes[0]
            if exact_votes and len(set(exact_votes)) == 1
            else 0
        )

        assert oracle == reference[cid]["gold"]

    assert len(times) == 847

    scope_correct = sum(
        n for (a, b), n in scope_cm.items() if a == b
    )

    stance_correct = sum(
        n for (a, b), n in stance_cm.items() if a == b
    )

    judgment_metrics.append({
        "model": model,
        "judgments": 847,
        "scope_accuracy": scope_correct / 847,
        "stance_accuracy": stance_correct / 847,
        "same_scope_recall": ratio(
            scope_cm[("SAME", "SAME")],
            sum(n for (a,b),n in scope_cm.items()
                if a == "SAME")
        ),
        "false_same_rate": ratio(
            scope_cm[("OTHER", "SAME")],
            sum(n for (a,b),n in scope_cm.items()
                if a == "OTHER")
        ),
        "scope_confusion": json.dumps({
            a + "->" + b: n
            for (a,b),n in scope_cm.items()
        }),
        "stance_confusion": json.dumps({
            a + "->" + b: n
            for (a,b),n in stance_cm.items()
        })
    })

    latencies.append({
        "model": model,
        "model_calls": len(times),
        "mean_s": statistics.mean(times),
        "median_s": statistics.median(times),
        "p95_s": sorted(times)[math.ceil(.95*len(times))-1],
        "total_model_wall_s": sum(times)
    })

    vectors = {
        method: [
            predictions[i]["predictions"][method]
            for i in ids
        ]
        for method in METHODS
    }

    for method in METHODS:

        pred = vectors[method]

        metrics = score(gold, pred)

        overall.append({
            "model": model,
            "method": method,
            **metrics
        })

        for category in (
            "SUPPORTED",
            "CONTRADICTED",
            "INSUFFICIENT",
            "SCOPE_CONFLICT"
        ):

            selected = [
                j for j, cid in enumerate(ids)
                if reference[cid]["category"] == category
            ]

            correct = sum(
                pred[j] == gold[j] for j in selected
            )

            categories.append({
                "model": model,
                "method": method,
                "category": category,
                "n": len(selected),
                "correct": correct,
                "accuracy": correct / len(selected),
                "support": sum(pred[j] == 1 for j in selected),
                "contradict": sum(pred[j] == -1 for j in selected),
                "abstain": sum(pred[j] == 0 for j in selected)
            })

        if method == "DARC-gated":
            continue

        gated = vectors["DARC-gated"]

        b = sum(
            d == g and p != g
            for g,p,d in zip(gold,pred,gated)
        )

        c = sum(
            p == g and d != g
            for g,p,d in zip(gold,pred,gated)
        )

        paired.append({
            "model": model,
            "baseline": method,
            "gated_only_correct": b,
            "baseline_only_correct": c,
            "accuracy_delta": (b-c)/140,
            "mcnemar_exact_p": exact_mcnemar(b,c)
        })

        disagreements = sum(
            a != b for a,b in zip(pred,gated)
        )

        equivalence.append({
            "model": model,
            "baseline": method,
            "disagreements": disagreements,
            "identical_predictions": disagreements == 0
        })

# Holm correction across all 21 paired comparisons.

order = sorted(
    range(len(paired)),
    key=lambda i: paired[i]["mcnemar_exact_p"]
)

running = 0.0

for rank, i in enumerate(order):
    adjusted = min(
        1.0,
        (len(order)-rank) * paired[i]["mcnemar_exact_p"]
    )

    running = max(running, adjusted)
    paired[i]["holm_adjusted_p"] = running

OUT.mkdir()

write_csv(OUT / "overall_metrics.csv", overall)
write_csv(OUT / "category_metrics.csv", categories)
write_csv(OUT / "paired_comparison.csv", paired)
write_csv(OUT / "judgment_metrics.csv", judgment_metrics)
write_csv(OUT / "latency_metrics.csv", latencies)
write_csv(OUT / "method_equivalence.csv", equivalence)

report = {
    "status": "V2_SCORING_COMPLETE",
    "claims": 140,
    "models": 3,
    "methods": 8,
    "model_calls": 2541,
    "method_decisions": 3360,
    "new_llm_calls": 0,
    "oracle_agreement": 1.0,
    "independent_human_validation": False,
    "overall_metrics": overall,
    "category_metrics": categories,
    "paired_comparisons": paired,
    "judgment_metrics": judgment_metrics,
    "latency_metrics": latencies,
    "method_equivalence": equivalence,
    "limitations": [
        "Graph-derived diagnostic benchmark",
        "Single forensic case",
        "Paired significance tests are exploratory",
        "Smoke claims are included in the full benchmark",
        "No independent forensic ground truth"
    ]
}

with (OUT / "summary.json").open("x") as f:
    json.dump(report, f, indent=2)

print("\n===== OVERALL RESULTS =====")

for r in overall:
    print(
        r["model"], r["method"],
        "ACC=", round(100*r["accuracy"],2),
        "F1=", round(100*r["macro_f1"],2),
        "COV=", round(100*r["coverage"],2),
        "RISK=", (
            round(100*r["selective_risk"],2)
            if r["selective_risk"] is not None else "NA"
        )
    )

print("\n===== CATEGORY RESULTS =====")

for r in categories:
    print(
        r["model"], r["method"], r["category"],
        r["correct"], "/", r["n"]
    )

print("\n===== JUDGMENT ACCURACY =====")
print(json.dumps(judgment_metrics, indent=2))

print("\n===== PAIRED COMPARISONS =====")
print(json.dumps(paired, indent=2))

print("\n===== METHOD EQUIVALENCE =====")
print(json.dumps(equivalence, indent=2))

print("\n===== LATENCY =====")
print(json.dumps(latencies, indent=2))

print("\nOUTPUT:", OUT)
print("NEW_LLM_CALLS=0")
print("E8_S12B_STATUS=PASS")
