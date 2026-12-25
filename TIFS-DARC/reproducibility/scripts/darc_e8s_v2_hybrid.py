import json
import csv
import re
import hashlib
import statistics
from pathlib import Path
from collections import Counter

import darc_e6_e7_e8 as m

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v2"
RUNS = ROOT / "E8S_inference_v2"
OUT = ROOT / "E8S_v2_hybrid_v1"

MODELS = (
    "qwen2.5_7b",
    "qwen2.5_3b",
    "llama3.1_8b"
)

METHODS = (
    "RawVote",
    "DARC-gated",
    "Hybrid-A",
    "Hybrid-B",
    "TypedExactScope"
)

PATTERN = re.compile(
    r"^In the filesystem inventory, "
    r"artifact (.+?), locator (.+), "
    r"inode (.+?), allocation marker (.+?), "
    r"the reported file size is (\d+) bytes\.$"
)

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def write_csv(p, rows):
    with p.open("x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        w.writeheader()
        w.writerows(rows)

def score(gold, pred):
    n = len(gold)
    correct = sum(
        g == p for g,p in zip(gold,pred)
    )

    decisive = sum(p != 0 for p in pred)

    errors = sum(
        p != 0 and p != g
        for g,p in zip(gold,pred)
    )

    f1 = []

    for label in (-1,0,1):

        tp = sum(
            g == label and p == label
            for g,p in zip(gold,pred)
        )

        fp = sum(
            g != label and p == label
            for g,p in zip(gold,pred)
        )

        fn = sum(
            g == label and p != label
            for g,p in zip(gold,pred)
        )

        den = 2*tp + fp + fn

        f1.append(
            2*tp/den if den else 0.0
        )

    return {
        "n": n,
        "correct": correct,
        "accuracy": correct/n,
        "macro_f1": statistics.mean(f1),
        "coverage": decisive/n,
        "selective_risk": (
            errors/decisive if decisive else None
        ),
        "decisive_errors": errors,
        "false_support_rate": (
            sum(
                p == 1 and g != 1
                for g,p in zip(gold,pred)
            ) / sum(g != 1 for g in gold)
            if any(g != 1 for g in gold)
            else None
        )
    }

assert not OUT.exists(), f"Output exists: {OUT}"

public_file = BENCH / "claims_no_gold.json"
private_file = BENCH / "references_private.json"

assert sha(public_file) == (
    "58a674773935d61cdd15de849970bfb8b"
    "6845407a5d1898d703d425d24bf98db"
)

assert sha(private_file) == (
    "957de325554e794559baca1a40a5088fb"
    "78ca568f061a951d3ede88a9f342718"
)

public = {
    r["claim_id"]: r
    for r in read(public_file)
}

refs = {
    r["claim_id"]: r
    for r in read(private_file)
}

assert len(public) == len(refs) == 140
assert set(public) == set(refs)

ids = sorted(public)

metrics = []
categories = []
predictions = []
judgment_metrics = []
input_hashes = {}

# Derive typed scope and stance exclusively
# from public claims and evidence packets.

typed = {}

for cid in ids:

    q = public[cid]

    match = PATTERN.fullmatch(q["claim"])
    assert match, cid

    artifact, locator, inode, allocation, size = (
        match.groups()
    )

    expected = int(size)

    typed[cid] = {}

    for e in q["packet"]:

        d = e["data_json"]

        if isinstance(d, str):
            d = json.loads(d)

        assert type(d["size"]) is int

        same = (
            e["artifact_id"] == artifact
            and e["locator"] == locator
            and e["event_type"] == "filesystem_entry"
            and str(d["inode"]) == inode
            and str(d["allocation"]) == allocation
        )

        stance = (
            1 if d["size"] == expected else -1
        )

        typed[cid][e["evidence_id"]] = (
            same, stance
        )

    assert len(typed[cid]) == len(q["packet"])

assert sum(
    len(v) for v in typed.values()
) == 847

true_same = sum(
    same
    for packet in typed.values()
    for same, stance in packet.values()
)

print("TYPED_SAME_SCOPE_RECORDS:", true_same)
print("TYPED_OTHER_SCOPE_RECORDS:", 847-true_same)

for model in MODELS:

    run = RUNS / model / "full"
    pf = run / "predictions.json"

    summary = read(run / "summary.json")

    assert sha(pf) == summary["predictions_sha256"]

    input_hashes[model] = sha(pf)

    rows = read(pf)

    data = {
        r["claim_id"]: r for r in rows
    }

    assert len(rows) == len(data) == 140
    assert set(data) == set(public)

    assert sum(
        len(r["observations"]) for r in rows
    ) == 847

    model_rows = []
    jc = Counter()

    for cid in ids:

        r = data[cid]

        A = []
        B = []
        T = []
        G = []

        assert {
            o["evidence_id"]
            for o in r["observations"]
        } == set(typed[cid])

        for o in r["observations"]:

            assert o["schema_valid"]

            exact_scope, exact_stance = (
                typed[cid][o["evidence_id"]]
            )

            llm_scope = o["scope"] == "SAME"

            llm_stance = {
                "S": 1,
                "C": -1,
                "I": 0
            }[o["stance"]]

            key = o["key"]
            group = o["group"]

            # Hybrid-A:
            # deterministic scope, LLM stance.

            A.append(m.Obs(
                key, group,
                llm_stance if exact_scope else 0,
                1.0
            ))

            # Hybrid-B:
            # LLM scope, deterministic stance.

            B.append(m.Obs(
                key, group,
                exact_stance if llm_scope else 0,
                1.0
            ))

            # Typed deterministic baseline.

            T.append(m.Obs(
                key, group,
                exact_stance if exact_scope else 0,
                1.0
            ))

            # Reproduce original DARC-gated.

            G.append(m.Obs(
                key, group,
                llm_stance if llm_scope else 0,
                1.0
            ))

            jc["total"] += 1

            jc["scope_correct"] += int(
                o["scope"] == (
                    "SAME" if exact_scope else "OTHER"
                )
            )

            jc["stance_correct"] += int(
                llm_stance == exact_stance
            )

            if exact_scope:

                jc["true_same"] += 1

                jc["same_detected"] += int(
                    llm_scope
                )

                jc["same_stance_correct"] += int(
                    llm_stance == exact_stance
                )

            else:

                jc["true_other"] += 1

                jc["false_same"] += int(
                    llm_scope
                )

        gated = m.decision(m.margin(G, 0.5))

        assert gated == (
            r["predictions"]["DARC-gated"]
        )

        row = {
            "model": model,
            "claim_id": cid,
            "category": refs[cid]["category"],
            "gold": refs[cid]["gold"],
            "RawVote": r["predictions"]["RawVote"],
            "DARC-gated": gated,
            "Hybrid-A": m.decision(
                m.margin(A, 0.5)
            ),
            "Hybrid-B": m.decision(
                m.margin(B, 0.5)
            ),
            "TypedExactScope": m.decision(
                m.margin(T, 0.5)
            )
        }

        # Oracle verification after prediction.

        assert row["TypedExactScope"] == row["gold"]

        model_rows.append(row)

    predictions.extend(model_rows)

    assert jc["total"] == 847

    judgment_metrics.append({
        "model": model,
        "judgments": jc["total"],
        "scope_accuracy": (
            jc["scope_correct"]/jc["total"]
        ),
        "stance_accuracy": (
            jc["stance_correct"]/jc["total"]
        ),
        "same_scope_recall": (
            jc["same_detected"]/jc["true_same"]
        ),
        "false_same_rate": (
            jc["false_same"]/jc["true_other"]
        ),
        "stance_accuracy_on_true_same_scope": (
            jc["same_stance_correct"]/
            jc["true_same"]
        )
    })

    print("\n===== MODEL:", model, "=====")

    gold = [r["gold"] for r in model_rows]

    for method in METHODS:

        pred = [r[method] for r in model_rows]

        result = {
            "model": model,
            "method": method,
            **score(gold, pred)
        }

        metrics.append(result)

        print(json.dumps(result))

        for category in sorted({
            r["category"] for r in model_rows
        }):

            subset = [
                r for r in model_rows
                if r["category"] == category
            ]

            categories.append({
                "model": model,
                "method": method,
                "category": category,
                **score(
                    [r["gold"] for r in subset],
                    [r[method] for r in subset]
                )
            })

assert len(metrics) == 15
assert len(predictions) == 420
assert len(categories) == 60

for model in MODELS:

    assert sha(
        RUNS / model / "full/predictions.json"
    ) == input_hashes[model]

OUT.mkdir()

write_csv(
    OUT / "overall_metrics.csv", metrics
)

write_csv(
    OUT / "category_metrics.csv", categories
)

write_csv(
    OUT / "predictions.csv", predictions
)

write_csv(
    OUT / "judgment_metrics.csv", judgment_metrics
)

report = {
    "status": "HYBRID_ABLATION_COMPLETE",
    "models": 3,
    "claims_per_model": 140,
    "methods": 5,
    "method_decisions": 2100,
    "cached_judgments": 2541,
    "new_llm_calls": 0,
    "original_predictions_modified": False,
    "independent_human_validation": False,
    "input_prediction_hashes": input_hashes,
    "metrics": metrics,
    "judgment_metrics": judgment_metrics,
    "limitations": [
        "Retrospective component ablation",
        "Structured filesystem size claims only",
        "Typed oracle correct by construction",
        "Not independent forensic validation",
        "Not general natural-language reasoning"
    ]
}

with (OUT / "summary.json").open("x") as f:
    json.dump(report, f, indent=2)

print("\n===== JUDGMENT DIAGNOSTICS =====")

for r in judgment_metrics:
    print(json.dumps(r, indent=2))

print("\nOUTPUT:", OUT)
print("METHOD_DECISIONS=2100")
print("NEW_LLM_CALLS=0")
print("E8_S14A_STATUS=PASS")
