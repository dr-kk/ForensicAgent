import csv
import json
import hashlib
from pathlib import Path

ROOT = Path("/mnt/d/ForensicAgent_E8")
SRC = ROOT / "TIFS_Consolidated_Results_v1"
OUT = ROOT / "TIFS_Publication_Tables_v1"

assert not OUT.exists(), f"Output exists: {OUT}"

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def read_json(p):
    return json.loads(p.read_text(encoding="utf-8"))

def read_csv(p):
    with p.open(
        newline="", encoding="utf-8-sig"
    ) as f:
        sample = f.read(8192)
        f.seek(0)

        try:
            dialect = csv.Sniffer().sniff(
                sample, delimiters=",;\t"
            )
        except csv.Error:
            dialect = csv.excel

        reader = csv.DictReader(f, dialect=dialect)

        reader.fieldnames = [
            x.strip().lstrip("\ufeff")
            for x in reader.fieldnames
        ]

        return list(reader)

def esc(v):
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "_": r"\_",
        "#": r"\#",
        "$": r"\$",
        "{": r"\{",
        "}": r"\}"
    }

    return "".join(
        replacements.get(c, c)
        for c in str(v)
    )

def pct(v):
    if v is None or v == "":
        return "--"

    return f"{100*float(v):.2f}"

def short_model(v):
    return {
        "qwen2.5_7b": "Qwen2.5-7B",
        "qwen2.5_3b": "Qwen2.5-3B",
        "llama3.1_8b": "Llama3.1-8B"
    }.get(v, v)

def metric_row(r):
    return [
        r["method"],
        pct(r["accuracy"]),
        pct(r["macro_f1"]),
        pct(r["coverage"]),
        pct(r["selective_risk"])
    ]

TABLES = []

def add_table(name, caption, headers, rows):

    assert rows, name

    assert all(
        len(r) == len(headers)
        for r in rows
    ), name

    TABLES.append({
        "name": name,
        "caption": caption,
        "headers": headers,
        "rows": rows
    })

# Verify the consolidated archive before use.

inventory = read_csv(SRC / "inventory.csv")

assert len(inventory) == 42

for r in inventory:
    p = SRC / r["archived_file"]
    assert p.is_file(), p
    assert sha(p) == r["sha256"], p

print("ARCHIVE_HASH_VERIFICATION=PASS")

# T01: Graph construction statistics.
# Values from the completed E8-D construction
# and provenance audit.

add_table(
    "T01_dataset_statistics",
    "Bounded forensic evidence graph construction.",
    ["Dataset", "Artifacts", "Evidence records"],
    [
        ["D4: RhinoHunt", 10, 7248],
        ["D5: M57 Jean", 1602, 378374],
        ["Total", 1612, 385622]
    ]
)

# T02: E6 clean synthetic performance.

e6 = SRC / "E6_Synthetic_Dependency"
s6 = read_json(e6 / "summary.json")

assert s6["test_trials"] == 15000
assert s6["calibration_trials"] == 6000

add_table(
    "T02_synthetic_performance",
    "Clean synthetic dependency evaluation "
    "on 15,000 test trials. Metrics in percent.",
    ["Method", "Acc.", "F1", "Cov.", "Risk"],
    [
        metric_row(r)
        for r in s6["clean_results"]
    ]
)

# T03: Synthetic stress performance.
# Recompute directly from original predictions
# because the archive excludes detailed predictions.

original = Path(
    "/mnt/c/ForensicAgent-TIFS/"
    "results/darc_e6_e7_e8/E6/predictions.csv"
)

assert sha(original) == (
    s6["output_hashes"]["predictions.csv"]
)

pred6 = read_csv(original)

assert len(pred6) == 75000

methods6 = [
    "RawWeighted",
    "Canonical",
    "DARC-fixed",
    "GroupBalanced",
    "AdaptiveDARC",
    "StrictUnanimity"
]

scenarios = [
    "clean",
    "exact_replica_20",
    "same_group_copy_20",
    "drop_half",
    "conflicting_group"
]

stress_rows = []

for method in methods6:

    row = [method]

    for scenario in scenarios:

        subset = [
            r for r in pred6
            if r["scenario"] == scenario
        ]

        assert len(subset) == 15000

        acc = sum(
            int(r[method]) == int(r["truth"])
            for r in subset
        ) / len(subset)

        row.append(pct(acc))

    stress_rows.append(row)

add_table(
    "T03_synthetic_robustness",
    "Synthetic stress-test accuracy in percent.",
    [
        "Method", "Clean", "Replica",
        "Correlated", "Drop", "Conflict"
    ],
    stress_rows
)

# T04: V1 diagnostic evaluation.

v1_rows = []

for directory, model in [
    ("E8_V1_Qwen7B", "Qwen2.5-7B"),
    ("E8_V1_Qwen3B", "Qwen2.5-3B"),
    ("E8_V1_Llama8B", "Llama3.1-8B")
]:

    rows = read_csv(
        SRC / directory / "overall_metrics.csv"
    )

    for r in rows:

        if r["method"] in (
            "RawVote", "DARC-gated"
        ):

            v1_rows.append(
                [model] + metric_row(r)
            )

assert len(v1_rows) == 6

add_table(
    "T04_v1_diagnostic",
    "V1 graph-derived diagnostic performance "
    "on 100 claims per model. Metrics in percent.",
    ["Model", "Method", "Acc.", "F1", "Cov.", "Risk"],
    v1_rows
)

# T05: V2 diagnostic evaluation.

v2 = SRC / "E8_V2_Overall"

rows = read_csv(v2 / "overall_metrics.csv")

v2_rows = [
    [short_model(r["model"])] + metric_row(r)
    for r in rows
    if r["method"] in (
        "RawVote",
        "StrictUnanimity",
        "DARC-gated"
    )
]

assert len(v2_rows) == 9

add_table(
    "T05_v2_diagnostic",
    "V2 scope-aware diagnostic performance "
    "on 140 claims per model. Metrics in percent.",
    ["Model", "Method", "Acc.", "F1", "Cov.", "Risk"],
    v2_rows
)

# T06: E6 paired confidence intervals.

paired_rows = []

for r in s6["clean_paired"]:

    paired_rows.append([
        r["comparator"],
        pct(r["accuracy_delta"]),
        (
            f"[{pct(r['ci95_low'])}, "
            f"{pct(r['ci95_high'])}]"
        ),
        r["first_only_correct"],
        r["second_only_correct"]
    ])

add_table(
    "T06_paired_comparison",
    "AdaptiveDARC paired accuracy improvement "
    "in percentage points. Confidence intervals "
    "are unadjusted for multiplicity.",
    ["Comparator", "Gain", "95\\% CI",
     "Corrected", "New errors"],
    paired_rows
)

# T07: Hybrid ablation.

hybrid = SRC / "E8_V2_Hybrid"
hs = read_json(hybrid / "summary.json")

assert hs["method_decisions"] == 2100

add_table(
    "T07_hybrid_ablation",
    "Retrospective deterministic--LLM component "
    "ablation. Metrics in percent.",
    ["Model", "Method", "Acc.", "F1", "Cov.", "Risk"],
    [
        [short_model(r["model"])] + metric_row(r)
        for r in hs["metrics"]
    ]
)

# T08: Scope and stance diagnostics.

add_table(
    "T08_judgment_diagnostics",
    "Scope and stance diagnostics on "
    "847 evidence judgments per model.",
    [
        "Model", "Scope acc.", "Stance acc.",
        "Same recall", "False same",
        "True-same stance acc."
    ],
    [
        [
            short_model(r["model"]),
            pct(r["scope_accuracy"]),
            pct(r["stance_accuracy"]),
            pct(r["same_scope_recall"]),
            pct(r["false_same_rate"]),
            pct(
                r["stance_accuracy_on_true_same_scope"]
            )
        ]
        for r in hs["judgment_metrics"]
    ]
)

# T09: Computational latency.
# Preserve the verified latency CSV schema.

latency = read_csv(v2 / "latency_metrics.csv")

assert len(latency) == 3

latency_headers = list(latency[0])

latency_rows = []

for r in latency:

    row = []

    for key in latency_headers:

        value = r[key]

        if key == "model":
            value = short_model(value)
        else:
            try:
                value = f"{float(value):.3f}"
            except (ValueError, TypeError):
                pass

        row.append(value)

    latency_rows.append(row)

add_table(
    "T09_inference_latency",
    "V2 computational latency and inference workload.",
    latency_headers,
    latency_rows
)

# Export CSV and LaTeX.

assert len(TABLES) == 9

OUT.mkdir()

for table in TABLES:

    name = table["name"]
    headers = table["headers"]
    rows = table["rows"]

    with (OUT / f"{name}.csv").open(
        "x", newline="", encoding="utf-8"
    ) as f:

        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)

    align = "l" + "r"*(len(headers)-1)

    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{" + table["caption"] + "}",
        r"\label{tab:" + name.lower() + "}",
        r"\footnotesize",
        r"\begin{tabular}{" + align + "}",
        r"\toprule",
        " & ".join(
            esc(x.replace(r"\%", "%"))
            for x in headers
        ) + r" \\",
        r"\midrule"
    ]

    for row in rows:

        lines.append(
            " & ".join(esc(v) for v in row)
            + r" \\"
        )

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table*}"
    ])

    with (OUT / f"{name}.tex").open(
        "x", encoding="utf-8"
    ) as f:
        f.write("\n".join(lines) + "\n")

    print("GENERATED:", name, "ROWS:", len(rows))

with (OUT / "all_tables.tex").open(
    "x", encoding="utf-8"
) as f:

    f.write("% Requires: \\usepackage{booktabs}\n")

    for table in TABLES:

        f.write(
            "\\input{"
            + table["name"]
            + ".tex}\n"
        )

report = {
    "status": "PUBLICATION_TABLES_COMPLETE",
    "tables": len(TABLES),
    "csv_files": 9,
    "latex_table_files": 9,
    "archive_files_verified": len(inventory),
    "new_llm_calls": 0,
    "original_results_modified": False,
    "independent_human_validation": False,
    "limitations": [
        "E6 synthetic evaluation",
        "E8 graph-derived diagnostic labels",
        "Retrospective hybrid ablation",
        "Typed oracle correct by construction",
        "Independent forensic validation pending"
    ],
    "output_hashes": {
        p.name: sha(p)
        for p in sorted(OUT.iterdir())
        if p.is_file()
    }
}

with (OUT / "summary.json").open("x") as f:
    json.dump(report, f, indent=2)

print("\n===== PUBLICATION TABLES =====")
print(json.dumps(report, indent=2))

print("\nOUTPUT:", OUT)
print("NEW_LLM_CALLS=0")
print("E8_S15B_STATUS=PASS")
