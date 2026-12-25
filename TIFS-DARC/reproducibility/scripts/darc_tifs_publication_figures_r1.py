import csv
import json
import hashlib
from pathlib import Path

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path("/mnt/d/ForensicAgent_E8")
TAB = ROOT / "TIFS_Publication_Tables_v1"
SRC = ROOT / "TIFS_Consolidated_Results_v1"
OUT = ROOT / "TIFS_Publication_Figures_v2"

assert not OUT.exists(), f"Output exists: {OUT}"

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def read_csv(p):
    with p.open(
        newline="", encoding="utf-8-sig"
    ) as f:
        return list(csv.DictReader(f))

def table(name):
    rows = read_csv(TAB / (name + ".csv"))

    aliases = {
        "qwen2.5:7b": "Qwen2.5-7B",
        "qwen2.5:3b": "Qwen2.5-3B",
        "llama3.1:8b": "Llama3.1-8B",
        "qwen2.5_7b": "Qwen2.5-7B",
        "qwen2.5_3b": "Qwen2.5-3B",
        "llama3.1_8b": "Llama3.1-8B"
    }

    for row in rows:
        if "Model" in row:
            model = row["Model"].strip()
            row["Model"] = aliases.get(
                model.lower(), model
            )

    return rows

summary = json.loads(
    (TAB / "summary.json").read_text()
)

assert summary["status"] == (
    "PUBLICATION_TABLES_COMPLETE"
)

for name, expected in summary["output_hashes"].items():
    assert sha(TAB / name) == expected, name

print("TABLE_HASH_VERIFICATION=PASS")

OUT.mkdir()

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9,
    "axes.labelsize": 9,
    "axes.titlesize": 10,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "legend.fontsize": 8,
    "axes.linewidth": 0.7,
    "lines.linewidth": 1.3,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "svg.fonttype": "none",
    "savefig.dpi": 600
})

COLORS = [
    "#4477AA",
    "#EE6677",
    "#228833",
    "#CCBB44",
    "#66CCEE",
    "#AA3377",
    "#BBBBBB",
    "#332288"
]

HATCHES = [
    "", "//", "..", "xx",
    "\\\\", "++", "oo", "--"
]

MODELS = [
    "Qwen2.5-7B",
    "Qwen2.5-3B",
    "Llama3.1-8B"
]

SHORT_MODELS = [
    "Qwen 7B",
    "Qwen 3B",
    "Llama 8B"
]

generated = []

def finish(fig, name):

    fig.tight_layout()

    for ext in ("pdf", "svg", "png"):

        p = OUT / f"{name}.{ext}"

        fig.savefig(
            p,
            bbox_inches="tight",
            pad_inches=0.04,
            dpi=600
        )

        generated.append(p)

    plt.close(fig)

    print("GENERATED:", name)

def style(ax, axis="y"):
    ax.grid(
        True,
        axis=axis,
        linestyle=":",
        linewidth=0.5,
        alpha=0.6
    )
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

def grouped(ax, labels, series, ylabel):

    x = np.arange(len(labels))
    width = 0.8 / len(series)

    for i, (name, values) in enumerate(series):

        pos = x + (
            i - (len(series)-1)/2
        ) * width

        ax.bar(
            pos,
            values,
            width=width,
            label=name,
            color=COLORS[i],
            hatch=HATCHES[i],
            edgecolor="black",
            linewidth=0.35
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel(ylabel)
    ax.set_ylim(0, 105)

    style(ax)

    ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, 1.18),
        ncol=min(3, len(series)),
        frameon=False
    )

# -------------------------------------------------
# F01: Synthetic dependency performance
# -------------------------------------------------

r = table("T02_synthetic_performance")

fig, ax = plt.subplots(figsize=(7.1, 3.5))

names = [x["Method"] for x in r]
y = np.arange(len(names))

ax.barh(
    y-0.18,
    [float(x["Acc."]) for x in r],
    height=0.34,
    color=COLORS[0],
    edgecolor="black",
    linewidth=0.35,
    label="Accuracy"
)

ax.barh(
    y+0.18,
    [float(x["F1"]) for x in r],
    height=0.34,
    color=COLORS[2],
    hatch="//",
    edgecolor="black",
    linewidth=0.35,
    label="Macro-F1"
)

ax.set_yticks(y)
ax.set_yticklabels(names)
ax.invert_yaxis()
ax.set_xlim(0, 100)
ax.set_xlabel("Performance (%)")
ax.legend(frameon=False, loc="lower right")

style(ax, "x")

finish(fig, "F01_synthetic_performance")

# -------------------------------------------------
# F02: Synthetic robustness
# -------------------------------------------------

r = table("T03_synthetic_robustness")

scenarios = [
    "Clean", "Replica", "Correlated",
    "Drop", "Conflict"
]

fig, ax = plt.subplots(figsize=(7.1, 3.2))

markers = ["o", "s", "^", "D", "v", "P"]

for i, row in enumerate(r):

    ax.plot(
        scenarios,
        [float(row[s]) for s in scenarios],
        marker=markers[i],
        markersize=4,
        color=COLORS[i],
        label=row["Method"]
    )

ax.set_ylabel("Accuracy (%)")
ax.set_ylim(0, 100)

ax.legend(
    loc="upper center",
    bbox_to_anchor=(0.5, 1.23),
    ncol=3,
    frameon=False
)

style(ax)

finish(fig, "F02_synthetic_robustness")

# -------------------------------------------------
# F03: V1 and V2 accuracy
# -------------------------------------------------

v1 = table("T04_v1_diagnostic")
v2 = table("T05_v2_diagnostic")

fig, ax = plt.subplots(figsize=(7.1, 3.2))

series = []

for label, rows in [
    ("V1", v1),
    ("V2", v2)
]:

    for method in ("RawVote", "DARC-gated"):

        values = [
            float(next(
                r["Acc."] for r in rows
                if r["Model"] == model
                and r["Method"] == method
            ))
            for model in MODELS
        ]

        series.append(
            (f"{label}: {method}", values)
        )

grouped(
    ax,
    SHORT_MODELS,
    series,
    "Claim accuracy (%)"
)

finish(fig, "F03_v1_v2_accuracy")

# -------------------------------------------------
# F04: Hybrid component ablation
# -------------------------------------------------

hybrid = table("T07_hybrid_ablation")

fig, ax = plt.subplots(figsize=(7.1, 3.2))

series = []

for method in (
    "RawVote",
    "DARC-gated",
    "Hybrid-A",
    "Hybrid-B",
    "TypedExactScope"
):

    values = [
        float(next(
            r["Acc."] for r in hybrid
            if r["Model"] == model
            and r["Method"] == method
        ))
        for model in MODELS
    ]

    series.append((method, values))

grouped(
    ax,
    SHORT_MODELS,
    series,
    "Claim accuracy (%)"
)

finish(fig, "F04_hybrid_ablation")

# -------------------------------------------------
# F05: Risk--coverage operating points
# -------------------------------------------------

fig, ax = plt.subplots(figsize=(5.0, 3.6))

for i, model in enumerate(MODELS):

    rows = {
        r["Method"]: r
        for r in hybrid
        if r["Model"] == model
    }

    for method, marker in [
        ("RawVote", "o"),
        ("DARC-gated", "s"),
        ("Hybrid-A", "^")
    ]:

        r = rows[method]

        if r["Risk"] == "--":
            continue

        ax.scatter(
            float(r["Cov."]),
            float(r["Risk"]),
            color=COLORS[i],
            marker=marker,
            s=45,
            edgecolor="black",
            linewidth=0.4,
            label=f"{SHORT_MODELS[i]}: {method}"
        )

ax.set_xlabel("Coverage (%)")
ax.set_ylabel("Selective risk (%)")
ax.set_xlim(0, 105)
ax.set_ylim(0, 105)

ax.legend(
    frameon=False,
    fontsize=7,
    loc="upper left",
    bbox_to_anchor=(1.02, 1)
)

style(ax)

finish(fig, "F05_risk_coverage")

# -------------------------------------------------
# F06: Scope and stance diagnostics
# -------------------------------------------------

diagnostics = table("T08_judgment_diagnostics")

fig, ax = plt.subplots(figsize=(7.1, 3.2))

series = []

for field, label in [
    ("Scope acc.", "Scope accuracy"),
    ("Same recall", "Same-scope recall"),
    ("False same", "False-same rate"),
    ("True-same stance acc.", "True-scope stance accuracy")
]:

    values = [
        float(next(
            r[field] for r in diagnostics
            if r["Model"] == model
        ))
        for model in MODELS
    ]

    series.append((label, values))

grouped(
    ax,
    SHORT_MODELS,
    series,
    "Judgment metric (%)"
)

finish(fig, "F06_judgment_diagnostics")

# -------------------------------------------------
# F07: Threshold sensitivity
# Values from verified S13C terminal results.
# -------------------------------------------------

tau = [0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]

threshold_data = {
    "Qwen 7B": {
        "Ungated": [
            26.43, 26.43, 26.43,
            21.43, 19.29, 19.29, 19.29
        ],
        "Gated": [79.29]*7
    },
    "Qwen 3B": {
        "Ungated": [32.14]*7,
        "Gated": [47.86]*7
    },
    "Llama 8B": {
        "Ungated": [
            27.14, 29.29, 31.43,
            35.71, 38.57, 38.57, 38.57
        ],
        "Gated": [55.00]*7
    }
}

fig, ax = plt.subplots(figsize=(7.1, 3.2))

for i, (model, values) in enumerate(
    threshold_data.items()
):

    for mode, linestyle, marker in [
        ("Ungated", "--", "o"),
        ("Gated", "-", "s")
    ]:

        ax.plot(
            tau,
            values[mode],
            linestyle=linestyle,
            marker=marker,
            markersize=3.5,
            color=COLORS[i],
            label=f"{model}: {mode}"
        )

ax.set_xlabel(r"Decision threshold $\tau$")
ax.set_ylabel("Claim accuracy (%)")
ax.set_xticks(tau)
ax.set_ylim(0, 100)

ax.legend(
    loc="upper center",
    bbox_to_anchor=(0.5, 1.23),
    ncol=3,
    frameon=False
)

style(ax)

finish(fig, "F07_threshold_sensitivity")

# -------------------------------------------------
# F08: Paired confidence intervals
# Use full-precision E6 summary values.
# -------------------------------------------------

e6 = json.loads(
    (
        SRC /
        "E6_Synthetic_Dependency/summary.json"
    ).read_text()
)

paired = e6["clean_paired"]

fig, ax = plt.subplots(figsize=(5.5, 2.8))

names = [r["comparator"] for r in paired]

gain = np.array([
    100*r["accuracy_delta"] for r in paired
])

low = np.array([
    100*r["ci95_low"] for r in paired
])

high = np.array([
    100*r["ci95_high"] for r in paired
])

y = np.arange(len(names))

ax.errorbar(
    gain,
    y,
    xerr=[gain-low, high-gain],
    fmt="o",
    color=COLORS[0],
    capsize=3,
    markersize=4
)

ax.axvline(
    0,
    linestyle="--",
    color="black",
    linewidth=0.8
)

ax.set_yticks(y)
ax.set_yticklabels(names)
ax.invert_yaxis()

ax.set_xlabel(
    "AdaptiveDARC accuracy gain (pp)"
)

style(ax, "x")

finish(fig, "F08_paired_confidence_intervals")

# -------------------------------------------------
# Final integrity report
# -------------------------------------------------

assert len(generated) == 24

for p in generated:
    assert p.stat().st_size > 0

for name, expected in summary["output_hashes"].items():
    assert sha(TAB / name) == expected

report = {
    "status": "PUBLICATION_FIGURES_COMPLETE",
    "figures": 8,
    "pdf_files": 8,
    "svg_files": 8,
    "png_files": 8,
    "png_dpi": 600,
    "new_llm_calls": 0,
    "original_tables_modified": False,
    "independent_human_validation": False,
    "limitations": [
        "F07 uses rounded verified terminal values",
        "F05 represents discrete operating points",
        "F08 confidence intervals are unadjusted",
        "TypedExactScope is correct by construction",
        "Independent forensic validation pending",
        "Visual and LaTeX layout review pending"
    ],
    "output_hashes": {
        p.name: sha(p)
        for p in generated
    }
}

with (OUT / "summary.json").open("x") as f:
    json.dump(report, f, indent=2)

print("\n===== PUBLICATION FIGURES =====")
print(json.dumps(report, indent=2))

print("\nOUTPUT:", OUT)
print("NEW_LLM_CALLS=0")
print("E8_S15C_STATUS=PASS")
