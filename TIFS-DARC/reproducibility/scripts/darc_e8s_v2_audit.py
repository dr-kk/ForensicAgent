import json
import sqlite3
import hashlib
import re
from pathlib import Path
from collections import Counter

ROOT = Path("/mnt/d/ForensicAgent_E8")
BENCH = ROOT / "E8S_diagnostic_benchmark_v2"
GRAPH = ROOT / "processed_e8_run02/D5/evidence_graph.sqlite"
OUT = ROOT / "audit/E8_S10B_v2_audit.json"

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1048576), b""):
            h.update(b)
    return h.hexdigest()

def read(p):
    return json.loads(p.read_text(encoding="utf-8"))

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)

need(not OUT.exists(), "Audit already exists")

summary = read(BENCH / "summary.json")
claims = read(BENCH / "claims_no_gold.json")

before = sha(GRAPH)

need(before == summary["graph_sha256"], "Graph hash mismatch")

need(
    sha(BENCH / "claims_no_gold.json")
    == summary["claims_sha256"],
    "Public claims hash mismatch"
)

need(
    sha(BENCH / "references_private.json")
    == summary["references_sha256"],
    "Private reference hash mismatch"
)

need(
    sha(Path("darc_e8s_v2_build_r2.py"))
    == summary["generator_sha256"],
    "Generator hash mismatch"
)

need(len(claims) == 140, "Claim count mismatch")

pattern = re.compile(
    r"^In the filesystem inventory, "
    r"artifact (.+?), "
    r"locator (.+), "
    r"inode (.+?), "
    r"allocation marker (.+?), "
    r"the reported file size is (\d+) bytes\.$"
)

def parse_claim(text):
    m = pattern.fullmatch(text)
    need(m is not None, "Claim parse failure")

    aid, locator, inode, allocation, value = m.groups()

    return (
        (aid, locator, "filesystem_entry",
         inode, allocation),
        int(value)
    )

def scope(r):
    d = json.loads(r["data_json"])
    return (
        r["artifact_id"],
        r["locator"],
        r["event_type"],
        str(d["inode"]),
        str(d["allocation"])
    )

def value(r):
    return json.loads(r["data_json"])["size"]

def decide(rows, expected):
    if not rows:
        return 0

    votes = [
        1 if value(r) == expected else -1
        for r in rows
    ]

    if all(v == 1 for v in votes):
        return 1

    if all(v == -1 for v in votes):
        return -1

    return 0

con = sqlite3.connect(
    GRAPH.as_uri() + "?mode=ro",
    uri=True
)
con.row_factory = sqlite3.Row

def graph_record(eid):
    row = con.execute("""
        SELECT e.evidence_id,
               e.artifact_id,
               e.event_type,
               e.locator,
               e.data_json,
               a.source_path,
               a.sha256
        FROM evidence e
        JOIN artifacts a
          ON e.artifact_id=a.artifact_id
        WHERE e.evidence_id=?
    """, (eid,)).fetchone()

    need(row is not None, "Missing graph record")
    return dict(row)

predictions = {}
paths = set()
packet_sizes = Counter()
all_evidence_ids = set()
packet_records = 0

# Stage A: predictions from public inputs only.

for q in claims:

    need(
        set(q) == {
            "claim_id", "case_id",
            "claim", "packet"
        },
        "Unexpected public claim fields"
    )

    cid = q["claim_id"]
    need(cid not in predictions, "Duplicate claim ID")
    need(q["case_id"] == "D5", "Unexpected case")

    target, expected = parse_claim(q["claim"])
    packet = q["packet"]

    need(4 <= len(packet) <= 8, "Invalid packet size")
    need(target[1] not in paths, "Repeated target path")

    paths.add(target[1])
    packet_sizes[len(packet)] += 1
    packet_records += len(packet)

    ids = set()

    for r in packet:
        eid = r["evidence_id"]

        need(eid not in ids, "Duplicate packet record")
        need(r == graph_record(eid), "Graph row mismatch")

        ids.add(eid)
        all_evidence_ids.add(eid)

    exact = [
        r for r in packet
        if scope(r) == target
    ]

    path_only = [
        r for r in packet
        if (
            r["artifact_id"] == target[0]
            and r["locator"] == target[1]
            and r["event_type"] == target[2]
        )
    ]

    other = [
        r for r in packet
        if scope(r) != target
    ]

    predictions[cid] = {
        "scope": target,
        "expected": expected,
        "exact_matches": len(exact),
        "path_matches": len(path_only),
        "other_scope_value_matches": sum(
            value(r) == expected for r in other
        ),
        "TypedExactScope": decide(exact, expected),
        "TypedPathOnly": decide(path_only, expected),
        "TypedScopeBlind": decide(packet, expected)
    }

# Stage B: open private references only for audit/scoring.

refs = read(BENCH / "references_private.json")

need(len(refs) == 140, "Reference count mismatch")

ref_ids = {r["claim_id"] for r in refs}

need(
    len(ref_ids) == 140
    and ref_ids == set(predictions),
    "Reference ID mismatch"
)

methods = (
    "TypedExactScope",
    "TypedPathOnly",
    "TypedScopeBlind"
)

correct = Counter()
categories = Counter()
gold_counts = Counter()
target_ids = set()
incidental_matches = Counter()
category_correct = {
    m: Counter() for m in methods
}
confusion = {
    m: Counter() for m in methods
}

for ref in refs:

    cid = ref["claim_id"]
    pred = predictions[cid]

    category = ref["category"]
    gold = ref["gold"]

    categories[category] += 1
    gold_counts[gold] += 1

    eid = ref["target_evidence_id"]

    need(eid not in target_ids, "Repeated target record")
    target_ids.add(eid)

    target = graph_record(eid)

    need(ref["case_id"] == "D5", "Reference case mismatch")
    need(ref["field"] == "size", "Unexpected target field")

    need(
        scope(target) == pred["scope"]
        == tuple(ref["target_scope"]),
        "Target scope mismatch"
    )

    need(
        value(target) == ref["observed_value"],
        "Observed value mismatch"
    )

    need(
        pred["expected"] == ref["expected_value"],
        "Expected value mismatch"
    )

    if category == "SUPPORTED":
        need(gold == 1, "Invalid supported label")
        need(pred["exact_matches"] == 1, "Missing target")
        need(value(target) == pred["expected"], "Value mismatch")

    elif category == "CONTRADICTED":
        need(gold == -1, "Invalid contradicted label")
        need(pred["exact_matches"] == 1, "Missing target")
        need(value(target) != pred["expected"], "Value mismatch")

    elif category == "SCOPE_CONFLICT":
        need(gold == 0, "Invalid scope conflict label")
        need(pred["exact_matches"] == 0, "Target leakage")
        need(
            pred["other_scope_value_matches"] > 0,
            "Missing matching-value distractor"
        )

    elif category == "INSUFFICIENT":
        need(gold == 0, "Invalid insufficient label")
        need(pred["exact_matches"] == 0, "Target leakage")

    else:
        raise RuntimeError("Unknown category")

    if pred["other_scope_value_matches"] > 0:
        incidental_matches[category] += 1

    for method in methods:
        decision = pred[method]

        confusion[method][f"{gold}->{decision}"] += 1

        if decision == gold:
            correct[method] += 1
            category_correct[method][category] += 1

con.close()

need(
    categories == Counter({
        "SUPPORTED": 35,
        "CONTRADICTED": 35,
        "INSUFFICIENT": 35,
        "SCOPE_CONFLICT": 35
    }),
    "Category distribution mismatch"
)

need(
    gold_counts == Counter({0:70, 1:35, -1:35}),
    "Gold distribution mismatch"
)

need(packet_records == 847, "Packet count mismatch")
need(len(paths) == 140, "Unique path mismatch")
need(correct["TypedExactScope"] == 140, "Oracle mismatch")
need(sha(GRAPH) == before, "Graph modified")

metrics = {}

for method in methods:
    metrics[method] = {
        "correct": correct[method],
        "accuracy": correct[method] / 140,
        "category_accuracy": {
            c: category_correct[method][c] / n
            for c, n in categories.items()
        },
        "confusion": dict(confusion[method])
    }

result = {
    "status": "V2_AUDIT_COMPLETE",
    "claims": len(claims),
    "packet_records": packet_records,
    "unique_packet_evidence_ids": len(all_evidence_ids),
    "unique_target_paths": len(paths),
    "unique_target_records": len(target_ids),
    "category_counts": dict(categories),
    "packet_sizes": dict(packet_sizes),
    "other_scope_matching_value_claims": {
        c: incidental_matches[c]
        for c in categories
    },
    "deterministic_baselines": metrics,
    "graph_sha256": before,
    "public_claims_sha256": summary["claims_sha256"],
    "private_references_sha256": summary["references_sha256"],
    "audit_script_sha256": sha(Path(__file__)),
    "new_llm_calls": 0,
    "graph_modifications": 0,
    "independent_human_validation": False,
    "limitations": [
        "Graph-derived reference labels",
        "Exact typed comparison on templated claims",
        "Not a semantic forensic reasoning evaluation",
        "Incidental matching values may overlap abstention categories"
    ]
}

with OUT.open("x", encoding="utf-8") as f:
    json.dump(result, f, indent=2)

print(json.dumps(result, indent=2))

print("\n===== DETERMINISTIC BASELINES =====")

for method, m in metrics.items():
    print(
        method,
        f"{m['correct']}/140",
        f"{100*m['accuracy']:.2f}%"
    )

print("\nOUTPUT:", OUT)
print("NEW_LLM_CALLS=0")
print("GRAPH_MODIFICATIONS=0")
print("E8_S10B_STATUS=PASS")
