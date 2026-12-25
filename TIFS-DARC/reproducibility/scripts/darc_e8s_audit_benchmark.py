#!/usr/bin/env python3

import json
import sqlite3
import hashlib
from pathlib import Path
from collections import Counter
from contextlib import ExitStack, closing

ROOT = Path("/mnt/d/ForensicAgent_E8")
DATA = ROOT / "processed_e8_run02"
BENCH = ROOT / "E8S_diagnostic_benchmark_v1"
AUDIT = ROOT / "audit"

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

def equal(a, b):
    return type(a) is type(b) and a == b

def scope(r):
    return (
        r["artifact_id"],
        r["locator"],
        r["event_type"]
    )

def get_record(con, eid):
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

    need(row is not None, "Missing evidence: " + eid)
    return dict(row)

summary = read(BENCH / "summary.json")
public = read(BENCH / "claims_no_gold.json")
private = read(BENCH / "references_private.json")

need(
    sha(BENCH / "claims_no_gold.json")
    == summary["claims_sha256"],
    "Public claims hash mismatch"
)

need(
    sha(BENCH / "references_private.json")
    == summary["references_sha256"],
    "Private references hash mismatch"
)

need(
    sha(Path("darc_e8s_build_benchmark.py"))
    == summary["script_sha256"],
    "Generator hash mismatch"
)

need(len(public) == len(private) == 100,
     "Unexpected benchmark size")

refs = {r["claim_id"]: r for r in private}

need(len(refs) == 100, "Duplicate reference IDs")
need(len({r["claim_id"] for r in public}) == 100,
     "Duplicate public IDs")

need(
    {r["claim_id"] for r in public} == set(refs),
    "Public/private ID mismatch"
)

counts = Counter()
labels = Counter()
cases = Counter()
events = Counter()
case_categories = Counter()
target_ids = set()
packet_ids = set()
scope_ids = set()
audit_rows = []

with ExitStack() as stack:

    connections = {}

    for case in ["D4", "D5"]:

        p = DATA / case / "evidence_graph.sqlite"

        need(
            sha(p) == summary["graph_hashes"][case],
            "Graph hash mismatch: " + case
        )

        con = stack.enter_context(closing(
            sqlite3.connect(
                p.as_uri() + "?mode=ro",
                uri=True
            )
        ))

        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")
        connections[case] = con

        print(case, "GRAPH_SHA256=PASS")

    for q in public:

        cid = q["claim_id"]
        r = refs[cid]
        case = q["case_id"]
        con = connections[case]

        need(
            set(q) == {
                "claim_id", "case_id",
                "claim", "packet"
            },
            cid + ": unexpected public fields"
        )

        need(case == r["case_id"],
             cid + ": case mismatch")

        need(q["claim"] == r["claim"],
             cid + ": claim mismatch")

        target = get_record(
            con, r["target_evidence_id"]
        )

        need(
            target["evidence_id"] not in target_ids,
            cid + ": duplicate target"
        )

        target_ids.add(target["evidence_id"])

        need(
            target["artifact_id"]
            == r["target_artifact_id"],
            cid + ": artifact mismatch"
        )

        need(
            target["locator"] == r["target_locator"],
            cid + ": locator mismatch"
        )

        need(
            target["event_type"] == r["event_type"],
            cid + ": event mismatch"
        )

        data = json.loads(target["data_json"])
        field = r["field"]
        observed = data[field]
        expected = r["expected_value"]

        need(
            equal(observed, r["observed_value"]),
            cid + ": observed value mismatch"
        )

        expected_claim = (
            f"For the {target['event_type']} record "
            f"from artifact {target['artifact_id']} "
            f"at locator {target['locator']} "
            f"(source {target['source_path']}), "
            f"field {field} equals "
            + json.dumps(
                expected,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":")
            )
            + "."
        )

        need(q["claim"] == expected_claim,
             cid + ": reconstructed claim mismatch")

        packet = q["packet"]
        category = r["category"]

        for item in packet:

            original = get_record(
                con, item["evidence_id"]
            )

            need(
                item == original,
                cid + ": packet differs from graph"
            )

            need(
                item["evidence_id"] not in packet_ids,
                cid + ": duplicate packet record"
            )

            packet_ids.add(item["evidence_id"])

            need(len(item["data_json"]) <= 640,
                 cid + ": truncated data risk")

            need(len(item["source_path"]) <= 240,
                 cid + ": truncated path risk")

            need(len(item["locator"]) <= 240,
                 cid + ": truncated locator risk")

        # Recompute label using supplied evidence.
        matching = [
            x for x in packet
            if scope(x) == scope(target)
            and field in json.loads(x["data_json"])
        ]

        judgments = [
            1 if equal(
                json.loads(x["data_json"])[field],
                expected
            ) else -1
            for x in matching
        ]

        derived = (
            judgments[0]
            if judgments and len(set(judgments)) == 1
            else 0
        )

        need(derived == r["gold"],
             cid + ": reference label mismatch")

        if category == "SUPPORTED":

            need(len(packet) == 1 and derived == 1,
                 cid + ": invalid supported case")

            need(packet[0] == target,
                 cid + ": wrong target packet")

        elif category == "CONTRADICTED":

            need(len(packet) == 1 and derived == -1,
                 cid + ": invalid contradicted case")

            need(packet[0] == target,
                 cid + ": wrong contradiction packet")

        elif category == "INSUFFICIENT":

            need(len(packet) == 0 and derived == 0,
                 cid + ": invalid insufficient case")

            need(equal(expected, observed),
                 cid + ": unexpected claim mutation")

        elif category == "SCOPE_CONFLICT":

            need(len(packet) == 1 and derived == 0,
                 cid + ": invalid scope-conflict case")

            alt = packet[0]
            alt_data = json.loads(alt["data_json"])

            need(scope(alt) != scope(target),
                 cid + ": identical scope")

            need(alt["event_type"] == target["event_type"],
                 cid + ": different event type")

            need(equal(alt_data[field], expected),
                 cid + ": distractor value mismatch")

            need(equal(expected, observed),
                 cid + ": unexpected scope mutation")

            scope_ids.add(alt["evidence_id"])

        else:
            raise RuntimeError("Unknown category")

        counts[category] += 1
        labels[str(derived)] += 1
        cases[case] += 1
        events[target["event_type"]] += 1
        case_categories[(case, category)] += 1

        audit_rows.append({
            "claim_id": cid,
            "category": category,
            "reference": r["gold"],
            "recomputed": derived,
            "status": "PASS"
        })

        print(cid, category, "PASS")

need(not target_ids.intersection(scope_ids),
     "Scope distractor reused as target")

need(counts == Counter({
    "SUPPORTED": 40,
    "CONTRADICTED": 20,
    "INSUFFICIENT": 20,
    "SCOPE_CONFLICT": 20
}), "Category distribution mismatch")

need(cases == Counter(D4=50, D5=50),
     "Case distribution mismatch")

need(labels == Counter({"1":40, "-1":20, "0":40}),
     "Label distribution mismatch")

for case in ["D4", "D5"]:
    for category, n in [
        ("SUPPORTED", 20),
        ("CONTRADICTED", 10),
        ("INSUFFICIENT", 10),
        ("SCOPE_CONFLICT", 10)
    ]:
        need(
            case_categories[(case, category)] == n,
            "Per-case category mismatch"
        )

for case in ["D4", "D5"]:
    need(
        sha(DATA / case / "evidence_graph.sqlite")
        == summary["graph_hashes"][case],
        "Post-audit graph hash mismatch"
    )

result = {
    "status": "PASS",
    "claims_audited": len(audit_rows),
    "reference_labels_verified": len(audit_rows),
    "label_mismatches": 0,
    "unique_targets": len(target_ids),
    "unique_packet_records": len(packet_ids),
    "scope_distractors": len(scope_ids),
    "categories": dict(counts),
    "labels": dict(labels),
    "cases": dict(cases),
    "event_types": dict(events),
    "graph_hash_verification": "PASS",
    "public_private_schema_verification": "PASS",
    "independent_human_validation": False,
    "independent_parser_validation": False,
    "llm_inference_calls": 0,
    "audit_rows": audit_rows
}

AUDIT.mkdir(exist_ok=True)

out = AUDIT / "E8_S5_benchmark_audit.json"

with out.open("x", encoding="utf-8") as f:
    json.dump(result, f, indent=2)

print("\n===== FINAL AUDIT SUMMARY =====")

print(json.dumps({
    k: v for k, v in result.items()
    if k != "audit_rows"
}, indent=2))

print("AUDIT_FILE:", out)
print("E8_S5_STATUS=PASS")
