#!/usr/bin/env python3

import json
import csv
import sqlite3
import hashlib
import random
from pathlib import Path
from collections import Counter

ROOT = Path("/mnt/d/ForensicAgent_E8")
DATA = ROOT / "processed_e8_run02"
OUT = ROOT / "E8S_diagnostic_benchmark_v1"

SEED = 2026122501

FIELDS = {
    "network_packet": [
        "frame.len", "ip.src", "ip.dst",
        "tcp.srcport", "tcp.dstport"
    ],
    "filesystem_entry": ["size", "kind"],
    "file_presence": ["size"],
    "file_signature": ["bytes", "signature"],
    "registry_key": ["last_write"],
    "registry_value": ["value_type", "value"]
}

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024*1024), b""):
            h.update(b)
    return h.hexdigest()

def canonical(x):
    return json.dumps(
        x, ensure_ascii=True,
        sort_keys=True, separators=(",", ":")
    )

def eligible_value(v):
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    if isinstance(v, str):
        return 0 < len(v) <= 100 and v.isprintable()
    return False

def load(case):
    p = DATA / case / "evidence_graph.sqlite"

    con = sqlite3.connect(
        p.as_uri() + "?mode=ro", uri=True
    )

    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")

    pool = []

    for event, fields in FIELDS.items():
        rows = con.execute("""
            SELECT e.evidence_id,
                   e.artifact_id,
                   e.event_type,
                   e.locator,
                   e.data_json,
                   a.source_path,
                   a.sha256
            FROM evidence e
            JOIN artifacts a
              ON a.artifact_id=e.artifact_id
            WHERE e.event_type=?
            ORDER BY e.evidence_id
            LIMIT 2000
        """, (event,))

        for row in rows:
            r = dict(row)
            d = json.loads(r["data_json"])

            # Respect the existing packet truncation limit.
            if len(r["data_json"]) > 640:
                continue

            if len(r["source_path"]) > 240:
                continue

            if len(r["locator"]) > 240:
                continue

            for field in fields:
                if field not in d:
                    continue

                if not eligible_value(d[field]):
                    continue

                pool.append({
                    **r,
                    "field": field,
                    "value": d[field]
                })

    con.close()
    return pool

def mutate(v):
    if isinstance(v, int):
        return v + 1

    if isinstance(v, str) and v.isdigit():
        return str(int(v) + 1)

    return v + "_E8S_MUTATION"

def record(r):
    return {
        k: r[k] for k in [
            "evidence_id", "artifact_id",
            "event_type", "locator",
            "data_json", "source_path", "sha256"
        ]
    }

def scope(r):
    return (
        r["artifact_id"],
        r["locator"],
        r["event_type"]
    )

def construct(case, pool):
    rng = random.Random(SEED + int(case[1:]))
    rng.shuffle(pool)

    used = set()
    results = []

    plan = [
        ("SUPPORTED", 20),
        ("CONTRADICTED", 10),
        ("INSUFFICIENT", 10),
        ("SCOPE_CONFLICT", 10)
    ]

    for category, target in plan:
        made = 0

        for r in pool:
            if made >= target:
                break

            eid = r["evidence_id"]

            if eid in used:
                continue

            value = r["value"]
            packet = [record(r)]
            expected = value

            if category == "SUPPORTED":
                gold = 1

            elif category == "CONTRADICTED":
                expected = mutate(value)
                assert expected != value
                gold = -1

            elif category == "INSUFFICIENT":
                # Target record intentionally withheld.
                packet = []
                gold = 0

            else:
                # Same field/value but a different record scope.
                alt = next((
                    x for x in pool
                    if x["field"] == r["field"]
                    and x["event_type"] == r["event_type"]
                    and x["value"] == value
                    and type(x["value"]) == type(value)
                    and scope(x) != scope(r)
                    and x["evidence_id"] not in used
                ), None)

                if alt is None:
                    continue

                packet = [record(alt)]
                used.add(alt["evidence_id"])
                gold = 0

            claim = (
                f"For the {r['event_type']} record "
                f"from artifact {r['artifact_id']} "
                f"at locator {r['locator']} "
                f"(source {r['source_path']}), "
                f"field {r['field']} equals "
                f"{canonical(expected)}."
            )

            cid = f"E8S-{case}-{len(results)+1:03d}"

            results.append({
                "claim_id": cid,
                "case_id": case,
                "category": category,
                "claim": claim,
                "target_evidence_id": eid,
                "target_artifact_id": r["artifact_id"],
                "target_locator": r["locator"],
                "event_type": r["event_type"],
                "field": r["field"],
                "expected_value": expected,
                "observed_value": value,
                "gold": gold,
                "packet": packet
            })

            used.add(eid)
            made += 1

        if made != target:
            raise RuntimeError(
                f"{case} {category}: "
                f"generated {made}/{target}"
            )

    return results

def main():
    if OUT.exists():
        raise RuntimeError(
            "Output already exists; preserve it."
        )

    results = []

    for case in ["D4", "D5"]:
        pool = load(case)

        print(case, "eligible field records:", len(pool))

        rows = construct(case, pool)
        results.extend(rows)

        print(case, "claims:", len(rows))
        print("Categories:", dict(Counter(
            r["category"] for r in rows
        )))

    assert len(results) == 100
    assert len({
        r["claim_id"] for r in results
    }) == 100

    OUT.mkdir()

    public = [{
        "claim_id": r["claim_id"],
        "case_id": r["case_id"],
        "claim": r["claim"],
        "packet": r["packet"]
    } for r in results]

    private = [{
        k: v for k, v in r.items()
        if k != "packet"
    } for r in results]

    for name, obj in [
        ("claims_no_gold.json", public),
        ("references_private.json", private)
    ]:
        (OUT / name).write_text(
            json.dumps(obj, indent=2),
            encoding="utf-8"
        )

    summary = {
        "status": "GRAPH_DEFINED_DIAGNOSTIC_READY",
        "seed": SEED,
        "claims": len(results),
        "categories": dict(Counter(
            r["category"] for r in results
        )),
        "reference_counts": dict(Counter(
            str(r["gold"]) for r in results
        )),
        "event_types": dict(Counter(
            r["event_type"] for r in results
        )),
        "graph_hashes": {
            case: sha(
                DATA / case / "evidence_graph.sqlite"
            )
            for case in ["D4", "D5"]
        },
        "claims_sha256": sha(
            OUT / "claims_no_gold.json"
        ),
        "references_sha256": sha(
            OUT / "references_private.json"
        ),
        "script_sha256": sha(
            Path(__file__).resolve()
        ),
        "independent_human_validation": False,
        "independent_parser_validation": False,
        "llm_calls": 0,
        "limitations": [
            "Graph-derived controlled claims",
            "Not independent forensic QA",
            "Insufficient means target evidence withheld",
            "Scope conflict uses a different record scope",
            "Not a live retrieval benchmark",
            "Public case pretraining exposure unknown"
        ]
    }

    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(summary, indent=2))
    print("E8_S4_STATUS=PASS")

if __name__ == "__main__":
    main()
