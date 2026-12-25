import sqlite3
import json
import random
import hashlib
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path("/mnt/d/ForensicAgent_E8")
GRAPH = ROOT / "processed_e8_run02/D5/evidence_graph.sqlite"
OUT = ROOT / "E8S_diagnostic_benchmark_v2"

SEED = 2026122503
rng = random.Random(SEED)

CATEGORIES = (
    "SUPPORTED",
    "CONTRADICTED",
    "INSUFFICIENT",
    "SCOPE_CONFLICT"
)

def sha(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1048576), b""):
            h.update(b)
    return h.hexdigest()

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def write(p, obj):
    with p.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=True)

def scope(r):
    d = json.loads(r["data_json"])
    return (
        r["artifact_id"],
        r["locator"],
        r["event_type"],
        str(d["inode"]),
        str(d["allocation"])
    )

def size(r):
    return json.loads(r["data_json"])["size"]

need(not OUT.exists(), "V2 output already exists")

before = sha(GRAPH)

con = sqlite3.connect(
    GRAPH.as_uri() + "?mode=ro",
    uri=True
)

con.row_factory = sqlite3.Row

groups = defaultdict(list)

for row in con.execute("""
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
    WHERE e.event_type='filesystem_entry'
    ORDER BY e.evidence_id
"""):
    r = dict(row)
    d = json.loads(r["data_json"])

    if (
        type(d.get("size")) is int
        and d["size"] >= 0
        and d.get("inode")
        and str(d["inode"]) != "0"
        and d.get("allocation")
        and len(r["data_json"]) <= 1000
        and len(r["locator"]) <= 300
    ):
        groups[r["locator"]].append(r)

con.close()

pool = [
    r for records in groups.values()
    for r in records
]

scope_counts = Counter(scope(r) for r in pool)

eligible = []

for path, records in groups.items():

    if len(records) < 2:
        continue

    targets = [
        r for r in records
        if scope_counts[scope(r)] == 1
        and size(r) > 0
        and any(
            scope(x) != scope(r)
            and size(x) != size(r)
            for x in records
        )
    ]

    if targets:
        eligible.append((path, targets, records))

rng.shuffle(eligible)

need(
    len(eligible) >= 140,
    "Insufficient eligible unique paths"
)

print("ELIGIBLE PATHS:", len(eligible))
print("RECORD POOL:", len(pool))

labels = [
    c for c in CATEGORIES
    for _ in range(35)
]

rng.shuffle(labels)

claims = []
refs = []
used_ids = set()

for i, category in enumerate(labels):

    path, targets, records = eligible[i]

    target = rng.choice(targets)
    td = json.loads(target["data_json"])

    alternatives = [
        r for r in records
        if scope(r) != scope(target)
        and size(r) != size(target)
    ]

    other = rng.choice(alternatives)

    expected = size(target)
    packet = []

    if category == "SUPPORTED":
        packet = [target, other]
        gold = 1

    elif category == "CONTRADICTED":
        expected = size(other)
        packet = [target, other]
        gold = -1

    elif category == "SCOPE_CONFLICT":
        expected = size(other)
        packet = [other]
        gold = 0

    else:
        packet = [other]
        gold = 0

    n = rng.randint(4, 8)

    ids = {
        r["evidence_id"] for r in packet
    }

    while len(packet) < n:

        r = rng.choice(pool)

        if r["evidence_id"] in ids:
            continue

        if scope(r) == scope(target):
            continue

        if r["locator"] == path:
            continue


        packet.append(r)
        ids.add(r["evidence_id"])

    rng.shuffle(packet)

    cid = "E8V2-" + (
        f"{rng.getrandbits(96):024x}"
    )

    need(cid not in used_ids, "Duplicate claim ID")
    used_ids.add(cid)

    claim = (
        "In the filesystem inventory, "
        f"artifact {target['artifact_id']}, "
        f"locator {path}, "
        f"inode {td['inode']}, "
        f"allocation marker {td['allocation']}, "
        f"the reported file size is "
        f"{expected} bytes."
    )

    matching = [
        r for r in packet
        if scope(r) == scope(target)
    ]

    if not matching:
        computed = 0
    elif all(size(r) == expected for r in matching):
        computed = 1
    elif all(size(r) != expected for r in matching):
        computed = -1
    else:
        computed = 0

    need(computed == gold, "Gold verification failed")
    need(4 <= len(packet) <= 8, "Packet size error")

    claims.append({
        "claim_id": cid,
        "case_id": "D5",
        "claim": claim,
        "packet": packet
    })

    refs.append({
        "claim_id": cid,
        "case_id": "D5",
        "category": category,
        "target_evidence_id": target["evidence_id"],
        "target_scope": list(scope(target)),
        "field": "size",
        "expected_value": expected,
        "observed_value": size(target),
        "gold": gold
    })

rng.shuffle(claims)
rng.shuffle(refs)

need(sha(GRAPH) == before, "Graph changed")

OUT.mkdir()

write(OUT / "claims_no_gold.json", claims)
write(OUT / "references_private.json", refs)

summary = {
    "status": "V2_SCOPE_BENCHMARK_COMPLETE",
    "seed": SEED,
    "claims": len(claims),
    "category_counts": dict(
        Counter(r["category"] for r in refs)
    ),
    "gold_counts": dict(
        Counter(r["gold"] for r in refs)
    ),
    "packet_size_distribution": dict(
        Counter(len(r["packet"]) for r in claims)
    ),
    "total_packet_records": sum(
        len(r["packet"]) for r in claims
    ),
    "unique_target_paths": len({
        r["target_scope"][1] for r in refs
    }),
    "graph_sha256": before,
    "claims_sha256": sha(
        OUT / "claims_no_gold.json"
    ),
    "references_sha256": sha(
        OUT / "references_private.json"
    ),
    "generator_sha256": sha(Path(__file__)),
    "new_llm_calls": 0,
    "graph_modifications": 0,
    "independent_human_validation": False,
    "limitations": [
        "Graph-derived diagnostic labels",
        "D5 filesystem inventory only",
        "Controlled evidence packet construction",
        "No exhaustive forensic recovery claims",
        "Not independent held-out validation",
        "Dependency discounting evaluated separately"
    ]
}

write(OUT / "summary.json", summary)

print(json.dumps(summary, indent=2))
print("\nOUTPUT:", OUT)
print("E8_S10A_STATUS=PASS")
