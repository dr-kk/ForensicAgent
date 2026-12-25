import json
import re
import time
from pathlib import Path
from collections import Counter
import darc_external_benchmark as m

# DARC_CPU_ONLY_FIX
_original_api = m.api

def cpu_only_api(path, payload=None):
    if path == "/api/chat" and payload is not None:
        payload = dict(payload)
        payload["options"] = {
            **payload.get("options", {}),
            "num_gpu": 0,
            "num_ctx": 4096
        }
    return _original_api(path, payload)

m.api = cpu_only_api


# DIRECT_WSL_MOUNT_FIX
def direct_wsl_path(path):
    p = Path(path).resolve()
    drive = p.drive.rstrip(":").lower()

    if len(drive) != 1 or not drive.isalpha():
        raise RuntimeError("Unsupported Windows drive")

    relative = p.relative_to(p.anchor).as_posix()
    return f"/mnt/{drive}/{relative}"

m.wp = direct_wsl_path

OUT = m.ROOT / "results/darc_source_defined_diagnostic"
OUT.mkdir(parents=True, exist_ok=True)

MODEL = "qwen2.5:7b"

claims, by = m.read_inputs()

models = m.api("/api/tags")["models"]
model = next(
    x for x in models
    if MODEL in (x.get("name"), x.get("model"))
)

manifest = {
    "script_sha256": m.hashfile(Path(__file__)),
    "benchmark_sha256": m.hashfile(Path(m.__file__)),
    "claims_sha256": m.hashfile(m.REVIEW / "claims.csv"),
    "evidence_sha256": m.hashfile(m.REVIEW / "evidence.csv"),
    "dataset_sha256": m.hashfile(m.DATA / "manifest.json"),
    "model": MODEL,
    "model_digest": model["digest"],
    "evaluation": "SOURCE_DEFINED_CONTROLLED_DIAGNOSTIC"
}

m.frozen(OUT / "manifest.json", manifest)

requests = []

for c in claims:
    cid = c["claim_id"]

    for i, r in enumerate(by[cid]):
        requests.append({
            **r,
            "id": f"{cid}:{i}",
            "linux_path": m.wp(m.DATA / r["hive_path"])
        })

m.write(OUT / "requests.json", requests)

m.wsl([
    m.WSL_PY,
    m.wp(Path(m.__file__)),
    "record-worker",
    m.wp(OUT / "requests.json"),
    m.wp(OUT / "raw_records.json")
])

raw = {
    r["id"]: r
    for r in m.read(OUT / "raw_records.json")
}

raw_hash = m.hashfile(OUT / "raw_records.json")

m.frozen(
    OUT / "raw_fingerprint.json",
    {"sha256": raw_hash}
)

for i, c in enumerate(claims, 1):

    cid = c["claim_id"]
    cp = OUT / "checkpoints" / (m.hashobj(cid) + ".json")

    if cp.exists():
        old = m.read(cp)

        m.need(
            old["raw_hash"] == raw_hash,
            "Checkpoint input mismatch"
        )

        print("RESUME", i, cid, flush=True)
        continue

    packet = []
    obs = []

    for j, r in enumerate(by[cid]):

        eid = f"{cid}:{j}"
        v = raw[eid]

        if v["status"] == "OK":
            packet.append({
                "id": eid,
                "hive_path": r["hive_path"],
                "key_path": r["key_path"],
                "value_name": r["value_name"],
                "value_type": v["value_type"],
                "value": v["value"]
            })

        obs.append({
            "id": eid,
            "artifact": r["hive_path"],
            "key": m.hashobj([
                r["hive_path"],
                r["key_path"].casefold(),
                r["value_name"].casefold()
            ]),
            "group": r["sha256"]
        })

    stances, valid = m.judge(
        MODEL,
        c["claim"],
        packet
    )

    for o in obs:
        o["support"] = m.STANCES[
            stances.get(o["id"], "UNCERTAIN")
        ]

    m.write(cp, {
        "claim_id": cid,
        "raw_hash": raw_hash,
        "observations": obs,
        "schema_valid": valid
    })

    print(
        f"{i}/{len(claims)} {cid}",
        flush=True
    )

print("MODEL PREDICTIONS COMPLETE")

# Reference labels are derived only AFTER predictions.
# They are not independent human annotations.

pattern = re.compile(
    r"In hive (.*?), registry key (.*?), "
    r"value (.*?) equals (.*) "
    r"with registry type (\d+)\."
)

gold = {}
rows = []

for c in claims:

    cid = c["claim_id"]
    match = pattern.fullmatch(c["claim"])

    if not match:
        raise RuntimeError(
            "Claim is not in the exact typed template"
        )

    hp, key, field, expected, typ = match.groups()

    expected = json.loads(expected)
    typ = int(typ)

    judgments = []

    for j, r in enumerate(by[cid]):

        if (
            r["hive_path"] == hp
            and r["key_path"] == key
            and r["value_name"] == field
        ):
            v = raw[f"{cid}:{j}"]

            if v["status"] == "OK":

                equal = (
                    v["value_type"] == typ
                    and type(v["value"]) == type(expected)
                    and v["value"] == expected
                )

                judgments.append(1 if equal else -1)

    label = (
        judgments[0]
        if judgments and len(set(judgments)) == 1
        else 0
    )

    gold[cid] = label

    cp = m.read(
        OUT / "checkpoints" /
        (m.hashobj(cid) + ".json")
    )

    clean = m.signs(cp["observations"])

    for scenario, obs in m.scenarios(
        cp["observations"]
    ).items():

        scores = m.signs(obs)

        for method, score in scores.items():

            rows.append({
                "claim_id": cid,
                "case": c["case"],
                "family_id": c["family_id"],
                "scenario": scenario,
                "method": method,
                "gold": label,
                "prediction": m.dec(score),
                "normalized_margin": score,
                "decision_changed": (
                    m.dec(score) != m.dec(clean[method])
                )
            })

m.table(OUT / "paired_predictions.csv", rows)

results = []

for scenario in sorted({r["scenario"] for r in rows}):

    for method in m.METHODS:

        subset = [
            r for r in rows
            if r["scenario"] == scenario
            and r["method"] == method
        ]

        results.append({
            "scenario": scenario,
            "method": method,
            **m.metrics(subset)
        })

m.table(OUT / "comparison.csv", results)

summary = {
    "status": "SOURCE_DEFINED_DIAGNOSTIC_COMPLETE",
    "claims": len(claims),
    "reference_counts": dict(Counter(
        {
            1: "SUPPORTED",
            -1: "CONTRADICTED",
            0: "INSUFFICIENT"
        }[v]
        for v in gold.values()
    )),
    "independent_human_validation": False,
    "independent_parser_validation": False,
    "reviewer_sheets_modified": False,
    "clean_results": [
        r for r in results
        if r["scenario"] == "clean"
    ],
    "limitations": [
        "Constructed typed registry claims",
        "Reference labels derived from source records",
        "Insufficient means insufficient supplied evidence",
        "Not independent forensic QA validation"
    ]
}

m.write(OUT / "summary.json", summary)

print(json.dumps(summary, indent=2))

