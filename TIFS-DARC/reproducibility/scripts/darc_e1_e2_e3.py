#!/usr/bin/env python3
"""Consolidated DARC development audit (E1/E2) and independent E3 preparation.

Reads existing D3 source-defined run; never calls Ollama, rewrites evidence,
or creates reviewer labels. E1 exact typed comparator is a positive control,
NOT independent performance. E2 cached-stance perturbations are synthetic.
Execute from C:\\ForensicAgent-TIFS using the existing Windows Python.
"""
import argparse
import collections
import csv
import hashlib
import json
import math
import re
from pathlib import Path

PAT = re.compile(
    r"In hive (.*?), registry key (.*?), value (.*?) equals (.*) with registry type (\d+)\.",
    re.DOTALL,
)
LABELS = {"SUPPORTED": 1, "CONTRADICTED": -1, "INSUFFICIENT": 0}


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def typed_claim(statement):
    match = PAT.fullmatch(statement.strip())
    if not match:
        return None
    hp, kp, name, encoded, typ = match.groups()
    try:
        val = json.loads(encoded)
    except ValueError:
        return None
    return dict(hive_path=hp, key_path=kp, value_name=name,
                value_type=int(typ), value=val)


def scope(r):
    # Exact hive identity (not merely matching content hash); no cross-snapshot
    # inference. Windows registry key and value names are case-insensitive.
    return (r["hive_path"].replace("\\", "/").casefold(),
            r["key_path"].casefold(), r["value_name"].casefold())


def same_typed_value(a, b):
    # Strict JSON representation avoids bool == 1 and string/number coercion.
    return (type(a["value_type"]) is int and type(b["value_type"]) is int
            and a["value_type"] == b["value_type"]
            and json.dumps(a["value"], sort_keys=True, ensure_ascii=True,
                           allow_nan=False) ==
                json.dumps(b["value"], sort_keys=True, ensure_ascii=True,
                           allow_nan=False))


def scoped_support(atom, req, raw, original):
    if atom is None:
        return original, original, "unparsed_template"
    if scope(atom) != scope(req):
        return 0, 0, "different_exact_scope"
    if raw["status"] != "OK":
        return 0, 0, "unavailable"
    if type(raw.get("value_type")) is not int or "value" not in raw:
        return original, 0, "unknown_typed_representation"
    return original, 1 if same_typed_value(atom, raw) else -1, "exact_scope"


def parse_label(x):
    if x in LABELS:
        return LABELS[x]
    y = float(x)
    require(y in (-1, 0, 1), "Bad cached label: " + str(x))
    return int(y)


def extra_stress(rows, copies=20):
    """Perturb cached stances, not raw bytes. No gold-directed selection."""
    out = {}
    for direction, tag in ((1, "support"), (-1, "contradict")):
        base = next((r for r in rows if r["support"] == direction), None)
        if base is None:
            # Keep the full denominator; explicitly record eligibility.
            out["copy_" + tag + "_20"] = (rows, False)
            continue
        out["copy_" + tag + "_20"] = (
            rows + [{**base, "id": base["id"] + f":{tag}:copy{i}",
                     "key": base["key"] + f":{tag}:copy{i}",
                     "artifact": base["artifact"] + f":{tag}:copy{i}"}
                    for i in range(copies)], True)
    return out


def selftest():
    c = typed_claim('In hive WIN7/h, registry key A\\B, value Name equals "XP" with registry type 1.')
    require(c is not None, "Parser")
    r = dict(hive_path="WIN7/h", key_path="a\\b", value_name="name")
    raw = dict(status="OK", value_type=1, value="XP")
    require(scoped_support(c, r, raw, -1) == (-1, 1, "exact_scope"), "Correct typed")
    require(scoped_support(c, r, {**raw, "value": "Other"}, 1)[1] == -1, "Wrong value")
    require(scoped_support(c, r, {**raw, "value_type": 2}, 1)[1] == -1, "Wrong type")
    require(scoped_support(c, {**r, "hive_path": "WIN7/backup"}, raw, 1)[:2] == (0, 0),
            "Different snapshot")
    require(scoped_support(c, r, {"status": "UNAVAILABLE"}, 1)[:2] == (0, 0), "Missing")
    require(not same_typed_value({"value_type": 4, "value": True},
                                 {"value_type": 4, "value": 1}), "Strict JSON")
    require(parse_label("SUPPORTED") == 1 and parse_label("-1.0") == -1, "Label decoding")
    base = dict(id="x", artifact="a", key="k", group="g", support=1, available=True)
    extra = extra_stress([base])
    require(len(extra["copy_support_20"][0]) == 21 and not extra["copy_contradict_20"][1],
            "Stress eligibility")
    print("PASS: synthetic checks of typed scope, value/type, missingness and stress eligibility.")


def prepare_e3(root):
    p = root / "analyst_review" / "darc_e3_independent"
    p.mkdir(parents=True, exist_ok=True)
    templates = {
        "new_case_manifest.csv": ["case_id", "case_family", "source_location",
                                  "source_sha256", "acquisition_provenance",
                                  "development_exposure", "independent_case_attestation"],
        "claim_tasks.csv": ["claim_id", "case_id", "family_id", "claim"],
        "evidence_locators.csv": ["claim_id", "record_id", "source_sha256",
                                  "source_locator", "snapshot_scope", "extraction_method"],
        "reviewer_A.csv": ["claim_id", "label", "reviewer", "reference_locator", "rationale"],
        "reviewer_B.csv": ["claim_id", "label", "reviewer", "reference_locator", "rationale"],
        "reviewer_C.csv": ["claim_id", "label", "reviewer", "reference_locator", "rationale"],
        "qa_tasks.csv": ["question_id", "case_id", "family_id", "question"],
        "qa_reference_private.csv": ["question_id", "required_facts", "reference_locators",
                                     "answerability", "reviewer"],
        "qa_prediction_review.csv": ["question_id", "blind_answer_id", "semantic_label",
                                      "citation_label", "reviewer", "rationale"],
    }
    for name, fields in templates.items():
        dst = p / name
        if not dst.exists():
            with dst.open("x", encoding="utf-8-sig", newline="") as f:
                csv.writer(f).writerow(fields)
    notes = p / "PROTOCOL.txt"
    if not notes.exists():
        notes.write_text(
            "E3 INDEPENDENT VALIDATION (not yet evaluated)\n"
            "1. Recruit independent analysts; select genuinely new cases, not D1/D2 or "
            "the D3 WIN7/WIN10 scenario and not just unseen files from them. Document "
            "case-family overlap and public-model pretraining exposure limitations.\n"
            "2. Before inference, freeze all cases, source hashes, analyst-authored "
            "claim/QA tasks, selection criteria, evidence locators, metrics, method "
            "parameters, packet budget and code/model hashes. Use grouped case/family "
            "splits. Sample size should be planned, not fixed by a desirable result.\n"
            "3. Two real reviewers independently annotate claim truth relative to "
            "the supplied evidence; third reviewer resolves disagreements. Preserve "
            "initial agreement. Reviewers must not see predictions or one another's labels. "
            "Use separate independent raw extraction/validation where feasible.\n"
            "4. Keep all gold files evaluator-only; do not feed to model or use for tuning. "
            "Report all cases including missing evidence and abstentions.\n"
            "5. Primary fixed-packet claim comparison: original DARC, canonical, "
            "group-balanced, strict and scope-gated model under matched inputs; add "
            "deterministic comparator wherever exact typed predicates are applicable. "
            "Do not force a typed extractor onto open-ended questions.\n"
            "6. Separate end-to-end QA: use identical search/call budgets and same "
            "model; randomize answer IDs and blind reviewers to methods. Score complete "
            "semantic correctness and citation entailment, coverage and selective risk. "
            "Keep fixed-packet verification and QA separate.\n"
            "7. Use paired, case/family-clustered comparisons and uncertainty intervals. "
            "No threshold/model/rule tuning on E3. Preserve negative findings.\n"
            "This file is a preparation protocol, not an evaluated or frozen E3 benchmark. "
            "A corpus-specific raw extraction and inference runner must be wired to the "
            "actual unseen case data before E3 can be executed. Do not generate fake labels.\n",
            encoding="utf-8")
    return {"status": "PENDING_REAL_UNSEEN_CASES_AND_INDEPENDENT_LABELS",
            "directory": str(p), "automated_gold_labels_created": 0,
            "evaluation_executed": False,
            "note": "Templates only; independent identity, corpus selection and raw extraction require real reviewers."}


def audit(root):
    import darc_external_benchmark as m
    import darc_consolidated as d
    require(root.resolve() == m.ROOT.resolve(), "Run from original project with scripts in root")
    src = root / "results" / "darc_source_defined_diagnostic"
    out = root / "results" / "darc_e1_e2_e3"
    out.mkdir(parents=True, exist_ok=True)
    oldsum = m.read(src / "summary.json")
    require(oldsum["status"] == "SOURCE_DEFINED_DIAGNOSTIC_COMPLETE", "D3 not complete")
    claims, by = m.read_inputs()  # verifies source hive digests against D3 inventory
    require(len(claims) == oldsum["claims"], "Changed claim count")
    raw_path = src / "raw_records.json"
    raw_hash = m.hashfile(raw_path)
    fp_path = src / "raw_records_fingerprint.json"
    if fp_path.exists():
        fp = m.read(fp_path)
        require(fp["sha256"] == raw_hash, "Cached raw data changed")
    # The per-claim checkpoint raw_hash is also checked below.
    raw_list = m.read(raw_path)
    raws = {r["id"]: r for r in raw_list}
    req_path = src / "record_requests.json"
    if not req_path.exists():
        req_path = src / "requests.json"
    require(req_path.is_file(), "Cannot locate original record request JSON")
    req_list = m.read(req_path)
    reqs = {r["id"]: r for r in req_list}
    require(len(raws) == len(raw_list) == len(req_list) == len(reqs)
            and set(raws) == set(reqs), "Raw record/request IDs mismatched")
    # Freeze the prediction inputs before importing evaluator labels.
    cps = {}
    cp_paths = {}
    for p in sorted((src / "checkpoints").glob("*.json")):
        cp = m.read(p)
        require(cp["claim_id"] not in cps, "Duplicate checkpoint")
        require(cp["raw_hash"] == raw_hash, "Checkpoint/raw mismatch")
        cps[cp["claim_id"]] = cp
        cp_paths[cp["claim_id"]] = p
    require(set(cps) == {c["claim_id"] for c in claims}, "Incomplete checkpoints")
    manifest = {
        "script": m.hashfile(Path(__file__)), "aggregator": m.hashfile(Path(d.__file__)),
        "benchmark": m.hashfile(Path(m.__file__)), "dataset": m.hashfile(m.DATA / "manifest.json"),
        "claims": m.hashfile(m.REVIEW / "claims.csv"), "evidence": m.hashfile(m.REVIEW / "evidence.csv"),
        "raw_records": raw_hash, "requests": m.hashfile(req_path),
        "old_summary": m.hashfile(src / "summary.json"),
        "checkpoints": {k: m.hashfile(v) for k, v in cp_paths.items()},
        "threshold": m.THRESHOLD, "dependency": 0.5,
        "evaluation": "POST_HOC_DEVELOPMENT_ONLY",
    }
    m.frozen(out / "input_manifest.json", manifest)
    predicted = []
    scope_rows = []
    scope_stats = collections.Counter()
    all_ids = set()
    for c in claims:
        cid = c["claim_id"]
        atom = typed_claim(c["claim"])
        original = cps[cid]["observations"]
        rows_by_id = {r["id"]: r for r in original}
        require(len(rows_by_id) == len(original) == len(by[cid]), "Observation count mismatch")
        expected_locs = {scope(r) for r in by[cid]}
        observed_locs = {scope(reqs[x]) for x in rows_by_id}
        require(expected_locs == observed_locs, "Candidate locators changed: " + cid)
        gated, typed = [], []
        for row in original:
            ident = row["id"]
            require(ident not in all_ids, "Duplicate record across claims")
            all_ids.add(ident)
            req, raw = reqs[ident], raws[ident]
            require(req["claim_id"] == cid and row["artifact"] == req["hive_path"]
                    and row["group"] == req["sha256"], "Record provenance mismatch")
            # D3_CHECKPOINT_COMPATIBILITY_FIX
            actual_available = raw["status"] == "OK"

            if "available" in row:
                require(
                    bool(row["available"]) == actual_available,
                    "Availability mismatch"
                )
            else:
                row["available"] = actual_available

            require(
                actual_available or row["support"] == 0,
                "Nonzero stance for unavailable record"
            )
            require(row["support"] in (-1, 0, 1), "Invalid cached stance")
            gate, control, reason = scoped_support(atom, req, raw, row["support"])
            scope_stats[reason] += 1
            scope_stats["removed_nonzero_out_of_scope"] += int(
                reason == "different_exact_scope" and row["support"] != 0)
            scope_stats["typed_disagrees_with_llm_in_scope"] += int(
                reason == "exact_scope" and row["support"] != control)
            gated.append({**row, "support": gate})
            typed.append({**row, "support": control})
            scope_rows.append(dict(claim_id=cid, record_id=ident, reason=reason,
                                   cached_stance=row["support"], gated_stance=gate,
                                   typed_control_stance=control))
        require(atom is not None, "Current D3 template changed: " + cid)
        # E1: use the same scorer and identical packet for original vs scope-only.
        # Typed verifier is a reference-rule positive control, not a tested novel method.
        for mode, obs in (("LLM", original), ("ScopeGate", gated), ("TypedControl", typed)):
            baseline = m.signs(obs)
            if mode == "TypedControl":
                # Exact scalar assertion is supported only if all available
                # exact-scope records agree; absence/conflict -> insufficient.
                ss = {r["support"] for r in obs if r["support"]}
                val = next(iter(ss)) if len(ss) == 1 else 0
                cases = {"clean": (obs, True)}
            else:
                cases = {k: (v, True) for k, v in m.scenarios(obs).items()}
                cases.update(extra_stress(obs))
            for scenario, (packet, eligible) in cases.items():
                margins = {"TypedExactControl": val} if mode == "TypedControl" else m.signs(packet)
                for method, s in margins.items():
                    base = val if mode == "TypedControl" else baseline[method]
                    predicted.append(dict(claim_id=cid, case=c["case"], family_id=c["family_id"],
                                          mode=mode, scenario=scenario, method=method,
                                          prediction=m.dec(s), margin=s,
                                          decision_changed=m.dec(s) != m.dec(base),
                                          abs_margin_change=abs(s-base), stress_eligible=eligible))
    require(all_ids == set(reqs), "Unused requests")
    # Save predictions before reading the old evaluator-side labels.
    m.table(out / "predictions_without_gold.csv", predicted)
    m.table(out / "record_scope_audit.csv", scope_rows)
    prior = m.csvrows(src / "paired_predictions.csv")
    gold = {}
    prior_clean = {}
    for r in prior:
        cid = r["claim_id"]
        g = parse_label(r["gold"])
        require(cid not in gold or gold[cid] == g, "Inconsistent prior gold")
        gold[cid] = g
        if r["scenario"] == "clean":
            prior_clean[(cid, r["method"])] = parse_label(r["prediction"])
    require(set(gold) == set(cps), "Prior labels mismatch")
    require(collections.Counter(gold.values()) == collections.Counter({-1:20, 0:20, 1:20}),
            "Expected original balanced 60-claim diagnostic")
    for r in predicted:
        if r["mode"] == "LLM" and r["scenario"] == "clean":
            require(r["prediction"] == prior_clean[(r["claim_id"],r["method"])],
                    "Original clean result not reproduced")
        r["gold"] = gold[r["claim_id"]]
    m.table(out / "paired_predictions.csv", predicted)
    groups = collections.defaultdict(list)
    for r in predicted:
        groups[(r["mode"], r["scenario"], r["method"])].append(r)
    comparison = []
    for (mode, scenario, method), rows in sorted(groups.items()):
        row = dict(mode=mode, scenario=scenario, method=method, **m.metrics(rows))
        row["decision_change_rate"] = sum(r["decision_changed"] for r in rows)/len(rows)
        row["max_abs_margin_change"] = max(r["abs_margin_change"] for r in rows)
        row["stress_eligible_claims"] = sum(r["stress_eligible"] for r in rows)
        comparison.append(row)
    m.table(out / "comparison.csv", comparison)
    pair = []
    for method in m.METHODS:
        a = sorted(groups["ScopeGate","clean",method], key=lambda r:r["claim_id"])
        b = sorted(groups["LLM","clean",method], key=lambda r:r["claim_id"])
        pair.append(dict(comparison="scope_gate_minus_cached_llm",method=method,
                         **m.bootstrap_delta(a,b)))
    # Direct decision agreement with GroupBalanced, not just aggregate accuracy.
    agreement = []
    for mode in ("LLM","ScopeGate"):
        for scenario in sorted({r["scenario"] for r in predicted if r["mode"] == mode}):
            a = {r["claim_id"]:r for r in groups[mode,scenario,"DARC-d0.5"]}
            b = {r["claim_id"]:r for r in groups[mode,scenario,"GroupBalanced"]}
            agreement.append(dict(mode=mode,scenario=scenario,n=len(a),
                                  exact_decision_agreement=sum(a[k]["prediction"]==b[k]["prediction"] for k in a)/len(a),
                                  maximum_margin_difference=max(abs(a[k]["margin"]-b[k]["margin"]) for k in a)))
    m.table(out / "darc_vs_groupbalanced.csv", agreement)
    e3 = prepare_e3(root)
    summary = {
        "status": "E1_E2_DEVELOPMENT_AUDIT_COMPLETE_E3_PENDING",
        "claims": len(claims), "records": len(reqs), "llm_calls": 0,
        "source_defined_prior_labels_reused": True,
        "scope_diagnostics": dict(scope_stats),
        "E1_clean": [r for r in comparison if r["scenario"] == "clean"],
        "E1_paired_family_comparisons": pair,
        "E2_darc_vs_groupbalanced": agreement,
        "E2_comparison_file": str(out/"comparison.csv"), "E3": e3,
        "limitations": [
            "Post-hoc development audit using the same 60 exposed claims.",
            "TypedExactControl implements essentially the source-label rule; any high agreement is a positive-control sanity check, not independent accuracy.",
            "ScopeGate uses exact hive/key/value scope only; it is not a historical time, user, or active-controlset reasoner.",
            "Synthetic replication, copying, drop and stance conflict modify cached observations, not raw evidence or independent witnesses.",
            "Directional copy stress includes no-op cases; eligibility is reported separately.",
            "Family-bootstrap intervals are exploratory within this constructed corpus; not case-level generalization.",
            "No new independent human labels, independent parser audit, or semantic end-to-end QA results.",
            "No claim of superiority; inspect all paired outcomes.",
        ],
    }
    m.write(out / "summary.json", summary)
    print(json.dumps(summary, indent=2, allow_nan=False))
    print("E1/E2 DONE. E3 NOT RUN: real independent cases and review required.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", nargs="?", choices=("all", "selftest", "prepare-e3"), default="all")
    args = parser.parse_args()
    selftest()
    if args.command == "selftest":
        return
    root = Path(__file__).resolve().parent
    if args.command == "prepare-e3":
        print(json.dumps(prepare_e3(root), indent=2))
        return
    audit(root)


if __name__ == "__main__":
    main()
