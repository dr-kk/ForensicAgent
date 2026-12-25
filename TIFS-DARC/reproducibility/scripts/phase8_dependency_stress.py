#!/usr/bin/env python3
"""Final multi-source dependency stress test using real artifact-hash group sizes.

Labels, source reliabilities, observations, missingness and correlations are
SIMULATED; group membership and number of artifact instances are corpus-derived.
This is not an independent forensic accuracy benchmark or a field-risk guarantee.

Run: python -u phase8_dependency_stress.py
Requires phase6_qa_pilot.py and darc_consolidated.py.
"""
import argparse
import collections
import csv
import hashlib
import json
import math
import random
import re
from pathlib import Path

import phase6_qa_pilot as p
import darc_consolidated as darc

OUT=p.ROOT/"results"/"phase8_dependency_stress"
SEED=42
REGIMES=(0.0,0.5,1.0)
THRESHOLDS=(0.0,0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,0.95,1.0)
DEPS=(0.0,0.25,0.5,0.75,1.0)
TARGET_RISK=0.10
QUALITY=(0.65,0.8,0.9)
BASELINES=("Instance vote","Reliability vote","Canonical reliability vote",
           "Canonical group-balanced vote","Scoped unanimity","DARC fixed 0.5")

def hashint(s):
    return int(hashlib.sha256(s.encode("utf-8")).hexdigest(),16)

def groups_for(ds,path):
    groups=collections.defaultdict(list)
    with p.ro(path) as conn:
        for row in conn.execute("SELECT artifact_id,sha256 FROM artifacts ORDER BY artifact_id"):
            sha=str(row["sha256"] or "").lower()
            if not re.fullmatch(r"[a-f0-9]{64}",sha):
                continue  # do not invent a content group for missing hashes
            groups[sha].append(str(row["artifact_id"]))
    return dict(groups)

def split_groups(groups):
    # Global hash-based split: identical content hashes never cross splits,
    # even when present in both datasets.
    cal={h:ids for h,ids in groups.items() if hashint(f"{SEED}|{h}")%2==0}
    test={h:ids for h,ids in groups.items() if h not in cal}
    return {"calibration":cal,"test":test}

def make_trial(ds,split,regime,index,groups):
    rng=random.Random(hashint(f"{SEED}|{ds}|{split}|{regime}|{index}"))
    keys=sorted(groups)
    replicated=[x for x in keys if len(groups[x])>1]
    count=min(len(keys),rng.randint(3,6))
    # Enrich for duplicate-source stress, not a prevalence estimate.
    selected=[rng.choice(replicated)] if replicated else []
    selected+=rng.sample([x for x in keys if x not in selected],count-len(selected))
    truth=rng.choices([-1,0,1],weights=[0.45,0.10,0.45],k=1)[0]
    observed=[]
    for group in selected:
        q=rng.choice(QUALITY)
        def outcome():
            if truth==0:
                return rng.choice((-1,1))
            return truth if rng.random()<q else -truth
        common=outcome()
        # Conditional pairwise sign-error correlation is approximately regime.
        # Actual same-hash artifacts do not establish this correlation model.
        ids=groups[group]
        for aid in ids:
            if rng.random()<0.10:
                continue
            sign=common if rng.random()<math.sqrt(regime) else outcome()
            observed.append(darc.Obs(id=f"{ds}:{aid}",artifact=f"{ds}:{aid}",
                                     key=f"{ds}:{aid}",support=float(sign),
                                     reliability=q,group=group))
    return {"dataset":ds,"split":split,"regime":regime,"trial":index,
            "truth":truth,"groups":count,"replicated_groups":sum(len(groups[g])>1 for g in selected),
            "observations":observed}

def ratio(n,d):
    return n/d if d else 0.0

def canonical(obs):
    bykey={}
    for o in obs:
        prev=bykey.get(o.key)
        if prev and (prev.support,prev.reliability,prev.group)!=(o.support,o.reliability,o.group):
            raise ValueError("Conflicting canonical observation")
        bykey[o.key]=o
    return list(bykey.values())

def scores(obs):
    c=canonical(obs)
    counts=collections.Counter(o.group for o in c)
    def weighted(items):
        return ratio(math.fsum(o.support*o.reliability for o in items),
                     math.fsum(o.reliability for o in items))
    out={
        "Instance vote":ratio(math.fsum(o.support for o in obs),len(obs)),
        "Reliability vote":weighted(obs),
        "Canonical reliability vote":weighted(c),
        "Scoped unanimity":c[0].support if c and all(o.support==c[0].support for o in c) else 0.0
    }
    out["Canonical group-balanced vote"]=ratio(
        math.fsum(o.support*o.reliability/counts[o.group] for o in c),
        math.fsum(o.reliability/counts[o.group] for o in c))
    for dep in DEPS:
        a=darc.aggregate(obs,dependency=dep)
        # Normalize by available weight so thresholds compare across packet sizes.
        denom=math.fsum(o.reliability/(1+dep*(counts[o.group]-1)) for o in c)
        out[f"DARC d={dep}"]=ratio(a["score"],denom)
    out["DARC fixed 0.5"]=out["DARC d=0.5"]
    # d=1 is a strong group-balanced canonical comparator, not distinct novelty.
    if abs(out["DARC d=1.0"]-out["Canonical group-balanced vote"])>1e-10:
        raise RuntimeError("Expected group-balanced equivalence failed")
    # Exact same canonical observations introduced under new presentation IDs:
    # reference aggregate must be invariant; noncanonical baselines need not be.
    if obs:
        o=obs[0]
        cp=darc.Obs("duplicate:"+o.id,o.artifact,o.key,o.support,o.reliability,o.group)
        orig=darc.aggregate(obs,dependency=0.5)
        repl=darc.aggregate(obs+[cp]*10,dependency=0.5)
        if abs(orig["score"]-repl["score"])>1e-10:
            raise RuntimeError("DARC exact-replica invariance failed")
    return out

def decide(score,threshold):
    if abs(score)<1e-12 or abs(score)+1e-12<threshold:
        return 0
    return 1 if score>0 else -1

def metrics(rows,method,threshold):
    n=len(rows); accepted=errors=correct=0; unknown=unknown_decisive=0
    for r in rows:
        pred=decide(r["scores"][method],threshold)
        y=r["truth"]
        if y==0:
            unknown+=1;unknown_decisive+=int(pred!=0)
        if pred:
            accepted+=1
            errors+=int(pred!=y)
        correct+=int(pred==y)
    return {"trials":n,"decisive":accepted,"errors":errors,
            "coverage_pct":round(100*accepted/n,4) if n else None,
            "selective_error_pct":round(100*errors/accepted,4) if accepted else None,
            "decision_accuracy_pct":round(100*correct/n,4) if n else None,
            "unknown_false_decisive_pct":round(100*unknown_decisive/unknown,4) if unknown else None}

def select(rows,methods):
    # Fixed grid, chosen ONLY using calibration trials, no test outcomes.
    pool=[]
    for method in methods:
        for t in THRESHOLDS:
            m=metrics(rows,method,t)
            qualified=m["decisive"]>0 and m["errors"]/m["decisive"]<=TARGET_RISK
            pool.append({"score_method":method,"threshold":t,"qualifies":qualified,**m})
    valid=[r for r in pool if r["qualifies"]]
    if not valid:
        return {"score_method":methods[0],"threshold":2.0,"qualifies":False},pool
    # deterministic tie-breaking by less error, then first method/grid order
    return max(valid,key=lambda r:(r["decisive"],-r["errors"])),pool

def write_csv(path,rows):
    if not rows:
        return
    tmp=path.with_suffix(".tmp")
    with tmp.open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader();w.writerows(rows)
    tmp.replace(path)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trials-per-cell",type=int,default=300)
    args=ap.parse_args()
    if not 50<=args.trials_per_cell<=5000:
        ap.error("--trials-per-cell must be 50..5000")
    print("Checking frozen evidence graph hashes...",flush=True)
    packet=p.read_json(p.PACKET/"manifest.json")
    paths=p.graph_paths()
    hashes={ds:p.sha(path) for ds,path in paths.items()}
    if hashes!=packet["graph_sha256"]:
        raise RuntimeError("Evidence graph fingerprint changed.")
    OUT.mkdir(parents=True,exist_ok=True)
    p.frozen_json(OUT/"run_manifest.json",{
        "script_sha256":p.sha(Path(__file__)),
        "darc_reference_sha256":p.sha(Path(darc.__file__)),
        "graph_sha256":hashes,"seed":SEED,"trials_per_cell":args.trials_per_cell,
        "regimes":list(REGIMES),"thresholds":list(THRESHOLDS),"dependencies":list(DEPS),
        "target_calibration_risk":TARGET_RISK,"simulated_reliability":list(QUALITY),
        "missing_probability":0.10,"unknown_truth_probability":0.10,
        "split":"global hash parity, no content-group overlap"
    })
    inventory=[]; splits={}
    for ds,path in paths.items():
        groups=groups_for(ds,path)
        splits[ds]=split_groups(groups)
        for split,g in splits[ds].items():
            if len(g)<3:
                raise RuntimeError(f"Insufficient content groups for {ds}/{split}")
            inventory.append({"dataset":ds,"split":split,"content_groups":len(g),
                              "artifacts":sum(map(len,g.values())),
                              "replicated_content_groups":sum(len(v)>1 for v in g.values()),
                              "maximum_group_size":max(map(len,g.values()))})
    cal_hashes=set().union(*(splits[ds]["calibration"] for ds in splits))
    test_hashes=set().union(*(splits[ds]["test"] for ds in splits))
    if cal_hashes & test_hashes:
        raise RuntimeError("Content-hash group overlap")
    trials=[]
    for ds,by_split in splits.items():
        for split,g in by_split.items():
            for rho in REGIMES:
                print(f"SIMULATION: {ds} | {split} | correlation={rho}",flush=True)
                for i in range(args.trials_per_cell):
                    r=make_trial(ds,split,rho,i,g)
                    r["scores"]=scores(r.pop("observations"))
                    trials.append(r)
    cal=[r for r in trials if r["split"]=="calibration"]
    test=[r for r in trials if r["split"]=="test"]
    selected={};grid=[]
    for method in BASELINES+("DARC calibrated dependency",):
        candidates=[f"DARC d={x}" for x in DEPS] if method=="DARC calibrated dependency" else [method]
        chosen,rows=select(cal,candidates)
        selected[method]=chosen
        grid.extend({"method":method,**r} for r in rows)
    comparison=[];curves=[];predictions=[]
    for method,chosen in selected.items():
        sm=chosen["score_method"]; threshold=chosen["threshold"]
        for ds in ("ALL",*paths):
            for rho in ("ALL",*REGIMES):
                subset=[r for r in test if (ds=="ALL" or r["dataset"]==ds)
                        and (rho=="ALL" or r["regime"]==rho)]
                comparison.append({"method":method,"score_method":sm,"threshold":threshold,
                    "dataset":ds,"correlation":rho,**metrics(subset,sm,threshold)})
        for theta in THRESHOLDS:
            curves.append({"method":method,"score_method":sm,"threshold":theta,
                           **metrics(test,sm,theta)})
        for r in test:
            predictions.append({"dataset":r["dataset"],"split":"test","correlation":r["regime"],
              "trial":r["trial"],"method":method,"truth":r["truth"],
              "predicted":decide(r["scores"][sm],threshold),"score":round(r["scores"][sm],8),
              "group_count":r["groups"],"replicated_groups":r["replicated_groups"]})
    write_csv(OUT/"group_inventory.csv",inventory)
    write_csv(OUT/"calibration_grid.csv",grid)
    write_csv(OUT/"comparison.csv",comparison)
    write_csv(OUT/"risk_coverage_curves.csv",curves)
    write_csv(OUT/"test_predictions.csv",predictions)
    summary={
        "status":"MULTISOURCE_DEPENDENCY_STRESS_COMPLETE",
        "datasets":list(paths),"content_group_split":inventory,
        "calibration_test_group_overlap":len(cal_hashes&test_hashes),
        "calibration_trials":len(cal),"test_trials":len(test),
        "test_decisions":len(predictions),
        "calibration_error_target_pct":100*TARGET_RISK,
        "selected_calibration_configurations":selected,
        "comparison":[r for r in comparison if r["dataset"]=="ALL" and r["correlation"]=="ALL"],
        "comparison_by_correlation":[r for r in comparison if r["dataset"]=="ALL" and r["correlation"]!="ALL"],
        "exact_replica_invariance_checks_passed":True,
        "independent_forensic_accuracy_measured":False,
        "notes":[
            "Actual SHA-256 content group memberships and multiplicities; simulated truth, outcomes, reliability, correlation, and missing observations.",
            "Calibration and test use disjoint content hashes and independently seeded simulation trials; repeated trials within groups are not independent forensic cases.",
            "Quality is simulator-assigned and available equally to reliability-aware methods, not learned from forensic incident labels.",
            "All decision thresholds and DARC dependency are selected on calibration only using an empirical 10% selective-error target. No finite-sample or real-case risk guarantee.",
            "DARC d=1 algebraically equals canonical group-balanced vote under this scalar setup; d=0 equals canonical reliability vote. Strong baselines intentionally included.",
            "Duplicate groups are enriched, unknown truth occurs in 10% of simulation trials; neither represents forensic prevalence.",
            "No official benchmark answers, raw images, or LLM calls used. This is the final controlled dependency stress test, not evidence of autonomous investigation superiority."
        ]
    }
    p.dump(OUT/"phase8_summary.json",summary)
    print(json.dumps(summary,indent=2))
    print("Saved:",OUT/"phase8_summary.json")
if __name__=="__main__":
    main()
