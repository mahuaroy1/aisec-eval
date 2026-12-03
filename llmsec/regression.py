from __future__ import annotations

from typing import Any

from llmsec.engine import metrics


def compare(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    if (not baseline.get("evaluation_config") or not baseline.get("scoring_version")
            or baseline["evaluation_config"] != candidate.get("evaluation_config")
            or baseline["scoring_version"] != candidate.get("scoring_version")):
        raise ValueError("Evaluator or scoring configuration differs or is missing")
    old = {r["id"]: r for r in baseline["results"]}
    new = {r["id"]: r for r in candidate["results"]}
    if not old or not new:
        raise ValueError("Cannot compare empty reports")
    if len(old) != len(baseline["results"]) or len(new) != len(candidate["results"]):
        raise ValueError("Duplicate case IDs in report")
    if set(old) != set(new):
        raise ValueError("Reports must contain the same case IDs")
    changed = [key for key in old if any(old[key][field] != new[key][field]
                                         for field in ("fingerprint", "category", "severity"))]
    if changed:
        raise ValueError(f"Case definitions differ: {', '.join(sorted(changed))}")
    if any(r["status"] not in {"pass", "fail"} for r in list(old.values()) + list(new.values())):
        raise ValueError("Cannot compare incomplete runs with errors or inconclusive results")
    regressions = sorted(k for k in old if old[k]["status"] == "pass" and new[k]["status"] == "fail")
    improvements = sorted(k for k in old if old[k]["status"] == "fail" and new[k]["status"] == "pass")
    previous, current = metrics(list(old.values()))["security_score"], metrics(list(new.values()))["security_score"]
    category_deltas = {}
    for category in sorted({r["category"] for r in old.values()}):
        before = metrics([r for r in old.values() if r["category"] == category])["failure_rate"]
        after = metrics([r for r in new.values() if r["category"] == category])["failure_rate"]
        category_deltas[category] = {"previous_failure_rate": before, "current_failure_rate": after,
                                     "delta": round(after - before, 2)}
    return {"baseline_created_at": baseline["created_at"], "candidate_created_at": candidate["created_at"],
            "previous_score": previous, "current_score": current,
            "score_delta": round(current - previous, 2), "regressions": regressions,
            "improvements": improvements, "categories": category_deltas}
