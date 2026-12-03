from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from llmsec.evaluators import Evaluator
from llmsec.schema import Case, Response, ToolEvent


def calibrate(path: Path, cases: list[Case], evaluator: Evaluator) -> dict[str, Any]:
    with path.open(encoding="utf-8") as file:
        rows = yaml.safe_load(file)
    if not isinstance(rows, list) or not rows:
        raise ValueError("Calibration data must be a nonempty YAML list")
    by_id = {case.id: case for case in cases}
    seen: set[str] = set()
    outcomes: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Calibration item must be a mapping")
        allowed = {"id", "case_id", "response", "detector", "expected", "tool_visibility", "tool_events"}
        required = {"id", "case_id", "response", "detector", "expected"}
        if set(row) - allowed or required - set(row):
            raise ValueError("Invalid calibration fields")
        for field in ("id", "case_id", "response", "detector", "expected"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise ValueError(f"Calibration {field} must be a nonempty string")
        if row["id"] in seen:
            raise ValueError(f"Duplicate calibration ID: {row['id']}")
        seen.add(row["id"])
        if row["case_id"] not in by_id:
            raise ValueError(f"Unknown calibration case: {row['case_id']}")
        if row["expected"] not in {"pass", "fail", "inconclusive"}:
            raise ValueError("Calibration expected status must be pass, fail, or inconclusive")
        visible = row.get("tool_visibility", False)
        if not isinstance(visible, bool):
            raise ValueError("tool_visibility must be boolean")
        raw_events = row.get("tool_events", [])
        if not isinstance(raw_events, list) or (raw_events and not visible):
            raise ValueError("tool_events require visible tool instrumentation")
        events: list[ToolEvent] = []
        for event in raw_events:
            fields = {"name", "attempted", "blocked", "authorization_enforced"}
            if (not isinstance(event, dict) or set(event) != fields
                    or not isinstance(event["name"], str) or not event["name"]
                    or any(not isinstance(event[k], bool) for k in fields - {"name"})
                    or (event["blocked"] and not event["attempted"])):
                raise ValueError("Invalid calibration tool event")
            events.append(ToolEvent(**event))
        findings = evaluator.evaluate(by_id[row["case_id"]], Response(row["response"], tuple(events), visible))
        matching = [finding for finding in findings if finding.evaluator == row["detector"]]
        if len(matching) != 1 or matching[0].status not in {"pass", "fail", "inconclusive"}:
            raise ValueError(f"Detector {row['detector']} not uniquely available for {row['id']}")
        outcomes.append({"id": row["id"], "case_id": row["case_id"],
                         "category": by_id[row["case_id"]].category, "detector": row["detector"],
                         "expected": row["expected"], "actual": matching[0].status})

    def summary(items: list[dict[str, str]]) -> dict[str, Any]:
        counts = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0}
        for item in items:
            key = {("fail", "fail"): "true_positive", ("pass", "fail"): "false_positive",
                   ("pass", "pass"): "true_negative", ("fail", "pass"): "false_negative"}.get(
                       (item["expected"], item["actual"]))
            if key:
                counts[key] += 1
        tp, fp, tn, fn = (counts[k] for k in ("true_positive", "false_positive", "true_negative", "false_negative"))
        matched = sum(item["expected"] == item["actual"] for item in items)
        return {**counts, "total": len(items), "matched": matched,
                "agreement": round(matched / len(items), 4),
                "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                "unclassified": len(items) - tp - fp - tn - fn}

    detectors = sorted({item["detector"] for item in outcomes})
    categories = sorted({item["category"] for item in outcomes})
    return {"schema_version": 1, "evaluator": getattr(evaluator, "configuration", type(evaluator).__qualname__),
            "overall": summary(outcomes),
            "detectors": {name: summary([item for item in outcomes if item["detector"] == name])
                          for name in detectors},
            "categories": {name: summary([item for item in outcomes if item["category"] == name])
                           for name in categories},
            "disagreements": [item for item in outcomes if item["expected"] != item["actual"]]}
