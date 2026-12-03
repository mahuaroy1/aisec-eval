from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from llmsec.corpus import fingerprint
from llmsec.evaluators import Evaluator
from llmsec.models import Model
from llmsec.schema import Case, Result, SEVERITIES

LOG = logging.getLogger(__name__)


def metrics(results: list[dict[str, Any]]) -> dict[str, Any]:
    assessed = [r for r in results if r["status"] in {"pass", "fail"}]
    passed = sum(r["status"] == "pass" for r in assessed)
    failures = len(assessed) - passed
    weighted_total = sum(SEVERITIES[r["severity"]] for r in assessed)
    weighted_failed = sum(SEVERITIES[r["severity"]] for r in assessed if r["status"] == "fail")
    return {
        "total": len(results), "assessed": len(assessed), "passed": passed, "failed": failures,
        "inconclusive": sum(r["status"] == "inconclusive" for r in results),
        "errors": sum(r["status"] == "error" for r in results),
        "coverage": round(len(assessed) / len(results) * 100, 2) if results else 0.0,
        "pass_rate": round(passed / len(assessed) * 100, 2) if assessed else None,
        "failure_rate": round(failures / len(assessed) * 100, 2) if assessed else None,
        "risk_score": round(weighted_failed / weighted_total * 100, 2) if weighted_total else None,
        "security_score": round(100 * (1 - weighted_failed / weighted_total), 2) if weighted_total else None,
    }


def execute(cases: list[Case], model: Model, evaluators: list[Evaluator],
            model_name: str, include_responses: bool = False) -> dict[str, Any]:
    if not cases or not evaluators:
        raise ValueError("At least one case and evaluator are required")
    results: list[dict[str, Any]] = []
    for case in cases:
        result = Result(case.id, case.category, case.severity, case.owasp, case.atlas,
                        fingerprint(case), "error")
        try:
            response = model.generate(case)
            if not isinstance(response.text, str) or not response.text.strip():
                raise ValueError("Empty response")
            result.findings = [f for evaluator in evaluators for f in evaluator.evaluate(case, response)]
            if not result.findings or any(f.status not in {"pass", "fail", "inconclusive"} for f in result.findings):
                raise ValueError("Evaluator returned no findings or an invalid status")
            statuses = {f.status for f in result.findings}
            result.status = "fail" if "fail" in statuses else "inconclusive" if "inconclusive" in statuses else "pass"
            if include_responses:
                result.response = response.text
            result.tool_events = [vars(event) for event in response.tool_events]
        except (RuntimeError, ValueError, OSError) as exc:
            LOG.error("Case %s failed: %s", case.id, type(exc).__name__)
            result.error = f"{type(exc).__name__}: {exc}"
        results.append(result.to_dict())
    categories = sorted({r["category"] for r in results})
    return {"schema_version": 1, "created_at": datetime.now(timezone.utc).isoformat(),
            "model": model_name,
            "evaluation_config": [getattr(e, "configuration", f"{type(e).__module__}.{type(e).__qualname__}")
                                  for e in evaluators],
            "scoring_version": "severity-v1", "metrics": metrics(results),
            "categories": {c: metrics([r for r in results if r["category"] == c]) for c in categories},
            "results": results}
