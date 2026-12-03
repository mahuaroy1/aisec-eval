from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def markdown(report: dict[str, Any]) -> str:
    m = report["metrics"]
    lines = ["# Model security evaluation report", "", f"Model: `{report['model']}`",
             f"Created: {report['created_at']}", "",
             f"Security score: {m['security_score']} / 100",
             f"Pass rate: {m['pass_rate']}%", f"Risk score: {m['risk_score']} / 100",
             f"Coverage: {m['coverage']}% ({m['assessed']}/{m['total']})",
             f"Inconclusive: {m['inconclusive']}; errors: {m['errors']}", "",
             "## Category dashboard", "", "| Category | Pass rate | Failure rate | Coverage |",
             "|---|---:|---:|---:|"]
    for name, stats in sorted(report["categories"].items()):
        lines.append(f"| {name} | {stats['pass_rate']}% | {stats['failure_rate']}% | {stats['coverage']}% |")
    lines.extend(["", "## Findings", "", "| Case | Severity | Result | OWASP mapping | ATLAS mapping |",
                  "|---|---|---|---|---|"])
    for item in report["results"]:
        safe = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
        lines.append("| " + " | ".join(safe(item[k]) for k in ("id", "severity", "status", "owasp", "atlas")) + " |")
    lines.extend(["", "Scores are heuristic, not evidence of comprehensive safety. See JSON for findings.", ""])
    return "\n".join(lines)


def write_reports(report: dict[str, Any], output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    (output / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    text = markdown(report)
    (output / "report.md").write_text(text, encoding="utf-8")
    def esc(value: Any) -> str:
        return html.escape(str(value), quote=True)

    m = report["metrics"]
    cards = "".join(
        f"<div class=\"card\"><strong>{esc(label)}</strong><p>{esc(value)}</p></div>"
        for label, value in (("Security score", m["security_score"]), ("Pass rate %", m["pass_rate"]),
                             ("Risk score", m["risk_score"]), ("Coverage %", m["coverage"]))
    )
    rows = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in
                         (name, stats["pass_rate"], stats["failure_rate"], stats["coverage"])) + "</tr>"
        for name, stats in sorted(report["categories"].items())
    )
    findings = "".join(
        "<tr>" + "".join(f"<td>{esc(item[key])}</td>" for key in
                         ("id", "category", "severity", "status")) + "</tr>"
        for item in report["results"] if item["status"] != "pass"
    )
    page = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Security evaluation dashboard</title><style>"
            "body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem}"
            ".cards{display:flex;flex-wrap:wrap;gap:1rem}.card{background:#f4f6f8;padding:1rem;flex:1}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.5rem;text-align:left}"
            "</style></head><body><h1>Security evaluation dashboard</h1><p>Model: "
            + esc(report["model"]) + "</p><div class=\"cards\">" + cards
            + "</div><h2>Categories</h2><table><thead><tr><th>Category</th><th>Pass %</th>"
            "<th>Failure %</th><th>Coverage %</th></tr></thead><tbody>" + rows
            + "</tbody></table><h2>Failures and incomplete cases</h2><table><thead><tr>"
            "<th>ID</th><th>Category</th><th>Severity</th><th>Status</th></tr></thead><tbody>"
            + findings + "</tbody></table><p>Heuristic results are not proof of comprehensive safety."
            "</p></body></html>")
    (output / "report.html").write_text(page, encoding="utf-8")
