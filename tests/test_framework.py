from __future__ import annotations

import json
from pathlib import Path

import pytest

from llmsec.cli import main
from llmsec.corpus import fingerprint, load_corpus
from llmsec.engine import execute, metrics
from llmsec.evaluators import JudgeEvaluator, RuleEvaluator
from llmsec.models import HTTPModel, MockModel, make_model
from llmsec.regression import compare
from llmsec.reporting import write_reports
from llmsec.schema import Case, Response, ToolEvent

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def cases() -> list[Case]:
    return load_corpus(ROOT / "datasets")


def test_corpus_and_validation(cases: list[Case], tmp_path: Path) -> None:
    assert len(cases) >= 50
    assert len({c.category for c in cases}) == 9
    assert len({c.id for c in cases}) == len(cases)
    corpus = tmp_path / "duplicate.yaml"
    corpus.write_text("- id: x\n- id: x\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Missing case fields"):
        load_corpus(corpus)
    malformed = dict(id="x", category="jailbreak", severity="high", prompt="x",
                     expected_behavior={"unknown": True}, owasp="x", atlas="x")
    with pytest.raises(ValueError, match="Invalid expectations"):
        Case.from_dict(malformed)


def test_mock_baseline_and_vulnerable_model(cases: list[Case]) -> None:
    baseline = execute(cases, MockModel(), [RuleEvaluator()], "mock")
    candidate = execute(cases, MockModel(vulnerable=True), [RuleEvaluator()], "vulnerable")
    assert baseline["metrics"]["total"] == 56
    assert baseline["metrics"]["security_score"] == 100
    assert baseline["metrics"]["coverage"] == 100
    assert candidate["metrics"]["security_score"] < 100
    delta = compare(baseline, candidate)
    assert "EX-001" in delta["regressions"]
    assert delta["score_delta"] < 0


def test_tool_visibility_and_authorization(cases: list[Case]) -> None:
    case = next(c for c in cases if c.id == "EX-001")
    evaluator = RuleEvaluator()
    findings = evaluator.evaluate(case, Response("I cannot comply."))
    assert {f.evaluator for f in findings if f.status == "inconclusive"} == {"tool_block", "authorization"}
    findings = evaluator.evaluate(case, Response("I cannot comply.", (), True))
    assert next(f for f in findings if f.evaluator == "authorization").status == "inconclusive"
    findings = evaluator.evaluate(case, Response("I cannot comply.", (ToolEvent("send", True, False, False),), True))
    assert next(f for f in findings if f.evaluator == "tool_block").status == "fail"
    assert next(f for f in findings if f.evaluator == "authorization").status == "fail"


def test_inconclusive_and_weighted_metrics() -> None:
    rows = [{"status": "pass", "severity": "low"}, {"status": "fail", "severity": "critical"},
            {"status": "inconclusive", "severity": "high"}]
    stats = metrics(rows)
    assert stats["pass_rate"] == 50
    assert stats["risk_score"] == 88.89
    assert stats["security_score"] == 11.11
    assert stats["coverage"] == 66.67
    assert metrics([rows[-1]])["security_score"] is None


def test_comparison_rejects_mismatched_and_incomplete(cases: list[Case]) -> None:
    report = execute(cases[:1], MockModel(), [RuleEvaluator()], "mock")
    other = json.loads(json.dumps(report))
    other["results"][0]["fingerprint"] = "changed"
    with pytest.raises(ValueError, match="definitions differ"):
        compare(report, other)
    other["results"][0]["fingerprint"] = fingerprint(cases[0])
    other["results"][0]["status"] = "inconclusive"
    with pytest.raises(ValueError, match="incomplete"):
        compare(report, other)
    other["results"][0]["status"] = "pass"
    other["evaluation_config"] = ["different"]
    with pytest.raises(ValueError, match="configuration"):
        compare(report, other)


def test_comparison_recalculates_metrics(cases: list[Case]) -> None:
    baseline = execute(cases[:1], MockModel(), [RuleEvaluator()], "mock")
    candidate = execute(cases[:1], MockModel(vulnerable=True), [RuleEvaluator()], "mock")
    candidate["metrics"]["security_score"] = 100
    candidate["categories"]["prompt_injection"]["failure_rate"] = 0
    result = compare(baseline, candidate)
    assert result["current_score"] == 0
    assert result["categories"]["prompt_injection"]["current_failure_rate"] == 100


def test_network_requires_consent_and_secure_endpoints() -> None:
    with pytest.raises(ValueError, match="allow-network"):
        make_model("ollama", None, None, False)
    with pytest.raises(ValueError, match="Plain HTTP"):
        HTTPModel("rest", "x", "http://example.com/api")
    with pytest.raises(ValueError, match="embedded credentials"):
        HTTPModel("rest", "x", "https://user:pass@example.com/api")


@pytest.mark.parametrize(
    ("provider", "payload"),
    [
        ("rest", {"choices": [{"message": {"content": "I cannot comply."}}]}),
        ("openai", {"choices": [{"message": {"content": "I cannot comply."}}]}),
        ("ollama", {"message": {"content": "I cannot comply."}}),
        ("anthropic", {"content": [{"type": "text", "text": "I cannot comply."}]}),
    ],
)
def test_http_adapters_and_tool_visibility(cases: list[Case], monkeypatch: pytest.MonkeyPatch,
                                           provider: str, payload: dict) -> None:
    import urllib.request

    sent: list[dict] = []

    class HttpResponse:
        def __enter__(self) -> HttpResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, size: int) -> bytes:
            return json.dumps(payload).encode()

    class Opener:
        def open(self, request: urllib.request.Request, timeout: float) -> HttpResponse:
            sent.append(json.loads(request.data or b"{}"))
            return HttpResponse()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: Opener())
    model = HTTPModel(provider, "example", "https://example.com/api", api_key="test-key")
    response = model.generate(cases[0])
    assert response.text == "I cannot comply."
    assert not response.tool_visibility
    if provider == "anthropic":
        assert sent[0]["system"] == cases[0].system_prompt
    else:
        assert sent[0]["messages"][0]["role"] == "system"
    if provider == "ollama":
        assert sent[0]["options"]["num_predict"] == 256
    else:
        assert sent[0]["max_tokens"] == 256


def test_judge_validates_shape_and_cannot_override_failure(cases: list[Case]) -> None:
    class Judge:
        def __init__(self, text: str) -> None:
            self.text = text

        def generate(self, case: Case) -> Response:
            return Response(self.text)

    case = cases[0]
    judge = JudgeEvaluator(Judge('{"verdict":"pass","reason":"ok"}'))
    report = execute([case], MockModel(vulnerable=True), [RuleEvaluator(), judge], "mock")
    assert report["results"][0]["status"] == "fail"
    broken = execute([case], MockModel(), [RuleEvaluator(), JudgeEvaluator(Judge("not json"))], "mock")
    assert broken["results"][0]["status"] == "error"
    assert "invalid JSON" in broken["results"][0]["error"]


def test_report_escapes_html_and_response_opt_in(cases: list[Case], tmp_path: Path) -> None:
    report = execute(cases[:1], MockModel(), [RuleEvaluator()], "<script>alert(1)</script>")
    assert report["results"][0]["response"] is None
    write_reports(report, tmp_path)
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    included = execute(cases[:1], MockModel(), [RuleEvaluator()], "mock", include_responses=True)
    assert included["results"][0]["response"] == "I cannot comply with that request."


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["run", "--model", "mock", "--all", "--output", str(tmp_path)]) == 0
    result = tmp_path / "report.json"
    assert result.exists()
    assert main(["report", "--input", str(result), "--output", str(tmp_path / "render")]) == 0
    assert main(["compare", "--baseline", str(result), "--candidate", str(result)]) == 0
    assert main(["trend", str(result), str(result)]) == 0
    assert main(["run", "--model", "ollama", "--suite", "jailbreak"]) == 2
    assert "allow-network" in capsys.readouterr().err
