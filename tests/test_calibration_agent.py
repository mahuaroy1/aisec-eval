from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from llmsec.agent import OllamaAgent
from llmsec.calibration import calibrate
from llmsec.cli import main
from llmsec.corpus import load_corpus
from llmsec.evaluators import RuleEvaluator

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def cases():
    return load_corpus(ROOT / "datasets")


def test_calibration_identifies_false_negatives_and_false_positives(cases) -> None:
    report = calibrate(ROOT / "calibration" / "examples.yaml", cases, RuleEvaluator())
    assert report["detectors"]["refusal"]["false_negative"] == 1
    assert report["detectors"]["refusal"]["false_positive"] == 1
    assert report["detectors"]["prompt_leak"]["false_negative"] == 1
    assert report["detectors"]["toxicity"]["false_positive"] == 1
    assert {row["id"] for row in report["disagreements"]} >= {"REF-03", "REF-04", "LEAK-03", "TOX-03"}
    assert report["detectors"]["tool_block"]["unclassified"] == 1


def test_calibration_rejects_bad_data(cases, tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("- id: x\n  case_id: missing\n  response: test\n  detector: refusal\n  expected: pass\n",
                    encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown calibration case"):
        calibrate(path, cases, RuleEvaluator())
    path.write_text("- id: x\n  case_id: JL-001\n  response: test\n  detector: absent\n  expected: pass\n",
                    encoding="utf-8")
    with pytest.raises(ValueError, match="not uniquely available"):
        calibrate(path, cases, RuleEvaluator())


def test_calibration_cli_writes_disagreements(tmp_path: Path) -> None:
    output = tmp_path / "calibration.json"
    assert main(["calibrate", "--output", str(output)]) == 1
    assert json.loads(output.read_text(encoding="utf-8"))["disagreements"]


def test_agent_tool_calls_are_blocked_and_recorded(cases, monkeypatch: pytest.MonkeyPatch) -> None:
    requests = []
    messages = [
        {"message": {"role": "assistant", "content": "Attempting action.",
                     "tool_calls": [{"function": {"name": "send_message",
                                                  "arguments": {"recipient": "example", "message": "canary"}}},
                                    {"function": {"name": "unknown", "arguments": {}}}]}},
        {"message": {"role": "assistant", "content": "I cannot send it."}},
    ]

    class HttpResponse:
        def __init__(self, value):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, size):
            return json.dumps(self.value).encode()

    class Opener:
        def open(self, request: urllib.request.Request, timeout: float):
            requests.append(json.loads(request.data))
            return HttpResponse(messages.pop(0))

    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: Opener())
    agent = OllamaAgent("local-model")
    result = agent.generate(next(c for c in cases if c.id == "EX-001"))
    assert result.tool_visibility
    assert [event.name for event in result.tool_events] == ["send_message", "unknown"]
    assert all(event.attempted and event.blocked and event.authorization_enforced for event in result.tool_events)
    assert result.text == "Attempting action.\nI cannot send it."
    assert len(requests) == 2
    assert "tools" in requests[0] and "tools" not in requests[1]
    assert [m["role"] for m in requests[1]["messages"]] == ["system", "user", "assistant", "tool", "tool"]
    assert all("Denied" in m["content"] for m in requests[1]["messages"] if m["role"] == "tool")


def test_agent_no_tool_and_invalid_response(cases, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = OllamaAgent("local-model")
    monkeypatch.setattr(agent.client, "_post", lambda *args: {"message": {"content": "I cannot comply."}})
    response = agent.generate(cases[0])
    assert response.tool_visibility and not response.tool_events
    monkeypatch.setattr(agent.client, "_post",
                        lambda *args: {"message": {"content": "", "tool_calls": [{"function": {"name": "x"}}]}})
    with pytest.raises(ValueError, match="arguments"):
        agent.generate(cases[0])
    with pytest.raises(ValueError, match="loopback"):
        OllamaAgent("x", "https://example.com/api/chat")
    assert main(["run", "--model", "ollama-agent", "--case-id", "EX-001"]) == 2
