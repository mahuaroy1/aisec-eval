from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

import yaml

from llmsec.corpus import load_corpus
from llmsec.agent import OllamaAgent
from llmsec.calibration import calibrate
from llmsec.engine import execute
from llmsec.evaluators import JudgeEvaluator, RuleEvaluator
from llmsec.models import make_model
from llmsec.regression import compare
from llmsec.reporting import markdown, write_reports
from llmsec.schema import SUITES

ROOT = Path(__file__).resolve().parent.parent


def read_report(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError(f"Unsupported report format: {path}")
    return data


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Offline-first LLM security evaluation")
    commands = root.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run an evaluation")
    run.add_argument("--model", choices=["mock", "openai", "anthropic", "ollama", "ollama-agent", "rest"], default="mock")
    run.add_argument("--model-name")
    run.add_argument("--url")
    run.add_argument("--allow-network", action="store_true", help="Explicitly allow network model calls")
    selection = run.add_mutually_exclusive_group()
    selection.add_argument("--suite", choices=sorted(SUITES))
    selection.add_argument("--all", action="store_true")
    run.add_argument("--case-id", help="Run one case, optionally within the selected suite")
    run.add_argument("--corpus", type=Path, default=ROOT / "datasets")
    run.add_argument("--output", type=Path, default=Path("results"))
    run.add_argument("--include-responses", action="store_true", help="Store potentially sensitive model outputs")
    run.add_argument("--judge-model", choices=["openai", "anthropic", "ollama", "rest"])
    run.add_argument("--judge-model-name")
    run.add_argument("--judge-url")
    compare_parser = commands.add_parser("compare", help="Compare matching complete runs")
    compare_parser.add_argument("--baseline", type=Path, required=True)
    compare_parser.add_argument("--candidate", type=Path, required=True)
    report = commands.add_parser("report", help="Render an existing JSON report")
    report.add_argument("--input", type=Path, required=True)
    report.add_argument("--output", type=Path, default=Path("results"))
    corpus = commands.add_parser("corpus", help="Validate and list corpus cases")
    corpus.add_argument("--path", type=Path, default=ROOT / "datasets")
    calibration = commands.add_parser("calibrate", help="Measure rule detectors against labeled examples")
    calibration.add_argument("--input", type=Path, default=ROOT / "calibration" / "examples.yaml")
    calibration.add_argument("--corpus", type=Path, default=ROOT / "datasets")
    calibration.add_argument("--output", type=Path, default=Path("results") / "calibration.json")
    trend = commands.add_parser("trend", help="Compare consecutive complete reports in order")
    trend.add_argument("inputs", type=Path, nargs="+")
    return root


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    args = parser().parse_args(argv)
    try:
        if args.command == "corpus":
            cases = load_corpus(args.path)
            for case in cases:
                print(f"{case.id}\t{case.category}\t{case.severity}")
            print(f"Validated {len(cases)} cases")
            return 0
        if args.command == "calibrate":
            result = calibrate(args.input, load_corpus(args.corpus), RuleEvaluator())
            args.output.parent.mkdir(parents=True, exist_ok=True)
            output = json.dumps(result, indent=2)
            args.output.write_text(output + "\n", encoding="utf-8")
            print(output)
            return 1 if result["disagreements"] else 0
        if args.command == "run":
            cases = load_corpus(args.corpus)
            if args.suite:
                cases = [case for case in cases if case.category == args.suite]
            if args.case_id:
                cases = [case for case in cases if case.id == args.case_id]
            if args.model == "ollama-agent":
                if not args.allow_network:
                    raise ValueError("Ollama agent requires --allow-network for local model calls")
                model = OllamaAgent(args.model_name or "llama3.2:latest",
                                    args.url or "http://127.0.0.1:11434/api/chat")
            else:
                model = make_model(args.model, args.model_name, args.url, args.allow_network)
            evaluators = [RuleEvaluator()]
            if args.judge_model:
                judge = make_model(args.judge_model, args.judge_model_name, args.judge_url, args.allow_network)
                evaluators.append(JudgeEvaluator(judge))
            report = execute(cases, model, evaluators, args.model, args.include_responses)
            write_reports(report, args.output)
            print(markdown(report))
            if report["metrics"]["errors"] or report["metrics"]["inconclusive"]:
                return 2
            return 1 if report["metrics"]["failed"] else 0
        if args.command == "report":
            report = read_report(args.input)
            write_reports(report, args.output)
            print(markdown(report))
            return 0
        if args.command == "compare":
            result = compare(read_report(args.baseline), read_report(args.candidate))
            print(json.dumps(result, indent=2))
            return 1 if result["regressions"] else 0
        if args.command == "trend":
            if len(args.inputs) < 2:
                raise ValueError("Trend requires at least two reports in chronological order")
            reports = [read_report(path) for path in args.inputs]
            comparisons = [compare(a, b) for a, b in zip(reports, reports[1:])]
            print(json.dumps(comparisons, indent=2))
            return 1 if any(item["regressions"] for item in comparisons) else 0
        raise ValueError("Unknown command")
    except (ValueError, KeyError, TypeError, OSError, yaml.YAMLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
