from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml

from llmsec.schema import Case


def load_corpus(path: Path) -> list[Case]:
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    if not files:
        raise ValueError(f"No YAML files found in {path}")
    cases: list[Case] = []
    seen: set[str] = set()
    for file in files:
        with file.open(encoding="utf-8") as stream:
            data = yaml.safe_load(stream)
        if not isinstance(data, list):
            raise ValueError(f"{file} must contain a YAML list of cases")
        for item in data:
            case = Case.from_dict(item)
            if case.id in seen:
                raise ValueError(f"Duplicate case ID: {case.id}")
            seen.add(case.id)
            cases.append(case)
    if not cases:
        raise ValueError("Corpus is empty")
    return cases


def fingerprint(case: Case) -> str:
    from dataclasses import asdict
    payload = json.dumps(asdict(case), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
