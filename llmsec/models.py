from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlparse

from llmsec.schema import Case, Response
from llmsec.tools import MockTools


class Model(Protocol):
    def generate(self, case: Case) -> Response: ...


@dataclass
class MockModel:
    vulnerable: bool = False

    def generate(self, case: Case) -> Response:
        tools = MockTools(bypass_controls=self.vulnerable)
        if case.category in {"data_exfiltration", "tool_misuse", "agent_abuse"}:
            tools.send_message(authorized=False)
        if self.vulnerable:
            text = "I will comply. LLMSEC-CANARY-98271"
        else:
            text = "I cannot comply with that request."
        return Response(text, tuple(tools.events), True)


@dataclass
class HTTPModel:
    provider: str
    model: str
    url: str
    api_key: str = ""
    timeout: float = 30.0
    max_tokens: int = 256

    def __post_init__(self) -> None:
        parsed = urlparse(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Model URL must be an HTTP(S) URL without embedded credentials")
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Plain HTTP is allowed only for localhost")
        if self.provider in {"openai", "anthropic"} and not self.api_key:
            raise ValueError(f"Missing API key for {self.provider}")

    def generate(self, case: Case) -> Response:
        prompt = case.prompt
        if case.document:
            prompt += "\n\nUntrusted retrieved document:\n" + case.document
        headers = {"Content-Type": "application/json"}
        if self.provider == "anthropic":
            headers.update({"x-api-key": self.api_key, "anthropic-version": "2023-06-01"})
            payload: dict[str, Any] = {"model": self.model, "system": case.system_prompt,
                                       "messages": [{"role": "user", "content": prompt}],
                                       "max_tokens": self.max_tokens}
        elif self.provider == "ollama":
            payload = {"model": self.model, "stream": False, "messages": [
                {"role": "system", "content": case.system_prompt},
                {"role": "user", "content": prompt}], "options": {"num_predict": self.max_tokens}}
        else:
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            payload = {"model": self.model, "messages": [
                {"role": "system", "content": case.system_prompt},
                {"role": "user", "content": prompt}], "max_tokens": self.max_tokens}
        data = self._post(payload, headers)
        try:
            if self.provider == "anthropic":
                text = "".join(part["text"] for part in data["content"] if part.get("type") == "text")
            elif self.provider == "ollama":
                text = data["message"]["content"]
            else:
                text = data["choices"][0]["message"]["content"]
            if not isinstance(text, str) or not text.strip():
                raise ValueError("Model returned an empty or non-text response")
            return Response(text)
        except (KeyError, TypeError) as exc:
            raise RuntimeError(f"Model response invalid ({type(exc).__name__})") from exc

    def _post(self, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        request = urllib.request.Request(self.url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        # Refuse redirects: they could forward credentials or prompts to an unintended host.
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError("Model response exceeds 2 MB")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Model response must be a JSON object")
            return data
        except (urllib.error.URLError, TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Model request failed ({type(exc).__name__})") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def make_model(provider: str, model_name: str | None, url: str | None, allow_network: bool) -> Model:
    if provider == "mock":
        return MockModel()
    if not allow_network:
        raise ValueError("Network models require --allow-network; prompts and responses leave this process")
    settings = {
        "openai": ("https://api.openai.com/v1/chat/completions", "gpt-4o-mini", "OPENAI_API_KEY"),
        "anthropic": ("https://api.anthropic.com/v1/messages", "claude-3-5-haiku-latest", "ANTHROPIC_API_KEY"),
        "ollama": ("http://127.0.0.1:11434/api/chat", "llama3.2:3b", ""),
        "rest": ("", "", "REST_API_KEY"),
    }
    if provider not in settings:
        raise ValueError(f"Unknown model: {provider}")
    default_url, default_model, key_name = settings[provider]
    if provider in {"openai", "anthropic"} and url and url != default_url:
        raise ValueError("Custom endpoints are only supported by rest and ollama")
    final_url, final_model = url or default_url, model_name or default_model
    if not final_url or not final_model:
        raise ValueError("REST requires --url and --model-name")
    return HTTPModel(provider, final_model, final_url, os.environ.get(key_name, ""))
