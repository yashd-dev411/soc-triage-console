"""Minimal OpenAI-compatible chat-completions client (llama.cpp, Ollama, vLLM)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

import httpx

from app.config import Settings


class ModelError(RuntimeError):
    pass


@dataclass(slots=True)
class ToolCall:
    id: str
    name: str
    arguments: str


@dataclass(slots=True)
class ModelReply:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    duration_ms: int = 0
    finish_reason: str = ""
    raw: dict = field(default_factory=dict)


class ModelClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.base_url = settings.config.model.base_url.rstrip("/")
        self.model = settings.config.model.name
        self.api_key = settings.config.model.api_key
        self.timeout = settings.config.model.timeout_seconds

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        *,
        tool_choice: str | dict | None = None,
        max_tokens: int | None = None,
        response_format: dict | None = None,
    ) -> ModelReply:
        payload: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.settings.config.model.temperature,
            "max_tokens": max_tokens or self.settings.config.model.max_completion_tokens,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"
        if response_format:
            payload["response_format"] = response_format
        started = time.monotonic()
        try:
            response = httpx.post(
                f"{self.base_url}/chat/completions",
                headers=self._headers(),
                json=payload,
                timeout=self.timeout,
            )
        except httpx.TimeoutException as exc:
            raise ModelError(
                f"model request timed out after {self.timeout}s; the model may still be loading"
            ) from exc
        except httpx.HTTPError as exc:
            raise ModelError(f"could not reach the model at {self.base_url}: {exc}") from exc

        duration_ms = int((time.monotonic() - started) * 1000)
        if response.status_code >= 400:
            body = response.text[:400].replace("\n", " ")
            raise ModelError(f"model returned HTTP {response.status_code}: {body}")
        try:
            data = response.json()
        except ValueError as exc:
            raise ModelError("model returned a response that was not JSON") from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not choices:
            raise ModelError("model response contained no choices")
        message = choices[0].get("message") or {}
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") if isinstance(part, dict) else str(part) for part in content
            )
        if not isinstance(content, str):
            content = "" if content is None else str(content)

        calls: list[ToolCall] = []
        for index, call in enumerate(message.get("tool_calls") or []):
            function = call.get("function") or {}
            name = function.get("name") or ""
            arguments = function.get("arguments")
            if isinstance(arguments, dict):
                arguments = json.dumps(arguments)
            if not isinstance(arguments, str):
                arguments = "{}"
            calls.append(
                ToolCall(id=str(call.get("id") or f"call_{index}"), name=name, arguments=arguments)
            )
        legacy = message.get("function_call")
        if not calls and isinstance(legacy, dict):
            arguments = legacy.get("arguments")
            if isinstance(arguments, dict):
                arguments = json.dumps(arguments)
            calls.append(
                ToolCall(id="call_0", name=legacy.get("name") or "", arguments=arguments or "{}")
            )

        usage = data.get("usage") or {}
        prompt_tokens = _usage_int(usage.get("prompt_tokens"))
        completion_tokens = _usage_int(usage.get("completion_tokens"))
        total_tokens = _usage_int(usage.get("total_tokens")) or (prompt_tokens + completion_tokens)
        return ModelReply(
            content=content,
            tool_calls=calls,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            duration_ms=duration_ms,
            finish_reason=str(choices[0].get("finish_reason") or ""),
            raw=data,
        )

    def health(self) -> dict:
        if not self.settings.config.model.enabled:
            return {"ok": False, "error": "Model is not configured (model.base_url is empty)."}
        started = time.monotonic()
        try:
            response = httpx.get(
                f"{self.base_url}/models",
                headers=self._headers(),
                timeout=self.settings.config.model.health_timeout_seconds,
            )
        except httpx.TimeoutException:
            return {
                "ok": False,
                "error": f"Timed out after {self.settings.config.model.health_timeout_seconds}s.",
                "base_url": self.base_url,
            }
        except httpx.HTTPError as exc:
            return {"ok": False, "error": f"Could not reach {self.base_url}: {exc}"[:300], "base_url": self.base_url}
        latency_ms = int((time.monotonic() - started) * 1000)
        if response.status_code >= 400:
            return {
                "ok": False,
                "error": f"/models returned HTTP {response.status_code}",
                "base_url": self.base_url,
                "latency_ms": latency_ms,
            }
        names: list[str] = []
        try:
            body = response.json()
            for item in body.get("data", []) if isinstance(body, dict) else []:
                if isinstance(item, dict) and item.get("id"):
                    names.append(str(item["id"]))
        except ValueError:
            pass
        return {
            "ok": True,
            "base_url": self.base_url,
            "latency_ms": latency_ms,
            "models": names[:10],
            "configured_model": self.model,
        }


def _usage_int(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
