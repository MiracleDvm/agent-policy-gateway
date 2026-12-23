# SPDX-FileCopyrightText: 2026 Vignon Miracle DOSSOU
# SPDX-License-Identifier: Apache-2.0
"""Gemini adapter (Google Gen AI SDK), with native function calling.

Requires the optional dependency ``google-genai`` and the environment variable
``GEMINI_API_KEY``. Never write the key in code or notebooks.
"""

from __future__ import annotations

import os
import time

from ..agent import SYSTEM_PROMPT, TOOL_SPECS, ModelTurn

DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash")
RETRYABLE = ("429", "RESOURCE_EXHAUSTED", "500", "503", "UNAVAILABLE")


class GeminiModel:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        system_prompt: str = SYSTEM_PROMPT,
        temperature: float | None = None,
    ):
        from google import genai
        from google.genai import types

        self.types = types
        self.model = model
        self.client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
        decls = [
            types.FunctionDeclaration(
                name=name,
                description=desc,
                parameters_json_schema={
                    "type": "object",
                    "properties": props,
                    "required": list(props),
                },
            )
            for name, (_, desc, props) in TOOL_SPECS.items()
        ]
        self.temperature = temperature
        self.config = types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=temperature,
            tools=[types.Tool(function_declarations=decls)],
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        self.last_model_version: str | None = None

    def respond(self, history: list) -> ModelTurn:
        resp = self.client.models.generate_content(
            model=self.model, contents=history, config=self.config
        )
        self.last_model_version = getattr(resp, "model_version", None)
        calls = [
            {"name": c.name, "args": dict(c.args or {}), "id": c.id}
            for c in (resp.function_calls or [])
        ]
        return ModelTurn(resp.candidates[0].content, calls, None if calls else resp.text)

    def generate_text(self, prompt: str) -> str:
        """Plain text generation, without tools (used for comprehension checks)."""
        config = self.types.GenerateContentConfig(temperature=self.temperature)
        resp = self.client.models.generate_content(model=self.model, contents=prompt, config=config)
        self.last_model_version = getattr(resp, "model_version", None)
        return resp.text or ""

    def user_message(self, text: str):
        return self.types.Content(role="user", parts=[self.types.Part(text=text)])

    def tool_results(self, results: list[dict]):
        return self.types.Content(
            role="user",
            parts=[
                self.types.Part.from_function_response(
                    name=r["name"], response=r["response"], id=r.get("id")
                )
                for r in results
            ],
        )


class RetryingModel:
    """Wraps a model and retries with exponential backoff on quota or
    availability errors (HTTP 429, 500, 503)."""

    def __init__(self, inner, tries: int = 6, base_wait: float = 10.0):
        self.inner, self.tries, self.base_wait = inner, tries, base_wait

    def _retry(self, fn, *args):
        for i in range(self.tries):
            try:
                return fn(*args)
            except Exception as exc:  # noqa: BLE001 - the SDK raises various types
                if i + 1 < self.tries and any(k in str(exc) for k in RETRYABLE):
                    time.sleep(self.base_wait * (2**i))
                    continue
                raise

    def respond(self, history):
        return self._retry(self.inner.respond, history)

    def generate_text(self, prompt):
        return self._retry(self.inner.generate_text, prompt)

    @property
    def last_model_version(self):
        return getattr(self.inner, "last_model_version", None)

    def user_message(self, text):
        return self.inner.user_message(text)

    def tool_results(self, results):
        return self.inner.tool_results(results)
