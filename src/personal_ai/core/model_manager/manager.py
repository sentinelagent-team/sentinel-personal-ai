"""Model Manager routing planning/summarization requests across local and optional cloud providers."""

from __future__ import annotations

from typing import Any

from personal_ai.config.settings import Settings
from personal_ai.integrations.llm.providers import (
    CloudDisabledProvider,
    MockModelProvider,
    ModelProvider,
    OllamaModelProvider,
)
from personal_ai.schemas.tasks import ExecutionPlan


class ModelManager:
    """Facade selecting configured model provider and sanitizing fallback/errors."""

    def __init__(self, settings: Settings, *, provider_override: ModelProvider | None = None) -> None:
        self._settings = settings
        if provider_override is not None:
            self._provider = provider_override
        elif settings.model_provider == "ollama":
            self._provider = OllamaModelProvider(
                base_url=settings.ollama_base_url,
                model=settings.ollama_model,
                timeout_sec=settings.model_timeout_sec,
                max_retries=settings.model_max_retries,
            )
        elif settings.model_provider == "gemini":
            if not settings.gemini_api_key:
                self._provider = CloudDisabledProvider(
                    "gemini", "PERSONAL_AI_GEMINI_API_KEY is not configured"
                )
            else:
                self._provider = CloudDisabledProvider(
                    "gemini",
                    "Gemini cloud adapter requires explicit user consent & opt-in cloud connector",
                )
        elif settings.model_provider == "openai_compat":
            if not settings.openai_api_key:
                self._provider = CloudDisabledProvider(
                    "openai_compat", "PERSONAL_AI_OPENAI_API_KEY is not configured"
                )
            else:
                self._provider = CloudDisabledProvider(
                    "openai_compat",
                    "OpenAI-compatible cloud adapter requires explicit opt-in configuration",
                )
        else:
            self._provider = MockModelProvider()

    @property
    def provider(self) -> ModelProvider:
        return self._provider

    def health(self) -> dict[str, Any]:
        return self._provider.health()

    def plan_command(self, command_text: str) -> ExecutionPlan:
        workspaces = tuple(str(p) for p in self._settings.resolved_workspaces())
        return self._provider.generate_plan(
            command_text,
            allowed_workspaces=workspaces,
            allowed_apps=self._settings.allowed_apps,
        )

    def summarize(self, command_text: str, outcomes: list[dict[str, Any]]) -> str:
        return self._provider.summarize_execution(command_text, outcomes)

    def close(self) -> None:
        close_fn = getattr(self._provider, "close", None)
        if callable(close_fn):
            close_fn()
