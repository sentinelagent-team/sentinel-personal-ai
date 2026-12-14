"""Model text must never become executable parameters or approval metadata."""

import json

import httpx
import pytest

from personal_ai.integrations.llm.providers import ModelProviderError, OllamaModelProvider

LIST = {
    "intent_summary": "List files",
    "selected_agent_id": "computer-agent",
    "tools": ["list_workspace"],
}


def provider_for(*replies):
    queued = iter(replies)

    def handle(request):
        item = next(queued)
        if isinstance(item, int):
            return httpx.Response(item)
        if request.url.path == "/api/tags":
            return httpx.Response(200, json=item)
        content = item if isinstance(item, str) else json.dumps(item)
        return httpx.Response(200, json={"message": {"content": content}})

    return OllamaModelProvider(transport=httpx.MockTransport(handle), max_retries=len(replies) - 1)


def plan(provider, text="List the files and folders in my authorized workspace.", apps=()):
    try:
        return provider.generate_plan(text, allowed_workspaces=("workspaces",), allowed_apps=apps)
    finally:
        provider.close()


@pytest.mark.parametrize(
    "bad",
    [
        {},
        "not-json",
        [],
        {"tools": ["list_workspace"]},
        dict(LIST, requires_approval=False),
        dict(LIST, arguments={"path": "../"}),
        dict(LIST, tools=["delete_file"]),
        dict(LIST, tools=["imaginary_tool"]),
        dict(LIST, selected_agent_id="voice-agent"),
        dict(LIST, tools=[]),
        dict(LIST, tools=["list_workspace", "run_powershell"]),
    ],
)
def test_invalid_routes_are_rejected(bad):
    with pytest.raises(ModelProviderError):
        plan(provider_for(bad))


def test_retry_and_authoritative_step_arguments():
    result = plan(provider_for({"tools": []}, LIST))
    assert result.steps[0].arguments == {"path": "."}
    assert result.steps[0].operation == "read"
    mkdir = plan(provider_for(dict(LIST, tools=["create_directory"])), "Create a folder named Demo")
    assert mkdir.steps[0].requires_approval
    assert mkdir.steps[0].arguments == {"path": "Demo", "exist_ok": False}


def test_no_actions_for_unmatched_greeting_or_model_rejection():
    assert plan(provider_for(), "hello").routing_mode == "greeting"
    assert not plan(provider_for(), "book a flight to Mars").steps
    result = plan(provider_for(dict(LIST, selected_agent_id="command-centre", tools=[])))
    assert not result.matched_intent and not result.steps


def test_denied_application_and_wrong_agent_fail_before_execution():
    with pytest.raises(ModelProviderError, match="allowlist"):
        plan(provider_for(), "open vs code")
    with pytest.raises(ModelProviderError, match="disagrees"):
        plan(provider_for(dict(LIST, tools=["launch_app"])), "List workspace")


def test_ollama_model_availability():
    p = provider_for({"models": [{"name": "other:latest"}]})
    try:
        assert not p.health()["available"]
    finally:
        p.close()


def test_errors_are_sanitized_and_do_not_retry_http_400():
    with pytest.raises(ModelProviderError, match="HTTP 400"):
        plan(provider_for(400, LIST))
    with pytest.raises(ModelProviderError) as caught:
        plan(provider_for({"private-field": "private-data"}))
    assert "private" not in str(caught.value)
    assert "schema" in str(caught.value)
