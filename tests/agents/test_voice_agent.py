"""Tests for Voice & Call Agent: STT/TTS fallback, WAV validation, command routing, gated calls."""

from __future__ import annotations

import wave
from pathlib import Path

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.schemas.tasks import (
    ApprovalStatus,
    ExecutionPlan,
    PlannedStep,
    StepStatus,
    TaskStatus,
)


def _settings(tmp_path: Path) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "voice_test.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="voice-op-token-1234",
        voice_provider="fallback",
        telephony_enabled=False,
        security_mode="mock",
        model_provider="mock",
    )


def test_voice_stt_tts_command_dispatch_and_gated_telephony(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    ws = settings.resolved_workspaces()[0]
    wav_path = ws / "sample.wav"
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x00" * 4000)

    centre = PersonalAICommandCentre(settings)

    tr = centre.voice_service.transcribe(audio_path="sample.wav", transcript_text="Give me daily briefing")
    assert tr["duration_sec"] == 0.5
    assert tr["transcript"] == "Give me daily briefing"

    # Voice process command routes cleanly into Command Centre and logs interaction
    plan = ExecutionPlan(
        plan_id="plan-voice-cmd",
        command_text="Process voice command",
        intent_summary="Voice command to Command Centre",
        selected_agent_id="voice-agent",
        steps=[
            PlannedStep(
                step_id="s1",
                step_index=0,
                title="Dispatch voice command",
                agent_id="voice-agent",
                tool_name="voice_process_command",
                operation="command",
                arguments={"transcript_text": "Give me my daily briefing", "speak_aloud": False},
            )
        ],
    )
    t = centre.task_manager.create_task(command_text="Voice briefing", plan=plan)
    done = centre.orchestrator.run_task(t.id, execute=True)
    assert done.status == TaskStatus.COMPLETED
    assert len(centre.voice_service.list_interactions()) >= 1

    # Telephony call requires approval AND stays fail-closed when disabled
    call_task = centre.submit_command("Make phone call to +1-555-0100", execute=True)
    assert call_task.status == TaskStatus.AWAITING_APPROVAL
    decided, after = centre.approve_request(call_task.approvals[0].id, approve=True)
    assert decided.status == ApprovalStatus.APPROVED
    assert after is not None and after.status == TaskStatus.FAILED
    assert after.steps[0].status == StepStatus.FAILED
    assert "TELEPHONY_ENABLED=false" in (after.steps[0].error_message or "")
    centre.close()
