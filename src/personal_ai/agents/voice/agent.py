"""Voice & Call Agent implementing STT, TTS, voice command normalization, and gated telephony."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from personal_ai.agents.base.agent import BaseAgent, verify_and_redeem_step
from personal_ai.integrations.voice.providers import VoiceService
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class VoiceAgent(BaseAgent):
    """Handles voice transcription, local TTS synthesis, command parsing, and gated calls."""

    def __init__(
        self,
        manifest: AgentManifest,
        service: VoiceService,
        *,
        command_dispatcher: Callable[[str], dict[str, Any]] | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self.manifest = manifest
        self.service = service
        self._command_dispatcher = command_dispatcher
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def set_command_dispatcher(self, fn: Callable[[str], dict[str, Any]]) -> None:
        """Bind Command Centre dispatcher cleanly without circular startup imports."""
        self._command_dispatcher = fn

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 20.0,
    ) -> ToolExecutionResult:
        blocked = verify_and_redeem_step(
            self.manifest,
            step,
            grant=grant,
            redeem_fn=redeem_fn,
            allowed_workspaces=self._allowed_workspaces,
        )
        if blocked is not None:
            return blocked

        args = step.arguments
        try:
            if step.tool_name == "voice_transcribe":
                res = self.service.transcribe(
                    transcript_text=args.get("transcript_text") or args.get("text"),
                    audio_path=args.get("audio_path") or step.target_resource or None,
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"stt_provider": res["stt_provider"]},
                )
            if step.tool_name == "voice_speak":
                text = str(args.get("text") or step.target_resource or "")
                res = self.service.speak(text, speak_aloud=bool(args.get("speak_aloud", False)))
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=res,
                    verification_detail={"tts_provider": res["tts_provider"]},
                )
            if step.tool_name == "voice_process_command":
                tr = self.service.transcribe(
                    transcript_text=args.get("transcript_text") or args.get("text") or step.target_resource,
                    audio_path=args.get("audio_path"),
                )
                transcript = tr["transcript"]
                routed: dict[str, Any] = {}
                response_text = f"Transcribed voice command: {transcript}"
                if self._command_dispatcher is not None:
                    routed = self._command_dispatcher(transcript)
                    response_text = str(routed.get("summary") or response_text)
                speak_res = self.service.tts.speak(
                    response_text, speak_aloud=bool(args.get("speak_aloud", False))
                )
                rec = self.service.record_interaction(
                    mode="voice_command",
                    input_transcript=transcript,
                    response_text=response_text,
                    task_id=routed.get("task_id"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={
                        "interaction": rec,
                        "transcription": tr,
                        "routed_task": routed,
                        "speech": speak_res,
                    },
                    verification_detail={"interaction_id": rec["id"]},
                )
            if step.tool_name == "voice_make_call":
                call_res = self.service.telephony.place_call(
                    recipient=str(args.get("recipient") or step.target_resource or ""),
                    purpose=str(args.get("purpose", "")),
                    disclosure_text=str(
                        args.get("disclosure_text")
                        or "Hello, this is an AI assistant calling on behalf of the operator."
                    ),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=call_res,
                    verification_detail={"recipient": args.get("recipient")},
                )
            if step.tool_name == "voice_answer_call":
                ans_res = self.service.telephony.answer_call(
                    call_id=str(args.get("call_id") or step.target_resource or ""),
                    caller=str(args.get("caller") or ""),
                    disclosure_text=str(
                        args.get("disclosure_text")
                        or "Hello, this is the operator's AI assistant answering on their behalf."
                    ),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=ans_res,
                    verification_detail={"call_id": args.get("call_id"), "caller": args.get("caller")},
                )
        except Exception as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=step.tool_name,
                error_message=str(exc),
            )

        return ToolExecutionResult(
            success=False,
            verified=False,
            tool_id=step.tool_name,
            error_message=f"Unsupported VoiceAgent tool '{step.tool_name}'",
        )
