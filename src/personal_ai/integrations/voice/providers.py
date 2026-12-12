"""Local-first STT/TTS providers, Windows System.Speech synthesis, and gated telephony interface."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
import wave
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.computer.executor import validate_workspace_path


class STTProvider(ABC):
    """Speech-to-text interface supporting local Whisper CLI or fallback transcripts."""

    provider_id: str

    @abstractmethod
    def transcribe(
        self,
        *,
        transcript_text: str | None = None,
        audio_path: str | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> dict[str, Any]:
        """Return structured transcript + engine status."""


class TTSProvider(ABC):
    """Text-to-speech interface supporting Windows speech synthesis or text fallback."""

    provider_id: str

    @abstractmethod
    def speak(self, text: str, *, speak_aloud: bool = False) -> dict[str, Any]:
        """Synthesize or render text output cleanly."""


class TelephonyProvider(ABC):
    """Strictly gated PSTN/SIP call placement interface with mandatory AI disclosure."""

    provider_id: str

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Return telephony readiness and gating status."""

    @abstractmethod
    def place_call(
        self,
        *,
        recipient: str,
        purpose: str,
        disclosure_text: str,
    ) -> dict[str, Any]:
        """Place a gated call only when explicitly configured and approved."""

    @abstractmethod
    def answer_call(
        self,
        *,
        call_id: str,
        caller: str,
        disclosure_text: str,
    ) -> dict[str, Any]:
        """Answer an incoming gated call only when explicitly configured and approved."""


class FallbackVoiceProvider(STTProvider, TTSProvider):
    """Deterministic text-fallback and optional local Whisper CLI STT/TTS provider."""

    provider_id = "fallback"

    def __init__(self, *, whisper_cli_path: str | None = None) -> None:
        self.whisper_cli_path = whisper_cli_path

    def transcribe(
        self,
        *,
        transcript_text: str | None = None,
        audio_path: str | None = None,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> dict[str, Any]:
        if audio_path:
            _, resolved = validate_workspace_path(audio_path, allowed_workspaces)
            if not resolved.exists() or not resolved.is_file():
                raise FileNotFoundError(f"Audio file does not exist: {resolved}")
            duration_sec: float | None = None
            if resolved.suffix.lower() == ".wav":
                with wave.open(str(resolved), "rb") as wf:
                    frames = wf.getnframes()
                    rate = wf.getframerate() or 1
                    duration_sec = round(frames / rate, 2)

            if self.whisper_cli_path and Path(self.whisper_cli_path).exists():
                proc = subprocess.run(
                    [self.whisper_cli_path, "-f", str(resolved), "--no-timestamps"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return {
                        "transcript": proc.stdout.strip(),
                        "stt_provider": "whisper_cli",
                        "audio_path": str(resolved),
                        "duration_sec": duration_sec,
                        "mode": "local_stt",
                    }
            if transcript_text and transcript_text.strip():
                return {
                    "transcript": transcript_text.strip(),
                    "stt_provider": "fallback_with_audio_metadata",
                    "audio_path": str(resolved),
                    "duration_sec": duration_sec,
                    "mode": "fallback_transcript",
                }
            raise RuntimeError(
                "No local Whisper CLI executable configured/found for raw audio transcription; provide transcript_text fallback or configure WHISPER_CLI_PATH."
            )

        clean = (transcript_text or "").strip()
        if not clean:
            raise ValueError("Either transcript_text or an audio_path must be supplied")
        return {
            "transcript": clean,
            "stt_provider": self.provider_id,
            "mode": "text_input_fallback",
        }

    def speak(self, text: str, *, speak_aloud: bool = False) -> dict[str, Any]:
        return {
            "spoken_text": text,
            "tts_provider": self.provider_id,
            "audio_played": False,
            "mode": "text_fallback",
        }


class WindowsSystemSpeechProvider(TTSProvider):
    """Windows .NET System.Speech TTS provider with safe stdin-based invocation and text fallback."""

    provider_id = "windows_speech"

    def speak(self, text: str, *, speak_aloud: bool = False) -> dict[str, Any]:
        clean = (text or "").strip()
        if not clean:
            return {
                "spoken_text": "",
                "tts_provider": self.provider_id,
                "audio_played": False,
                "mode": "empty",
            }
        if not speak_aloud or sys.platform != "win32":
            return {
                "spoken_text": clean,
                "tts_provider": self.provider_id,
                "audio_played": False,
                "mode": "text_rendered_tts_ready",
            }
        ps_script = (
            "Add-Type -AssemblyName System.Speech; "
            "$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
            "$text = [Console]::In.ReadToEnd(); "
            "if ($text) { $synth.Speak($text) }"
        )
        try:
            env = {k: v for k, v in os.environ.items() if k in {"SYSTEMROOT", "PATH", "TEMP", "TMP", "WINDIR"}}
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                input=clean,
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
                check=False,
            )
            if proc.returncode == 0:
                return {
                    "spoken_text": clean,
                    "tts_provider": self.provider_id,
                    "audio_played": True,
                    "mode": "windows_system_speech",
                }
            return {
                "spoken_text": clean,
                "tts_provider": f"{self.provider_id}_fallback",
                "audio_played": False,
                "mode": "text_fallback",
                "note": (proc.stderr or "Windows audio device unavailable").strip()[:200],
            }
        except Exception as exc:
            return {
                "spoken_text": clean,
                "tts_provider": f"{self.provider_id}_fallback",
                "audio_played": False,
                "mode": "text_fallback",
                "note": str(exc),
            }


class GatedTelephonyProvider(TelephonyProvider):
    """Disabled-by-default telephony boundary enforcing disclosure and operator gating."""

    provider_id = "gated_telephony"

    def __init__(self, *, enabled: bool = False) -> None:
        self.enabled = enabled

    def status(self) -> dict[str, Any]:
        return {
            "provider": self.provider_id,
            "enabled": self.enabled,
            "connected": False,
            "disclosure_required": True,
            "note": "Telephony disabled by default; requires explicit SIP/Twilio credentials and operator approval.",
        }

    def place_call(
        self,
        *,
        recipient: str,
        purpose: str,
        disclosure_text: str,
    ) -> dict[str, Any]:
        if not self.enabled:
            raise RuntimeError(
                "Telephony is disabled by policy (TELEPHONY_ENABLED=false). No external call placed."
            )
        if not recipient.strip():
            raise ValueError("Call recipient is required")
        if "assistant" not in disclosure_text.lower() and "ai" not in disclosure_text.lower():
            raise ValueError("AI disclosure statement is mandatory before initiating an automated call")
        raise RuntimeError(
            "Telephony bridge enabled without live SIP/Twilio trunk adapter configured; refusing simulated live call."
        )

    def answer_call(
        self,
        *,
        call_id: str,
        caller: str,
        disclosure_text: str,
    ) -> dict[str, Any]:
        if not self.enabled:
            raise RuntimeError(
                "Telephony is disabled by policy (TELEPHONY_ENABLED=false). Incoming call not answered."
            )
        if not caller.strip() or not call_id.strip():
            raise ValueError("Caller and call_id are required to answer an incoming call")
        if "assistant" not in disclosure_text.lower() and "ai" not in disclosure_text.lower():
            raise ValueError("AI disclosure statement is mandatory before answering an incoming call")
        raise RuntimeError(
            "Telephony bridge enabled without live SIP/Twilio trunk adapter configured; refusing simulated call answer."
        )


class VoiceService:
    """Coordinates STT, TTS, gated telephony, and persisted voice interaction history."""

    def __init__(
        self,
        store: SQLiteStore,
        *,
        stt: STTProvider,
        tts: TTSProvider,
        telephony: TelephonyProvider,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self._store = store
        self.stt = stt
        self.tts = tts
        self.telephony = telephony
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def record_interaction(
        self,
        *,
        mode: str,
        input_transcript: str,
        response_text: str,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        rec_id = f"voice-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO voice_interactions (
                    id, mode, input_transcript, response_text, stt_provider, tts_provider, task_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    mode,
                    input_transcript,
                    response_text,
                    self.stt.provider_id,
                    self.tts.provider_id,
                    task_id,
                    now,
                ),
            )
        return {
            "id": rec_id,
            "mode": mode,
            "input_transcript": input_transcript,
            "response_text": response_text,
            "stt_provider": self.stt.provider_id,
            "tts_provider": self.tts.provider_id,
            "task_id": task_id,
            "created_at": now,
        }

    def list_interactions(self, *, limit: int = 30) -> list[dict[str, Any]]:
        with self._store.lock:
            rows = self._store.connection.execute(
                "SELECT * FROM voice_interactions ORDER BY created_at DESC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def transcribe(
        self,
        *,
        transcript_text: str | None = None,
        audio_path: str | None = None,
    ) -> dict[str, Any]:
        return self.stt.transcribe(
            transcript_text=transcript_text,
            audio_path=audio_path,
            allowed_workspaces=self._allowed_workspaces,
        )

    def speak(self, text: str, *, speak_aloud: bool = False) -> dict[str, Any]:
        res = self.tts.speak(text, speak_aloud=speak_aloud)
        self.record_interaction(
            mode="tts",
            input_transcript="",
            response_text=text,
        )
        return res
