"""Agent Registry managing manifests, capabilities, and implementation status."""

from __future__ import annotations

from threading import RLock

from personal_ai.database.sqlite_store import SQLiteStore
from personal_ai.schemas.agents import AgentManifest, AgentStatus


def default_agent_manifests() -> list[AgentManifest]:
    """Return initial manifests for all six specialized agents."""
    return [
        AgentManifest(
            logical_id="computer-agent",
            runtime_id="runtime-computer-agent",
            display_name="Personal Computer Agent",
            role="computer",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "workspace_files",
                "file_editing",
                "file_move_copy",
                "project_scaffolding_py_js_ts",
                "test_execution",
                "app_launch",
                "docs_search",
                "controlled_powershell",
            ],
            permitted_tools=[
                "create_directory",
                "write_file",
                "read_file",
                "edit_file",
                "move_path",
                "copy_path",
                "search_files",
                "inspect_project",
                "scaffold_project",
                "list_workspace",
                "delete_file",
                "run_tests",
                "launch_app",
                "search_docs",
                "run_powershell",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="Active local computer assistant restricted to approved Windows workspaces.",
        ),
        AgentManifest(
            logical_id="email-agent",
            runtime_id="runtime-email-agent",
            display_name="Email Agent",
            role="email",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "oauth_gmail_microsoft",
                "read_inbox",
                "search_filter_email",
                "categorize_important_unanswered",
                "summarize_email",
                "draft_and_edit_reply",
                "approved_send_and_forward",
                "labels_and_attachments",
            ],
            permitted_tools=[
                "email_read_inbox",
                "email_search",
                "email_summarize",
                "email_draft_reply",
                "email_edit_draft",
                "email_send",
                "email_forward",
                "email_manage_label",
                "email_download_attachment",
                "email_daily_summary",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="Supports Gmail OAuth, Microsoft Graph OAuth, and local Mock inbox.",
        ),
        AgentManifest(
            logical_id="messaging-agent",
            runtime_id="runtime-messaging-agent",
            display_name="Messaging Agent",
            role="messaging",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "telegram_bot_api",
                "whatsapp_business_interface",
                "read_conversations",
                "search_and_summarize",
                "draft_suggested_reply",
                "approved_send_and_schedule",
            ],
            permitted_tools=[
                "messaging_list_conversations",
                "messaging_read_messages",
                "messaging_search",
                "messaging_summarize",
                "messaging_suggest_reply",
                "messaging_send",
                "messaging_schedule",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="Official Telegram Bot API, extensible WhatsApp Business, and local sandbox.",
        ),
        AgentManifest(
            logical_id="daily-agent",
            runtime_id="runtime-daily-agent",
            display_name="Daily Assistant",
            role="daily",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "personal_tasks",
                "persistent_reminders",
                "timezone_scheduling",
                "recurring_tasks",
                "overdue_detection",
                "daily_briefing",
                "weekly_summary",
            ],
            permitted_tools=[
                "daily_create_task",
                "daily_update_task",
                "daily_complete_task",
                "daily_delete_task",
                "daily_list_tasks",
                "daily_create_reminder",
                "daily_schedule_event",
                "daily_briefing",
                "daily_weekly_summary",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="SQLite-backed timezone-aware task, reminder, and calendar scheduler.",
        ),
        AgentManifest(
            logical_id="knowledge-agent",
            runtime_id="runtime-knowledge-agent",
            display_name="Knowledge Agent",
            role="knowledge",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "import_txt_md_csv_pdf_docx",
                "sqlite_fts5_search",
                "collections_and_tags",
                "duplicate_detection",
                "citation_grounded_answers",
                "document_deletion",
            ],
            permitted_tools=[
                "knowledge_import_text",
                "knowledge_import_file",
                "knowledge_search",
                "knowledge_answer",
                "knowledge_summarize_doc",
                "knowledge_list",
                "knowledge_delete_document",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="Local SQLite + FTS5 knowledge base returning source citations.",
        ),
        AgentManifest(
            logical_id="voice-agent",
            runtime_id="runtime-voice-agent",
            display_name="Voice & Call Agent",
            role="voice",
            version="0.2.0",
            implemented=True,
            status=AgentStatus.ACTIVE,
            capabilities=[
                "speech_to_text_interface",
                "text_to_speech_windows_fallback",
                "voice_command_routing",
                "conversation_history",
                "gated_telephony_interface",
            ],
            permitted_tools=[
                "voice_transcribe",
                "voice_speak",
                "voice_process_command",
                "voice_make_call",
                "voice_answer_call",
            ],
            allowed_peers=["command-centre", "windows-executor"],
            notes="Local-first STT/TTS with text fallback; telephony strictly gated.",
        ),
    ]


class AgentRegistry:
    """Authoritative local catalog of Personal AI agents and implementation flags."""

    def __init__(self, store: SQLiteStore | None = None) -> None:
        self._lock = RLock()
        self._store = store
        self._agents: dict[str, AgentManifest] = {}
        for manifest in default_agent_manifests():
            self.register(manifest)

    def register(self, manifest: AgentManifest) -> None:
        with self._lock:
            if self._store is not None:
                cfg = self._store.get_agent_config(manifest.logical_id)
                if not cfg["enabled"] and manifest.status == AgentStatus.ACTIVE:
                    manifest = manifest.model_copy(update={"status": AgentStatus.DISABLED})
            self._agents[manifest.logical_id] = manifest
            if self._store is not None:
                self._store.upsert_agent_manifest(manifest)

    def get(self, logical_id: str) -> AgentManifest | None:
        with self._lock:
            return self._agents.get(logical_id)

    def list_all(self) -> list[AgentManifest]:
        with self._lock:
            return list(self._agents.values())

    def set_status(self, logical_id: str, status: AgentStatus) -> AgentManifest:
        with self._lock:
            current = self._agents.get(logical_id)
            if current is None:
                raise KeyError(f"Unknown agent '{logical_id}'")
            updated = current.model_copy(update={"status": status})
            self._agents[logical_id] = updated
            if self._store is not None:
                self._store.upsert_agent_manifest(updated)
                self._store.set_agent_config(
                    logical_id, enabled=(status == AgentStatus.ACTIVE)
                )
            return updated

    def set_enabled(self, logical_id: str, enabled: bool) -> AgentManifest:
        """Enable or disable an agent and persist the toggle state."""
        return self.set_status(logical_id, AgentStatus.ACTIVE if enabled else AgentStatus.DISABLED)

    def is_executable(self, logical_id: str) -> bool:
        with self._lock:
            m = self._agents.get(logical_id)
            return bool(m and m.implemented and m.status == AgentStatus.ACTIVE)
