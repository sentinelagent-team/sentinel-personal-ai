"""Tests for Knowledge Agent: TXT/MD/CSV/DOCX parsing, FTS5 search, citations, and gated delete."""

from __future__ import annotations

from pathlib import Path

import docx
import pytest

from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.integrations.computer.executor import WorkspaceBoundaryError
from personal_ai.schemas.tasks import ExecutionPlan, PlannedStep, TaskStatus


def _settings(tmp_path: Path) -> Settings:
    ws = (tmp_path / "workspaces").resolve()
    ws.mkdir(exist_ok=True)
    return Settings(
        base_dir=tmp_path,
        db_path=tmp_path / "kb_test.db",
        secrets_vault_path=tmp_path / "vault.json",
        allowed_workspaces=(ws,),
        operator_token="kb-op-token-1234",
        security_mode="mock",
        model_provider="mock",
    )


def test_knowledge_import_formats_dedup_citations_and_gated_delete(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    ws = settings.resolved_workspaces()[0]

    md_file = ws / "architecture.md"
    md_file.write_text(
        "# Security Overview\nSentinelAgent issues signed ExecutionGrants validated against canonical digests.\n",
        encoding="utf-8",
    )
    csv_file = ws / "metrics.csv"
    csv_file.write_text("module,coverage\ncomputer,96%\nknowledge,95%\n", encoding="utf-8")

    docx_file = ws / "design.docx"
    d = docx.Document()
    d.add_heading("Milestones", level=1)
    d.add_paragraph("Milestone 4 completes all six specialized Personal AI agents.")
    d.save(str(docx_file))

    outside = tmp_path / "secret.txt"
    outside.write_text("outside workspace", encoding="utf-8")

    centre = PersonalAICommandCentre(settings)

    # Out-of-workspace file blocked
    with pytest.raises(WorkspaceBoundaryError):
        centre.knowledge_store.import_file(path="../secret.txt")

    res_md = centre.knowledge_store.import_file(path="architecture.md", collection="project", tags=["security"])
    assert res_md["duplicate"] is False
    # SHA-256 duplicate detection prevents re-indexing identical content
    res_md_dup = centre.knowledge_store.import_file(path="architecture.md", collection="project")
    assert res_md_dup["duplicate"] is True
    assert res_md_dup["id"] == res_md["id"]

    res_csv = centre.knowledge_store.import_file(path="metrics.csv", collection="project")
    res_docx = centre.knowledge_store.import_file(path="design.docx", collection="project")
    assert res_csv["chunk_count"] >= 1
    assert res_docx["chunk_count"] >= 1

    # Grounded Q&A separates citations from assumptions
    ans_task = centre.submit_command("Search project knowledge for ExecutionGrants and Milestones", execute=True)
    assert ans_task.status == TaskStatus.COMPLETED
    out = ans_task.steps[0].output
    assert out["grounded"] is True
    assert len(out["citations"]) >= 1
    assert out["assumptions_and_gaps"]

    # Unmatched query admits insufficient evidence instead of guessing
    miss = centre.knowledge_store.answer_question("quantum_unicorn_protocol_999")
    assert miss["grounded"] is False
    assert miss["citations"] == []

    # Deleting document routes through SentinelAgent approval and removes FTS5 rows
    plan = ExecutionPlan(
        plan_id="plan-del-kb",
        command_text="Delete architecture doc",
        intent_summary="Delete knowledge document",
        selected_agent_id="knowledge-agent",
        steps=[
            PlannedStep(
                step_id="s1",
                step_index=0,
                title="Delete architecture document",
                agent_id="knowledge-agent",
                tool_name="knowledge_delete_document",
                operation="delete",
                target_resource=res_md["id"],
                arguments={"doc_id": res_md["id"]},
                requires_approval=True,
            )
        ],
    )
    del_task = centre.task_manager.create_task(command_text="Delete doc", plan=plan)
    paused = centre.orchestrator.run_task(del_task.id, execute=True)
    assert paused.status == TaskStatus.AWAITING_APPROVAL
    _, done = centre.approve_request(paused.approvals[0].id, approve=True)
    assert done is not None and done.status == TaskStatus.COMPLETED
    assert centre.knowledge_store.search("ExecutionGrants") == []
    centre.close()
