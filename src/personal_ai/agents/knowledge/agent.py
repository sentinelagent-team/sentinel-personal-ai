"""Knowledge Agent managing document ingestion, FTS5 search, and citation-grounded Q&A."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from personal_ai.agents.base.agent import BaseAgent, verify_and_redeem_step
from personal_ai.integrations.knowledge.store import KnowledgeStore
from personal_ai.schemas.agents import AgentManifest, ToolExecutionResult
from personal_ai.schemas.security import ExecutionGrant, GrantRedeemResult
from personal_ai.schemas.tasks import PlannedStep


class KnowledgeAgent(BaseAgent):
    """Maintains and queries the local FTS5 knowledge base with strict source citations."""

    def __init__(
        self,
        manifest: AgentManifest,
        store: KnowledgeStore,
        *,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self.manifest = manifest
        self.store = store
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def execute_step(
        self,
        step: PlannedStep,
        *,
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 15.0,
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
            if step.tool_name == "knowledge_import_text":
                doc = self.store.import_text(
                    title=str(args.get("title") or step.target_resource or "Note"),
                    content=str(args.get("content", "")),
                    collection=str(args.get("collection", "general")),
                    tags=list(args.get("tags", [])),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=doc,
                    verification_detail={"doc_id": doc["id"], "duplicate": doc["duplicate"]},
                )
            if step.tool_name == "knowledge_import_file":
                doc = self.store.import_file(
                    path=str(args.get("path") or step.target_resource or ""),
                    title=args.get("title"),
                    collection=str(args.get("collection", "general")),
                    tags=list(args.get("tags", [])),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=doc,
                    verification_detail={"doc_id": doc["id"], "duplicate": doc["duplicate"]},
                )
            if step.tool_name == "knowledge_search":
                hits = self.store.search(
                    query=str(args.get("query") or step.target_resource or ""),
                    limit=int(args.get("limit", 8)),
                    collection=args.get("collection"),
                    tag=args.get("tag"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"hits": hits, "count": len(hits)},
                    verification_detail={"count": len(hits)},
                )
            if step.tool_name == "knowledge_answer":
                ans = self.store.answer_question(
                    question=str(args.get("question") or args.get("query") or step.target_resource or ""),
                    collection=args.get("collection"),
                    limit=int(args.get("limit", 5)),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=ans,
                    verification_detail={"grounded": ans["grounded"], "citations": len(ans["citations"])},
                )
            if step.tool_name == "knowledge_summarize_doc":
                doc_id = str(args.get("doc_id") or step.target_resource or "")
                summary = self.store.summarize_document(doc_id)
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output=summary,
                    verification_detail={"doc_id": doc_id},
                )
            if step.tool_name == "knowledge_list":
                docs = self.store.list_documents(
                    collection=args.get("collection"),
                    tag=args.get("tag"),
                )
                return ToolExecutionResult(
                    success=True,
                    verified=True,
                    tool_id=step.tool_name,
                    output={"documents": docs, "count": len(docs)},
                    verification_detail={"count": len(docs)},
                )
            if step.tool_name == "knowledge_delete_document":
                doc_id = str(args.get("doc_id") or step.target_resource or "")
                deleted = self.store.delete_document(doc_id)
                return ToolExecutionResult(
                    success=deleted,
                    verified=deleted,
                    tool_id=step.tool_name,
                    output={"deleted": deleted, "doc_id": doc_id},
                    error_message=None if deleted else f"Document '{doc_id}' not found",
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
            error_message=f"Unsupported KnowledgeAgent tool '{step.tool_name}'",
        )
