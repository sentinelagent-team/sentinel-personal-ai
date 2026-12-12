"""Local SQLite + FTS5 knowledge base supporting TXT, MD, CSV, PDF, and DOCX."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from pathlib import Path
from typing import Any

from personal_ai.database.sqlite_store import SQLiteStore, utc_now_iso
from personal_ai.integrations.computer.executor import validate_workspace_path


def _fts_query_tokens(query: str) -> str:
    tokens = [t for t in re.findall(r"[A-Za-z0-9_]{2,}", query or "") if t.upper() not in {"AND", "OR", "NOT", "NEAR"}]
    if not tokens:
        return ""
    return " OR ".join(f'"{t}"' for t in tokens[:12])


def _chunk_sections(raw_sections: list[tuple[str, str]], *, max_chars: int = 850) -> list[tuple[str, str]]:
    chunks: list[tuple[str, str]] = []
    for section_label, text in raw_sections:
        cleaned = (text or "").strip()
        if not cleaned:
            continue
        if len(cleaned) <= max_chars:
            chunks.append((section_label, cleaned))
            continue
        paragraphs = [p.strip() for p in re.split(r"\n{2,}", cleaned) if p.strip()]
        buf = ""
        part = 1
        for para in paragraphs:
            if len(para) > max_chars:
                if buf:
                    chunks.append((f"{section_label} (Part {part})", buf))
                    part += 1
                    buf = ""
                for idx in range(0, len(para), max_chars):
                    chunks.append((f"{section_label} (Part {part})", para[idx : idx + max_chars]))
                    part += 1
            elif len(buf) + len(para) + 2 <= max_chars:
                buf = f"{buf}\n\n{para}".strip() if buf else para
            else:
                chunks.append((f"{section_label} (Part {part})" if part > 1 else section_label, buf))
                part += 1
                buf = para
        if buf:
            chunks.append((f"{section_label} (Part {part})" if part > 1 else section_label, buf))
    return chunks


def _split_markdown_or_text(text: str) -> list[tuple[str, str]]:
    lines = text.splitlines()
    sections: list[tuple[str, str]] = []
    current_label = "Section 1"
    buf: list[str] = []
    sec_num = 1
    for line in lines:
        m = re.match(r"^(#{1,6})\s+(.+)$", line.strip())
        if m:
            if any(x.strip() for x in buf):
                sections.append((current_label, "\n".join(buf)))
                buf = []
                sec_num += 1
            current_label = f"Section: {m.group(2).strip()}"
        else:
            buf.append(line)
    if any(x.strip() for x in buf):
        sections.append((current_label or f"Section {sec_num}", "\n".join(buf)))
    return _chunk_sections(sections or [("Section 1", text)])


def _extract_file_sections(path: Path) -> tuple[str, str, list[tuple[str, str]]]:
    """Return (file_type, full_text, [(page_or_section, chunk_text), ...])."""
    ext = path.suffix.lower()
    if ext in {".txt", ".md", ".markdown", ".log", ".json", ".py", ".yaml", ".yml"}:
        text = path.read_text(encoding="utf-8", errors="replace")
        return ext.lstrip(".") or "txt", text, _split_markdown_or_text(text)

    if ext == ".csv":
        raw = path.read_text(encoding="utf-8", errors="replace")
        reader = list(csv.reader(io.StringIO(raw)))
        if not reader:
            return "csv", "", []
        headers = reader[0]
        rows = reader[1:]
        formatted_lines = [", ".join(headers)]
        sections: list[tuple[str, str]] = []
        batch_size = 20
        for start in range(0, max(1, len(rows)), batch_size):
            batch = rows[start : start + batch_size]
            lines = []
            for idx, r in enumerate(batch, start=start + 1):
                pairs = [f"{headers[i] if i < len(headers) else f'col{i+1}'}: {val}" for i, val in enumerate(r)]
                line = f"Row {idx}: " + "; ".join(pairs)
                lines.append(line)
                formatted_lines.append(line)
            if lines:
                sections.append((f"Rows {start + 1}-{start + len(batch)}", "\n".join(lines)))
        if not sections:
            sections.append(("Header", ", ".join(headers)))
        return "csv", "\n".join(formatted_lines), _chunk_sections(sections)

    if ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(str(path))
        sections = []
        all_pages: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            page_text = (page.extract_text() or "").strip()
            if page_text:
                sections.append((f"Page {idx}", page_text))
                all_pages.append(f"[Page {idx}]\n{page_text}")
        return "pdf", "\n\n".join(all_pages), _chunk_sections(sections)

    if ext == ".docx":
        import docx

        doc = docx.Document(str(path))
        sections: list[tuple[str, str]] = []
        current_label = "Document Body"
        buf: list[str] = []
        for para in doc.paragraphs:
            txt = para.text.strip()
            if not txt:
                continue
            style_name = (para.style.name if para.style else "") or ""
            if style_name.lower().startswith("heading"):
                if buf:
                    sections.append((current_label, "\n".join(buf)))
                    buf = []
                current_label = f"Section: {txt}"
            else:
                buf.append(txt)
        if buf:
            sections.append((current_label, "\n".join(buf)))
        for t_idx, table in enumerate(doc.tables, start=1):
            t_rows = [" | ".join(cell.text.strip() for cell in row.cells) for row in table.rows]
            t_txt = "\n".join(r for r in t_rows if r.strip())
            if t_txt:
                sections.append((f"Table {t_idx}", t_txt))
        full_text = "\n\n".join(f"[{lbl}]\n{body}" for lbl, body in sections)
        return "docx", full_text, _chunk_sections(sections)

    raise ValueError(f"Unsupported knowledge file format '{ext}'. Supported: .txt, .md, .csv, .pdf, .docx")


class KnowledgeStore:
    """Thread-safe local knowledge base backed by SQLite and FTS5."""

    def __init__(
        self,
        store: SQLiteStore,
        *,
        allowed_workspaces: tuple[Path, ...] = (),
    ) -> None:
        self._store = store
        self._allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)

    def import_text(
        self,
        *,
        title: str,
        content: str,
        collection: str = "general",
        tags: list[str] | None = None,
        source_path: str | None = None,
        file_type: str = "note",
        sections: list[tuple[str, str]] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized = (content or "").strip()
        if not normalized:
            raise ValueError("Cannot import empty knowledge content")
        content_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

        with self._store.lock:
            existing = self._store.connection.execute(
                "SELECT id, title, collection, file_type, chunk_count, created_at FROM knowledge_documents WHERE content_hash = ?",
                (content_hash,),
            ).fetchone()
            if existing is not None:
                return {
                    "id": existing["id"],
                    "title": existing["title"],
                    "collection": existing["collection"],
                    "file_type": existing["file_type"],
                    "content_hash": content_hash,
                    "chunk_count": existing["chunk_count"],
                    "duplicate": True,
                    "created_at": existing["created_at"],
                }

        chunk_list = sections if sections is not None else _split_markdown_or_text(normalized)
        if not chunk_list:
            chunk_list = [("Section 1", normalized)]

        doc_id = f"doc-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        clean_tags = sorted({str(t).strip().lower() for t in (tags or []) if str(t).strip()})
        clean_collection = (collection or "general").strip() or "general"

        with self._store.lock, self._store.connection:
            self._store.connection.execute(
                """
                INSERT INTO knowledge_documents (
                    id, title, collection, source_path, file_type, content_hash,
                    content_text, metadata_json, tags_json, chunk_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    title.strip() or "Untitled Document",
                    clean_collection,
                    source_path,
                    file_type,
                    content_hash,
                    normalized,
                    json.dumps(metadata or {}),
                    json.dumps(clean_tags),
                    len(chunk_list),
                    now,
                    now,
                ),
            )
            for idx, (section_label, chunk_text) in enumerate(chunk_list):
                chunk_id = f"chk-{doc_id[4:]}-{idx}"
                self._store.connection.execute(
                    """
                    INSERT INTO knowledge_chunks (id, doc_id, chunk_index, page_or_section, content)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (chunk_id, doc_id, idx, section_label, chunk_text),
                )
                if self._store.fts5_enabled:
                    self._store.connection.execute(
                        """
                        INSERT INTO knowledge_chunks_fts (chunk_id, doc_id, title, page_or_section, content)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (chunk_id, doc_id, title.strip() or "Untitled Document", section_label, chunk_text),
                    )
        return {
            "id": doc_id,
            "title": title.strip() or "Untitled Document",
            "collection": clean_collection,
            "file_type": file_type,
            "tags": clean_tags,
            "content_hash": content_hash,
            "chunk_count": len(chunk_list),
            "duplicate": False,
            "created_at": now,
        }

    def import_file(
        self,
        *,
        path: str,
        title: str | None = None,
        collection: str = "general",
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        _, resolved = validate_workspace_path(path, self._allowed_workspaces)
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"Knowledge source file does not exist: {resolved}")
        file_type, full_text, sections = _extract_file_sections(resolved)
        return self.import_text(
            title=title or resolved.name,
            content=full_text,
            collection=collection,
            tags=tags,
            source_path=str(resolved),
            file_type=file_type,
            sections=sections,
            metadata={"filename": resolved.name, "size_bytes": resolved.stat().st_size},
        )

    def list_documents(
        self,
        *,
        collection: str | None = None,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT id, title, collection, source_path, file_type, content_hash, tags_json, chunk_count, created_at, updated_at FROM knowledge_documents"
        params: list[Any] = []
        if collection:
            query += " WHERE collection = ?"
            params.append(collection)
        query += " ORDER BY created_at DESC"
        with self._store.lock:
            rows = self._store.connection.execute(query, params).fetchall()
        docs: list[dict[str, Any]] = []
        for row in rows:
            d = dict(row)
            d["tags"] = json.loads(d.pop("tags_json", "[]"))
            if tag and tag.strip().lower() not in d["tags"]:
                continue
            docs.append(d)
        return docs

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        with self._store.lock:
            row = self._store.connection.execute(
                "SELECT * FROM knowledge_documents WHERE id = ?", (doc_id,)
            ).fetchone()
            if row is None:
                return None
            chunks = self._store.connection.execute(
                "SELECT id, chunk_index, page_or_section, content FROM knowledge_chunks WHERE doc_id = ? ORDER BY chunk_index ASC",
                (doc_id,),
            ).fetchall()
        doc = dict(row)
        doc["tags"] = json.loads(doc.pop("tags_json", "[]"))
        doc["metadata"] = json.loads(doc.pop("metadata_json", "{}"))
        doc["chunks"] = [dict(c) for c in chunks]
        return doc

    def delete_document(self, doc_id: str) -> bool:
        with self._store.lock, self._store.connection:
            if self._store.fts5_enabled:
                self._store.connection.execute(
                    "DELETE FROM knowledge_chunks_fts WHERE doc_id = ?", (doc_id,)
                )
            cur = self._store.connection.execute(
                "DELETE FROM knowledge_documents WHERE id = ?", (doc_id,)
            )
            return cur.rowcount > 0

    def search(
        self,
        query: str,
        *,
        limit: int = 8,
        collection: str | None = None,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        fts_expr = _fts_query_tokens(query)
        results: list[dict[str, Any]] = []
        with self._store.lock:
            if self._store.fts5_enabled and fts_expr:
                sql = """
                    SELECT
                        f.chunk_id, f.doc_id, f.title, f.page_or_section, f.content,
                        d.collection, d.file_type, d.source_path, d.tags_json,
                        bm25(knowledge_chunks_fts) AS rank
                    FROM knowledge_chunks_fts f
                    JOIN knowledge_documents d ON d.id = f.doc_id
                    WHERE knowledge_chunks_fts MATCH ?
                """
                params: list[Any] = [fts_expr]
                if collection:
                    sql += " AND d.collection = ?"
                    params.append(collection)
                sql += " ORDER BY rank ASC LIMIT ?"
                params.append(max(1, limit * 2))
                try:
                    rows = self._store.connection.execute(sql, params).fetchall()
                except Exception:
                    rows = []
            else:
                rows = []

            if not rows and (query or "").strip():
                like_term = f"%{(query or '').strip()}%"
                sql = """
                    SELECT
                        c.id AS chunk_id, c.doc_id, d.title, c.page_or_section, c.content,
                        d.collection, d.file_type, d.source_path, d.tags_json,
                        0.0 AS rank
                    FROM knowledge_chunks c
                    JOIN knowledge_documents d ON d.id = c.doc_id
                    WHERE (c.content LIKE ? OR d.title LIKE ?)
                """
                params = [like_term, like_term]
                if collection:
                    sql += " AND d.collection = ?"
                    params.append(collection)
                sql += " LIMIT ?"
                params.append(max(1, limit * 2))
                rows = self._store.connection.execute(sql, params).fetchall()

        for row in rows:
            item = dict(row)
            tags_list = json.loads(item.pop("tags_json", "[]"))
            if tag and tag.strip().lower() not in tags_list:
                continue
            item["tags"] = tags_list
            results.append(item)
            if len(results) >= limit:
                break
        return results

    def answer_question(
        self,
        question: str,
        *,
        collection: str | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        """Ground Q&A strictly in retrieved chunks, separating retrieved facts from assumptions."""
        hits = self.search(question, limit=limit, collection=collection)
        if not hits:
            return {
                "question": question,
                "grounded": False,
                "retrieved_facts": [],
                "citations": [],
                "assumptions_and_gaps": [
                    "No indexed documents matched this query. Import relevant project notes, PDFs, or DOCX files before answering."
                ],
                "answer_text": "Insufficient evidence in the local knowledge base to answer this question without guessing.",
                "report_markdown": (
                    f"# Grounded Knowledge Report\n\n**Query:** {question}\n\n"
                    "## Retrieved Facts\nNo matching records found in indexed documents.\n\n"
                    "## Gaps & Assumptions\nAdditional source documents need to be imported."
                ),
            }

        citations: list[dict[str, Any]] = []
        facts: list[str] = []
        md_lines = [
            "# Project Knowledge Report",
            "",
            f"**Query:** {question}",
            f"**Generated At:** {utc_now_iso()}",
            "",
            "## Retrieved Facts & Citations",
        ]
        for idx, hit in enumerate(hits, start=1):
            excerpt = hit["content"].strip().replace("\n", " ")
            if len(excerpt) > 280:
                excerpt = excerpt[:277] + "..."
            cite = {
                "index": idx,
                "doc_id": hit["doc_id"],
                "title": hit["title"],
                "chunk_id": hit["chunk_id"],
                "page_or_section": hit["page_or_section"],
                "collection": hit["collection"],
                "excerpt": excerpt,
            }
            citations.append(cite)
            fact_line = f"[{idx}] ({hit['title']} — {hit['page_or_section']}): {excerpt}"
            facts.append(fact_line)
            md_lines.append(f"- {fact_line}")

        gaps = [
            "Statements above reflect verbatim excerpts from the indexed local documents.",
            "Any synthesis or next actions outside those citations require human verification.",
        ]
        md_lines.extend(["", "## Assumptions & Verification Notes"])
        for g in gaps:
            md_lines.append(f"- {g}")

        return {
            "question": question,
            "grounded": True,
            "retrieved_facts": facts,
            "citations": citations,
            "assumptions_and_gaps": gaps,
            "answer_text": "\n".join(facts),
            "report_markdown": "\n".join(md_lines),
        }

    def summarize_document(self, doc_id: str) -> dict[str, Any]:
        doc = self.get_document(doc_id)
        if doc is None:
            raise KeyError(f"Unknown document '{doc_id}'")
        chunks = doc.get("chunks", [])
        key_points = []
        for c in chunks[:5]:
            snippet = c["content"].strip().replace("\n", " ")
            if len(snippet) > 220:
                snippet = snippet[:217] + "..."
            key_points.append({"section": c["page_or_section"], "excerpt": snippet})
        return {
            "doc_id": doc["id"],
            "title": doc["title"],
            "collection": doc["collection"],
            "file_type": doc["file_type"],
            "chunk_count": len(chunks),
            "tags": doc["tags"],
            "key_sections": key_points,
        }
