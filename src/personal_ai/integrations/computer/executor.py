"""Restricted Windows workspace executor enforcing path boundaries, grant redemption, and clean test env."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from personal_ai.schemas.agents import ToolExecutionResult
from personal_ai.schemas.security import (
    ExecutionGrant,
    GrantRedeemResult,
    build_step_digest_payload,
    compute_canonical_digest,
)
from personal_ai.security.redaction import redact_text

MAX_OUTPUT_CHARS = 32_768
MAX_READ_CHARS = 65_536

# Heuristic pre-flight screen for high-risk shell idioms.
# IMPORTANT: A string regex denylist is NOT a security sandbox; real safety relies on
# operator Ed25519 approval, SentinelAgent authorization, sanitized env, and timeouts.
_DANGEROUS_PS_PATTERNS = (
    re.compile(r"\b(iex|invoke-expression|invoke-webrequest|iwr|curl|wget|start-bitstransfer)\b", re.I),
    re.compile(r"\s-(?:enc|encodedcommand)\b", re.I),
    re.compile(r"\bremove-item\b", re.I),
    re.compile(r"\bformat-volume\b", re.I),
)


class WorkspaceBoundaryError(PermissionError):
    """Raised when a path attempts to escape authorized workspaces or uses unsafe Windows constructs."""


def _assert_tree_no_reparse_links(path: Path) -> None:
    """Reject any symlink or NTFS junction inside a directory tree before copy/move."""
    if _is_reparse_or_link(path):
        raise WorkspaceBoundaryError(f"Symlink or Windows junction rejected: {path}")
    if path.is_dir():
        for root_dir, dirnames, filenames in os.walk(path, followlinks=False):
            base = Path(root_dir)
            for name in (*dirnames, *filenames):
                child = base / name
                if _is_reparse_or_link(child):
                    raise WorkspaceBoundaryError(
                        f"Nested symlink or Windows junction rejected inside directory: {child}"
                    )


def _is_reparse_or_link(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions/reparse points."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def validate_workspace_path(
    raw_path: str,
    allowed_workspaces: tuple[Path, ...],
) -> tuple[Path, Path]:
    """Validate raw_path stays strictly inside one authorized workspace without junctions/symlinks/ADS."""
    if not raw_path or not isinstance(raw_path, str):
        raise WorkspaceBoundaryError("Path must be a non-empty string")
    if "\x00" in raw_path:
        raise WorkspaceBoundaryError("Null byte not permitted in path")
    if not allowed_workspaces:
        raise WorkspaceBoundaryError("No authorized workspaces configured")

    stripped = raw_path.strip()
    if stripped.startswith("\\\\") or stripped.startswith("//"):
        raise WorkspaceBoundaryError("UNC and Windows device paths are forbidden")

    # Reject NTFS Alternate Data Streams and drive-relative paths like C:foo.txt
    if ":" in stripped:
        if len(stripped) >= 3 and stripped[1] == ":" and stripped[2] in ("\\", "/") and stripped[0].isalpha():
            rest = stripped[3:]
            if ":" in rest:
                raise WorkspaceBoundaryError("NTFS alternate data streams are forbidden")
        else:
            raise WorkspaceBoundaryError("Drive-relative paths and NTFS streams are forbidden")

    candidate_input = Path(stripped)
    matched_root: Path | None = None
    target: Path | None = None

    normalized_roots = [ws.resolve() for ws in allowed_workspaces]
    for root in normalized_roots:
        if _is_reparse_or_link(root):
            continue
        if not candidate_input.is_absolute():
            candidate = Path(os.path.abspath(root / candidate_input))
        else:
            candidate = Path(os.path.abspath(candidate_input))

        try:
            rel = candidate.relative_to(root)
        except ValueError:
            continue

        # Walk every intermediate component from root down to target to catch junctions/symlinks
        cur = root
        if _is_reparse_or_link(cur):
            raise WorkspaceBoundaryError(f"Workspace root is a reparse point/link: {cur}")
        for part in rel.parts:
            cur = cur / part
            if cur.exists() and _is_reparse_or_link(cur):
                raise WorkspaceBoundaryError(f"Symlink or Windows junction rejected: {cur}")

        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise WorkspaceBoundaryError(f"Resolved path escapes workspace root: {resolved}") from exc

        matched_root = root
        target = resolved
        break

    if matched_root is None or target is None:
        raise WorkspaceBoundaryError(f"Path '{raw_path}' is outside all authorized workspaces")

    return matched_root, target


def resolve_step_paths_and_digest(
    *,
    tool_name: str,
    operation: str,
    target_resource: str | None,
    arguments: Mapping[str, Any],
    allowed_workspaces: tuple[Path, ...],
) -> tuple[dict[str, Any], str, str | None, str | None]:
    """Resolve/validate any workspace paths and build identical canonical digest for auth and redeem."""
    ws_root: str | None = None
    resolved_dest: str | None = None
    source_ws: str | None = None
    source_resolved: str | None = None

    if allowed_workspaces:
        if tool_name in {"move_path", "copy_path"}:
            src_raw = (
                arguments.get("source_path")
                if arguments.get("source_path") is not None
                else arguments.get("source")
            )
            dst_raw = (
                arguments.get("dest_path")
                if arguments.get("dest_path") is not None
                else arguments.get("destination")
            )
            if src_raw is None or dst_raw is None:
                raise WorkspaceBoundaryError(f"{tool_name} requires both source and destination paths")
            s_root, s_target = validate_workspace_path(str(src_raw), allowed_workspaces)
            d_root, d_target = validate_workspace_path(str(dst_raw), allowed_workspaces)
            source_ws = str(s_root)
            source_resolved = str(s_target)
            ws_root = str(d_root)
            resolved_dest = str(d_target)
        elif tool_name == "email_download_attachment":
            dst_raw = (
                arguments.get("destination")
                if arguments.get("destination") is not None
                else (arguments.get("dest_path") or arguments.get("path"))
            )
            if dst_raw is None:
                raise WorkspaceBoundaryError("email_download_attachment requires destination path")
            d_root, d_target = validate_workspace_path(str(dst_raw), allowed_workspaces)
            ws_root = str(d_root)
            resolved_dest = str(d_target)
        elif tool_name in {"voice_transcribe", "voice_process_command"}:
            audio_raw = arguments.get("audio_path")
            if audio_raw is not None:
                a_root, a_target = validate_workspace_path(str(audio_raw), allowed_workspaces)
                ws_root = str(a_root)
                resolved_dest = str(a_target)
        elif "path" in arguments and arguments["path"] is not None:
            root, target = validate_workspace_path(str(arguments["path"]), allowed_workspaces)
            ws_root = str(root)
            resolved_dest = str(target)

    payload = build_step_digest_payload(
        tool_name=tool_name,
        operation=operation,
        target_resource=target_resource,
        arguments=arguments,
        workspace=ws_root,
        destination=resolved_dest,
        source_workspace=source_ws,
        source_resolved=source_resolved,
    )
    return payload, compute_canonical_digest(payload), ws_root, resolved_dest


def build_sanitized_subprocess_env(project_root: Path, *, extra_pythonpath: Path | None = None) -> dict[str, str]:
    """Build a minimal environment for child processes with all secrets stripped."""
    safe_keys = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "TEMP", "TMP", "SystemDrive")
    env: dict[str, str] = {}
    for k in safe_keys:
        val = os.environ.get(k)
        if val:
            env[k] = val
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    if extra_pythonpath is not None and extra_pythonpath.exists():
        env["PYTHONPATH"] = str(extra_pythonpath)
    return env


class WindowsWorkspaceExecutor:
    """Executes authorized Computer Agent operations after atomic SentinelAgent grant redemption."""

    def __init__(
        self,
        *,
        allowed_workspaces: tuple[Path, ...],
        allowed_apps: tuple[str, ...],
        app_launcher_override: Callable[[str, list[str]], dict[str, Any]] | None = None,
    ) -> None:
        self.allowed_workspaces = tuple(ws.resolve() for ws in allowed_workspaces)
        for ws in self.allowed_workspaces:
            ws.mkdir(parents=True, exist_ok=True)
        self.allowed_apps = tuple(a.lower() for a in allowed_apps)
        self._app_launcher_override = app_launcher_override

    def execute_tool(
        self,
        *,
        tool_name: str,
        operation: str,
        target_resource: str | None,
        arguments: dict[str, Any],
        grant: ExecutionGrant | None,
        redeem_fn: Callable[..., GrantRedeemResult],
        timeout_sec: float = 20.0,
    ) -> ToolExecutionResult:
        started = time.perf_counter()

        # Grant redemption is mandatory before any side effect
        if grant is None:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message="Missing SentinelAgent ExecutionGrant (fail-closed)",
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        try:
            use_workspaces = (
                self.allowed_workspaces
                if (
                    grant.workspace is not None
                    or tool_name in {"move_path", "copy_path"}
                )
                else ()
            )
            _, actual_digest, resolved_workspace, resolved_destination = resolve_step_paths_and_digest(
                tool_name=tool_name,
                operation=operation,
                target_resource=target_resource,
                arguments=arguments,
                allowed_workspaces=use_workspaces,
            )
        except WorkspaceBoundaryError as exc:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"Workspace boundary blocked: {exc}",
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        if grant.workspace is not None:
            if resolved_workspace is None:
                resolved_workspace = grant.workspace
                resolved_destination = grant.destination
            elif resolved_workspace != grant.workspace:
                return ToolExecutionResult(
                    success=False,
                    verified=False,
                    tool_id=tool_name,
                    error_message="Workspace mismatch against SentinelAgent grant",
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
            if grant.destination is not None and resolved_destination != grant.destination:
                return ToolExecutionResult(
                    success=False,
                    verified=False,
                    tool_id=tool_name,
                    error_message="Destination mismatch against SentinelAgent grant",
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )

        try:
            redemption = redeem_fn(
                grant,
                actual_digest,
                workspace=resolved_workspace,
                destination=resolved_destination,
            )
        except TypeError:
            # Backward-compatibility with 2-arg callables
            redemption = redeem_fn(grant, actual_digest)
        if not redemption.redeemed:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"Grant redemption rejected: {redemption.reason}",
                duration_ms=int((time.perf_counter() - started) * 1000),
            )

        try:
            if tool_name == "list_workspace":
                result = self._list_workspace(arguments)
            elif tool_name == "create_directory":
                result = self._create_directory(arguments)
            elif tool_name == "write_file":
                result = self._write_file(arguments)
            elif tool_name == "read_file":
                result = self._read_file(arguments)
            elif tool_name == "edit_file":
                result = self._edit_file(arguments)
            elif tool_name == "move_path":
                result = self._move_path(arguments)
            elif tool_name == "copy_path":
                result = self._copy_path(arguments)
            elif tool_name == "search_files":
                result = self._search_files(arguments)
            elif tool_name == "inspect_project":
                result = self._inspect_project(arguments)
            elif tool_name == "scaffold_project":
                result = self._scaffold_project(arguments)
            elif tool_name == "delete_file":
                result = self._delete_file(arguments)
            elif tool_name == "run_tests":
                result = self._run_tests(arguments, timeout_sec=timeout_sec)
            elif tool_name == "launch_app":
                result = self._launch_app(arguments)
            elif tool_name == "search_docs":
                result = self._search_docs(arguments)
            elif tool_name == "run_powershell":
                result = self._run_powershell(arguments, timeout_sec=timeout_sec)
            else:
                result = ToolExecutionResult(
                    success=False,
                    verified=False,
                    tool_id=tool_name,
                    error_message=f"Unsupported tool '{tool_name}'",
                )
        except WorkspaceBoundaryError as exc:
            result = ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"Workspace boundary blocked: {exc}",
            )
        except Exception as exc:
            result = ToolExecutionResult(
                success=False,
                verified=False,
                tool_id=tool_name,
                error_message=f"{type(exc).__name__}: {exc}",
            )

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return result.model_copy(update={"duration_ms": elapsed_ms})

    def _list_workspace(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args.get("path", "."))
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        if not target.exists():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="list_workspace",
                error_message=f"Directory does not exist: {target.relative_to(root)}",
            )
        entries = sorted(
            [
                {
                    "name": p.name,
                    "is_dir": p.is_dir(),
                    "size_bytes": p.stat().st_size if p.is_file() else 0,
                }
                for p in target.iterdir()
                if not _is_reparse_or_link(p)
            ],
            key=lambda x: (not x["is_dir"], x["name"]),
        )
        return ToolExecutionResult(
            success=True,
            verified=True,
            tool_id="list_workspace",
            output={"root": str(root), "entries": entries},
            verification_detail={"entry_count": len(entries)},
        )

    def _create_directory(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args["path"])
        exist_ok = bool(args.get("exist_ok", False))
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        if target.exists() and not exist_ok:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="create_directory",
                error_message=f"Destination already exists: {target}",
                verification_detail={"already_exists": True, "newly_created": False},
            )
        target.mkdir(parents=True, exist_ok=exist_ok)
        # Re-validate after creation
        _, verified_target = validate_workspace_path(str(target), (root,))
        exists = verified_target.is_dir() and not _is_reparse_or_link(verified_target)
        return ToolExecutionResult(
            success=exists,
            verified=exists,
            tool_id="create_directory",
            output={
                "created_path": str(verified_target),
                "workspace": str(root),
                "relative_path": str(verified_target.relative_to(root)),
            },
            verification_detail={"is_dir": exists, "newly_created": True},
        )

    def _write_file(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args["path"])
        content = str(args.get("content", ""))
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-check boundary before opening file
        _, verified_target = validate_workspace_path(str(target), (root,))
        verified_target.write_text(content, encoding="utf-8")
        written_text = verified_target.read_text(encoding="utf-8")
        digest_match = compute_canonical_digest(written_text) == compute_canonical_digest(content)
        return ToolExecutionResult(
            success=digest_match,
            verified=digest_match,
            tool_id="write_file",
            output={
                "path": str(verified_target),
                "relative_path": str(verified_target.relative_to(root)),
                "bytes_written": len(content.encode("utf-8")),
            },
            verification_detail={"exists": verified_target.is_file(), "content_verified": digest_match},
        )

    def _read_file(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args["path"])
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        if not target.is_file():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="read_file",
                error_message=f"File not found: {target.relative_to(root)}",
            )
        text = target.read_text(encoding="utf-8", errors="replace")[:MAX_READ_CHARS]
        return ToolExecutionResult(
            success=True,
            verified=True,
            tool_id="read_file",
            output={"path": str(target), "content": text},
            verification_detail={"length": len(text)},
        )

    def _delete_file(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args["path"])
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        if not target.exists():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="delete_file",
                error_message=f"Target does not exist: {target.relative_to(root)}",
            )
        if target.is_dir():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="delete_file",
                error_message="Recursive directory deletion is blocked by executor policy",
            )
        target.unlink()
        removed = not target.exists()
        return ToolExecutionResult(
            success=removed,
            verified=removed,
            tool_id="delete_file",
            output={"deleted_path": str(target)},
            verification_detail={"removed": removed},
        )

    def _run_tests(self, args: dict[str, Any], *, timeout_sec: float) -> ToolExecutionResult:
        raw_proj = str(args.get("project_path", "."))
        root, proj_dir = validate_workspace_path(raw_proj, self.allowed_workspaces)
        if not proj_dir.is_dir():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="run_tests",
                error_message=f"Project directory not found: {proj_dir}",
            )

        src_dir = proj_dir / "src"
        env = build_sanitized_subprocess_env(proj_dir, extra_pythonpath=src_dir if src_dir.is_dir() else None)
        cmd = [sys.executable, "-m", "pytest", "-q"]
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        proc = subprocess.Popen(
            cmd,
            cwd=str(proj_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creationflags,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_sec)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            self._terminate_process_tree(proc)
            stdout, stderr = proc.communicate()

        stdout = (stdout or "")[:MAX_OUTPUT_CHARS]
        stderr = (stderr or "")[:MAX_OUTPUT_CHARS]
        passed = (not timed_out) and (proc.returncode == 0)
        return ToolExecutionResult(
            success=passed,
            verified=passed,
            tool_id="run_tests",
            output={
                "project_dir": str(proj_dir.relative_to(root)),
                "returncode": proc.returncode,
                "timed_out": timed_out,
                "stdout": stdout,
                "stderr": stderr,
            },
            verification_detail={"pytest_exit_code": proc.returncode, "timed_out": timed_out},
            error_message=None if passed else (f"pytest failed (exit={proc.returncode}, timed_out={timed_out})"),
        )

    def _terminate_process_tree(self, proc: subprocess.Popen[str]) -> None:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
        else:
            proc.kill()

    def _launch_app(self, args: dict[str, Any]) -> ToolExecutionResult:
        app_name = str(args.get("app", "")).strip().lower()
        if not app_name or app_name not in self.allowed_apps:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="launch_app",
                error_message=f"Application '{app_name}' is not in allowed_apps {self.allowed_apps}",
            )

        launch_args: list[str] = []
        rel_ws = args.get("workspace_rel_path")
        if rel_ws:
            _, target = validate_workspace_path(str(rel_ws), self.allowed_workspaces)
            launch_args.append(str(target))

        if self._app_launcher_override is not None:
            info = self._app_launcher_override(app_name, launch_args)
            launched = bool(info.get("launched", False))
            return ToolExecutionResult(
                success=launched,
                verified=launched,
                tool_id="launch_app",
                output=info,
                verification_detail={"launched": launched, "mode": "override"},
                error_message=info.get("error"),
            )

        exe_map = {
            "notepad": "notepad.exe",
            "code": "code.cmd" if os.name == "nt" else "code",
            "antigravity": "antigravity.cmd" if os.name == "nt" else "antigravity",
        }
        binary = exe_map.get(app_name, app_name)
        resolved = shutil.which(binary) or shutil.which(app_name)
        if not resolved:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="launch_app",
                error_message=f"Allowlisted application '{app_name}' executable was not found on PATH",
            )

        proc = subprocess.Popen(
            [resolved, *launch_args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=build_sanitized_subprocess_env(self.allowed_workspaces[0]),
        )
        return ToolExecutionResult(
            success=True,
            verified=proc.pid > 0,
            tool_id="launch_app",
            output={"app": app_name, "executable": resolved, "pid": proc.pid, "args": launch_args},
            verification_detail={"pid": proc.pid},
        )

    def _search_docs(self, args: dict[str, Any]) -> ToolExecutionResult:
        query = str(args.get("query", "")).strip()
        if not query:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="search_docs",
                error_message="query must be non-empty",
            )
        terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query) if len(t) >= 3]
        matches: list[dict[str, Any]] = []
        for root in self.allowed_workspaces:
            if not root.exists():
                continue
            for p in root.rglob("*"):
                if not p.is_file() or _is_reparse_or_link(p):
                    continue
                if p.suffix.lower() not in {".md", ".txt", ".py", ".rst", ".toml"}:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")[:16_000]
                lowered = text.lower()
                hit_terms = [t for t in terms if t in lowered]
                if hit_terms:
                    matches.append(
                        {
                            "file": str(p.relative_to(root)),
                            "matched_terms": hit_terms[:10],
                        }
                    )
                    if len(matches) >= 20:
                        break
        return ToolExecutionResult(
            success=True,
            verified=True,
            tool_id="search_docs",
            output={"query": query, "matches": matches},
            verification_detail={"match_count": len(matches)},
        )

    def _run_powershell(self, args: dict[str, Any], *, timeout_sec: float) -> ToolExecutionResult:
        """Execute operator-approved PowerShell command (not a language sandbox; enforces tree-kill timeout & clean env)."""
        command = str(args.get("command", "")).strip()
        if not command:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="run_powershell",
                error_message="PowerShell command must be non-empty",
            )
        if "\x00" in command:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="run_powershell",
                error_message="PowerShell command cannot contain null bytes",
            )
        for pat in _DANGEROUS_PS_PATTERNS:
            if pat.search(command):
                return ToolExecutionResult(
                    success=False,
                    verified=False,
                    tool_id="run_powershell",
                    error_message=f"PowerShell command rejected by pre-flight policy ({pat.pattern})",
                )
        ps_exe = shutil.which("powershell.exe") or shutil.which("powershell")
        if not ps_exe:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="run_powershell",
                error_message="powershell.exe not found",
            )
        cwd = self.allowed_workspaces[0]
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        proc = subprocess.Popen(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", command],
            cwd=str(cwd),
            env=build_sanitized_subprocess_env(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creationflags,
        )
        try:
            stdout_raw, stderr_raw = proc.communicate(timeout=timeout_sec)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            self._terminate_process_tree(proc)
            stdout_raw, stderr_raw = proc.communicate()

        stdout = redact_text((stdout_raw or "")[:MAX_OUTPUT_CHARS])
        stderr = redact_text((stderr_raw or "")[:MAX_OUTPUT_CHARS])
        ok = (not timed_out) and (proc.returncode == 0)
        return ToolExecutionResult(
            success=ok,
            verified=ok,
            tool_id="run_powershell",
            output={
                "returncode": proc.returncode,
                "timed_out": timed_out,
                "stdout": stdout,
                "stderr": stderr,
            },
            verification_detail={"returncode": proc.returncode, "timed_out": timed_out},
            error_message=None if ok else redact_text(
                f"PowerShell failed (exit={proc.returncode}, timed_out={timed_out})"
            ),
        )

    def _edit_file(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_path = str(args["path"])
        target_text = str(args["target"])
        replacement = str(args["replacement"])
        root, target = validate_workspace_path(raw_path, self.allowed_workspaces)
        if not target.is_file():
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="edit_file",
                error_message=f"File not found: {target.relative_to(root)}",
            )
        original = target.read_text(encoding="utf-8")
        count = original.count(target_text)
        if count == 0:
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="edit_file",
                error_message="Target text not found in file",
            )
        updated = original.replace(target_text, replacement, 1 if args.get("first_only", True) else count)
        target.write_text(updated, encoding="utf-8")
        read_back = target.read_text(encoding="utf-8")
        verified = compute_canonical_digest(read_back) == compute_canonical_digest(updated)
        return ToolExecutionResult(
            success=verified,
            verified=verified,
            tool_id="edit_file",
            output={"path": str(target), "relative_path": str(target.relative_to(root)), "replacements": 1 if args.get("first_only", True) else count},
            verification_detail={"content_verified": verified},
        )

    def _move_path(self, args: dict[str, Any]) -> ToolExecutionResult:
        src_arg = args.get("source_path") if args.get("source_path") is not None else args["source"]
        dst_arg = args.get("dest_path") if args.get("dest_path") is not None else args["destination"]
        src_root, src = validate_workspace_path(str(src_arg), self.allowed_workspaces)
        dst_root, dst = validate_workspace_path(str(dst_arg), self.allowed_workspaces)
        if not src.exists():
            return ToolExecutionResult(
                success=False, verified=False, tool_id="move_path", error_message=f"Source does not exist: {src}"
            )
        _assert_tree_no_reparse_links(src)
        if dst.exists() and not args.get("overwrite", False):
            return ToolExecutionResult(
                success=False, verified=False, tool_id="move_path", error_message=f"Destination already exists: {dst}"
            )
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        ok = dst.exists() and not src.exists()
        return ToolExecutionResult(
            success=ok,
            verified=ok,
            tool_id="move_path",
            output={
                "source": str(src.relative_to(src_root)),
                "destination": str(dst.relative_to(dst_root)),
                "resolved_destination": str(dst),
            },
            verification_detail={"moved": ok},
        )

    def _copy_path(self, args: dict[str, Any]) -> ToolExecutionResult:
        src_arg = args.get("source_path") if args.get("source_path") is not None else args["source"]
        dst_arg = args.get("dest_path") if args.get("dest_path") is not None else args["destination"]
        src_root, src = validate_workspace_path(str(src_arg), self.allowed_workspaces)
        dst_root, dst = validate_workspace_path(str(dst_arg), self.allowed_workspaces)
        if not src.exists():
            return ToolExecutionResult(
                success=False, verified=False, tool_id="copy_path", error_message=f"Source does not exist: {src}"
            )
        _assert_tree_no_reparse_links(src)
        if dst.exists() and not args.get("overwrite", False):
            return ToolExecutionResult(
                success=False, verified=False, tool_id="copy_path", error_message=f"Destination already exists: {dst}"
            )
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, symlinks=False, dirs_exist_ok=bool(args.get("overwrite", False)))
        else:
            shutil.copy2(src, dst)
        ok = dst.exists()
        return ToolExecutionResult(
            success=ok,
            verified=ok,
            tool_id="copy_path",
            output={
                "source": str(src.relative_to(src_root)),
                "destination": str(dst.relative_to(dst_root)),
            },
            verification_detail={"copied": ok},
        )

    def _search_files(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_root = str(args.get("path", "."))
        root, base = validate_workspace_path(raw_root, self.allowed_workspaces)
        name_pattern = str(args.get("pattern", "*")).strip() or "*"
        content_query = str(args.get("content_query", "")).strip().lower()
        hits: list[dict[str, Any]] = []
        if base.is_dir():
            for p in base.rglob(name_pattern):
                if _is_reparse_or_link(p):
                    continue
                if content_query:
                    if not p.is_file():
                        continue
                    try:
                        txt = p.read_text(encoding="utf-8", errors="ignore")[:32_000]
                    except OSError:
                        continue
                    if content_query not in txt.lower():
                        continue
                hits.append({"path": str(p.relative_to(root)), "is_dir": p.is_dir()})
                if len(hits) >= 50:
                    break
        return ToolExecutionResult(
            success=True,
            verified=True,
            tool_id="search_files",
            output={"matches": hits, "count": len(hits)},
            verification_detail={"match_count": len(hits)},
        )

    def _inspect_project(self, args: dict[str, Any]) -> ToolExecutionResult:
        raw_proj = str(args.get("path", "."))
        root, proj = validate_workspace_path(raw_proj, self.allowed_workspaces)
        if not proj.is_dir():
            return ToolExecutionResult(
                success=False, verified=False, tool_id="inspect_project", error_message=f"Directory not found: {proj}"
            )
        files: list[str] = []
        manifests: list[str] = []
        for p in sorted(proj.rglob("*")):
            if _is_reparse_or_link(p):
                continue
            rel = str(p.relative_to(root))
            if p.is_file():
                files.append(rel)
                if p.name in {"pyproject.toml", "package.json", "tsconfig.json", "README.md"}:
                    manifests.append(rel)
        return ToolExecutionResult(
            success=True,
            verified=True,
            tool_id="inspect_project",
            output={
                "project": str(proj.relative_to(root)),
                "manifests": manifests,
                "file_count": len(files),
                "files": files[:100],
            },
            verification_detail={"file_count": len(files)},
        )

    def _scaffold_project(self, args: dict[str, Any]) -> ToolExecutionResult:
        name = str(args.get("name", "AppProject")).strip()
        language = str(args.get("language", "python")).strip().lower()
        root, proj_dir = validate_workspace_path(name, self.allowed_workspaces)
        if proj_dir.exists() and not args.get("exist_ok", False):
            return ToolExecutionResult(
                success=False,
                verified=False,
                tool_id="scaffold_project",
                error_message=f"Destination already exists: {proj_dir}",
            )
        created_files: list[str] = []
        pkg = re.sub(r"[^a-zA-Z0-9_]", "_", name).lower()
        if language in {"javascript", "js"}:
            files = {
                "package.json": f'{{\n  "name": "{pkg}",\n  "version": "0.1.0",\n  "type": "module",\n  "scripts": {{ "test": "node --test" }}\n}}\n',
                "src/index.js": 'export function greet(name = "world") {\n  return `Hello, ${name}`;\n}\n',
                "tests/index.test.js": 'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { greet } from "../src/index.js";\n\ntest("greet", () => {\n  assert.equal(greet("Sentinel"), "Hello, Sentinel");\n});\n',
                "README.md": f"# {name}\n\nJavaScript project scaffolded by Sentinel Personal AI.\n",
            }
        elif language in {"typescript", "ts"}:
            files = {
                "package.json": f'{{\n  "name": "{pkg}",\n  "version": "0.1.0",\n  "type": "module"\n}}\n',
                "tsconfig.json": '{\n  "compilerOptions": {\n    "target": "ES2022",\n    "module": "NodeNext",\n    "strict": true,\n    "outDir": "dist"\n  },\n  "include": ["src"]\n}\n',
                "src/index.ts": 'export function greet(name: string = "world"): string {\n  return `Hello, ${name}`;\n}\n',
                "tests/index.test.ts": 'import { greet } from "../src/index";\nconsole.assert(greet("Sentinel") === "Hello, Sentinel");\n',
                "README.md": f"# {name}\n\nTypeScript project scaffolded by Sentinel Personal AI.\n",
            }
        else:
            files = {
                "pyproject.toml": f'[project]\nname = "{pkg}"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n',
                f"src/{pkg}/__init__.py": f'"""{name} package."""\n',
                f"src/{pkg}/app.py": 'def hello(name: str = "world") -> str:\n    return f"Hello, {name}"\n',
                f"tests/test_{pkg}.py": f'import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))\nfrom {pkg}.app import hello\n\ndef test_hello() -> None:\n    assert hello("Sentinel") == "Hello, Sentinel"\n',
                "README.md": f"# {name}\n\nPython project scaffolded by Sentinel Personal AI.\n",
            }
        for rel, content in files.items():
            _, fpath = validate_workspace_path(f"{name}/{rel}", (root,))
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")
            created_files.append(str(fpath.relative_to(root)))
        return ToolExecutionResult(
            success=True,
            verified=all((root / rel).is_file() for rel in created_files),
            tool_id="scaffold_project",
            output={"project": name, "language": language, "created_files": created_files},
            verification_detail={"files_created": len(created_files)},
        )
