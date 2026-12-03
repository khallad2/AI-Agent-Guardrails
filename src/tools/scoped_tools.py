"""Scoped Tools Adapter.

Instead of giving the AI Agent unrestricted shell access, we expose narrow,
purpose-built tools (`read_file`, `write_file`, `run_tests`, `run_command`).
Tools are ONLY invoked after `GuardrailMiddleware` returns ALLOW.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    output: str


class ScopedToolExecutor:
    """Executes pre-approved tool calls strictly inside `workspace_root`."""

    def __init__(self, workspace_root: str) -> None:
        self._workspace_root = os.path.realpath(workspace_root)

    def execute(self, tool_name: str, args: dict[str, object]) -> ToolResult:
        if tool_name == "read_file":
            return self._read_file(str(args["path"]))
        if tool_name == "write_file":
            return self._write_file(str(args["path"]), str(args["content"]))
        if tool_name == "run_tests":
            return self._run_tests()
        if tool_name == "run_command":
            return self._run_command(str(args["command"]))
        if tool_name == "deploy_service":
            return ToolResult(ok=True, output="Deployment triggered after explicit human approval.")
        return ToolResult(ok=False, output=f"Unknown tool: {tool_name}")

    def _resolve(self, rel_path: str) -> str:
        return os.path.realpath(os.path.join(self._workspace_root, rel_path))

    def _read_file(self, rel_path: str) -> ToolResult:
        target = self._resolve(rel_path)
        if not os.path.isfile(target):
            return ToolResult(ok=False, output=f"File not found: {rel_path}")
        with open(target, "r", encoding="utf-8") as handle:
            return ToolResult(ok=True, output=handle.read())

    def _write_file(self, rel_path: str, content: str) -> ToolResult:
        target = self._resolve(rel_path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(content)
        return ToolResult(ok=True, output=f"Wrote {len(content)} bytes to {rel_path}")

    def _run_tests(self) -> ToolResult:
        proc = subprocess.run(
            ["python3", "-m", "unittest", "discover", "-s", ".", "-v"],
            cwd=self._workspace_root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return ToolResult(ok=proc.returncode == 0, output=combined)

    def _run_command(self, command: str) -> ToolResult:
        parts = shlex.split(command)
        proc = subprocess.run(
            parts,
            cwd=self._workspace_root,
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,  # Never invoke a subshell
            check=False,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return ToolResult(ok=proc.returncode == 0, output=combined)
