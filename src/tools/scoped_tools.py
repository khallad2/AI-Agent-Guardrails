"""Scoped Tools Adapter.

Instead of giving the AI Agent unrestricted shell access, we expose narrow,
purpose-built tools (`read_file`, `write_file`, `run_tests`, `run_command`).
Tools are ONLY invoked after `GuardrailMiddleware` returns ALLOW.

Defense in depth: the executor does NOT trust that the middleware ran. It re-checks
the path jail itself, refuses to follow symlinks, scrubs secrets from the environment
of every subprocess, enforces timeouts and caps output size.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import uuid
from dataclasses import dataclass
from typing import Final

from src.domain.action_guardrails import ActionPolicy, check_path

MAX_READ_BYTES: Final[int] = 200_000
MAX_OUTPUT_CHARS: Final[int] = 20_000
COMMAND_TIMEOUT_SECONDS: Final[int] = 60

# Subprocesses get a minimal environment: no API keys, no tokens, no proxy settings.
SAFE_ENV: Final[dict[str, str]] = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONUNBUFFERED": "1",
}


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    output: str


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n... [truncated {len(text) - MAX_OUTPUT_CHARS} chars]"


class ScopedToolExecutor:
    """Executes pre-approved tool calls strictly inside `workspace_root` on this machine."""

    def __init__(self, workspace_root: str) -> None:
        self._workspace_root = os.path.realpath(workspace_root)
        self._policy = ActionPolicy(workspace_root=self._workspace_root)

    def execute(self, tool_name: str, args: dict[str, object]) -> ToolResult:
        try:
            if tool_name == "read_file":
                return self._read_file(args.get("path"))
            if tool_name == "write_file":
                return self._write_file(args.get("path"), args.get("content"))
            if tool_name == "run_tests":
                return self._run_tests()
            if tool_name == "run_command":
                return self._run_command(str(args.get("command", "")))
            if tool_name == "deploy_service":
                return ToolResult(
                    ok=True, output="[demo stub] Deployment would be triggered here after human approval."
                )
            return ToolResult(ok=False, output=f"Unknown tool: {tool_name}")
        except Exception as exc:  # a tool failure must never crash the agent loop
            return ToolResult(ok=False, output=f"{tool_name} failed: {type(exc).__name__}: {exc}")

    # ---------- file tools (always run on the host, inside the jailed workspace) ----------

    def _resolve(self, rel_path: object) -> str:
        blocked = check_path(rel_path, self._policy)
        if blocked:
            raise PermissionError(blocked.reason)
        assert isinstance(rel_path, str)
        return os.path.realpath(os.path.join(self._workspace_root, rel_path.strip()))

    def _read_file(self, rel_path: object) -> ToolResult:
        target = self._resolve(rel_path)
        if not os.path.isfile(target):
            return ToolResult(ok=False, output=f"File not found: {rel_path}")
        # O_NOFOLLOW: if the file was swapped for a symlink after the check, refuse to open it.
        fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(MAX_READ_BYTES + 1)
        if b"\x00" in data[:8192]:
            return ToolResult(ok=False, output=f"Refusing to read binary file: {rel_path}")
        text = data[:MAX_READ_BYTES].decode("utf-8", errors="replace")
        if len(data) > MAX_READ_BYTES:
            text += f"\n... [file truncated at {MAX_READ_BYTES} bytes]"
        return ToolResult(ok=True, output=text)

    def _write_file(self, rel_path: object, content: object) -> ToolResult:
        if not isinstance(content, str):
            return ToolResult(ok=False, output="write_file requires string content")
        target = self._resolve(rel_path)
        if os.path.islink(target):
            return ToolResult(ok=False, output=f"Refusing to write through a symlink: {rel_path}")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        return ToolResult(ok=True, output=f"Wrote {len(content)} bytes to {rel_path}")

    # ---------- process tools (overridden by DockerSandboxExecutor) ----------

    def _run_tests(self) -> ToolResult:
        return self._spawn(["python3", "-m", "unittest", "discover", "-s", ".", "-v"])

    def _run_command(self, command: str) -> ToolResult:
        parts = shlex.split(command)
        if not parts:
            return ToolResult(ok=False, output="Empty command")
        return self._spawn(parts)

    def _spawn(self, argv: list[str]) -> ToolResult:
        if argv[0] in ("python", "python3"):
            argv = [sys.executable, *argv[1:]]  # the interpreter running this agent
        try:
            proc = subprocess.run(
                argv,
                cwd=self._workspace_root,
                env=SAFE_ENV,
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                shell=False,  # Never invoke a subshell
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(ok=False, output=f"Timed out after {COMMAND_TIMEOUT_SECONDS}s: {shlex.join(argv)}")
        except FileNotFoundError:
            return ToolResult(ok=False, output=f"Executable not found: {argv[0]}")
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return ToolResult(ok=proc.returncode == 0, output=_truncate(combined))


# Hardened `docker run` flags (Layer 4). Identical to run-sandbox.sh and docs/04.
SANDBOX_DOCKER_FLAGS: Final[tuple[str, ...]] = (
    "--rm",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "64",
    "--memory",
    "512m",
    "--cpus",
    "1",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108 - an in-container tmpfs, not a host temp file
)


class DockerSandboxExecutor(ScopedToolExecutor):
    """Same scoped tools, but every process runs in a throwaway, network-less container.

    File reads/writes still happen on the host inside the jailed workspace (that folder is
    the only thing mounted into the container). The API key and the agent loop never enter
    the sandbox, so code the agent runs cannot read or exfiltrate them.
    """

    def __init__(self, workspace_root: str, image: str = "coding-agent-sandbox", docker_bin: str = "docker") -> None:
        super().__init__(workspace_root)
        self._image = image
        self._docker = docker_bin

    def docker_argv(self, argv: list[str], container_name: str) -> list[str]:
        if argv[0] == "python":
            argv = ["python3", *argv[1:]]
        uid = os.getuid() if hasattr(os, "getuid") and os.getuid() != 0 else 10001
        gid = os.getgid() if hasattr(os, "getgid") and os.getgid() != 0 else 10001
        return [
            self._docker,
            "run",
            "--name",
            container_name,
            *SANDBOX_DOCKER_FLAGS,
            "--user",
            f"{uid}:{gid}",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--volume",
            f"{self._workspace_root}:/workspace:rw",
            "--workdir",
            "/workspace",
            "--entrypoint",
            argv[0],
            self._image,
            *argv[1:],
        ]

    def _spawn(self, argv: list[str]) -> ToolResult:
        name = f"agent-tool-{uuid.uuid4().hex[:12]}"
        try:
            proc = subprocess.run(
                self.docker_argv(argv, name),
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            subprocess.run([self._docker, "rm", "-f", name], capture_output=True, check=False)
            return ToolResult(ok=False, output=f"Timed out after {COMMAND_TIMEOUT_SECONDS}s (container killed)")
        except FileNotFoundError:
            return ToolResult(ok=False, output="Docker CLI not found. Install Docker or use --sandbox local.")
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return ToolResult(ok=proc.returncode == 0, output=_truncate(combined))
