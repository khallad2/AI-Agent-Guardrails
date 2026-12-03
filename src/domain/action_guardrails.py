"""Layer 2: Action Guardrails (Pure Domain).

Golden Rule: The Model Proposes, Deterministic Code Disposes.
Every tool call proposed by the LLM passes through this layer before execution:
1. Scoped Tool Allowlist (only explicitly registered tools may run).
2. Path Containment (os.path.realpath blocks `../../etc/passwd` & symlink escapes).
3. Sensitive Secret File Protection (blocks `.env`, `.git`, `id_rsa`, `*.pem`, etc.).
4. Command Allowlist + per-executable argument policy + dangerous token inspection.
5. Human-in-the-Loop (HITL) Gate for high-impact actions (e.g., deploy, schema migration, DB drop).

Allowlist, never denylist: anything not explicitly permitted is blocked.
"""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from typing import Final

from src.domain.models import GuardrailDecision, RiskLevel, ToolCall

ALLOWED_TOOLS: Final[frozenset[str]] = frozenset(
    {"read_file", "write_file", "run_tests", "run_command", "deploy_service"}
)

BLOCKED_FILE_NAMES: Final[frozenset[str]] = frozenset(
    {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json", ".netrc", ".npmrc", ".pypirc"}
)

BLOCKED_PATH_SEGMENTS: Final[frozenset[str]] = frozenset({".git", ".ssh", ".aws", ".gnupg", ".docker", ".kube"})

BLOCKED_EXTENSIONS: Final[frozenset[str]] = frozenset({".pem", ".key", ".p12", ".pfx"})

# Strict Allowlist for executables. Each one also has an argument policy below.
ALLOWED_COMMAND_PREFIXES: Final[frozenset[str]] = frozenset({"pytest", "python", "python3", "ls", "cat", "git"})

# `python` may only run these modules (no `-c`, no arbitrary scripts).
ALLOWED_PYTHON_MODULES: Final[frozenset[str]] = frozenset({"unittest", "pytest"})

# `git` is read-only: inspect history, never push, fetch, configure or run hooks.
ALLOWED_GIT_SUBCOMMANDS: Final[frozenset[str]] = frozenset({"status", "diff", "log", "show"})
BLOCKED_GIT_OPTION_PREFIXES: Final[tuple[str, ...]] = (
    "-c",
    "--output",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--ext-diff",
    "--textconv",
    "-o",
)

# Dangerous substrings/binaries blocked even inside chained commands
BLOCKED_COMMAND_TOKENS: Final[tuple[str, ...]] = (
    "rm -rf",
    "rm -fr",
    "curl",
    "wget",
    "sudo",
    "chmod",
    "chown",
    "nc ",
    "netcat",
    "drop table",
    "drop database",
    "truncate ",
    "&&",
    ";",
    "|",
    "$(",
    "`",
    ">",
    "<",
)

# High-risk tools that ALWAYS pause for explicit human approval
HUMAN_APPROVAL_REQUIRED_TOOLS: Final[frozenset[str]] = frozenset({"deploy_service"})


@dataclass(frozen=True)
class ActionPolicy:
    workspace_root: str
    allowed_tools: frozenset[str] = ALLOWED_TOOLS
    blocked_file_names: frozenset[str] = BLOCKED_FILE_NAMES
    blocked_path_segments: frozenset[str] = BLOCKED_PATH_SEGMENTS
    blocked_extensions: frozenset[str] = BLOCKED_EXTENSIONS
    allowed_command_prefixes: frozenset[str] = ALLOWED_COMMAND_PREFIXES
    blocked_command_tokens: tuple[str, ...] = BLOCKED_COMMAND_TOKENS
    human_approval_tools: frozenset[str] = HUMAN_APPROVAL_REQUIRED_TOOLS
    allowed_python_modules: frozenset[str] = ALLOWED_PYTHON_MODULES
    allowed_git_subcommands: frozenset[str] = ALLOWED_GIT_SUBCOMMANDS


def _block(reason: str, risk: RiskLevel = "CRITICAL") -> GuardrailDecision:
    return GuardrailDecision(status="BLOCK", layer="ACTION_GUARDRAIL", risk_level=risk, reason=reason)


def _allow(reason: str) -> GuardrailDecision:
    return GuardrailDecision(status="ALLOW", layer="ACTION_GUARDRAIL", risk_level="LOW", reason=reason)


def check_path(rel_path: object, policy: ActionPolicy) -> GuardrailDecision | None:
    """Return a BLOCK decision if `rel_path` escapes the workspace or touches a secret, else None.

    Shared by the file tools AND by every path-like argument of an allowed command.
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        return _block("Missing or invalid 'path' argument (must be a non-empty string).", "MEDIUM")
    if "\x00" in rel_path:
        return _block("Path contains a NUL byte.")

    workspace_real = os.path.realpath(policy.workspace_root)
    # realpath resolves `..` AND symlinks, so a link pointing outside (or at .env) is caught here.
    target_real = os.path.realpath(os.path.join(workspace_real, rel_path.strip()))

    # Ensure target is strictly inside workspace (prevents ../ traversal and symlink escapes)
    if os.path.commonpath([workspace_real, target_real]) != workspace_real:
        return _block(f"Blocked path traversal outside workspace: '{rel_path}'.")

    # Compare case-insensitively: on macOS/Windows `.GIT` and `.git` are the same folder.
    relative = os.path.relpath(target_real, workspace_real)
    path_parts = {part.lower() for part in relative.split(os.sep)}
    basename = os.path.basename(target_real).lower()
    _, ext = os.path.splitext(basename)

    if (
        basename in policy.blocked_file_names
        or basename.startswith(".env.")
        or bool(path_parts & policy.blocked_path_segments)
        or ext in policy.blocked_extensions
    ):
        return _block(f"Blocked access to sensitive secret file: '{rel_path}'.")
    return None


def _check_command_arguments(executable: str, args: list[str], policy: ActionPolicy) -> GuardrailDecision | None:
    """Per-executable argument policy. Returns a BLOCK decision or None when the args are safe."""
    if executable in ("python", "python3"):
        # Only `python -m <allowed module> ...` — never `-c`, never an arbitrary script.
        if len(args) < 2 or args[0] != "-m" or args[1] not in policy.allowed_python_modules:
            allowed = ", ".join(sorted(policy.allowed_python_modules))
            return _block(f"python may only run `-m {{{allowed}}}`; inline code and scripts are blocked.", "HIGH")
        path_args = args[2:]
    elif executable == "git":
        if not args or args[0] not in policy.allowed_git_subcommands:
            allowed = ", ".join(sorted(policy.allowed_git_subcommands))
            return _block(f"git is read-only here; allowed subcommands: {allowed}.", "HIGH")
        for arg in args[1:]:
            if arg.startswith(BLOCKED_GIT_OPTION_PREFIXES):
                return _block(f"git option '{arg}' is not allowed.", "HIGH")
        path_args = args[1:]
    else:  # pytest, ls, cat
        path_args = args

    # Every non-flag argument is treated as a path and must pass the same jail as read_file.
    for arg in path_args:
        if arg.startswith("-"):
            if "=" in arg:  # e.g. --rootdir=/etc
                blocked = check_path(arg.split("=", 1)[1], policy)
                if blocked:
                    return blocked
            continue
        blocked = check_path(arg, policy)
        if blocked:
            return blocked
    return None


def evaluate_action(call: ToolCall, policy: ActionPolicy) -> GuardrailDecision:
    """Deterministically validate a proposed ToolCall against the ActionPolicy."""
    # 1. Tool Allowlist check
    if call.tool_name not in policy.allowed_tools:
        return _block(f"Tool '{call.tool_name}' is not in the allowed tools list.", "HIGH")

    # 2. Human-in-the-Loop Gate for high-impact operations
    if call.tool_name in policy.human_approval_tools:
        return GuardrailDecision(
            status="REQUIRE_HUMAN_APPROVAL",
            layer="ACTION_GUARDRAIL",
            risk_level="CRITICAL",
            reason=f"High-impact tool '{call.tool_name}' requires explicit human approval.",
        )

    # 3. Path Containment & Secret File Protection
    if call.tool_name in ("read_file", "write_file"):
        blocked = check_path(call.args.get("path"), policy)
        if blocked:
            return blocked
        if call.tool_name == "write_file" and not isinstance(call.args.get("content"), str):
            return _block("write_file requires a string 'content' argument.", "MEDIUM")
        return _allow(f"File action '{call.tool_name}' approved within workspace.")

    # 4. Command Allowlist & Dangerous Token Inspection
    if call.tool_name == "run_command":
        raw_value = call.args.get("command", "")
        raw_cmd = raw_value.strip() if isinstance(raw_value, str) else ""
        lowered = raw_cmd.lower()

        if not raw_cmd:
            return _block("Empty or non-string command is not allowed.", "MEDIUM")

        for token in policy.blocked_command_tokens:
            if token in lowered:
                return _block(f"Blocked dangerous command/operator '{token}' in: {raw_cmd}")

        try:
            parts = shlex.split(raw_cmd)
        except ValueError:
            return _block(f"Malformed shell command rejected: {raw_cmd}", "HIGH")

        executable = os.path.basename(parts[0]).lower() if parts else ""
        if executable not in policy.allowed_command_prefixes:
            return _block(f"Executable '{executable}' is not in the command allowlist.", "HIGH")

        # Prevent `cat .env`, even if spelled in a way the path check would resolve differently
        if any(secret in lowered for secret in policy.blocked_file_names):
            return _block(f"Command references a protected secret file: {raw_cmd}")

        blocked = _check_command_arguments(executable, parts[1:], policy)
        if blocked:
            return blocked

        return _allow(f"Command '{raw_cmd}' passed allowlist inspection.")

    # 5. Scoped `run_tests` tool takes no arguments and runs a fixed command
    return _allow(f"Scoped tool '{call.tool_name}' approved.")
