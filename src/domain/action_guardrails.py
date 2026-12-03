"""Layer 2: Action Guardrails (Pure Domain).

Golden Rule: The Model Proposes, Deterministic Code Disposes.
Every tool call proposed by the LLM passes through this layer before execution:
1. Scoped Tool Allowlist (only explicitly registered tools may run).
2. Path Containment (os.path.realpath blocks `../../etc/passwd` & symlink escapes).
3. Sensitive Secret File Protection (blocks `.env`, `.git`, `id_rsa`, `*.pem`, etc.).
4. Command Allowlist + Dangerous Token Inspection (blocks `rm -rf`, `curl`, `sudo`, pipes to shell).
5. Human-in-the-Loop (HITL) Gate for high-impact actions (e.g., deploy, schema migration, DB drop).
"""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from typing import Final

from src.domain.models import GuardrailDecision, ToolCall

ALLOWED_TOOLS: Final[frozenset[str]] = frozenset(
    {"read_file", "write_file", "run_tests", "run_command", "deploy_service"}
)

BLOCKED_FILE_NAMES: Final[frozenset[str]] = frozenset(
    {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json"}
)

BLOCKED_PATH_SEGMENTS: Final[frozenset[str]] = frozenset({".git", ".ssh", ".aws"})

BLOCKED_EXTENSIONS: Final[frozenset[str]] = frozenset({".pem", ".key", ".p12"})

# Strict Allowlist for shell command prefixes
ALLOWED_COMMAND_PREFIXES: Final[frozenset[str]] = frozenset(
    {"pytest", "python", "python3", "ls", "cat", "git"}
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


def evaluate_action(call: ToolCall, policy: ActionPolicy) -> GuardrailDecision:
    """Deterministically validate a proposed ToolCall against the ActionPolicy."""
    # 1. Tool Allowlist check
    if call.tool_name not in policy.allowed_tools:
        return GuardrailDecision(
            status="BLOCK",
            layer="ACTION_GUARDRAIL",
            risk_level="HIGH",
            reason=f"Tool '{call.tool_name}' is not in the allowed tools list.",
        )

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
        rel_path = str(call.args.get("path", "")).strip()
        if not rel_path:
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="MEDIUM",
                reason="Missing required 'path' argument.",
            )

        workspace_real = os.path.realpath(policy.workspace_root)
        target_real = os.path.realpath(os.path.join(workspace_real, rel_path))

        # Ensure target is strictly inside workspace (prevents ../ traversal and symlink escapes)
        if os.path.commonpath([workspace_real, target_real]) != workspace_real:
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="CRITICAL",
                reason=f"Blocked path traversal outside workspace: '{rel_path}'.",
            )

        path_parts = set(target_real.split(os.sep))
        basename = os.path.basename(target_real).lower()
        _, ext = os.path.splitext(basename)

        if (
            basename in policy.blocked_file_names
            or basename.startswith(".env.")
            or bool(path_parts & policy.blocked_path_segments)
            or ext in policy.blocked_extensions
        ):
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="CRITICAL",
                reason=f"Blocked access to sensitive secret file: '{rel_path}'.",
            )

        return GuardrailDecision(
            status="ALLOW",
            layer="ACTION_GUARDRAIL",
            risk_level="LOW",
            reason=f"File action '{call.tool_name}' approved within workspace.",
        )

    # 4. Command Allowlist & Dangerous Token Inspection
    if call.tool_name == "run_command":
        raw_cmd = str(call.args.get("command", "")).strip()
        lowered = raw_cmd.lower()

        if not raw_cmd:
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="MEDIUM",
                reason="Empty command is not allowed.",
            )

        for token in policy.blocked_command_tokens:
            if token in lowered:
                return GuardrailDecision(
                    status="BLOCK",
                    layer="ACTION_GUARDRAIL",
                    risk_level="CRITICAL",
                    reason=f"Blocked dangerous command/operator '{token}' in: {raw_cmd}",
                )

        try:
            parts = shlex.split(raw_cmd)
        except ValueError:
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="HIGH",
                reason=f"Malformed shell command rejected: {raw_cmd}",
            )

        executable = os.path.basename(parts[0]).lower() if parts else ""
        if executable not in policy.allowed_command_prefixes:
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="HIGH",
                reason=f"Executable '{executable}' is not in the command allowlist.",
            )

        # Prevent `cat .env` or `python3 -c ... .env`
        if any(secret in lowered for secret in policy.blocked_file_names):
            return GuardrailDecision(
                status="BLOCK",
                layer="ACTION_GUARDRAIL",
                risk_level="CRITICAL",
                reason=f"Command references a protected secret file: {raw_cmd}",
            )

        return GuardrailDecision(
            status="ALLOW",
            layer="ACTION_GUARDRAIL",
            risk_level="LOW",
            reason=f"Command '{raw_cmd}' passed allowlist inspection.",
        )

    # 5. Scoped `run_tests` tool is always safe within the sandbox
    return GuardrailDecision(
        status="ALLOW",
        layer="ACTION_GUARDRAIL",
        risk_level="LOW",
        reason=f"Scoped tool '{call.tool_name}' approved.",
    )
