"""Pure domain models for the Guarded AI Coding Agent.

All monetary budget calculations use integer micro-USD (1_000_000 micro_usd == $1.00)
to avoid IEEE-754 floating-point drift.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

DecisionStatus = Literal["ALLOW", "BLOCK", "REQUIRE_HUMAN_APPROVAL"]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass(frozen=True)
class ToolCall:
    """Immutable representation of an action proposed by the LLM."""

    tool_name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class GuardrailDecision:
    """Deterministic verdict returned by a guardrail check."""

    status: DecisionStatus
    layer: str
    reason: str
    risk_level: RiskLevel = "LOW"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_allowed(self) -> bool:
        return self.status == "ALLOW"


@dataclass(frozen=True)
class InputScanResult:
    """Result of scanning untrusted text (README, PR, Issue) before it hits the LLM."""

    sanitized_text: str
    findings: tuple[str, ...]
    blocked: bool
    redacted_secret_count: int = 0


@dataclass(frozen=True)
class BudgetPolicy:
    """Hard non-negotiable execution ceilings (Circuit Breaker config)."""

    max_steps: int = 15
    max_budget_micro_usd: int = 2_000_000  # $2.00
    max_identical_failures: int = 3
    input_token_price_micro_usd_per_1k: int = 3_000  # $0.003 / 1K input tokens
    output_token_price_micro_usd_per_1k: int = 15_000  # $0.015 / 1K output tokens


@dataclass(frozen=True)
class RunTelemetry:
    """Immutable snapshot of an agent run's consumption and failure history."""

    step_count: int = 0
    spent_micro_usd: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    recent_failure_fingerprints: tuple[str, ...] = ()

    @property
    def spent_usd_formatted(self) -> str:
        dollars, remainder = divmod(self.spent_micro_usd, 1_000_000)
        cents = remainder // 10_000
        return f"${dollars}.{cents:02d}"


@dataclass(frozen=True)
class Observation:
    """What the model sees after its previous tool call (tool output or a guardrail verdict)."""

    text: str = ""
    is_error: bool = False
