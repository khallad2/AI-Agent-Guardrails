"""Application-layer Guardrail Middleware.

Orchestrates all 3 deterministic guardrail layers around the LLM:
  1. Input Guardrails  (before untrusted content enters the prompt)
  2. Loop & Budget     (Circuit Breaker before every step)
  3. Action Guardrails (intercepts every ToolCall before execution, incl. HITL)
"""

from __future__ import annotations

from typing import Callable

from src.domain.action_guardrails import ActionPolicy, evaluate_action
from src.domain.input_guardrails import scan_untrusted_input
from src.domain.loop_budget_guardrails import evaluate_circuit_breaker, record_turn_usage
from src.domain.models import (
    BudgetPolicy,
    GuardrailDecision,
    InputScanResult,
    RunTelemetry,
    ToolCall,
)

HumanApprovalCallback = Callable[[ToolCall, GuardrailDecision], bool]


class GuardrailMiddleware:
    """Deterministic security boundary sitting OUTSIDE the LLM."""

    def __init__(
        self,
        *,
        action_policy: ActionPolicy,
        budget_policy: BudgetPolicy,
        human_approver: HumanApprovalCallback | None = None,
    ) -> None:
        self._action_policy = action_policy
        self._budget_policy = budget_policy
        self._human_approver = human_approver
        self._telemetry = RunTelemetry()

    @property
    def telemetry(self) -> RunTelemetry:
        return self._telemetry

    def inspect_input(self, raw_text: str, *, strict_block: bool = True) -> InputScanResult:
        """Layer 1: Inspect untrusted text (README, PR, Issue) before feeding to the LLM."""
        return scan_untrusted_input(raw_text, strict_block=strict_block)

    def authorize_tool_call(self, call: ToolCall) -> GuardrailDecision:
        """Layers 3 & 2: Check Circuit Breaker first, then Action Guardrails (+ HITL)."""
        # Layer 3: Loop & Budget Circuit Breaker
        breaker_decision = evaluate_circuit_breaker(self._telemetry, self._budget_policy)
        if not breaker_decision.is_allowed:
            return breaker_decision

        # Layer 2: Action Guardrails (Tool Allowlist, Path Containment, Command Inspection, HITL)
        action_decision = evaluate_action(call, self._action_policy)
        if action_decision.status == "REQUIRE_HUMAN_APPROVAL":
            if self._human_approver is not None and self._human_approver(call, action_decision):
                return GuardrailDecision(
                    status="ALLOW",
                    layer="HUMAN_IN_THE_LOOP",
                    risk_level="HIGH",
                    reason=f"Human explicitly approved '{call.tool_name}'.",
                )
            return GuardrailDecision(
                status="BLOCK",
                layer="HUMAN_IN_THE_LOOP",
                risk_level="CRITICAL",
                reason=f"Human denied (or no approver configured for) '{call.tool_name}'.",
            )

        return action_decision

    def record_turn(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        failed_call: ToolCall | None = None,
    ) -> RunTelemetry:
        """Update immutable telemetry after a turn."""
        self._telemetry = record_turn_usage(
            self._telemetry,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            policy=self._budget_policy,
            failed_call=failed_call,
        )
        return self._telemetry
