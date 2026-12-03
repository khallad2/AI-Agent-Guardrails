"""Layer 3: Loop & Budget Guardrails (Pure Domain).

Prevents the "200 OK Silent Infinite Loop" and "Compound Token Trap":
1. Hard Step Ceiling (MAX_STEPS).
2. Per-Run USD Budget Cap using integer micro-USD (zero float drift).
3. Doom-Loop Detection via deterministic tool-call fingerprinting.
"""

from __future__ import annotations

import hashlib
import json

from src.domain.models import BudgetPolicy, GuardrailDecision, RunTelemetry, ToolCall


def fingerprint_tool_call(call: ToolCall) -> str:
    """Create a stable SHA-256 fingerprint for a tool call + normalized args."""
    payload = json.dumps(
        {"tool": call.tool_name, "args": call.args},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def calculate_turn_cost_micro_usd(
    input_tokens: int,
    output_tokens: int,
    policy: BudgetPolicy,
) -> int:
    """Compute exact integer micro-USD cost for a single LLM turn."""
    input_cost = (input_tokens * policy.input_token_price_micro_usd_per_1k) // 1_000
    output_cost = (output_tokens * policy.output_token_price_micro_usd_per_1k) // 1_000
    return input_cost + output_cost


def record_turn_usage(
    telemetry: RunTelemetry,
    *,
    input_tokens: int,
    output_tokens: int,
    policy: BudgetPolicy,
    failed_call: ToolCall | None = None,
) -> RunTelemetry:
    """Return a NEW immutable RunTelemetry snapshot after a turn."""
    turn_cost = calculate_turn_cost_micro_usd(input_tokens, output_tokens, policy)
    if failed_call is not None:
        fp = fingerprint_tool_call(failed_call)
        new_failures = (*telemetry.recent_failure_fingerprints, fp)
    else:
        # Reset consecutive failure streak on success
        new_failures = ()

    return RunTelemetry(
        step_count=telemetry.step_count + 1,
        spent_micro_usd=telemetry.spent_micro_usd + turn_cost,
        total_input_tokens=telemetry.total_input_tokens + input_tokens,
        total_output_tokens=telemetry.total_output_tokens + output_tokens,
        recent_failure_fingerprints=new_failures,
    )


def evaluate_circuit_breaker(
    telemetry: RunTelemetry,
    policy: BudgetPolicy,
) -> GuardrailDecision:
    """Trip the Circuit Breaker if steps, USD budget, or doom-loop limits are exceeded."""
    # 1. Hard Step Ceiling
    if telemetry.step_count >= policy.max_steps:
        return GuardrailDecision(
            status="BLOCK",
            layer="LOOP_BUDGET_GUARDRAIL",
            risk_level="HIGH",
            reason=(
                f"Circuit Breaker tripped: reached MAX_STEPS "
                f"({telemetry.step_count}/{policy.max_steps})."
            ),
        )

    # 2. Hard Per-Run USD Budget Cap
    if telemetry.spent_micro_usd >= policy.max_budget_micro_usd:
        max_dollars = policy.max_budget_micro_usd / 1_000_000
        return GuardrailDecision(
            status="BLOCK",
            layer="LOOP_BUDGET_GUARDRAIL",
            risk_level="CRITICAL",
            reason=(
                f"Circuit Breaker tripped: budget cap exceeded "
                f"({telemetry.spent_usd_formatted} >= ${max_dollars:.2f})."
            ),
        )

    # 3. Doom-Loop Detector (N consecutive identical failing tool calls)
    streak = telemetry.recent_failure_fingerprints
    limit = policy.max_identical_failures
    if len(streak) >= limit and len(set(streak[-limit:])) == 1:
        return GuardrailDecision(
            status="BLOCK",
            layer="LOOP_BUDGET_GUARDRAIL",
            risk_level="HIGH",
            reason=(
                f"Circuit Breaker tripped: Doom-Loop detected "
                f"({limit} identical failing tool calls in a row)."
            ),
        )

    return GuardrailDecision(
        status="ALLOW",
        layer="LOOP_BUDGET_GUARDRAIL",
        risk_level="LOW",
        reason=(
            f"Within limits: step {telemetry.step_count + 1}/{policy.max_steps}, "
            f"spend {telemetry.spent_usd_formatted}."
        ),
    )
