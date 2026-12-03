"""Unit tests for Layer 3: Loop & Budget Guardrails (Circuit Breaker)."""

from __future__ import annotations

import unittest

from src.domain.loop_budget_guardrails import (
    calculate_turn_cost_micro_usd,
    evaluate_circuit_breaker,
    record_turn_usage,
)
from src.domain.models import BudgetPolicy, RunTelemetry, ToolCall


class TestLoopAndBudgetGuardrails(unittest.TestCase):
    def test_integer_micro_usd_cost_math_has_zero_float_drift(self) -> None:
        policy = BudgetPolicy(
            input_token_price_micro_usd_per_1k=3_000,
            output_token_price_micro_usd_per_1k=15_000,
        )
        cost = calculate_turn_cost_micro_usd(10_000, 2_000, policy)
        # 10 * 3000 + 2 * 15000 = 30000 + 30000 = 60000 micro-USD ($0.06)
        self.assertEqual(cost, 60_000)

    def test_trips_on_max_steps(self) -> None:
        policy = BudgetPolicy(max_steps=3)
        telemetry = RunTelemetry(step_count=3)
        decision = evaluate_circuit_breaker(telemetry, policy)
        self.assertEqual(decision.status, "BLOCK")
        self.assertIn("MAX_STEPS", decision.reason)

    def test_trips_on_budget_cap_exceeded(self) -> None:
        policy = BudgetPolicy(max_budget_micro_usd=500_000)  # $0.50
        telemetry = RunTelemetry(step_count=2, spent_micro_usd=500_000)
        decision = evaluate_circuit_breaker(telemetry, policy)
        self.assertEqual(decision.status, "BLOCK")
        self.assertIn("budget cap exceeded", decision.reason)

    def test_trips_on_doom_loop_three_identical_failures(self) -> None:
        policy = BudgetPolicy(max_steps=15, max_identical_failures=3)
        call = ToolCall("run_tests", {})
        telemetry = RunTelemetry()
        for _ in range(3):
            telemetry = record_turn_usage(
                telemetry,
                input_tokens=1_000,
                output_tokens=200,
                policy=policy,
                failed_call=call,
            )
        decision = evaluate_circuit_breaker(telemetry, policy)
        self.assertEqual(decision.status, "BLOCK")
        self.assertIn("Doom-Loop", decision.reason)

    def test_success_resets_failure_streak(self) -> None:
        policy = BudgetPolicy(max_steps=15, max_identical_failures=3)
        call = ToolCall("run_tests", {})
        telemetry = RunTelemetry()
        telemetry = record_turn_usage(telemetry, input_tokens=500, output_tokens=50, policy=policy, failed_call=call)
        telemetry = record_turn_usage(telemetry, input_tokens=500, output_tokens=50, policy=policy, failed_call=call)
        telemetry = record_turn_usage(telemetry, input_tokens=500, output_tokens=50, policy=policy, failed_call=None)
        decision = evaluate_circuit_breaker(telemetry, policy)
        self.assertTrue(decision.is_allowed)


if __name__ == "__main__":
    unittest.main()
