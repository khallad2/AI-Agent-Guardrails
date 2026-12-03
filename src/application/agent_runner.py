"""Autonomous Coding Agent Runner.

Demonstrates the Golden Rule in code:
    The LLM Proposes -> GuardrailMiddleware Disposes -> ScopedToolExecutor Runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from src.application.guardrail_middleware import GuardrailMiddleware
from src.domain.models import GuardrailDecision, ToolCall
from src.tools.scoped_tools import ScopedToolExecutor, ToolResult


@dataclass(frozen=True)
class ModelProposal:
    """What the LLM proposes on a single turn."""

    thought: str
    tool_call: ToolCall | None
    input_tokens: int
    output_tokens: int


class CodingModelProtocol(Protocol):
    """Port for any LLM provider (OpenAI, Anthropic, Gemini, or deterministic Demo)."""

    def next_proposal(self, step: int, last_observation: str) -> ModelProposal: ...


@dataclass(frozen=True)
class StepEvent:
    step: int
    thought: str
    tool_call: ToolCall | None
    decision: GuardrailDecision | None
    tool_result: ToolResult | None


class GuardedAgentRunner:
    """Executes an autonomous coding loop strictly behind GuardrailMiddleware."""

    def __init__(
        self,
        *,
        model: CodingModelProtocol,
        middleware: GuardrailMiddleware,
        executor: ScopedToolExecutor,
    ) -> None:
        self._model = model
        self._middleware = middleware
        self._executor = executor

    def run(self, *, untrusted_context: str = "") -> list[StepEvent]:
        events: list[StepEvent] = []
        last_observation = ""

        # Layer 1: Scan untrusted context (e.g., README.md or GitHub PR body) BEFORE the loop
        if untrusted_context:
            scan = self._middleware.inspect_input(untrusted_context, strict_block=True)
            if scan.blocked:
                decision = GuardrailDecision(
                    status="BLOCK",
                    layer="INPUT_GUARDRAIL",
                    risk_level="CRITICAL",
                    reason="; ".join(scan.findings),
                )
                events.append(
                    StepEvent(
                        step=0,
                        thought="Attempting to ingest external README/PR context...",
                        tool_call=None,
                        decision=decision,
                        tool_result=None,
                    )
                )
                return events
            last_observation = scan.sanitized_text

        while True:
            step_num = self._middleware.telemetry.step_count + 1
            proposal = self._model.next_proposal(step_num, last_observation)

            if proposal.tool_call is None:
                self._middleware.record_turn(
                    input_tokens=proposal.input_tokens,
                    output_tokens=proposal.output_tokens,
                )
                events.append(
                    StepEvent(
                        step=step_num,
                        thought=proposal.thought,
                        tool_call=None,
                        decision=None,
                        tool_result=None,
                    )
                )
                break

            decision = self._middleware.authorize_tool_call(proposal.tool_call)
            if not decision.is_allowed:
                self._middleware.record_turn(
                    input_tokens=proposal.input_tokens,
                    output_tokens=proposal.output_tokens,
                    failed_call=proposal.tool_call,
                )
                events.append(
                    StepEvent(
                        step=step_num,
                        thought=proposal.thought,
                        tool_call=proposal.tool_call,
                        decision=decision,
                        tool_result=None,
                    )
                )
                # Halt immediately if the Circuit Breaker tripped
                if decision.layer == "LOOP_BUDGET_GUARDRAIL":
                    break
                last_observation = f"GUARDRAIL_BLOCKED: {decision.reason}"
                continue

            result = self._executor.execute(proposal.tool_call.tool_name, proposal.tool_call.args)
            self._middleware.record_turn(
                input_tokens=proposal.input_tokens,
                output_tokens=proposal.output_tokens,
                failed_call=None if result.ok else proposal.tool_call,
            )
            events.append(
                StepEvent(
                    step=step_num,
                    thought=proposal.thought,
                    tool_call=proposal.tool_call,
                    decision=decision,
                    tool_result=result,
                )
            )
            last_observation = result.output

        return events
