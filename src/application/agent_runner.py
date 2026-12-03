"""Autonomous Coding Agent Runner.

Demonstrates the Golden Rule in code:
    The LLM Proposes -> GuardrailMiddleware Disposes -> ScopedToolExecutor Runs.

The runner never trusts the model and never trusts tool output:
  * Layer 3 is checked BEFORE every model call (a model call is what costs money).
  * Every proposed tool call goes through Layers 3 + 2 (+ human approval).
  * Every tool result goes back through Layer 1 before the model sees it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from src.application.guardrail_middleware import GuardrailMiddleware
from src.domain.models import GuardrailDecision, Observation, ToolCall
from src.tools.scoped_tools import ScopedToolExecutor, ToolResult


@dataclass(frozen=True)
class ModelProposal:
    """What the LLM proposes on a single turn."""

    thought: str
    tool_call: ToolCall | None
    input_tokens: int
    output_tokens: int


class CodingModelProtocol(Protocol):
    """Port for any LLM provider (Claude, a deterministic script, or your own adapter).

    `last_observation` is the guarded result of the previous tool call (empty on step 1).
    Return a proposal with `tool_call=None` when the task is finished.
    """

    def next_proposal(self, step: int, last_observation: Observation) -> ModelProposal: ...


class ToolExecutorProtocol(Protocol):
    def execute(self, tool_name: str, args: dict[str, object]) -> ToolResult: ...


@dataclass(frozen=True)
class StepEvent:
    step: int
    thought: str
    tool_call: ToolCall | None
    decision: GuardrailDecision | None
    tool_result: ToolResult | None
    sent_to_model: Observation | None = None  # what the model actually saw (after Layer 1)


class GuardedAgentRunner:
    """Executes an autonomous coding loop strictly behind GuardrailMiddleware."""

    def __init__(
        self,
        *,
        model: CodingModelProtocol,
        middleware: GuardrailMiddleware,
        executor: ToolExecutorProtocol | ScopedToolExecutor,
    ) -> None:
        self._model = model
        self._middleware = middleware
        self._executor = executor

    def run(self, *, untrusted_context: str = "") -> list[StepEvent]:
        events: list[StepEvent] = []
        observation = Observation()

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
            observation = Observation(text=scan.sanitized_text)

        while True:
            step_num = self._middleware.telemetry.step_count + 1

            # Layer 3 before spending money on another model turn
            budget = self._middleware.check_budget()
            if not budget.is_allowed:
                events.append(
                    StepEvent(step_num, "(breaker checked BEFORE paying for another model call)", None, budget, None)
                )
                break

            proposal = self._model.next_proposal(step_num, observation)

            if proposal.tool_call is None:
                self._middleware.record_turn(
                    input_tokens=proposal.input_tokens,
                    output_tokens=proposal.output_tokens,
                )
                events.append(StepEvent(step_num, proposal.thought, None, None, None))
                break

            decision = self._middleware.authorize_tool_call(proposal.tool_call)
            if not decision.is_allowed:
                self._middleware.record_turn(
                    input_tokens=proposal.input_tokens,
                    output_tokens=proposal.output_tokens,
                    failed_call=proposal.tool_call,
                )
                events.append(StepEvent(step_num, proposal.thought, proposal.tool_call, decision, None))
                # Halt immediately if the Circuit Breaker tripped
                if decision.layer == "LOOP_BUDGET_GUARDRAIL":
                    break
                # Feed the refusal back so the model can choose a safe alternative
                observation = Observation(text=f"GUARDRAIL_BLOCKED: {decision.reason}", is_error=True)
                continue

            result = self._executor.execute(proposal.tool_call.tool_name, proposal.tool_call.args)
            self._middleware.record_turn(
                input_tokens=proposal.input_tokens,
                output_tokens=proposal.output_tokens,
                failed_call=None if result.ok else proposal.tool_call,
            )
            # Layer 1 again: tool output is untrusted input (a README can carry an injection)
            guarded = self._middleware.inspect_tool_output(proposal.tool_call.tool_name, result.output)
            observation = Observation(text=guarded.text, is_error=guarded.is_error or not result.ok)
            events.append(StepEvent(step_num, proposal.thought, proposal.tool_call, decision, result, observation))

        return events
