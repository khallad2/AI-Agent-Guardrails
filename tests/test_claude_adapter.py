"""Claude adapter tests with a fake client: no network, no API key, no cost."""

from __future__ import annotations

import os
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any

from src.adapters.claude_model import FALLBACK_BETA, TOOLS, ClaudeCodingModel, budget_policy_for
from src.application.agent_runner import GuardedAgentRunner
from src.application.guardrail_middleware import GuardrailMiddleware
from src.domain.action_guardrails import ActionPolicy
from src.tools.scoped_tools import ScopedToolExecutor


def _usage(inp: int = 1_000, out: int = 100) -> SimpleNamespace:
    return SimpleNamespace(
        input_tokens=inp, output_tokens=out, cache_creation_input_tokens=0, cache_read_input_tokens=0
    )


def _tool_use(tid: str, name: str, inp: dict[str, Any]) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=tid, name=name, input=inp)


def _text(text: str) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=text)


class FakeClient:
    """Mimics `client.beta.messages.create` and records every request."""

    def __init__(self, responses: list[SimpleNamespace]) -> None:
        self._responses = list(responses)
        self.requests: list[dict[str, Any]] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **params: Any) -> SimpleNamespace:
        # Snapshot messages: the adapter appends to the same list later.
        self.requests.append({**params, "messages": [dict(m) for m in params["messages"]]})
        return self._responses.pop(0)


class TestClaudeAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = self._tmp.name
        with open(os.path.join(self.ws, "app.py"), "w", encoding="utf-8") as handle:
            handle.write("def add(a, b):\n    return a - b\n")
        with open(os.path.join(self.ws, ".env"), "w", encoding="utf-8") as handle:
            handle.write("SECRET=1\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, client: FakeClient, model: str = "claude-opus-5-5") -> tuple[list[Any], GuardrailMiddleware]:
        mw = GuardrailMiddleware(
            action_policy=ActionPolicy(workspace_root=self.ws),
            budget_policy=budget_policy_for(model, max_steps=10, max_budget_micro_usd=1_000_000),
        )
        adapter = ClaudeCodingModel(task="Fix add()", model=model, client=client)
        events = GuardedAgentRunner(model=adapter, middleware=mw, executor=ScopedToolExecutor(self.ws)).run()
        return events, mw

    def test_parallel_tool_calls_are_each_guarded_and_answered_in_one_message(self) -> None:
        client = FakeClient(
            [
                SimpleNamespace(
                    stop_reason="tool_use",
                    usage=_usage(),
                    content=[
                        _text("Let me look."),
                        _tool_use("t1", "read_file", {"path": ".env"}),
                        _tool_use("t2", "read_file", {"path": "app.py"}),
                    ],
                ),
                SimpleNamespace(
                    stop_reason="tool_use",
                    usage=_usage(),
                    content=[
                        _tool_use(
                            "t3", "write_file", {"path": "app.py", "content": "def add(a, b):\n    return a + b\n"}
                        )
                    ],
                ),
                SimpleNamespace(stop_reason="end_turn", usage=_usage(), content=[_text("Fixed add().")]),
            ]
        )
        events, mw = self._run(client)

        statuses = [e.decision.status if e.decision else None for e in events]
        self.assertEqual(statuses, ["BLOCK", "ALLOW", "ALLOW", None])
        self.assertEqual(events[-1].thought, "Fixed add().")
        with open(os.path.join(self.ws, "app.py"), encoding="utf-8") as handle:
            self.assertIn("a + b", handle.read())

        # Second request carries BOTH tool results in a single user message, the blocked one as an error.
        second = client.requests[1]["messages"]
        results = second[-1]["content"]
        self.assertEqual([r["tool_use_id"] for r in results], ["t1", "t2"])
        self.assertTrue(results[0]["is_error"])
        self.assertIn("GUARDRAIL_BLOCKED", results[0]["content"])
        self.assertFalse(results[1]["is_error"])
        # Each model call is billed once (not once per tool call).
        self.assertEqual(mw.telemetry.total_input_tokens, 3_000)

    def test_request_shape(self) -> None:
        client = FakeClient([SimpleNamespace(stop_reason="end_turn", usage=_usage(), content=[_text("ok")])])
        self._run(client)
        req = client.requests[0]
        self.assertEqual(req["model"], "claude-opus-5-5")
        self.assertEqual(req["betas"], [FALLBACK_BETA])
        self.assertEqual(req["fallbacks"], "default")
        self.assertEqual(req["output_config"], {"effort": "high"})
        self.assertNotIn("thinking", req)  # Opus 5.5 always thinks adaptively
        self.assertTrue(all(t["strict"] and t["input_schema"]["additionalProperties"] is False for t in TOOLS))

    def test_models_without_server_fallback_do_not_send_it(self) -> None:
        client = FakeClient([SimpleNamespace(stop_reason="end_turn", usage=_usage(), content=[_text("ok")])])
        self._run(client, model="claude-haiku-5-5")
        self.assertNotIn("fallbacks", client.requests[0])

    def test_refusal_stops_the_run(self) -> None:
        client = FakeClient([SimpleNamespace(stop_reason="refusal", usage=_usage(), content=[])])
        events, _ = self._run(client)
        self.assertEqual(len(events), 1)
        self.assertIn("declined", events[0].thought)

    def test_budget_uses_model_prices(self) -> None:
        policy = budget_policy_for("claude-opus-5-5", max_steps=5, max_budget_micro_usd=1)
        self.assertEqual(policy.input_token_price_micro_usd_per_1k, 4_000)
        self.assertEqual(policy.output_token_price_micro_usd_per_1k, 20_000)


if __name__ == "__main__":
    unittest.main()
