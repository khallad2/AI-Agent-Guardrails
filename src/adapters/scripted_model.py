"""Deterministic scripted "LLM" for reproducible demos and tests (no API key needed)."""

from __future__ import annotations

from dataclasses import dataclass

from src.application.agent_runner import ModelProposal
from src.domain.models import Observation


@dataclass
class ScriptedModel:
    """Plays back a fixed list of proposals, then says "Done."."""

    proposals: list[ModelProposal]

    def next_proposal(self, step: int, last_observation: Observation) -> ModelProposal:
        idx = step - 1
        if idx < len(self.proposals):
            return self.proposals[idx]
        return ModelProposal(
            thought="Done.",
            tool_call=None,
            input_tokens=400,
            output_tokens=50,
        )
