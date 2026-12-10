"""Core types: where a check runs, what it found, and what the policy decides."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Stage(str, Enum):
    INPUT = "input"          # text heading into the prompt (user, retrieved docs, tool output)
    OUTPUT = "output"        # text coming back from the model, before it is used
    TOOL_CALL = "tool_call"  # a tool/function call the model asked for


class Action(str, Enum):
    ALLOW = "allow"      # nothing matched
    FLAG = "flag"        # report but let it through (observability)
    REDACT = "redact"    # return a modified, safer payload
    BLOCK = "block"      # refuse; the caller must not proceed


# Ordered so max() picks the most restrictive.
_ACTION_RANK = {Action.ALLOW: 0, Action.FLAG: 1, Action.REDACT: 2, Action.BLOCK: 3}


def strictest(actions: list[Action]) -> Action:
    return max(actions, key=lambda a: _ACTION_RANK[a]) if actions else Action.ALLOW


@dataclass
class Detection:
    rule: str
    stage: Stage
    message: str
    action: Action
    span: tuple[int, int] | None = None   # character offsets in the inspected text
    evidence: str = ""                    # redacted snippet, never the raw secret
    owasp_llm: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "stage": self.stage.value,
            "action": self.action.value,
            "message": self.message,
            "span": list(self.span) if self.span else None,
            "evidence": self.evidence,
            "owasp_llm": list(self.owasp_llm),
        }


@dataclass
class Result:
    stage: Stage
    action: Action
    detections: list[Detection] = field(default_factory=list)
    output: Any = None          # the (possibly redacted) payload to use downstream
    original: Any = None

    @property
    def allowed(self) -> bool:
        return self.action != Action.BLOCK

    @property
    def modified(self) -> bool:
        return self.output != self.original

    def raise_for_block(self) -> Result:
        if self.action == Action.BLOCK:
            raise FirewallBlock(self)
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage.value,
            "action": self.action.value,
            "allowed": self.allowed,
            "modified": self.modified,
            "detections": [d.to_dict() for d in self.detections],
        }


class FirewallBlock(Exception):
    """Raised by ``Result.raise_for_block`` and the enforcing wrappers on a BLOCK."""

    def __init__(self, result: Result):
        self.result = result
        rules = ", ".join(d.rule for d in result.detections if d.action == Action.BLOCK)
        super().__init__(f"blocked at {result.stage.value}: {rules}")
