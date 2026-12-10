"""The Policy object: configure what each stage checks and how strict it is."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from .types import Action


@dataclass
class ToolRule:
    """Constraints for one tool the model may call.

    ``allowed_args`` maps an argument name to a list of allowed values or glob/``re:``
    patterns. ``deny_args`` forbids values. ``url_arg_allowlist`` maps a URL-valued
    argument to allowed host suffixes (SSRF guard for tool calls).
    """

    name: str
    allowed: bool = True
    allowed_args: dict[str, list[str]] = field(default_factory=dict)
    deny_args: dict[str, list[str]] = field(default_factory=dict)
    url_arg_hosts: dict[str, list[str]] = field(default_factory=dict)
    max_arg_len: int | None = None


@dataclass
class Policy:
    # input stage
    check_injection: bool = True
    injection_action: Action = Action.FLAG       # heuristic: flag, don't block, by default
    block_invisible_unicode: bool = True
    scan_input_secrets: bool = False             # catch secrets flowing INTO the prompt

    # output stage
    scan_output_secrets: bool = True             # catch secrets flowing OUT of the model
    secret_action: Action = Action.REDACT
    scan_pii: bool = True
    pii_action: Action = Action.REDACT
    check_output_rendering: bool = True
    rendering_action: Action = Action.REDACT
    allow_images_in_output: bool = False

    # tool stage
    default_tool_allowed: bool = True            # allowlist mode when False
    unknown_tool_action: Action = Action.BLOCK
    tools: dict[str, ToolRule] = field(default_factory=dict)

    redaction_placeholder: str = "[REDACTED]"

    @classmethod
    def strict(cls) -> Policy:
        """Allowlist tools, block on injection, redact everything sensitive."""
        return cls(
            injection_action=Action.BLOCK,
            scan_input_secrets=True,
            default_tool_allowed=False,
            secret_action=Action.BLOCK,
        )

    def tool_rule(self, name: str) -> ToolRule | None:
        return self.tools.get(name)


def value_matches(value: str, patterns: list[str]) -> bool:
    for p in patterns:
        if p.startswith("re:"):
            if re.fullmatch(p[3:], value):
                return True
        elif fnmatch.fnmatch(value, p) or value == p:
            return True
    return False
