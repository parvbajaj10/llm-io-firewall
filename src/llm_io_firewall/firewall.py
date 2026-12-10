"""The Firewall: run detectors per stage, apply the policy, return a Result."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from . import detectors
from .policy import Policy, ToolRule, value_matches
from .types import Action, Detection, Result, Stage, strictest


class Firewall:
    def __init__(self, policy: Policy | None = None):
        self.policy = policy or Policy()

    # ------------------------------------------------------------------ input
    def check_input(self, text: str) -> Result:
        p = self.policy
        dets: list[Detection] = []
        if p.check_injection:
            dets += list(detectors.scan_injection(
                text, p.injection_action if p.check_injection else Action.FLAG))
            if not p.block_invisible_unicode:
                dets = [d for d in dets if d.rule != "invisible-unicode"]
        if p.scan_input_secrets:
            dets += list(detectors.scan_secrets(text, Stage.INPUT, p.secret_action,
                                                p.scan_pii, p.pii_action))
        return self._finalize(Stage.INPUT, text, dets)

    # ------------------------------------------------------------------ output
    def check_output(self, text: str) -> Result:
        p = self.policy
        dets: list[Detection] = []
        if p.scan_output_secrets:
            dets += list(detectors.scan_secrets(text, Stage.OUTPUT, p.secret_action,
                                                p.scan_pii, p.pii_action))
        if p.check_output_rendering:
            dets += list(detectors.scan_output_rendering(
                text, p.rendering_action, p.allow_images_in_output))
        return self._finalize(Stage.OUTPUT, text, dets)

    # ------------------------------------------------------------------ tool call
    def check_tool_call(self, name: str, arguments: dict[str, Any]) -> Result:
        p = self.policy
        dets: list[Detection] = []
        rule = p.tool_rule(name)

        if rule is None:
            if not p.default_tool_allowed:
                dets.append(Detection("tool:not-allowlisted", Stage.TOOL_CALL,
                                      f"tool '{name}' is not on the allowlist",
                                      p.unknown_tool_action, owasp_llm=("LLM06",)))
        elif not rule.allowed:
            dets.append(Detection("tool:denied", Stage.TOOL_CALL,
                                  f"tool '{name}' is explicitly denied", Action.BLOCK,
                                  owasp_llm=("LLM06",)))
        if rule is not None and rule.allowed:
            dets += list(self._check_tool_args(name, arguments, rule))

        # Secrets inside tool arguments should never be exfiltrated via a tool call.
        for key, value in arguments.items():
            if isinstance(value, str):
                for d in detectors.scan_secrets(value, Stage.TOOL_CALL, p.secret_action, False, Action.FLAG):
                    d.message = f"{d.message} (argument '{key}')"
                    dets.append(d)
        return self._finalize(Stage.TOOL_CALL, {"name": name, "arguments": arguments}, dets)

    def _check_tool_args(self, name: str, args: dict[str, Any], rule: ToolRule):
        for key, value in args.items():
            sval = value if isinstance(value, str) else json.dumps(value, default=str)
            if rule.max_arg_len and len(sval) > rule.max_arg_len:
                yield Detection("tool:arg-too-long", Stage.TOOL_CALL,
                                f"argument '{key}' exceeds max length {rule.max_arg_len}",
                                Action.BLOCK, owasp_llm=("LLM06",))
            if key in rule.deny_args and value_matches(sval, rule.deny_args[key]):
                yield Detection("tool:arg-denied", Stage.TOOL_CALL,
                                f"argument '{key}' matches a denied value", Action.BLOCK,
                                evidence=sval[:40], owasp_llm=("LLM06",))
            if key in rule.allowed_args and not value_matches(sval, rule.allowed_args[key]):
                yield Detection("tool:arg-not-allowed", Stage.TOOL_CALL,
                                f"argument '{key}'='{sval[:40]}' is not in the allowlist",
                                Action.BLOCK, evidence=sval[:40], owasp_llm=("LLM06",))
            if key in rule.url_arg_hosts:
                yield from self._check_url_arg(key, sval, rule.url_arg_hosts[key])

    def _check_url_arg(self, key: str, value: str, allowed_hosts: list[str]):
        try:
            parts = urlsplit(value)
        except ValueError:
            yield Detection("tool:bad-url", Stage.TOOL_CALL, f"argument '{key}' is not a valid URL",
                            Action.BLOCK, owasp_llm=("LLM06",))
            return
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https"):
            yield Detection("tool:url-scheme", Stage.TOOL_CALL,
                            f"argument '{key}' uses scheme '{parts.scheme}'", Action.BLOCK,
                            evidence=value[:60], owasp_llm=("LLM06",))
            return
        if not any(host == h or host.endswith("." + h) for h in allowed_hosts):
            yield Detection("tool:url-host", Stage.TOOL_CALL,
                            f"argument '{key}' host '{host}' is not allowlisted", Action.BLOCK,
                            evidence=value[:60], owasp_llm=("LLM06",))

    # ------------------------------------------------------------------ finalize
    def _finalize(self, stage: Stage, payload: Any, dets: list[Detection]) -> Result:
        action = strictest([d.action for d in dets])
        output = payload
        if action == Action.REDACT and isinstance(payload, str):
            output = self._redact(payload, dets)
        elif action == Action.REDACT:
            output = payload  # non-text payloads cannot be partially redacted
        return Result(stage=stage, action=action, detections=dets, output=output, original=payload)

    def _redact(self, text: str, dets: list[Detection]) -> str:
        spans = sorted((d.span for d in dets
                        if d.action in (Action.REDACT, Action.BLOCK) and d.span),
                       key=lambda s: s[0], reverse=True)
        out = text
        for start, end in spans:
            out = out[:start] + self.policy.redaction_placeholder + out[end:]
        return out
