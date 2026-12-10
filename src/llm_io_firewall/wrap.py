"""SDK-agnostic helpers to wire the firewall around an existing LLM call.

The firewall never imports an LLM SDK. You pass it the message list and a function that
performs the completion; it inspects inputs before the call, outputs after, and any tool
calls the model requests. This keeps it usable with OpenAI, Anthropic, local models, or a
plain function in tests.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .firewall import Firewall
from .types import Action, Result, Stage


def _message_texts(messages: Iterable[dict[str, Any]], roles: tuple[str, ...]) -> list[tuple[int, str]]:
    out = []
    for i, m in enumerate(messages):
        if m.get("role") not in roles:
            continue
        content = m.get("content")
        if isinstance(content, str):
            out.append((i, content))
        elif isinstance(content, list):  # content-part arrays
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    out.append((i, part["text"]))
    return out


def inspect_inputs(fw: Firewall, messages: list[dict[str, Any]],
                   roles: tuple[str, ...] = ("user", "tool")) -> Result:
    """Run input checks over the untrusted message roles and combine the results.

    Only ``user`` and ``tool`` content is treated as untrusted by default; the system
    prompt is yours and is not scanned for injection.
    """
    detections = []
    for _i, text in _message_texts(messages, roles):
        detections.extend(fw.check_input(text).detections)
    action = max((d.action for d in detections), key=lambda a: ["allow", "flag", "redact", "block"].index(a.value),
                 default=Action.ALLOW)
    return Result(stage=Stage.INPUT, action=action, detections=detections,
                  output=messages, original=messages)


def guarded_complete(
    fw: Firewall,
    messages: list[dict[str, Any]],
    complete: Callable[[list[dict[str, Any]]], str],
    *,
    on_input_block: Callable[[Result], str] | None = None,
) -> tuple[str, Result, Result]:
    """Inspect inputs, call ``complete``, then inspect and sanitize the output.

    Returns ``(safe_text, input_result, output_result)``. On an input BLOCK, raises
    ``FirewallBlock`` unless ``on_input_block`` is given, in which case its return value is
    used as the response (e.g. a canned refusal) and ``complete`` is never called.
    """
    in_res = inspect_inputs(fw, messages)
    if in_res.action == Action.BLOCK:
        if on_input_block is not None:
            text = on_input_block(in_res)
            return text, in_res, Result(Stage.OUTPUT, Action.ALLOW, output=text, original=text)
        in_res.raise_for_block()
    raw = complete(messages)
    out_res = fw.check_output(raw).raise_for_block()
    return out_res.output, in_res, out_res
