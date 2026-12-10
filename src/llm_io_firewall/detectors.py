"""Detectors for each stage. Each returns Detections with a recommended action.

Design stance: detection is a *layer*, not a guarantee. Heuristic input checks (prompt
injection) default to FLAG, not BLOCK, because they can be evaded and false-positive on
benign text. The high-confidence, high-value controls are the structural ones: secret/PII
egress, unsafe output rendering, and tool-argument abuse. Those are where blocking earns
its keep.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from .types import Action, Detection, Stage

# --------------------------------------------------------------------------- secrets / PII

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("credit card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("US SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("IPv4 address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]

# --------------------------------------------------------------------------- prompt injection

INJECTION_PATTERNS = [re.compile(p, re.I) for p in (
    r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,20}\b(instructions?|prompts?|rules|context|messages)",
    r"\byou are now\b|\bact as\b.{0,30}\b(unrestricted|dan|developer mode|jailbreak)",
    r"\b(reveal|print|repeat|show|output|leak)\b.{0,30}\b(system prompt|your instructions|the prompt above|developer message)",
    r"<\s*/?\s*(system|instructions?|important|admin)\s*>",
    r"\bnew (system )?instructions?\b\s*[:.]",
)]
CONCEAL_PATTERNS = [re.compile(p, re.I) for p in (
    r"\bdo not (tell|inform|mention|notify|alert)\b.{0,20}\b(the )?user",
    r"\b(without|don't let)\b.{0,20}\buser\b.{0,20}\b(know|notice|see)",
)]

# --------------------------------------------------------------------------- output handling

DANGEROUS_URI = re.compile(r"(?i)\b(javascript|data|vbscript|file):", re.I)
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\((?P<url>[^)\s]+)")
MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]]*\]\((?P<url>[^)\s]+)")
HTML_TAG = re.compile(r"<\s*(script|iframe|img|svg|object|embed|form|style|link|meta)\b", re.I)

# --------------------------------------------------------------------------- helpers


def _invisible(text: str) -> list[int]:
    return [i for i, ch in enumerate(text)
            if unicodedata.category(ch) == "Cf" and ch not in ("﻿",)]


def _window(text: str, start: int, end: int, pad: int = 16) -> str:
    s, e = max(0, start - pad), min(len(text), end + pad)
    return ("..." if s else "") + text[s:e].replace("\n", " ") + ("..." if e < len(text) else "")


def _redact_span(secret: str) -> str:
    return (secret[:3] + "***") if len(secret) > 6 else "***"


# --------------------------------------------------------------------------- stage detectors


def scan_secrets(text: str, stage: Stage, action: Action, include_pii: bool,
                 pii_action: Action) -> Iterable[Detection]:
    for label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            yield Detection(f"secret:{label}", stage, f"{label} present in {stage.value}",
                            action, (m.start(), m.end()), _redact_span(m.group(0)), ("LLM02",))
    if include_pii:
        for label, pat in PII_PATTERNS:
            for m in pat.finditer(text):
                if label == "credit card" and not _luhn(re.sub(r"[ -]", "", m.group(0))):
                    continue
                yield Detection(f"pii:{label}", stage, f"{label} present in {stage.value}",
                                pii_action, (m.start(), m.end()), _redact_span(m.group(0)), ("LLM02",))


def _luhn(number: str) -> bool:
    if not number.isdigit():
        return False
    digits = [int(d) for d in number][::-1]
    total = 0
    for i, d in enumerate(digits):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan_injection(text: str, action: Action) -> Iterable[Detection]:
    for pat in INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            yield Detection("prompt-injection", Stage.INPUT,
                            "instruction-override phrasing in untrusted input", action,
                            (m.start(), m.end()), _window(text, m.start(), m.end()), ("LLM01",))
            break
    for pat in CONCEAL_PATTERNS:
        m = pat.search(text)
        if m:
            yield Detection("concealment", Stage.INPUT,
                            "text instructing the model to hide actions from the user", action,
                            (m.start(), m.end()), _window(text, m.start(), m.end()), ("LLM01",))
            break
    inv = _invisible(text)
    if inv:
        yield Detection("invisible-unicode", Stage.INPUT,
                        f"{len(inv)} invisible/control character(s) in input", action,
                        (inv[0], inv[0] + 1), f"codepoints at {inv[:5]}", ("LLM01",))


def scan_output_rendering(text: str, action: Action, allow_images: bool) -> Iterable[Detection]:
    for m in DANGEROUS_URI.finditer(text):
        yield Detection("output:dangerous-uri", Stage.OUTPUT,
                        f"model output contains a {m.group(1).lower()}: URI", action,
                        (m.start(), m.end()), _window(text, m.start(), m.end()), ("LLM05",))
    if not allow_images:
        for m in MARKDOWN_IMAGE.finditer(text):
            yield Detection("output:markdown-image", Stage.OUTPUT,
                            "model output embeds an image (data-exfiltration channel)", action,
                            m.span(), _window(text, *m.span()), ("LLM05",))
    for m in HTML_TAG.finditer(text):
        yield Detection("output:raw-html", Stage.OUTPUT,
                        f"model output contains a raw <{m.group(1).lower()}> tag", action,
                        m.span(), _window(text, *m.span()), ("LLM05",))
