# llm-io-firewall

[![CI](https://github.com/parvbajaj10/llm-io-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/parvbajaj10/llm-io-firewall/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**A runtime policy layer that sits between your app and an LLM.** It inspects three things an
application actually controls: text going **into** the prompt, text coming **out** of the model,
and the **tool calls** the model asks for. It redacts leaked secrets and PII, strips unsafe
output rendering, and holds tool calls to an allowlist. SDK-agnostic, zero runtime dependencies.

```python
from llm_io_firewall import Firewall, Policy, ToolRule
from llm_io_firewall.wrap import guarded_complete

fw = Firewall(Policy(
    allow_images_in_output=False,                       # no tracking-pixel exfiltration
    default_tool_allowed=False,                         # allowlist tools
    tools={"fetch_url": ToolRule("fetch_url", url_arg_hosts={"url": ["docs.example.com"]})},
))

text, _in, out = guarded_complete(fw, messages, call_openai)  # call_openai(messages) -> str
# a leaked key in the model's answer is already redacted in `text`
```

## Why this, next to a SAST scanner

My [llm-security-semgrep](https://github.com/parvbajaj10/llm-security-semgrep) finds these bugs
in source *before* they ship. This is the other half: a control that runs *in production*, when
the model's output and the tool arguments are attacker-influenced and no static rule can see
them. It is deliberately a **layer**, not a silver bullet.

The honest design stance:

- **Prompt-injection detection is heuristic, so it defaults to `flag`, not `block`.** It can be
  evaded and it false-positives on benign text. Use it for observability and rate-of-attack
  signal, not as your only defense.
- **The controls that earn a `block` are structural**, because they do not depend on guessing
  intent: a secret or PII value in the output, a `javascript:`/`data:` URI or tracking image in
  rendered output, a tool that is not on the allowlist, a tool argument that fails its schema, a
  URL argument whose host is not allowlisted (the tool-call SSRF guard). These are where a
  firewall belongs.

This mirrors the OWASP LLM Top 10: **LLM01** Prompt Injection, **LLM02** Sensitive Information
Disclosure, **LLM05** Improper Output Handling, **LLM06** Excessive Agency.

## What it checks

| Stage | Check | Default action |
|---|---|---|
| input | Prompt-injection / jailbreak phrasing | flag |
| input | Concealment ("don't tell the user") | flag |
| input | Invisible / bidi Unicode | block |
| input | Secrets flowing *into* the prompt (opt-in) | redact |
| output | API keys, tokens, private keys, JWTs | redact (block in `strict`) |
| output | PII: email, Luhn-valid card, SSN, IP | redact |
| output | `javascript:` / `data:` URIs, tracking images, raw `<script>`/`<iframe>` | redact |
| tool call | Tool not on the allowlist | block |
| tool call | Argument not matching its allow/deny patterns | block |
| tool call | Argument over max length | block |
| tool call | URL argument host not allowlisted (SSRF guard) | block |
| tool call | Secret inside a tool argument | flag |

Actions escalate `allow < flag < redact < block`; a stage returns the strictest action any
detector raised. `Result.output` is the sanitized payload to use downstream; `raise_for_block()`
turns a block into a `FirewallBlock` exception.

## Install

```bash
pip install git+https://github.com/parvbajaj10/llm-io-firewall
```

Python 3.10+, standard library only.

## Usage

### Inspect each stage directly

```python
from llm_io_firewall import Firewall, Policy, Action

fw = Firewall(Policy())

fw.check_input(user_message)                 # before it joins the prompt
out = fw.check_output(model_text)            # before you render or store it
if out.action == Action.REDACT:
    model_text = out.output                  # safe, redacted version

call = fw.check_tool_call("transfer", {"to_account": acct, "amount": amt})
call.raise_for_block()                       # refuse disallowed tool calls
```

### Wrap an existing LLM call

```python
from llm_io_firewall.wrap import guarded_complete

def complete(messages):
    return client.chat.completions.create(model="gpt-4o", messages=messages).choices[0].message.content

safe_text, in_result, out_result = guarded_complete(
    fw, messages, complete,
    on_input_block=lambda r: "I can't help with that request.",  # canned refusal instead of raising
)
```

`inspect_inputs` scans only the `user` and `tool` message roles by default; your `system`
prompt is trusted and is never scanned for injection.

### Policy presets

```python
Policy()           # sensible defaults: flag injection, redact secrets/PII, allowlist off
Policy.strict()    # allowlist tools, block on injection, block on output secrets
```

See [examples/quickstart.py](examples/quickstart.py) for a runnable end-to-end demo.

## Design notes

- **No raw secrets in evidence or logs.** Detections carry a redacted snippet
  (`sk-***`), never the matched secret.
- **Credit-card matches are Luhn-checked** so random 16-digit IDs do not trip the PII rule.
- **Tool-argument allowlists accept exact values, globs, and `re:` regexes**, so you can say
  `cmd in {"status","restart"}` or `path not matching ../` precisely.
- **Framework-agnostic by construction**: the package imports no LLM SDK. It works with OpenAI,
  Anthropic, local models, or a plain function, which is also how the test suite runs offline.

## Limitations

- Heuristic input detection is not a guarantee; keep least-privilege tools and human approval
  for high-impact actions regardless of what the input checks say.
- PII detectors are regex-based and locale-limited (US SSN, generic card/email/IP). Add your own
  patterns for other jurisdictions.
- Redaction operates on detected spans in text payloads; structured (JSON) payloads are passed
  through unless a tool-call rule blocks them.

## Development

```bash
pip install -e ".[dev]"
pytest              # 18 tests, fully offline
ruff check src tests
```

## License

MIT. See [LICENSE](LICENSE).
