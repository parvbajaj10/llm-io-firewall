# Changelog

## 0.1.0

First release.

- Input, output and tool-call stages with an `allow < flag < redact < block` action model.
- Output secret/PII redaction (Luhn-checked cards), unsafe-rendering guards (javascript:/data:
  URIs, tracking images, raw HTML), and heuristic prompt-injection / invisible-Unicode flags.
- Tool-call allowlisting with per-argument allow/deny patterns, length caps and a URL-host
  (SSRF) guard; secrets-in-arguments detection.
- `Policy()` and `Policy.strict()` presets; SDK-agnostic `guarded_complete` wrapper.
