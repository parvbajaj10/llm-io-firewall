# Security policy

Report vulnerabilities privately via GitHub's
[private vulnerability reporting](../../security/advisories/new).

Most valuable: a payload that reaches a blocked sink anyway (a secret or PII value the output
stage passes through unredacted, a tool-call URL host that bypasses the allowlist, a redaction
that leaves the raw secret in `Result.output` or in a detection's evidence). Evasions of the
heuristic input detectors are expected and best filed as regular issues with a test case.
