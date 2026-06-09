# agentlint — Build Plan

A deterministic, offline, static configuration linter for AI agent tool/permission
setups (MCP server manifests + tool-call schemas). Flags least-privilege and
misconfiguration problems, maps findings to OWASP LLM Top 10, emits SARIF 2.1.0
and human-readable reports, and runs in CI / pre-commit.

## Architecture

- **Language**: TypeScript (Node 20+), ESM, minimal runtime deps (`yaml` only).
- **Pipeline**: discover config files → adapters parse into a normalized model
  (`ToolRecord` / `ServerRecord`) → rule engine evaluates data-driven rule
  modules → reporters (text / json / SARIF 2.1.0) → exit code from severity
  threshold + baseline suppression.
- **Adapters** (pluggable, behind one registry): MCP configs (`mcp.json`,
  `claude_desktop_config.json` style), Anthropic tool-use schemas, OpenAI
  function-calling schemas. Extension point documented for more (LangChain…).
- **Rules**: one small unit-tested module per rule, registered in an array —
  no switch statements. Each carries id, severity, confidence tier, OWASP
  mapping, message, remediation. Low-confidence rules disabled by default.
- **Config**: `agentlint.config.yaml|json` — enable/disable rules, severity
  overrides, failure threshold, baseline file. Zero-config defaults.
- **Determinism**: no network imports in the analysis path; asserted by test.

## Rule set

| ID | Check | Severity | Confidence | OWASP |
|----|-------|----------|------------|-------|
| AL001 | Wildcard / over-broad scopes | high | high | LLM06 |
| AL002 | High-impact tool auto-approved | high | high | LLM06 |
| AL003 | Instruction-like text in tool description | medium | medium | LLM01 |
| AL004 | Destructive verb without human-in-the-loop | high | high | LLM06 |
| AL005 | Unbounded resource scope | medium | medium | LLM06 |
| AL006 | Mutable MCP server pin | high | high | LLM05 |
| AL007 | Remote-input-to-shell package pattern | high | high | LLM05 |
| AL008 | Network-exposed server without origin validation | medium | medium | LLM03* |
| AL009 | Credential reachable from tool definition | high | high | LLM02 |
| AL010 | Exfiltration composite (broad read + egress) | medium | medium | LLM06 |
| AL011 | No credential expiry / lifetime bound | low | low (opt-in) | LLM06 |

## Milestones

- [x] M1 — Repo scaffold, CLI skeleton, config loader, Apache-2.0 license, CI green on empty test.
- [x] M2 — Normalized Tool/Server model + MCP adapter + Anthropic/OpenAI adapters, parser unit tests.
- [x] M3 — Rule engine + all 11 starter rules with confidence tiers + OWASP mappings, unit-tested.
- [x] M4 — SARIF 2.1.0 reporter + text/json reporters + correct exit codes.
- [x] M5 — Full fixture suite (vulnerable + clean), SARIF snapshot test, all tests green locally & CI.
- [x] M6 — Packaging: npx entry, GitHub Action, pre-commit hook, README with rule table + quickstart.
