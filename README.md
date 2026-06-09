# agentlint

**agentlint** is a deterministic, static configuration linter for AI agent setups: it reads your MCP server manifests and tool-call schemas and flags least-privilege and misconfiguration problems the same way ESLint flags code smells or tfsec flags risky Terraform. Every finding maps to the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/) (Excessive Agency, Prompt Injection surface, Supply Chain) and explains both *why* it matters and *how* to fix it. It is pure static analysis — offline, no model calls, no telemetry, sub-second — built to run in CI and pre-commit.

## Install

```sh
# one-off
npx agentlint scan .

# or as a dev dependency
npm install --save-dev agentlint
```

From a clone of this repo: `npm install && npm run build && node dist/src/cli.js scan .`

## Quickstart

```sh
# scan the current repo with zero config
npx agentlint scan .

# machine-readable formats
npx agentlint scan . --format sarif --output agentlint.sarif
npx agentlint scan . --format json

# see the rule table
npx agentlint list-rules
```

agentlint discovers and parses, anywhere under the scan path:

- **MCP client/server configs** — `mcp.json`, `.mcp.json`, `claude_desktop_config.json`-style files (an `mcpServers`/`servers` map, optionally listing each server's tools),
- **Anthropic tool-use schemas** — a `tools` array (or bare array) of `{name, description, input_schema}`,
- **OpenAI function-calling schemas** — a `tools` array of `{type: "function", function: {...}}` or a legacy `functions` array.

A sample finding:

```
HIGH AL002 (auto-approve-high-impact) mcp.json:7
  Tool "delete_file" has side-effect class "destructive" but is configured to run
  without confirmation (auto-approve). A prompt-injected agent can invoke it silently.
  fix: Remove "delete_file" from the auto-approve/alwaysAllow list, or set
  requires_approval so a human confirms each invocation. Reserve auto-approve for
  read-only tools.
  owasp: LLM06 Excessive Agency | confidence: high | fingerprint: 5ed237b5057cb850
```

**Exit codes:** `0` — no findings at/above the threshold · `1` — findings · `2` — usage/config error.

## Rules

| ID | Check | Severity | Confidence | Default | OWASP |
|----|-------|----------|------------|---------|-------|
| <a id="al001"></a>AL001 | Wildcard / over-broad scope (`*`, `read:*`, `admin`, ...) | high | high | on | LLM06 Excessive Agency |
| <a id="al002"></a>AL002 | High-impact tool with auto-approve / no confirmation | high | high | on | LLM06 Excessive Agency |
| <a id="al003"></a>AL003 | Instruction-like text in a tool description (tool poisoning surface) | medium | medium | on | LLM01 Prompt Injection |
| <a id="al004"></a>AL004 | Destructive/exec semantics without human-in-the-loop | high | high | on | LLM06 Excessive Agency |
| <a id="al005"></a>AL005 | State-changing tool with no resource filter/pattern | medium | medium | on | LLM06 Excessive Agency |
| <a id="al006"></a>AL006 | MCP server launched from a mutable pin (`latest`, ranges, branches, no version) | high | high | on | LLM05 Supply Chain |
| <a id="al007"></a>AL007 | Remote-input-to-shell package pattern (e.g. `mcp-remote` < 0.1.16, CVE-2025-6514; `curl \| sh` launches) | high | high | on | LLM05 Supply Chain |
| <a id="al008"></a>AL008 | HTTP/SSE server exposed beyond loopback without an origin/host allow-list (DNS-rebinding class, CVE-2025-66414) | medium | medium | on | LLM05 / DNS rebinding |
| <a id="al009"></a>AL009 | Credential/secret embedded in a tool definition, schema literal, or server env | high | high | on | LLM02 Sensitive Information Disclosure |
| <a id="al010"></a>AL010 | Exfiltration composite: broad data-read + ungated network egress in one agent | medium | medium | on | LLM06 Excessive Agency |
| <a id="al011"></a>AL011 | Credential configured with no expiry / lifetime bound | low | low | **off (opt-in)** | LLM06 Excessive Agency |

False-positive discipline is the product: low-confidence rules ship disabled, every finding carries a confidence tier, and accepted findings can be baselined instead of silenced wholesale.

## Configuration

Place `agentlint.config.yaml` (or `.yml`/`.json`, or `.agentlintrc.yaml`/`.json`) in the scan root, or pass `--config <file>`. Zero config is a supported configuration. See [`agentlint.config.example.yaml`](agentlint.config.example.yaml).

```yaml
severityThreshold: medium    # exit 1 when findings at/above this remain (high|medium|low)
baseline: .agentlint-baseline.json
rules:
  AL011: true                # enable an opt-in rule
  AL003: false               # disable a rule
  AL005:
    severity: low            # override a severity
```

CLI flags (`--severity-threshold`, `--baseline`) override the config file.

### Baseline (incremental adoption)

Suppress today's accepted findings so only new ones fail CI:

```sh
npx agentlint scan . --baseline .agentlint-baseline.json --update-baseline
git add .agentlint-baseline.json
```

Subsequent scans with `--baseline` (or `baseline:` in config) report only findings whose fingerprint is not in the file.

## GitHub Action

Uploads SARIF to code scanning, so findings appear on PRs and in the Security tab:

```yaml
name: agentlint
on: [push, pull_request]
permissions:
  security-events: write
  contents: read
jobs:
  agentlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: keat-s/agent-lint@main
        with:
          path: .
          severity-threshold: medium
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/keat-s/agent-lint
    rev: main
    hooks:
      - id: agentlint
```

## Design guarantees

- **Deterministic & offline.** Same input → same output. The analysis path makes no network calls — asserted by a test that booby-traps every network entry point and by a check that no network-capable module is imported.
- **Fast.** Pure parsing + rule evaluation; the test suite asserts sub-second scans.
- **Extensible.** An adapter is one module implementing `detect`/`parse` ([`src/adapters/index.ts`](src/adapters/index.ts)); a rule is one small unit-tested module appended to the registry ([`src/rules/index.ts`](src/rules/index.ts)) — no switch statements to edit.

## Roadmap

Runtime enforcement (a policy gateway that applies these checks to live tool calls) is a future phase; the static linter stays dependency-light and offline forever.

## License

[Apache-2.0](LICENSE)
