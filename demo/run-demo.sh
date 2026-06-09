#!/usr/bin/env bash
# Annotated walkthrough of agentlint against the demo examples.
# Run from the repo root after `npm install && npm run build`:
#   bash demo/run-demo.sh
set -u
cd "$(dirname "$0")/.."
CLI="node dist/src/cli.js"

banner() {
  echo
  echo "════════════════════════════════════════════════════════════════════"
  echo "  $1"
  echo "  $2"
  echo "════════════════════════════════════════════════════════════════════"
}

scan() {
  $CLI scan "$1" --no-color
  echo "  → exit code: $?"
}

banner "01 · kitchen sink" \
  "One config, eight rules: unpinned servers, auto-approved deletes, a live Stripe key, a poisoned description, an exposed SSE port."
scan demo/examples/01-kitchen-sink

banner "02 · supply-chain pins (edge cases)" \
  "11 servers, 6 mutable: exact semver, git SHAs, and image digests pass; @latest, ranges, branches, and missing versions fail (AL006)."
scan demo/examples/02-supply-chain-pins

banner "03 · tool poisoning (false-positive discipline)" \
  "Two genuinely poisoned descriptions fire AL003; 'rates are always fresh' and 'tool must be configured by an administrator' do NOT."
scan demo/examples/03-tool-poisoning

banner "04 · secrets vs placeholders" \
  "Literal ghp_/AKIA/Bearer values fire AL009; \${ENV} and {{ template }} references are recognized as safe injection patterns."
scan demo/examples/04-secrets-and-placeholders

banner "05 · network exposure" \
  "0.0.0.0 and [::] binds and cleartext intranet HTTP fire AL008; loopback, TLS, and origin-allow-listed servers pass."
scan demo/examples/05-network-exposure

banner "06 · exfiltration composite" \
  "open-path.json pairs an unbounded reader with ungated webhook egress (AL010); gated-path.json breaks the path with scope + approval."
scan demo/examples/06-exfiltration-composite

banner "07 · clean best practice" \
  "Pinned versions, env-var secrets, narrow scopes, resource patterns, approval gates: zero findings, exit 0."
scan demo/examples/07-clean-best-practice

banner "08 · baseline adoption" \
  "mcp.json has two real findings (AL001, AL006) — both fingerprinted in .agentlint-baseline.json, so adoption starts green; new findings still fail."
scan demo/examples/08-baseline-adoption

banner "bonus · SARIF for code scanning" \
  "The same scan as 01, machine-readable (first 12 lines):"
$CLI scan demo/examples/01-kitchen-sink --format sarif | head -12
echo "  ..."
