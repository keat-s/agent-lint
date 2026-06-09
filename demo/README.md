# agentlint demo

Two ways to see the linter work: a CLI walkthrough and an interactive animated web demo. Everything in both is **real engine output** — the web demo replays actual scans, nothing is mocked.

## 1 · CLI walkthrough

From the repo root:

```sh
npm install && npm run build
bash demo/run-demo.sh
```

Runs all eight examples in order with a one-line explanation and the exit code for each.

## 2 · Interactive web demo

```sh
open demo/web/index.html        # or just double-click it — no server, no build, no network
```

Pick an example and watch the pipeline animate: **discover → parse → normalize → rules → report**. The rule sweep flashes across all 11 rules (opt-in AL011 stays dashed), fired rules pop with severity colors and counts, findings cascade in, offending source lines highlight, and a terminal types out the summary with the CI exit code. Click a finding for the fix; hover one to flash its source line.

The page reads `data.js`, which is generated from real scans. After editing any example, regenerate it:

```sh
node demo/web/generate-data.mjs
```

## The examples

| # | Example | Shows | Expected |
|---|---------|-------|----------|
| 01 | `kitchen-sink` | One config tripping 8 different rules at once | 11 findings, exit 1 |
| 02 | `supply-chain-pins` | Pinning edge cases: exact semver / git SHA / image digest pass; `@latest`, `^ranges`, branch refs, bare names, `:latest` fail | 6× AL006, exit 1 |
| 03 | `tool-poisoning` | Directive text in descriptions — plus two near-miss benign descriptions that must **not** fire (false-positive discipline) | 2× AL003, exit 1 |
| 04 | `secrets-and-placeholders` | Literal `ghp_`/`AKIA`/`Bearer` values in env, launch args, and schema defaults vs safe `${ENV}` / `{{ template }}` references | 3× AL009, exit 1 |
| 05 | `network-exposure` | `0.0.0.0` and `[::]` binds and cleartext intranet HTTP vs loopback, TLS, and origin-allow-listed servers | 3× AL008, exit 1 |
| 06 | `exfiltration-composite` | Two individually-harmless tools forming an exfiltration path; the gated variant breaks it | 1× AL010, exit 1 |
| 07 | `clean-best-practice` | What a least-privilege config looks like | 0 findings, exit 0 |
| 08 | `baseline-adoption` | Real findings suppressed by a committed baseline so adoption starts green | 0 new findings, exit 0 |
