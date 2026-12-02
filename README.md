# CrossAgent Security Scan

**GitHub Action — behavioral firewall for AI agents.**

Scans your AI agent prompts, system instructions, and memory inputs for prompt injection, context poisoning, and jailbreak attempts on every push and PR. Free — no API key required.

## Usage

```yaml
- uses: tanmaysangam018/crossagent-action@v1
```

That's it. Zero configuration required.

## Full example

```yaml
name: AI Security Scan

on:
  push:
    branches: [main]
  pull_request:

jobs:
  crossagent-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tanmaysangam018/crossagent-action@v1
        with:
          fail-on: likely_injection   # suspicious | likely_injection | definite_injection
          threshold: 70               # risk score 0–100
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api-key` | No | — | CrossAgent API key. Free scanner works without one. |
| `threshold` | No | `70` | Risk score (0–100) above which to flag a finding |
| `fail-on` | No | `likely_injection` | Minimum verdict to fail the build |
| `paths` | No | Auto | Comma-separated glob patterns to scan |

## Outputs

| Output | Description |
|---|---|
| `findings-count` | Number of issues found |
| `highest-score` | Highest risk score detected (0–100) |
| `verdict` | Overall verdict: `clean` \| `suspicious` \| `likely_injection` \| `definite_injection` |

## What it scans

- System prompts and agent instructions (`.txt`, `.md`, `.prompt`)
- Agent config files (`.json`, `.yaml`, `.yml`)
- Inline prompts in code — template literals, triple-quoted strings (`.ts`, `.js`, `.py`)
- Environment variables containing prompt content (`.env`)

## What it detects

- Prompt injection attempts (`ignore previous instructions`, `jailbreak`, role overrides)
- Context poisoning (fake policy injections, authority impersonation)
- PII leakage patterns (SSN, credit card, medical data in prompts)
- Sensitive topic manipulation (financial advice, medical guidance overrides)

## Powered by

[CrossAgent Engram](https://crossagentsi.vercel.app) — behavioral firewall for AI agents.  
Scanner is [BSL 1.1 licensed](https://crossagentsi.vercel.app/trust). Converts to MIT on 2030-01-01.
