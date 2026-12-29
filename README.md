# patch-pulse v2.1 (Linux-only)

Production-oriented **Linux** vulnerability remediation orchestration platform with a 3-Tier Governance Policy.

> **Linux exclusive:** Patch Pulse v2.1 runs only on Linux
> (`sys.platform` starting with `linux`) — a Linux host/VM, the provided
> Linux Docker image, or WSL2. On Windows/macOS/other platforms the CLI
> exits immediately with a clear error. `--allow-non-linux` exists only
> for tests/development and is not supported for remediation.
> Remediation targets Linux hosts via `ansible/patch_linux.yml` only;
> there is no Windows playbook.

## Start here (easy)

Full power stays: every command, flag, governance gate, and safety check
from v2/v2.1 is still here. This layer only makes it easier to start.

```bash
./install.sh                 # one command: venv + packages + .env
. .venv/bin/activate
python -m app.main demo      # sample data, safe, changes nothing
python -m app.main           # colour menu (NO_COLOR=1 turns colour off)
```

Make a report you can open in a browser:

```bash
python -m app.main report --input examples/vulnerabilities.json --format html --output report.html
python -m app.main demo --html demo-report.html
```

Simple words:

| Word | Means |
|---|---|
| SLA | deadline to fix a problem |
| Tier 1 / 2 / 3 | low-risk auto fix / needs approved Jira change / needs manual CAB approval |
| dry-run | safe preview - shows the plan, changes nothing |
| OWASP LLM | top 10 risks for AI / chatbot apps |
| overdue | late - past the fix deadline |

Errors now say what went wrong and a `Fix:` next step, e.g.
`File not found: nope.json` -> check the path or run the demo.

## Governance

| Tier | Environment / Asset | Workflow |
|---|---|---|
| Tier 1 | Dev/Staging | Auto-remediate with Ansible/API |
| Tier 2 | Standard infrastructure | Jira Standard Change request, then remediation |
| Tier 3 | Critical infrastructure | Manual CAB approval required before execution |

The application defaults to **dry-run** mode. Remediation requires explicit configuration.

## Features

- Vulnerability ingestion from JSON
- Governance classification
- Tier 1 Ansible execution
- Tier 2 Jira Standard Change creation
- Tier 3 CAB approval gate
- Verification hooks
- Structured audit logging
- Retries with exponential backoff
- Environment-variable secrets
- Scope/production safety controls
- CLI workflow
- Unit tests
- Docker support (Linux containers)
- Linux-only platform check (`--allow-non-linux` for tests only)
- GitHub Actions CI

## Quick start

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate  # Linux

pip install -r requirements.txt
python -m app.main --help
```

Run the sample in dry-run mode:

```bash
python -m app.main remediate --input examples/vulnerabilities.json
```

Enable a real Tier 1 Ansible run only after validating inventory and controls:

```bash
export PATCH_PULSE_DRY_RUN=false
export PATCH_PULSE_ALLOWED_ENVIRONMENTS=dev,staging
python -m app.main remediate --input examples/vulnerabilities.json
```


## What's new in v2.1 (architecture)

Same CLI, stronger internals. The CLI never executes Ansible/Jira
directly and never decides authorisation itself:

- **Central governance** (`app/governance/decision.py`):
  `authorize_remediation()` returns a structured `Decision`
  (`DRY_RUN` / `AUTHORIZED` / `AWAITING_APPROVAL` / `MANUAL_GATE` /
  `DENIED`, tier, reasons, approval ref, idempotency key, rollback plan).
  Creating a Jira ticket is not approval — Tier 2 execution needs
  `--jira-approved REF`; Tier 3 needs `--cab-approved REF` and even then
  only reaches a manual execution gate (never auto-executed).
- **State machine** (`app/state_machine.py`): DISCOVERED → CLASSIFIED →
  PLANNED / AWAITING_APPROVAL → AUTHORIZED → EXECUTING → VERIFYING →
  COMPLETED, plus REJECTED / FAILED / VERIFICATION_FAILED /
  ROLLBACK_REQUIRED / CANCELLED. Invalid transitions raise.
- **Execution guard** (`app/execution_guard.py`): environment allowlist,
  production disabled by default, playbook/inventory allowlists, shell
  metacharacters in JSON values rejected, argv-list commands only
  (`shell=False`).
- **Jira approval verification** (`app/remediation/jira.py`): a
  `--jira-approved REF` is verified against the Jira API before Tier 2
  execution — `PROJECT-123` format + configured project, issue must
  exist, status must be approved (`JIRA_VERIFY_STATUS_NAMES`, default
  `Approved` only), and the change must be bound to this vulnerability/
  asset/package. Fake, unapproved, reused, or unverifiable (no config /
  API error) references are rejected fail-closed.
- **Real patch verification** (`app/verification.py`): Ansible exit 0 is
  not proof. `PackageVersionProbe` queries dpkg (`dpkg-query`) or rpm
  (`rpm -q`) via an injectable argv runner and compares the installed
  version with the fixed version; COMPLETED only if installed >= fixed.
  Failure → VERIFICATION_FAILED → ROLLBACK_REQUIRED.
- **Rollback** (`app/rollback.py`): plan defined before execution;
  `RollbackExecutor` recovers by package-manager downgrade
  (`apt-get install --allow-downgrades pkg=prev` / `dnf downgrade`),
  dry-run preview by default, argv-only under the execution guard, and
  refuses to guess without a captured pre-change version
  (`remediate --previous-version X --execute-rollback` for real runs).
- **Persistent idempotency** (`app/idempotency.py`): stable key per
  remediation, claimed before execution and stored in SQLite
  (`PATCH_PULSE_IDEMPOTENCY_FILE`, default
  `./audit/patch-pulse-idempotency.sqlite3`), so duplicates after a
  restart return the first result without re-executing. Dry-run /
  awaiting-approval outcomes release the claim for a later approved run.
- **SSRF protection** (`app/live_check.py`): the live checker blocks
  private/loopback/link-local/reserved/multicast and cloud-metadata
  destinations — direct, via DNS, or via HTTP redirect — before any
  request. Own LAN/localhost targets need explicit `--allow-private`.
- **Tamper-evident audit** (`app/audit/logger.py`): structured JSONL
  events with `event_id`, monotonic `seq`, UTC timestamp,
  `correlation_id`, approval refs, recursive secret redaction, and a
  SHA-256 hash chain (`prev_hash`/`hash`). Appends hold an inter-process
  file lock and re-read the chain head under it (no concurrent-write
  forks); `verify_chain(path, expected_events=, expected_head=)` detects
  edits, deletions, seq gaps/duplicates, and truncation. Ship the log
  to protected/remote storage in production.
- **Integration tests** (`tests/test_integration_mock_vm.py`): full
  governed flow on a disposable mock Linux VM — patch, dpkg-verify,
  rollback-restore, restart duplicate suppression, audit chain.
- Retries: transient exceptions and read-only verification only — a
  failed Ansible run is inspected (FAILED), not blindly repeated.

```bash
python -m app.main remediate --input examples/vulnerabilities.json --dry-run
PATCH_PULSE_DRY_RUN=false python -m app.main remediate --input vulns.json --jira-approved SEC-123 --actor rtx
PATCH_PULSE_DRY_RUN=false python -m app.main remediate --input vulns.json --cab-approved CAB-42
python -m app.main --version   # patch-pulse 2.1.0
```


## What's new in v2 (CLI)

Feature-rich CLI, stdlib + existing deps only (requests, PyYAML). No dashboard.

**All-in-one:** run with no arguments (or `menu`) for the interactive
Linux terminal menu — 1 Live web/IP check, 2 Scan file, 3 SLA,
4 Make a report, 5 AI risks (OWASP LLM), 6 Fix plan (safe preview),
7 Check my files, 8 Try the demo, 0 Exit. Colour banner on a terminal;
`NO_COLOR=1` disables colour. It loops until you
exit; prompts default to `examples/vulnerabilities.json`. The live check
still asks you to confirm you own / are authorised to test the target.

```bash
python -m app.main            # interactive menu
python -m app.main menu       # same
python -m app.main all --input examples/vulnerabilities.json
python -m app.main all --input examples/llm-vulnerabilities.json --format json
python -m app.main all --input examples/vulnerabilities.json --format markdown --output all.md
```

`all` runs scan + SLA + OWASP LLM tagging + dry-run plan in one summary
(table, `json`, or `markdown`). Exit code **2** if anything is
SLA-overdue (same convention as `sla`), else 0. Plan is dry-run only.

| Command | What it does |
|---|---|
| `menu` (or no args) | Interactive all-in-one menu: live check / scan / SLA / report / OWASP LLM / plan / validate |
| `all` | Scan + SLA + OWASP LLM + dry-run plan summary. Formats: `table` (default), `json`, `markdown`. Exit 2 if overdue |
| `scan` | Classify by tier + SLA, summary table. Filters: `--severity`, `--environment`, `--tier`. Formats: `table` (default, colour), `json`, `csv`, `markdown` |
| `report` | Export a report: `--format json\|csv\|markdown\|html`, `--output file` |
| `sla` | SLA due dates, most urgent first. `--overdue-only`. **Exit code 2 if any overdue** (CI-friendly) |
| `plan` | Dry-run remediation plan per tier with gates/steps. Executes nothing. `--format text\|json` |
| `validate` | Validate `config.yaml` and optionally an input file, with clear error list |
| `remediate` | Original governed flow (dry-run by default; `--dry-run` forces it) |
| `llm` | OWASP LLM Top 10: `llm list`, `llm show LLM01`, `llm check "text"` / `--input file` (exit 2 if tagged) |
| `demo` | Sample-data demo (no network, changes nothing). `--html FILE` also saves an HTML report |
| `check` | Safe live web/IP check: DNS, HTTP security headers, TLS expiry, robots.txt/security.txt, optional `--ports`. Requires `--i-own-this`. Exit 2 if medium+ findings |

```bash
python -m app.main scan     --input examples/vulnerabilities.json
python -m app.main scan     --input examples/vulnerabilities.json --severity critical
python -m app.main sla      --input examples/vulnerabilities.json --overdue-only
python -m app.main plan     --input examples/vulnerabilities.json
python -m app.main report   --input examples/vulnerabilities.json --format markdown --output report.md
python -m app.main report   --input examples/vulnerabilities.json --format csv --output report.csv
python -m app.main report   --input examples/vulnerabilities.json --format html --output report.html
python -m app.main demo
python -m app.main validate --input examples/vulnerabilities.json
python -m app.main --version
```

### SLA

Days from `discovered_at` (optional ISO date in the input JSON) to remediation:

| Severity | SLA |
|---|---|
| critical | 7 days |
| high | 14 days |
| medium | 30 days |
| low | 90 days |
| info | 180 days |

Override in `config/config.yaml` under `sla:`. Status is `overdue`,
`due-soon` (<= 3 days left), `ok`, or `unknown` (no `discovered_at`;
due date then counts from today). Use `--as-of YYYY-MM-DD` to calculate
SLA as of a fixed date (reproducible reports/tests).

### OWASP LLM Top 10

Built-in catalog (`app/llm_risks.py`), tagged automatically in `scan` /
`report` / `plan` when a vulnerability has an explicit `llm_id`
(e.g. `"llm_id": "LLM01"`) or its `title`/`description` matches a risk.
Rows gain `llm_id`, `llm_risk`, `llm_tags`, `llm_match`
(`explicit` | `keyword`); summaries gain `llm_tagged` + `by_llm_risk`.
Filter with `scan --llm LLM01` or `scan --llm-only`.

| ID | Risk | Description |
|---|---|---|
| LLM01 | Prompt Injection | Malicious inputs steer model behavior. |
| LLM02 | Sensitive Information Disclosure | Leaking private data, credentials, or PII. |
| LLM03 | Excessive Agency | Over-broad permissions, tools, or autonomy (up from 2025). |
| LLM04 | Supply Chain | Compromised models, datasets, plugins, or dependencies. |
| LLM05 | Data and Model Poisoning | Tampering with training, fine-tuning, or RAG data. |
| LLM06 | Unbounded Consumption | Runaway token/compute costs, DoS, or rate-limit abuse. |
| LLM07 | Misinformation | Plausible-sounding hallucinations or fabricated outputs. |
| LLM08 | Hidden Context Exposure | Exposing non-user-visible context (system prompts, retrieved docs, tool schemas, memory). |
| LLM09 | Vector and Embedding Weaknesses | Retrieval manipulation, inversion, or cross-tenant leaks. |
| LLM10 | Improper Output Handling | Passing unvalidated model output into downstream sinks. |

```bash
python -m app.main llm list
python -m app.main llm show LLM01
python -m app.main llm check "prompt injection in chatbot"
python -m app.main llm check --input examples/llm-vulnerabilities.json
python -m app.main scan --input examples/llm-vulnerabilities.json --llm-only
```


### Live web/IP check (`check`)

Safe, non-intrusive checks for a website/IP **you own or are authorised
to test** — no exploitation, brute force, payloads, or crawling. The
`--i-own-this` flag is required (alias `--authorized`); without it the
command refuses and prints a warning.

Checks: DNS resolution, HTTP status/redirects, security headers
(HSTS, CSP, clickjacking/X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy), Server/X-Powered-By disclosure,
cookie flags (Secure/HttpOnly/SameSite), TLS protocol + certificate
expiry (warns <= 30 days, high <= 14, critical if expired),
`robots.txt` and `security.txt` presence. With `--ports`, also bare
TCP-connect checks to common ports (21, 22, 23, 25, 53, 80, 110, 143,
443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017); risky open ports
(Telnet, SMB, RDP, exposed databases, ...) are flagged high/medium.

```bash
# Your own site / IP only:
python -m app.main check https://example.com --i-own-this
python -m app.main check 192.168.1.10 --i-own-this --allow-private --ports
python -m app.main check example.com --i-own-this --format json
python -m app.main check example.com --i-own-this --format markdown --output check.md
python -m app.main check example.com --i-own-this --timeout 3
```

SSRF protection blocks private/loopback/link-local/metadata targets
(including via DNS or redirect) unless you pass `--allow-private` for
your own authorised LAN/localhost target.

Exit code **2** if any medium/high/critical finding (CI-friendly),
**1** on error or missing authorisation, **0** otherwise. Bare hosts
default to HTTPS (`host:80` means HTTP); credentials in the URL are
rejected. Implementation: `app/live_check.py` (stdlib only).


### Tests

```bash
pip install -r requirements.txt
python -m pytest -q  # on Linux; platform tests mock sys.platform
```

On a non-Linux dev machine, individual CLI commands can be exercised
with `--allow-non-linux` (before or after the subcommand), e.g.
`python -m app.main --allow-non-linux llm list`. This bypass is for
tests/development only — never use it for real remediation.

## Security model

- Never commit `.env`, API tokens, SSH keys, or credentials.
- Jira and other credentials are read from environment variables.
- Tier 1 is restricted to explicitly allowed environments.
- Tier 2 never executes until the Jira change is verified approved via the API (fake/unapproved IDs rejected).
- Tier 3 never auto-executes; CAB approval is an external/manual control.
- Production remediation is disabled by default.
- Every workflow produces an audit event.

## Example input

See `examples/vulnerabilities.json`.

## License

MIT
