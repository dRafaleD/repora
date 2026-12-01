<div align="center">

# REPORA

### Repository Guardian

**Review what vibe coding leaves behind.**

A small Rust CLI for exposed secrets, sensitive files, risky configuration and locked dependencies.<br>
English interface. Green-on-black terminal. Offline by default.

[![CI](https://github.com/dRafaleD/repora/actions/workflows/check.yml/badge.svg)](https://github.com/dRafaleD/repora/actions/workflows/check.yml)
![Version](https://img.shields.io/badge/version-0.5.0-22c55e)
![Rust](https://img.shields.io/badge/built_with-Rust-dea584)
[![MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

[Quick start](#quick-start) · [Features](#features) · [Commands](#commands) · [Reference](docs/REFERENCE.md)

![REPORA terminal workspace with green ASCII art, system information and a scan menu](docs/assets/terminal.jpg)

<sub>Captured from real REPORA CLI output on Windows, rendered as a terminal preview in an isolated demo workspace.</sub>

</div>

## Why REPORA?

Fast AI-assisted prototyping ("vibe coding") can leave exposed API keys, local `.env` files, `NEXT_PUBLIC_*` secret leaks and unsafe defaults behind. REPORA gives you a fast, multi-core, explainable review step before you commit or share a repository.

It reads source text and local Git data, keeps detected values out of its output, and shows where each pattern was found. Findings are review signals; they do not establish credential validity or exploitability.

## Quick start

Download a prebuilt archive from [GitHub Releases](https://github.com/dRafaleD/repora/releases) (published on tagged `v*` releases for Linux, Windows and macOS), or install from source with [Rust and Cargo](https://www.rust-lang.org/tools/install):

```sh
cargo install --git https://github.com/dRafaleD/repora.git --locked --bin repora
```

Or build from a local clone:

```sh
git clone https://github.com/dRafaleD/repora.git
cd repora
cargo install --path . --locked --bin repora
```

Ensure Cargo's `bin` directory is on `PATH`: normally `%USERPROFILE%\.cargo\bin` on Windows or `$HOME/.cargo/bin` on Linux/macOS.

```sh
# Initialize repora.toml (optionally add pre-commit hook and GitHub workflow).
repora init
repora init --hook --ci

# Open the interactive workspace in your current directory.
repora

# Scan a repository directly.
repora scan /path/to/project
repora scan /path/to/project --fail-on-findings
```

For Windows paths:

```powershell
repora ui "C:\projects\my-app"
repora scan "C:\projects\my-app" --json
```

Use **↑ / ↓** and **Enter**, or **1–9**, in the workspace. **Q**, **Esc** or **Ctrl+C** exits. ASCII startup, animation and a system card are built in; no neofetch installation is required. The interface is in English.

## Features

| Area | What you can review |
|---|---|
| Secrets & AI Keys | Private keys, OpenAI, Anthropic, Hugging Face, Groq, GitHub, AWS, Google, Slack, Stripe, npm, SendGrid, Telegram, Resend, JWT, Bearer tokens, `NEXT_PUBLIC_*`/`VITE_*` client-exposed secrets, hardcoded secrets (with Shannon-entropy noise filtering) and credential URLs |
| Sensitive files | `.env`, selected credential files, key stores and Terraform state |
| Configuration | Debug, wildcard CORS, disabled TLS, unsafe containers and selected workflow/cookie/auth signals |
| Git | Working tree (parallel multi-core scan), changed files, staged **index contents**, optional `--respect-gitignore`, and bounded local history |
| Dependencies | Offline locked-package inventory; optional OSV advisory checks |
| Review | Interactive explorer with search, priority, rule, filename and new-finding filters |
| Baselines | Compare redacted-context fingerprints and focus on new findings |
| Reports | Text, JSON, SARIF 2.1.0, Markdown and standalone searchable HTML |
| Policy | `repora.toml` exclusions, expiring exceptions, inline `repora:ignore` comments and custom regex rules |
| Diagnostics & Setup | `repora init` starter config/hook/CI generator and `repora doctor` environment checks |

## Commands

```sh
# Current text files, including ignored local files such as .env.
repora scan .

# What is actually staged for your next commit.
repora scan . --staged --fail-on-findings

# Whole changed files since a reference, plus non-ignored new files.
repora scan . --changed HEAD

# Working tree plus available local history.
repora scan . --history --max-commits 100
repora scan . --history --all-refs --max-commits 100

# Offline package inventory, or explicit online OSV queries.
repora scan . --inventory --json
repora scan . --dependencies --json

# Filter by minimum priority (low / medium / high).
repora scan . --min-severity high --fail-on-findings

# Save reports; existing files are never overwritten.
repora scan . --json --output report.json
repora scan . --format sarif --output report.sarif
repora scan . --format html --output report.html
repora scan . --format markdown --output report.md

# Open or filter an existing JSON report.
repora review report.json
repora review report.json --severity high --json

# Local diagnostics, rule catalog, and full command help.
repora doctor
repora rules
repora scan --help
```

`--history`, `--changed` and `--staged` are mutually exclusive. Git-aware modes need Git; changed-file mode needs a valid comparison reference. History never fetches and excludes remote refs, reflogs and unreachable objects.

### Track new findings

```sh
repora scan . --save-baseline repora-baseline.json
repora scan . --baseline repora-baseline.json --only-new --fail-on-findings
```

Only complete, unfiltered scans can create baselines. They are bound to the same canonical scan root, tool version, modes and configuration policy. Baselines store scope metadata and fingerprints, not detected values. Keep local baselines out of public repositories.

### Configure your scan

REPORA loads `repora.toml` from the scan root (falling back to the legacy `guvenlikbakici.toml` if present). Use `--config` to select another file, or run `repora init` to create a starter `repora.toml`.

```toml
exclude = ["reports/**", "coverage/**"]
disabled_rules = []
respect_gitignore = false
strict_coverage = false

[[exceptions]]
rule = "hardcoded-secret"
path = "tests/fixtures/**"
reason = "Synthetic regression fixtures only."
expires = "2026-12-31"
```

You can also suppress specific lines directly in code while keeping an audit record under `suppressed`:

```js
const testKey = "syntheticTestSecret"; // repora:ignore hardcoded-secret -- synthetic fixture
```

Paths use `/` separators and are relative to the scan root. Exceptions require a reason; expiry is inclusive through the specified UTC day. Suppressed findings remain visible in JSON. Prefer narrow exceptions over globally disabling rules.

The [reference](docs/REFERENCE.md) covers custom rules, fingerprint behavior, dependency parsing, report metadata and local-source updates.

## Dependencies and privacy

Scanning is **offline by default**. Inventory supports selected Cargo, npm, pnpm, Yarn, uv, Poetry, exact-pinned requirements and Go checksum formats. Unsupported formats or sources are reported as incomplete coverage.

`--dependencies` explicitly enables [OSV querybatch](https://google.github.io/osv.dev/post-v1-querybatch/). It sends selected package/module names, ecosystems and exact versions. Source code, paths and detected values are not sent. Go module names and some lockfile entries are assumed public; review sensitive package metadata before opting in.

Reports omit detected credential values and source excerpts. Paths, package metadata, custom descriptions and exception reasons can still appear. Do not place credentials in those fields, and review reports before sharing them.

## Coverage and exit codes

REPORA performs bounded text-pattern analysis. It does not execute scan-target code, install target dependencies, follow symlinks, extract archives, analyze binaries or trace application data flow and authorization. Git hooks and external diff/textconv helpers are disabled for scanning.

Default excluded directories: `.git`, `.repora`, `node_modules`, `target`, `vendor`, `.venv`, `venv`, `dist`, `build`. Submodules need separate scans. Normal scans do **not** inherit `.gitignore` unless `--respect-gitignore` (or `respect_gitignore = true`) is enabled.

| Bound | Limit |
|---|---|
| File size | 4 MiB |
| Total bytes read | Approximately 128 MiB; up to one file of overshoot |
| Working-tree / cumulative history entries | 100,000 each |
| Directory depth | 64 |
| Findings and suppressions | 10,000 combined |
| History commits | 100 by default; up to 1,000 |
| Git subprocess | 20 seconds, with bounded output |
| Detailed skip records | First 1,000; total count preserved |

Binary/non-UTF-8 files (such as images, fonts and compiled assets) are transparently recorded under `skipped` without failing the scan (`complete: true`). Pass `--strict-coverage` if you want skipped binary/non-UTF-8 files to mark coverage incomplete (`exit 2`). Oversized files, read errors and reached limits always mark a scan **incomplete**. Exclusions define a narrower reviewed scope. `complete: true` means that scope completed, not that a repository is secure. Avoid changing targets during a scan; scans are not atomic snapshots.

| Exit | Meaning |
|---|---|
| `0` | Scan completed; findings are allowed unless `--fail-on-findings` is set |
| `1` | Complete scan with unsuppressed findings and `--fail-on-findings` |
| `2` | Startup/configuration error or incomplete scan; takes precedence over findings |

## Pre-commit and CI

Copy [.githooks/pre-commit](.githooks/pre-commit) into the target repository and configure it there:

```sh
git config core.hooksPath .githooks
# Linux/macOS:
chmod +x .githooks/pre-commit
```

Merge with existing hooks. The hook checks index contents and blocks on findings, incomplete scans or a missing REPORA installation. Local hooks are bypassable; pair them with CI.

The [GitHub Actions workflow](.github/workflows/check.yml) runs formatting, tests, Clippy and a repository scan on Windows and Ubuntu. Actions are pinned to commits. SARIF is retained as an artifact; automatic Code Scanning upload is not configured.

## Development

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
```

The suite includes unit, CLI, UI and advanced integration tests with synthetic values and temporary Git repositories; unit tests run through both binary entry points.

The `guvenlikbakici` source binary is retained for compatibility. `repora update --source /path/to/repora` supports explicit local-source updates on Windows and builds that trusted source. Tagged `v*` releases build precompiled binaries via [Release Binaries](.github/workflows/release.yml).

## License

[MIT](LICENSE). Contributions and focused bug reports are welcome. Share minimal synthetic reproductions and coverage metadata; keep real credentials and private reports out of public issues.
