# iac-scan

A static analysis tool that scans Dockerfiles and `docker-compose` files for common security misconfigurations. It checks for issues like running as root, hardcoded secrets, use of `:latest` tags, sensitive exposed ports, and more.

## Requirements

- Python 3.10+

## Installation

### Option A — install as a package (recommended)

```bash
pip install -e ".[dev]"
```

This installs the `iac-scan` CLI entry point along with all runtime and development dependencies.

### Option B — install dependencies manually

```bash
pip install -r requirements.txt
```

> **Note:** `requirements.txt` contains only runtime dependencies. To also install test tooling, use Option A or additionally run `pip install pytest pytest-cov`.

## Usage

```bash
# Scan a directory (recursively finds Dockerfiles and docker-compose files)
iac-scan .

# Scan a specific file
iac-scan path/to/Dockerfile
iac-scan path/to/docker-compose.yml

# Hide passing checks
iac-scan . --no-pass

# Machine-readable JSON output
iac-scan . --json

# Pipe JSON through jq to filter failures only
iac-scan . --json | jq '[.[] | select(.severity == "FAIL")]'
```

The exit code is `1` if any `FAIL` findings are detected, `0` otherwise. This makes it suitable for use in CI pipelines.

## Rules

### Dockerfile

| Rule  | Severity | Description |
|-------|----------|-------------|
| DF001 | FAIL | No `USER` directive — container runs as root |
| DF002 | WARN | `FROM` uses `:latest` tag or no tag — non-reproducible build |
| DF003 | FAIL | Hardcoded secret in `ENV` (PASSWORD, SECRET, TOKEN, API_KEY, …) |
| DF004 | WARN | Sensitive port in `EXPOSE` (22, 3306, 5432, 27017, 6379) |
| DF005 | WARN | No `HEALTHCHECK` directive |

### docker-compose

| Rule  | Severity | Description |
|-------|----------|-------------|
| DC001 | FAIL | `privileged: true` on a service |
| DC002 | WARN | Missing `read_only: true` on a service |
| DC003 | WARN | `image` uses `:latest` or no tag |
| DC004 | FAIL | Hardcoded secret in `environment` |
| DC005 | WARN | Sensitive port published to host |

## Development

### Running tests

```bash
# Run all tests
pytest

# Run tests with coverage report
pytest --cov=iac_scan --cov-report=term-missing
```

### Project structure

```
iac_scan/
  __init__.py   — package init
  cli.py        — Click CLI entry point
  rules.py      — all scanning rules (Dockerfile + docker-compose)
tests/
  test_rules.py — unit tests for all rules
pyproject.toml  — build config and dependency declarations
requirements.txt — runtime dependencies (for pip install -r)
```

## License

See [LICENSE](LICENSE).
