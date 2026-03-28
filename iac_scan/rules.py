"""Security rules for Dockerfile and docker-compose scanning."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

Severity = Literal["PASS", "WARN", "FAIL"]

# Patterns that suggest a hardcoded secret value (non-empty, not a variable reference)
_SECRET_KEY_RE = re.compile(
    r"^(PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|AUTH|PRIVATE_KEY|ACCESS_KEY|"
    r"SECRET_KEY|DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|"
    r"REDIS_PASSWORD|AWS_SECRET)$",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(r"^\$\{?.+\}?$")  # e.g. $VAR or ${VAR}
_SENSITIVE_PORTS = {22, 3306, 5432, 27017, 6379}  # SSH, MySQL, Postgres, Mongo, Redis


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    detail: str
    file: str
    line: int | None = None


# ---------------------------------------------------------------------------
# Dockerfile rules
# ---------------------------------------------------------------------------


def _dockerfile_lines(text: str) -> list[tuple[int, str]]:
    """Return (line_number, stripped_line) pairs, merging continuation lines."""
    lines = text.splitlines()
    result: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        ln = lines[i].rstrip()
        start = i + 1  # 1-indexed
        while ln.endswith("\\"):
            ln = ln[:-1].rstrip()
            i += 1
            if i < len(lines):
                ln += " " + lines[i].strip()
        result.append((start, ln.strip()))
        i += 1
    return result


def check_dockerfile(path: Path) -> list[Finding]:
    text = path.read_text(errors="replace")
    lines = _dockerfile_lines(text)
    findings: list[Finding] = []
    fname = str(path)

    has_user = False
    has_healthcheck = False
    from_lines: list[tuple[int, str]] = []
    expose_lines: list[tuple[int, str]] = []
    env_lines: list[tuple[int, str]] = []

    for lineno, raw in lines:
        upper = raw.upper()
        if upper.startswith("USER "):
            arg = raw[5:].strip()
            # USER 0 or USER root count as root
            if arg not in ("0", "root"):
                has_user = True
        elif upper.startswith("HEALTHCHECK ") and not upper.startswith("HEALTHCHECK NONE"):
            has_healthcheck = True
        elif upper.startswith("FROM "):
            from_lines.append((lineno, raw))
        elif upper.startswith("EXPOSE "):
            expose_lines.append((lineno, raw))
        elif upper.startswith("ENV "):
            env_lines.append((lineno, raw))

    # Rule DF001 – no USER directive (running as root)
    if not has_user:
        findings.append(Finding(
            rule_id="DF001",
            severity="FAIL",
            title="No USER directive (runs as root)",
            detail="Add a USER instruction to run the container as a non-root user.",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DF001",
            severity="PASS",
            title="Non-root USER directive present",
            detail="",
            file=fname,
        ))

    # Rule DF002 – :latest tag in FROM
    latest_hits: list[int] = []
    for lineno, raw in from_lines:
        # extract image ref: FROM image [AS name]
        parts = raw.split()
        if len(parts) >= 2:
            image = parts[1]
            # scratch has no tag; skip
            if image.lower() == "scratch":
                continue
            tag = image.split(":")[-1] if ":" in image else "latest"
            if tag == "latest" or ":" not in image:
                latest_hits.append(lineno)

    if latest_hits:
        findings.append(Finding(
            rule_id="DF002",
            severity="WARN",
            title="FROM uses :latest tag",
            detail=f"Pin image versions for reproducible builds. Lines: {latest_hits}",
            file=fname,
            line=latest_hits[0],
        ))
    else:
        findings.append(Finding(
            rule_id="DF002",
            severity="PASS",
            title="All FROM images are pinned",
            detail="",
            file=fname,
        ))

    # Rule DF003 – hardcoded secrets in ENV
    secret_hits: list[tuple[int, str]] = []
    for lineno, raw in env_lines:
        # ENV supports two forms:
        #   ENV KEY=VALUE KEY2=VALUE2
        #   ENV KEY VALUE  (single key, rest is value)
        body = raw[4:].strip()
        if "=" in body:
            # key=value pairs (may be multiple)
            for pair in re.split(r"\s+(?=\w+=)", body):
                if "=" not in pair:
                    continue
                key, _, value = pair.partition("=")
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if _SECRET_KEY_RE.match(key) and value and not _PLACEHOLDER_RE.match(value):
                    secret_hits.append((lineno, key))
        else:
            # old form: ENV KEY VALUE
            parts = body.split(None, 1)
            if len(parts) == 2:
                key, value = parts
                value = value.strip().strip('"').strip("'")
                if _SECRET_KEY_RE.match(key) and value and not _PLACEHOLDER_RE.match(value):
                    secret_hits.append((lineno, key))

    if secret_hits:
        keys = ", ".join(f"{k} (line {l})" for l, k in secret_hits)
        findings.append(Finding(
            rule_id="DF003",
            severity="FAIL",
            title="Hardcoded secret in ENV",
            detail=f"Move secrets to runtime env or a secrets manager: {keys}",
            file=fname,
            line=secret_hits[0][0],
        ))
    else:
        findings.append(Finding(
            rule_id="DF003",
            severity="PASS",
            title="No hardcoded secrets detected in ENV",
            detail="",
            file=fname,
        ))

    # Rule DF004 – sensitive ports in EXPOSE
    exposed_sensitive: list[tuple[int, int]] = []
    for lineno, raw in expose_lines:
        parts = raw.split()[1:]  # drop EXPOSE keyword
        for part in parts:
            port_str = part.split("/")[0]  # strip /tcp, /udp
            try:
                port = int(port_str)
            except ValueError:
                continue
            if port in _SENSITIVE_PORTS:
                exposed_sensitive.append((lineno, port))

    if exposed_sensitive:
        details = ", ".join(f"port {p} (line {l})" for l, p in exposed_sensitive)
        findings.append(Finding(
            rule_id="DF004",
            severity="WARN",
            title="Sensitive port exposed",
            detail=f"Avoid exposing: {details}",
            file=fname,
            line=exposed_sensitive[0][0],
        ))
    else:
        findings.append(Finding(
            rule_id="DF004",
            severity="PASS",
            title="No sensitive ports exposed",
            detail="",
            file=fname,
        ))

    # Rule DF005 – no HEALTHCHECK
    if not has_healthcheck:
        findings.append(Finding(
            rule_id="DF005",
            severity="WARN",
            title="No HEALTHCHECK directive",
            detail="Add a HEALTHCHECK so orchestrators can detect unhealthy containers.",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DF005",
            severity="PASS",
            title="HEALTHCHECK present",
            detail="",
            file=fname,
        ))

    return findings


# ---------------------------------------------------------------------------
# docker-compose rules
# ---------------------------------------------------------------------------


def _iter_services(data: dict) -> list[tuple[str, dict]]:
    services = data.get("services", {}) or {}
    return [(name, cfg or {}) for name, cfg in services.items()]


def _parse_port(port_spec) -> list[int]:
    """Extract host ports from a compose port spec."""
    ports: list[int] = []
    spec = str(port_spec)
    # "host:container" or just "container"
    if ":" in spec:
        host_part = spec.split(":")[0]
    else:
        host_part = spec
    # strip protocol suffix e.g. "3306/tcp"
    host_part = host_part.split("/")[0]
    try:
        ports.append(int(host_part))
    except ValueError:
        pass
    return ports


def check_compose(path: Path) -> list[Finding]:
    fname = str(path)
    try:
        data = yaml.safe_load(path.read_text(errors="replace")) or {}
    except yaml.YAMLError as exc:
        return [Finding(
            rule_id="DC000",
            severity="FAIL",
            title="Failed to parse YAML",
            detail=str(exc),
            file=fname,
        )]

    services = _iter_services(data)
    findings: list[Finding] = []

    # Per-file aggregate tracking
    priv_services: list[str] = []
    no_readonly_services: list[str] = []
    latest_services: list[str] = []
    secret_services: list[tuple[str, str]] = []
    sensitive_port_services: list[tuple[str, int]] = []

    for svc_name, cfg in services:
        # Rule DC001 – privileged mode
        if cfg.get("privileged") is True:
            priv_services.append(svc_name)

        # Rule DC002 – read-only rootfs
        if not cfg.get("read_only"):
            no_readonly_services.append(svc_name)

        # Rule DC003 – :latest tag in image
        image = cfg.get("image", "")
        if image:
            tag = image.split(":")[-1] if ":" in image else "latest"
            if tag == "latest" or ":" not in image:
                latest_services.append(svc_name)

        # Rule DC004 – hardcoded secrets in environment
        env = cfg.get("environment", {}) or {}
        if isinstance(env, list):
            # list form: ["KEY=VALUE", ...]
            pairs: dict[str, str] = {}
            for item in env:
                if "=" in str(item):
                    k, _, v = str(item).partition("=")
                    pairs[k.strip()] = v.strip()
            env = pairs
        if isinstance(env, dict):
            for key, value in env.items():
                if value is None:
                    continue
                value_str = str(value).strip().strip('"').strip("'")
                if _SECRET_KEY_RE.match(str(key)) and value_str and not _PLACEHOLDER_RE.match(value_str):
                    secret_services.append((svc_name, str(key)))

        # Rule DC005 – sensitive ports published to host
        for port_spec in cfg.get("ports", []) or []:
            # long-form mapping
            if isinstance(port_spec, dict):
                host_port = port_spec.get("published")
                if host_port is not None:
                    try:
                        if int(host_port) in _SENSITIVE_PORTS:
                            sensitive_port_services.append((svc_name, int(host_port)))
                    except (ValueError, TypeError):
                        pass
            else:
                for port in _parse_port(port_spec):
                    if port in _SENSITIVE_PORTS:
                        sensitive_port_services.append((svc_name, port))

    # Emit findings
    if priv_services:
        findings.append(Finding(
            rule_id="DC001",
            severity="FAIL",
            title="Privileged mode enabled",
            detail=f"Services running privileged: {', '.join(priv_services)}",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DC001",
            severity="PASS",
            title="No services running in privileged mode",
            detail="",
            file=fname,
        ))

    if no_readonly_services:
        findings.append(Finding(
            rule_id="DC002",
            severity="WARN",
            title="No read-only root filesystem",
            detail=f"Services missing read_only: true: {', '.join(no_readonly_services)}",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DC002",
            severity="PASS",
            title="All services use read-only root filesystem",
            detail="",
            file=fname,
        ))

    if latest_services:
        findings.append(Finding(
            rule_id="DC003",
            severity="WARN",
            title="Image uses :latest tag",
            detail=f"Services with unpinned images: {', '.join(latest_services)}",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DC003",
            severity="PASS",
            title="All images are pinned",
            detail="",
            file=fname,
        ))

    if secret_services:
        detail = ", ".join(f"{s} ({k})" for s, k in secret_services)
        findings.append(Finding(
            rule_id="DC004",
            severity="FAIL",
            title="Hardcoded secret in environment",
            detail=f"Move secrets to a secrets manager or .env file: {detail}",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DC004",
            severity="PASS",
            title="No hardcoded secrets detected in environment",
            detail="",
            file=fname,
        ))

    if sensitive_port_services:
        detail = ", ".join(f"{s} (port {p})" for s, p in sensitive_port_services)
        findings.append(Finding(
            rule_id="DC005",
            severity="WARN",
            title="Sensitive port published to host",
            detail=f"Restrict port bindings: {detail}",
            file=fname,
        ))
    else:
        findings.append(Finding(
            rule_id="DC005",
            severity="PASS",
            title="No sensitive ports published to host",
            detail="",
            file=fname,
        ))

    return findings


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

_DOCKERFILE_RE = re.compile(r"(^|/)Dockerfile(\.[^/]*)?$")
_COMPOSE_RE = re.compile(r"(^|/)(docker-compose|compose)(\.[^/]*)?\.(ya?ml)$")


def is_dockerfile(path: Path) -> bool:
    return bool(_DOCKERFILE_RE.search(path.name))


def is_compose(path: Path) -> bool:
    return bool(_COMPOSE_RE.search(path.name))


def discover_files(target: Path) -> tuple[list[Path], list[Path]]:
    """Return (dockerfiles, compose_files) under target."""
    dockerfiles: list[Path] = []
    compose_files: list[Path] = []

    if target.is_file():
        if is_dockerfile(target):
            dockerfiles.append(target)
        elif is_compose(target):
            compose_files.append(target)
    else:
        for p in sorted(target.rglob("*")):
            if p.is_file():
                if is_dockerfile(p):
                    dockerfiles.append(p)
                elif is_compose(p):
                    compose_files.append(p)

    return dockerfiles, compose_files
