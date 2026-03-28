"""Unit tests for iac-scan security rules."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from iac_scan.rules import (
    check_compose,
    check_dockerfile,
    discover_files,
    is_compose,
    is_dockerfile,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def write_dockerfile(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "Dockerfile"
    p.write_text(content)
    return p


def write_compose(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "docker-compose.yml"
    p.write_text(content)
    return p


def findings_by_rule(path: Path, checker) -> dict[str, str]:
    return {f.rule_id: f.severity for f in checker(path)}


# ---------------------------------------------------------------------------
# DF001 – USER directive
# ---------------------------------------------------------------------------


class TestDF001User:
    def test_fail_no_user(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nRUN echo hi\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF001"] == "FAIL"

    def test_fail_user_root(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nUSER root\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF001"] == "FAIL"

    def test_fail_user_zero(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nUSER 0\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF001"] == "FAIL"

    def test_pass_with_user(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nUSER appuser\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF001"] == "PASS"

    def test_pass_user_numeric_nonzero(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nUSER 1001\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF001"] == "PASS"


# ---------------------------------------------------------------------------
# DF002 – :latest tag
# ---------------------------------------------------------------------------


class TestDF002LatestTag:
    def test_warn_no_tag(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF002"] == "WARN"

    def test_warn_explicit_latest(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:latest\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF002"] == "WARN"

    def test_pass_pinned(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12-slim\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF002"] == "PASS"

    def test_pass_scratch(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM scratch\nCOPY binary /binary\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF002"] == "PASS"

    def test_warn_multistage_one_latest(self, tmp_path):
        content = "FROM golang:1.22 AS builder\nFROM alpine\nUSER app\n"
        p = write_dockerfile(tmp_path, content)
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF002"] == "WARN"


# ---------------------------------------------------------------------------
# DF003 – hardcoded secrets in ENV
# ---------------------------------------------------------------------------


class TestDF003Secrets:
    def test_fail_password_in_env(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV PASSWORD=supersecret\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "FAIL"

    def test_fail_api_key(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV API_KEY=abc123\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "FAIL"

    def test_pass_variable_reference(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV PASSWORD=${DB_PASSWORD}\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "PASS"

    def test_pass_empty_value(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV PASSWORD=\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "PASS"

    def test_pass_non_secret_key(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV APP_MODE=production\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "PASS"

    def test_fail_old_env_form(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV SECRET myvalue\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "FAIL"

    def test_fail_token(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nENV TOKEN=ghp_abc123\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF003"] == "FAIL"


# ---------------------------------------------------------------------------
# DF004 – sensitive ports in EXPOSE
# ---------------------------------------------------------------------------


class TestDF004SensitivePorts:
    def test_warn_ssh(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nEXPOSE 22\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF004"] == "WARN"

    def test_warn_mysql(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nEXPOSE 3306\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF004"] == "WARN"

    def test_warn_postgres(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nEXPOSE 5432\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF004"] == "WARN"

    def test_pass_safe_port(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nEXPOSE 8080\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF004"] == "PASS"

    def test_warn_port_with_protocol(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nEXPOSE 22/tcp\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF004"] == "WARN"


# ---------------------------------------------------------------------------
# DF005 – HEALTHCHECK
# ---------------------------------------------------------------------------


class TestDF005Healthcheck:
    def test_warn_no_healthcheck(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF005"] == "WARN"

    def test_pass_with_healthcheck(self, tmp_path):
        content = (
            "FROM python:3.12\n"
            "HEALTHCHECK CMD curl -f http://localhost/ || exit 1\n"
            "USER app\n"
        )
        p = write_dockerfile(tmp_path, content)
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF005"] == "PASS"

    def test_warn_healthcheck_none(self, tmp_path):
        p = write_dockerfile(tmp_path, "FROM python:3.12\nHEALTHCHECK NONE\nUSER app\n")
        r = findings_by_rule(p, check_dockerfile)
        assert r["DF005"] == "WARN"


# ---------------------------------------------------------------------------
# DC001 – privileged mode
# ---------------------------------------------------------------------------


class TestDC001Privileged:
    def test_fail_privileged(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25", "privileged": True}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC001"] == "FAIL"

    def test_pass_not_privileged(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25"}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC001"] == "PASS"

    def test_pass_explicit_false(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25", "privileged": False}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC001"] == "PASS"


# ---------------------------------------------------------------------------
# DC002 – read-only rootfs
# ---------------------------------------------------------------------------


class TestDC002ReadOnly:
    def test_warn_missing_readonly(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25"}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC002"] == "WARN"

    def test_pass_read_only_true(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25", "read_only": True}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC002"] == "PASS"


# ---------------------------------------------------------------------------
# DC003 – :latest tag in compose
# ---------------------------------------------------------------------------


class TestDC003LatestInCompose:
    def test_warn_latest(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:latest"}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC003"] == "WARN"

    def test_warn_no_tag(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx"}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC003"] == "WARN"

    def test_pass_pinned(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25.3"}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC003"] == "PASS"


# ---------------------------------------------------------------------------
# DC004 – hardcoded secrets in compose environment
# ---------------------------------------------------------------------------


class TestDC004ComposeSecrets:
    def test_fail_dict_env(self, tmp_path):
        content = yaml.dump({
            "services": {
                "db": {
                    "image": "postgres:15",
                    "environment": {"POSTGRES_PASSWORD": "hunter2"},
                }
            }
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC004"] == "FAIL"

    def test_fail_list_env(self, tmp_path):
        content = yaml.dump({
            "services": {
                "db": {
                    "image": "postgres:15",
                    "environment": ["POSTGRES_PASSWORD=hunter2"],
                }
            }
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC004"] == "FAIL"

    def test_pass_null_value(self, tmp_path):
        content = yaml.dump({
            "services": {
                "db": {
                    "image": "postgres:15",
                    "environment": {"POSTGRES_PASSWORD": None},
                }
            }
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC004"] == "PASS"

    def test_pass_variable_reference(self, tmp_path):
        content = yaml.dump({
            "services": {
                "db": {
                    "image": "postgres:15",
                    "environment": {"POSTGRES_PASSWORD": "${DB_PASS}"},
                }
            }
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC004"] == "PASS"


# ---------------------------------------------------------------------------
# DC005 – sensitive ports published
# ---------------------------------------------------------------------------


class TestDC005SensitivePorts:
    def test_warn_ssh_port(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "myapp:1.0", "ports": ["22:22"]}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC005"] == "WARN"

    def test_warn_mysql_port(self, tmp_path):
        content = yaml.dump({
            "services": {"db": {"image": "mysql:8", "ports": ["3306:3306"]}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC005"] == "WARN"

    def test_pass_safe_port(self, tmp_path):
        content = yaml.dump({
            "services": {"app": {"image": "nginx:1.25", "ports": ["80:80"]}}
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC005"] == "PASS"

    def test_warn_long_form_port(self, tmp_path):
        content = yaml.dump({
            "services": {
                "app": {
                    "image": "myapp:1.0",
                    "ports": [{"published": 22, "target": 22}],
                }
            }
        })
        p = write_compose(tmp_path, content)
        r = findings_by_rule(p, check_compose)
        assert r["DC005"] == "WARN"


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------


class TestDiscovery:
    def test_finds_dockerfile(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM scratch\n")
        dfs, cfs = discover_files(tmp_path)
        assert len(dfs) == 1
        assert len(cfs) == 0

    def test_finds_compose(self, tmp_path):
        (tmp_path / "docker-compose.yml").write_text("services: {}\n")
        dfs, cfs = discover_files(tmp_path)
        assert len(dfs) == 0
        assert len(cfs) == 1

    def test_finds_nested(self, tmp_path):
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "Dockerfile.prod").write_text("FROM scratch\n")
        (sub / "compose.yaml").write_text("services: {}\n")
        dfs, cfs = discover_files(tmp_path)
        assert len(dfs) == 1
        assert len(cfs) == 1

    def test_direct_file_dockerfile(self, tmp_path):
        p = tmp_path / "Dockerfile"
        p.write_text("FROM scratch\n")
        dfs, cfs = discover_files(p)
        assert dfs == [p]
        assert cfs == []

    def test_is_dockerfile(self):
        assert is_dockerfile(Path("Dockerfile"))
        assert is_dockerfile(Path("Dockerfile.prod"))
        assert not is_dockerfile(Path("docker-compose.yml"))

    def test_is_compose(self):
        assert is_compose(Path("docker-compose.yml"))
        assert is_compose(Path("docker-compose.prod.yml"))
        assert is_compose(Path("compose.yaml"))
        assert not is_compose(Path("Dockerfile"))
