"""Unit tests for token-boundary sensitive key matching and public host skips."""

from __future__ import annotations

import ast
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMP = ROOT / "custom_components" / "ha_sentinel"


def _load_redactor_helpers() -> dict[str, object]:
    """Load pure helper functions without requiring Home Assistant runtime."""
    rules_spec = json.loads((COMP / "shared_specs" / "redactor-rules.json").read_text())
    rules_src = (COMP / "redactor_rules.py").read_text(encoding="utf-8")
    red_src = (COMP / "redactor.py").read_text(encoding="utf-8")

    rules_keep = {
        "IGNORED_PUBLIC_HOSTS",
        "IGNORED_PUBLIC_SUFFIXES",
        "is_ignored_public_host",
        "is_non_sensitive_key",
        "is_sensitive_key",
    }
    red_keep = {"_is_public_github_url", "_walk_sensitive_values"}

    ns: dict[str, object] = {
        "re": re,
        "Any": object,
        "SENSITIVE_KEY_KEYWORDS": tuple(rules_spec.get("sensitive_key_keywords") or ()),
        "NON_SENSITIVE_KEYS": frozenset(rules_spec.get("non_sensitive_keys") or ()),
        "SAFE_HARVEST_STOPWORDS": frozenset(rules_spec.get("safe_harvest_stopwords") or ()),
    }

    rules_tree = ast.parse(rules_src)
    rules_body = [
        n
        for n in rules_tree.body
        if (isinstance(n, ast.FunctionDef) and n.name in rules_keep)
        or (isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id in rules_keep)
    ]
    exec(compile(ast.Module(body=rules_body, type_ignores=[]), "redactor_rules.py", "exec"), ns)

    ns["_is_ignored_public_host"] = ns["is_ignored_public_host"]
    ns["_is_non_sensitive_key"] = ns["is_non_sensitive_key"]
    ns["_is_sensitive_key"] = ns["is_sensitive_key"]

    red_tree = ast.parse(red_src)
    red_body = [n for n in red_tree.body if isinstance(n, ast.FunctionDef) and n.name in red_keep]
    exec(compile(ast.Module(body=red_body, type_ignores=[]), "redactor.py", "exec"), ns)
    return ns


def test_is_sensitive_key_token_boundaries() -> None:
    """Short keywords must not match unrelated words via substrings."""
    is_sens = _load_redactor_helpers()["is_sensitive_key"]
    assert callable(is_sens)

    for non_sensitive in (
        "description",
        "script",
        "subscription",
        "template",
        "platform",
        "mapping",
        "ping",
        "duration",
        "security",
        "standalone",
        "hourly",
        "state_class",
        "entity_category",
    ):
        assert not is_sens(non_sensitive), f"Expected non-sensitive: {non_sensitive}"

    for sensitive in (
        "password",
        "api_key",
        "apiKey",
        "apikey",
        "client_secret",
        "access_token",
        "host_ip",
        "ip",
        "home_lat",
        "device_pin",
        "webhook_url",
        "sip_uri",
    ):
        assert is_sens(sensitive), f"Expected sensitive: {sensitive}"


def test_walk_sensitive_values_skips_loopback_and_public_hosts() -> None:
    """Loopback addresses and public API domains must not be harvested as secrets."""
    walk = _load_redactor_helpers()["_walk_sensitive_values"]
    assert callable(walk)

    sample = {
        "host": "127.0.0.1",
        "alt_host": "localhost",
        "url": "https://www.googleapis.com/auth/calendar",
        "description": "measurement",
        "template": "timestamp",
        "mapping": "occupancy",
        "token": "real_secret_value_123456",
    }
    harvested = walk(sample, from_secrets=False)
    assert "127.0.0.1" not in harvested
    assert "localhost" not in harvested
    assert "www.googleapis.com" not in harvested
    assert "https://www.googleapis.com/auth/calendar" not in harvested
    assert "measurement" not in harvested
    assert "timestamp" not in harvested
    assert "occupancy" not in harvested
    assert "real_secret_value_123456" in harvested


if __name__ == "__main__":
    test_is_sensitive_key_token_boundaries()
    test_walk_sensitive_values_skips_loopback_and_public_hosts()
    print("OK: redactor key & host tests passed")
