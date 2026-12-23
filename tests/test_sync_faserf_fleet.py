"""Tests for FaserF fleet -> ha-sentinel catalog synchronization."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent.parent / "script"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import sync_faserf_fleet  # noqa: E402
from render_discovery_pr import _load_discovery_helper_source  # noqa: E402


def test_canonical_discovery_helper_loaded() -> None:
    """render_discovery_pr must load the canonical synced helper instead of stale inline code."""
    src = _load_discovery_helper_source()
    assert "async_register_with_ha_sentinel" in src
    assert "CONF_SENTINEL" in src or "is_ha_sentinel_installed" in src


def test_sync_catalog_registers_new_and_supersedes(tmp_path: Path, monkeypatch) -> None:
    """sync_catalog adds new FaserF integrations and marks replaced entries superseded."""
    fake_catalog = tmp_path / "catalog"
    fake_catalog.mkdir()
    (fake_catalog / "integrations.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "items": [
                    {
                        "repository": "FaserF/ha-old",
                        "domain": "old",
                        "name": "Old",
                        "owner": "FaserF",
                        "visibility": "public",
                        "features": ["automated_error_reporting"],
                        "status": "active",
                        "superseded_by": None,
                        "added_at": "2026-01-01T00:00:00+00:00",
                        "updated_at": "2026-01-01T00:00:00+00:00",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (fake_catalog / "analytics.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "items": [
                    {
                        "repository": "FaserF/ha-old",
                        "domain": "old",
                        "name": "Old",
                        "owner": "FaserF",
                        "visibility": "public",
                        "default_metrics": ["main_entities_count"],
                        "custom_metrics_supported": True,
                        "discovery_pr_url": None,
                        "discussion_number": None,
                        "status": "active",
                        "added_at": "2026-01-01T00:00:00+00:00",
                        "updated_at": "2026-01-01T00:00:00+00:00",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    local_repos = tmp_path / "repos"
    m_dir = local_repos / "ha-new" / "custom_components" / "new_dom"
    m_dir.mkdir(parents=True)
    (m_dir / "manifest.json").write_text(
        json.dumps({"domain": "new_dom", "name": "New Integration"}),
        encoding="utf-8",
    )

    monkeypatch.setattr(sync_faserf_fleet, "CATALOG_DIR", fake_catalog)
    fleet = {
        "owner": "FaserF",
        "repos": [
            {
                "name": "ha-new",
                "type": "ha-integration",
                "replaces": ["ha-old"],
            }
        ],
    }
    stats = sync_faserf_fleet.sync_catalog(
        fleet, local_repos_dir=local_repos, now_iso="2026-12-23T00:00:00+00:00"
    )
    assert stats == {"added": 1, "updated": 0, "superseded": 1}

    ints = json.loads((fake_catalog / "integrations.json").read_text(encoding="utf-8"))
    by_repo = {i["repository"]: i for i in ints["items"]}
    assert by_repo["FaserF/ha-new"]["domain"] == "new_dom"
    assert by_repo["FaserF/ha-old"]["status"] == "superseded"
    assert by_repo["FaserF/ha-old"]["superseded_by"] == "FaserF/ha-new"
