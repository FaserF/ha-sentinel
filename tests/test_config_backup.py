"""Unit tests for HA Sentinel Config Backup, Auth Gate, Filter, and BackupAgent."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from homeassistant.components.backup import AgentBackup, BackupAgentError

from custom_components.ha_sentinel.auth import (
    GitHubAuthError,
    GitHubReauthRequiredError,
)
from custom_components.ha_sentinel.backup import HaSentinelBackupAgent
from custom_components.ha_sentinel.backup_auth import async_get_backup_token
from custom_components.ha_sentinel.config_backup_manager import ConfigBackupManager
from custom_components.ha_sentinel.config_filter import (
    ConfigSecretLeakError,
    collect_sanitized_config_files,
    git_blob_sha,
    is_hard_denied,
    is_safe_pull_path,
)
from custom_components.ha_sentinel.const import (
    AUTH_DEVICE_FLOW,
    AUTH_GITHUB_APP,
    AUTH_OFFICIAL_GITHUB,
    AUTH_PAT,
    CONF_BACKUP_AUTH_SOURCE,
    CONF_BACKUP_AUTO_PUSH,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_PULL_MODE,
    CONF_BACKUP_REPO,
)
from custom_components.ha_sentinel.profiles import PROFILE_REGISTRY
from custom_components.ha_sentinel.profiles.config_backup import PROFILE_CONFIG_BACKUP
from custom_components.ha_sentinel.redactor import PrivacyRedactor


def test_config_backup_profile_registered() -> None:
    profile = PROFILE_REGISTRY.get(PROFILE_CONFIG_BACKUP)
    assert profile is not None
    assert "config_backup" in profile.capabilities
    assert "config_pull" in profile.capabilities


def test_hard_denied_and_safe_pull_path() -> None:
    for bad in (
        "secrets.yaml",
        ".storage/core.config_entries",
        ".cloud/google.json",
        ".git/config",
        ".github/workflows/ci.yml",
        ".ha_mcp/backups/test.yaml",
        "backups_audit_20261207/configuration.yaml",
        "blueprints/automation/foo/bar.yaml",
        "home-assistant_v2.db",
        "SERVICE_ACCOUNT.json",
        "Homeassistant_google_assistant.json",
        "my_token.yaml",
        "foo.cookies",
        "automations.yaml.bak-123",
        "custom_components/ha_sentinel/__init__.py",
        "../outside.yaml",
        "/etc/passwd",
    ):
        assert is_hard_denied(bad) or not is_safe_pull_path(bad), bad

    assert not is_hard_denied("configuration.yaml")
    assert is_safe_pull_path("configuration.yaml")
    assert is_safe_pull_path("sensor/sensor.yaml")
    assert is_safe_pull_path("scripts/check_tahoma_exec.py")
    for repo_meta in (
        ".github/workflows/ci.yml",
        "README.md",
        "AGENTS.md",
        "secrets.fake.yaml",
        "dummy_files/custom_components_dummy.yaml",
    ):
        assert not is_safe_pull_path(repo_meta), repo_meta


def test_collect_sanitized_config_respects_gitignore_and_denylist(
    tmp_path: Path,
) -> None:
    (tmp_path / ".gitignore").write_text(
        "*\n!*.yaml\n!sensor/\n!secrets.yaml\n!.gitignore\n",
        encoding="utf-8",
    )
    (tmp_path / "configuration.yaml").write_text("homeassistant:\n", encoding="utf-8")
    (tmp_path / "secrets.yaml").write_text("api_key: supersecret\n", encoding="utf-8")
    (tmp_path / "random.bin").write_bytes(b"\x00\x01\x02")
    sensor_dir = tmp_path / "sensor"
    sensor_dir.mkdir()
    (sensor_dir / "temp.yaml").write_text("platform: template\n", encoding="utf-8")
    storage_dir = tmp_path / ".storage"
    storage_dir.mkdir()
    (storage_dir / "auth").write_text("secret", encoding="utf-8")

    result = collect_sanitized_config_files(
        tmp_path,
        use_gitignore=True,
        extra_include=["secrets.yaml"],
        extra_exclude=[],
        redactor=PrivacyRedactor({}),
        secret_action="block",
    )
    assert "configuration.yaml" in result.files
    assert "sensor/temp.yaml" in result.files
    assert ".gitignore" in result.files
    assert "secrets.yaml" not in result.files
    assert ".storage/auth" not in result.files
    assert "random.bin" not in result.files


def test_collect_sanitized_config_blocks_and_redacts_inline_secrets(
    tmp_path: Path,
) -> None:
    fake_tok = "ghp_" + "a1b2c3d4e5" * 4
    (tmp_path / "configuration.yaml").write_text(
        f"token: {fake_tok}\n",
        encoding="utf-8",
    )
    redactor = PrivacyRedactor({})

    with pytest.raises(ConfigSecretLeakError):
        collect_sanitized_config_files(
            tmp_path,
            use_gitignore=False,
            extra_include=[],
            extra_exclude=[],
            redactor=redactor,
            secret_action="block",
        )

    res = collect_sanitized_config_files(
        tmp_path,
        use_gitignore=False,
        extra_include=[],
        extra_exclude=[],
        redactor=redactor,
        secret_action="redact",
    )
    assert "configuration.yaml" in res.redacted_paths
    assert fake_tok.encode("utf-8") not in res.files["configuration.yaml"]


def test_supervisor_trusted_proxy_cidr_allowed_but_lan_ip_blocked() -> None:
    redactor = PrivacyRedactor({})
    ok_sup, reasons_sup = redactor.verify_no_leaks(
        "configuration.yaml", "http:\n  trusted_proxies:\n    - 172.30.33.0/24\n"
    )
    assert ok_sup, reasons_sup
    ok_lan, reasons_lan = redactor.verify_no_leaks(
        "automations.yaml", "number: sip:voip@192.168.1.2:5070\n"
    )
    assert not ok_lan
    assert "pattern_survived:private_ip" in reasons_lan


@pytest.mark.asyncio
async def test_backup_auth_rejects_pat_and_github_app() -> None:
    hass = MagicMock()
    hass.config_entries.async_entries.return_value = []
    auth_mgr = SimpleNamespace(accounts={})
    session = MagicMock()

    for forbidden in (AUTH_PAT, AUTH_GITHUB_APP):
        with pytest.raises(GitHubAuthError) as exc_info:
            await async_get_backup_token(
                hass,
                auth_mgr,
                session,
                auth_source=forbidden,
            )
        assert exc_info.value.error_code == "backup_auth_method_forbidden"


@pytest.mark.asyncio
async def test_backup_auth_checks_official_github_write_scope() -> None:
    hass = MagicMock()
    hass.config_entries.async_entries.return_value = [
        SimpleNamespace(title="GitHub", data={"access_token": "gho_readonly"})
    ]
    auth_mgr = SimpleNamespace(accounts={})
    session = MagicMock()

    with (
        patch(
            "custom_components.ha_sentinel.backup_auth.async_validate_pat",
            new=AsyncMock(return_value={"login": "FaserF", "scopes": ["read:user"]}),
        ),
        pytest.raises(GitHubReauthRequiredError) as exc_info,
    ):
        await async_get_backup_token(
            hass,
            auth_mgr,
            session,
            auth_source=AUTH_OFFICIAL_GITHUB,
            private_repo=False,
            require_write=True,
        )
    assert exc_info.value.error_code == "backup_write_scope_missing"


@pytest.mark.asyncio
async def test_backup_config_skips_commit_when_unchanged(tmp_path: Path) -> None:
    content = b"homeassistant:\n"
    (tmp_path / "configuration.yaml").write_bytes(content)
    blob_sha = git_blob_sha(content)

    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)

    async def _exec(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_exec)
    coord = SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
        github=MagicMock(),
        async_set_updated_data=MagicMock(),
        _build_snapshot=MagicMock(return_value={}),
    )
    mgr = ConfigBackupManager(hass, coord)

    async def _fake_api(session, method, path, token, payload=None, etag=None):
        if path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": "head123"}}, None
        if path.endswith("/git/commits/head123"):
            return 200, {"tree": {"sha": "tree123"}}, None
        if "git/trees/tree123" in path:
            return (
                200,
                {
                    "tree": [
                        {
                            "path": "configuration.yaml",
                            "type": "blob",
                            "sha": blob_sha,
                        }
                    ]
                },
                None,
            )
        raise AssertionError(f"Unexpected call: {method} {path}")

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(mgr, "_api_json", side_effect=_fake_api),
    ):
        res = await mgr.async_backup_config(reason="test")

    assert res.changed is False
    assert res.uploaded_blobs == 0
    assert res.commit_sha == "head123"


@pytest.mark.asyncio
async def test_pull_config_rolls_back_on_invalid_yaml(tmp_path: Path) -> None:
    cfg = tmp_path / "configuration.yaml"
    cfg.write_text("homeassistant:\n  name: Old\n", encoding="utf-8")

    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)

    async def _exec(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_exec)
    coord = SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
    )
    mgr = ConfigBackupManager(hass, coord)

    with (
        patch.object(
            mgr,
            "_async_fetch_commit_files",
            new=AsyncMock(return_value={"configuration.yaml": b"broken: [\n"}),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_check_ha_config_file",
            new=AsyncMock(return_value="YAML syntax error"),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.ir.async_create_issue"
        ) as mock_issue,
    ):
        res = await mgr.async_pull_config(commit_sha="abc1234")

    assert res.applied is False
    assert res.rolled_back is True
    assert cfg.read_text(encoding="utf-8") == "homeassistant:\n  name: Old\n"
    mock_issue.assert_called_once()


@pytest.mark.asyncio
async def test_backup_agent_ignores_stream_and_rejects_delete() -> None:
    coord = SimpleNamespace(
        config_backup=SimpleNamespace(
            async_backup_config=AsyncMock(),
        ),
        async_set_updated_data=MagicMock(),
        _build_snapshot=MagicMock(return_value={}),
        hass=SimpleNamespace(config=SimpleNamespace(version="2026.12.0")),
    )
    entry = SimpleNamespace(title="HA Sentinel", entry_id="entry1")
    agent = HaSentinelBackupAgent(coord, entry)

    async def _stream() -> AsyncIterator[bytes]:
        yield b"huge-db-payload"
        yield b"addon-data"

    async def _open_stream() -> AsyncIterator[bytes]:
        return _stream()

    backup = AgentBackup(
        addons=[],
        backup_id="b1",
        database_included=True,
        date="2026-12-20T00:00:00+00:00",
        extra_metadata={},
        folders=[],
        homeassistant_included=True,
        homeassistant_version="2026.12.0",
        name="Full backup",
        protected=False,
        size=100,
    )
    progress = MagicMock()
    await agent.async_upload_backup(
        open_stream=_open_stream, backup=backup, on_progress=progress
    )
    coord.config_backup.async_backup_config.assert_awaited_once_with(
        reason="ha_backup_agent", backup_id="b1"
    )
    assert progress.call_count == 2

    with pytest.raises(BackupAgentError):
        await agent.async_delete_backup("b1")


@pytest.mark.asyncio
async def test_bidirectional_sync_remote_wins_and_auto_push_and_state_persist(
    tmp_path: Path,
) -> None:
    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)
    hass.services.has_service.side_effect = lambda d, s: (
        s == "reload"
        and d
        in {
            "automation",
            "template",
            "input_boolean",
        }
    )
    hass.services.async_call = AsyncMock()

    async def _exec(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_exec)
    store = SimpleNamespace(
        config_backup_state={"last_synced_sha": "old_sha"}, dirty=False
    )
    coord = SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
            CONF_BACKUP_PULL_MODE: "auto",
            CONF_BACKUP_AUTO_PUSH: True,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
        store=store,
    )
    mgr = ConfigBackupManager(hass, coord)
    mgr.load_persisted_state()
    assert mgr.last_synced_sha == "old_sha"

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(
            mgr,
            "_api_json",
            new=AsyncMock(return_value=(200, {"sha": "new_remote_sha"}, "etag1")),
        ),
        patch.object(
            mgr,
            "_async_fetch_commit_files",
            new=AsyncMock(
                return_value={
                    "automations.yaml": b"[]\n",
                    "configuration.yaml": b"homeassistant:\n",
                }
            ),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_check_ha_config_file",
            new=AsyncMock(return_value=None),
        ),
        patch.object(mgr, "async_backup_config", new=AsyncMock()) as mock_push,
    ):
        status = await mgr.async_sync_bidirectional()

    assert status == "synced"
    assert mgr.last_synced_sha == "new_remote_sha"
    assert store.config_backup_state["last_synced_sha"] == "new_remote_sha"
    assert store.dirty is True
    mock_push.assert_awaited_once_with(reason="auto_sync", head_sha="new_remote_sha")
    reloaded = {call.args[0] for call in hass.services.async_call.call_args_list}
    assert {"automation", "template", "input_boolean"}.issubset(reloaded)


@pytest.mark.asyncio
async def test_rate_limit_sets_cooldown_and_skips_network(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from custom_components.ha_sentinel.github_client_cache import GitHubRateLimitError

    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)
    store = SimpleNamespace(config_backup_state={}, dirty=False)
    coord = SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
        store=store,
        github=MagicMock(),
    )
    mgr = ConfigBackupManager(hass, coord)
    future_reset = datetime.now(UTC) + timedelta(minutes=30)

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(
            mgr,
            "_api_json",
            new=AsyncMock(
                side_effect=GitHubRateLimitError(
                    "GitHub API rate limited (403)", reset_at=future_reset
                )
            ),
        ) as mock_api,
    ):
        assert await mgr.async_check_remote_updates() == "rate_limited"
        assert mgr.rate_limit_reset_at is not None
        assert (
            store.config_backup_state["rate_limit_reset_at"] == mgr.rate_limit_reset_at
        )
        # Second poll skips network completely while cooldown is active
        assert await mgr.async_check_remote_updates() == "rate_limited"
        assert mock_api.await_count == 1


@pytest.mark.asyncio
async def test_sync_skips_auto_push_when_local_digest_unchanged(tmp_path: Path) -> None:
    from custom_components.ha_sentinel.config_backup_git import compute_local_digest

    (tmp_path / "configuration.yaml").write_text("homeassistant:\n", encoding="utf-8")
    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)

    async def _exec(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_exec)
    digest = compute_local_digest({"configuration.yaml": b"homeassistant:\n"})
    store = SimpleNamespace(
        config_backup_state={
            "last_synced_sha": "same_sha",
            "last_local_digest": digest,
        },
        dirty=False,
    )
    coord = SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
        store=store,
        github=MagicMock(),
    )
    mgr = ConfigBackupManager(hass, coord)
    mgr.load_persisted_state()

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(
            mgr, "_api_json", new=AsyncMock(return_value=(304, None, "etag1"))
        ),
        patch.object(mgr, "async_backup_config", new=AsyncMock()) as mock_push,
    ):
        assert await mgr.async_sync_bidirectional() == "synced"
        mock_push.assert_not_awaited()
