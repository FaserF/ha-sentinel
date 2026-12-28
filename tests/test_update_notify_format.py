"""Unit tests for HA Sentinel localized update notification formatting."""

from __future__ import annotations

from types import SimpleNamespace

from custom_components.ha_sentinel.update_notify_format import (
    clean_update_display_name,
    format_failure_or_quarantine,
    is_german_locale,
    notification_tag_for_entity,
    summarize_update_error,
)


def test_clean_update_display_name_collapses_duplicate_update() -> None:
    assert (
        clean_update_display_name(
            "Tasmota Firmware Update Update", "update.tasmota_firmware_update_update"
        )
        == "Tasmota Firmware Update"
    )
    assert clean_update_display_name("HA Sentinel", "update.ha_sentinel") == "HA Sentinel"
    assert clean_update_display_name("", "update.my_addon") == "My Addon"


def test_notification_tag_shared_across_failed_and_quarantined() -> None:
    tag = notification_tag_for_entity("update.tasmota_firmware_update_update")
    assert tag == "ha_sentinel_upd_tasmota_firmware_update_update"


def test_summarize_update_error_de_and_en() -> None:
    raw = "Failed to install update for tasmota_fwupdate: Manifest version mismatch: expected v1.1.1, got 1.0.6-dev0"
    assert (
        summarize_update_error(raw, is_de=True)
        == "Manifest-Version passt nicht (erwartet v1.1.1, erhalten 1.0.6-dev0)"
    )
    assert (
        summarize_update_error(raw, is_de=False)
        == "Manifest mismatch (expected v1.1.1, got 1.0.6-dev0)"
    )


def test_format_failure_or_quarantine_actions_and_locale() -> None:
    title_de, msg_de, actions_de = format_failure_or_quarantine(
        name="Tasmota Firmware Update Update",
        entity_id="update.tasmota_firmware_update_update",
        version="1.1.1",
        status="quarantined",
        reason="Failed to install update for tasmota_fwupdate: Manifest version mismatch: expected v1.1.1, got 1.0.6-dev0",
        attempts=3,
        is_de=True,
    )
    assert title_de == "Update pausiert: Tasmota Firmware Update"
    assert "update.tasmota_firmware_update_update" not in msg_de
    assert "v1.1.1" in msg_de and "3 Versuche" in msg_de
    assert [a["title"] for a in actions_de] == ["Freigeben", "Erneut", "Öffnen"]

    assert is_german_locale(SimpleNamespace(config=SimpleNamespace(language="de-DE"))) is True
    assert is_german_locale(SimpleNamespace(config=SimpleNamespace(language="en"))) is False
