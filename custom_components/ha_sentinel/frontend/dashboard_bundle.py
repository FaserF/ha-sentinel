"""Auto-load zero-config dashboard cards and badges."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Final

from homeassistant.components.frontend import (
    DATA_EXTRA_MODULE_URL,
    add_extra_js_url,
    remove_extra_js_url,
)
from homeassistant.core import callback

from ..const import LOGGER
from . import static_files

if TYPE_CHECKING:
    from pathlib import Path

    from homeassistant.core import CALLBACK_TYPE, HomeAssistant

BUNDLE_URL: Final = f"{static_files.STATIC_URL}/dashboard/ha-sentinel.js"


def _bundle_file() -> Path:
    return static_files.STATIC_PATH / "dashboard" / "ha-sentinel.js"


def _bundle_url() -> str | None:
    bundle = _bundle_file()
    if not bundle.is_file():
        return None
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()[:16]
    return f"{BUNDLE_URL}?v={digest}"


async def async_setup_dashboard_bundle(hass: HomeAssistant) -> CALLBACK_TYPE:
    """Register dashboard JS bundle via add_extra_js_url if built."""
    url = await hass.async_add_executor_job(_bundle_url)
    registered = False
    if url is None:
        LOGGER.debug("No dashboard bundle built at %s", _bundle_file())
    elif DATA_EXTRA_MODULE_URL not in hass.data:
        LOGGER.debug(
            "Skipping dashboard bundle registration: frontend extra module URL manager unavailable"
        )
    else:
        add_extra_js_url(hass, url)
        registered = True

    @callback
    def _async_unload() -> None:
        if registered and url is not None and DATA_EXTRA_MODULE_URL in hass.data:
            remove_extra_js_url(hass, url)

    return _async_unload
