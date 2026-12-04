"""Encrypted Home Assistant backups on a Hetzner Storage Box."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .client import (
    CannotConnect,
    HostKeyMismatch,
    InvalidAuth,
    PathError,
    StorageBoxClient,
    StorageBoxConfig,
    StorageUsage,
)
from .const import DATA_BACKUP_AGENT_LISTENERS, DOMAIN, LOGGER, UPDATE_INTERVAL_MINUTES
from .crypto import DecryptionError

PLATFORMS = [Platform.SENSOR]


@dataclass
class StorageBoxData:
    """Coordinator data."""

    usage: StorageUsage
    backup_count: int
    backup_bytes: int


@dataclass
class RuntimeData:
    """Runtime data of a config entry."""

    config: StorageBoxConfig
    coordinator: StorageBoxCoordinator
    key_cache: dict[bytes, bytes] = field(default_factory=dict)

    def client(self, hass: HomeAssistant) -> StorageBoxClient:
        """Return a new (unopened) client."""
        return StorageBoxClient(self.config, hass.async_add_executor_job, self.key_cache)


type StorageBoxConfigEntry = ConfigEntry[RuntimeData]


class StorageBoxCoordinator(DataUpdateCoordinator[StorageBoxData]):
    """Polls usage and backup inventory."""

    config_entry: StorageBoxConfigEntry

    def __init__(
        self, hass: HomeAssistant, entry: StorageBoxConfigEntry, cfg: StorageBoxConfig
    ) -> None:
        """Initialize."""
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(minutes=UPDATE_INTERVAL_MINUTES),
        )
        self._cfg = cfg

    async def _async_update_data(self) -> StorageBoxData:
        client = self.config_entry.runtime_data.client(self.hass)
        try:
            async with client:
                usage = await client.usage()
                backups = await client.list_backups()
        except InvalidAuth as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except HostKeyMismatch as err:
            raise ConfigEntryError(
                f"Host key of {self._cfg.host} changed: {err}. "
                "Reconfigure the integration if this is expected."
            ) from err
        except (CannotConnect, PathError, DecryptionError) as err:
            raise UpdateFailed(str(err)) from err
        return StorageBoxData(
            usage=usage,
            backup_count=len(backups),
            backup_bytes=sum(int(b.get("size", 0)) for b in backups),
        )


async def async_setup_entry(hass: HomeAssistant, entry: StorageBoxConfigEntry) -> bool:
    """Set up from a config entry."""
    cfg = StorageBoxConfig.from_mapping(entry.data)
    coordinator = StorageBoxCoordinator(hass, entry, cfg)
    entry.runtime_data = RuntimeData(config=cfg, coordinator=coordinator)

    await coordinator.async_config_entry_first_refresh()
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    @callback
    def _notify_backup_listeners() -> None:
        for listener in hass.data.get(DATA_BACKUP_AGENT_LISTENERS, []):
            listener()

    entry.async_on_unload(entry.async_on_state_change(_notify_backup_listeners))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: StorageBoxConfigEntry) -> bool:
    """Unload a config entry."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
