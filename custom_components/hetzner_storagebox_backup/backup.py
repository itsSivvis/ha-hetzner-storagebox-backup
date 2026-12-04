"""Backup agent for the Hetzner Storage Box."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

from homeassistant.components.backup import (
    AgentBackup,
    BackupAgent,
    BackupAgentError,
    BackupNotFound,
)
from homeassistant.core import HomeAssistant, callback

from . import StorageBoxConfigEntry
from .client import BackupFileNotFound, StorageBoxClient, StorageBoxError
from .const import DATA_BACKUP_AGENT_LISTENERS, DOMAIN, LOGGER
from .crypto import DecryptionError


async def async_get_backup_agents(hass: HomeAssistant, **kwargs: Any) -> list[BackupAgent]:
    """Return the backup agents."""
    entries: list[StorageBoxConfigEntry] = hass.config_entries.async_loaded_entries(DOMAIN)
    return [StorageBoxBackupAgent(hass, entry) for entry in entries]


@callback
def async_register_backup_agents_listener(
    hass: HomeAssistant,
    *,
    listener: Callable[[], None],
    **kwargs: Any,
) -> Callable[[], None]:
    """Register a listener to be called when agents are added or removed."""
    hass.data.setdefault(DATA_BACKUP_AGENT_LISTENERS, []).append(listener)

    @callback
    def remove_listener() -> None:
        hass.data[DATA_BACKUP_AGENT_LISTENERS].remove(listener)
        if not hass.data[DATA_BACKUP_AGENT_LISTENERS]:
            del hass.data[DATA_BACKUP_AGENT_LISTENERS]

    return remove_listener


def _not_found(backup_id: str) -> BackupNotFound:
    return BackupNotFound(f"Backup {backup_id} not found")


class StorageBoxBackupAgent(BackupAgent):
    """Stores client-side encrypted backups on a Hetzner Storage Box via SFTP."""

    domain = DOMAIN

    def __init__(self, hass: HomeAssistant, entry: StorageBoxConfigEntry) -> None:
        """Initialize."""
        super().__init__()
        self._hass = hass
        self._entry = entry
        self.name = entry.title
        self.unique_id = entry.entry_id

    def _client(self) -> StorageBoxClient:
        return self._entry.runtime_data.client(self._hass)

    def _refresh(self) -> None:
        self._entry.runtime_data.coordinator.async_update_listeners()
        self._hass.async_create_task(self._entry.runtime_data.coordinator.async_request_refresh())

    async def async_upload_backup(
        self,
        *,
        open_stream: Callable[[], Coroutine[Any, Any, AsyncIterator[bytes]]],
        backup: AgentBackup,
        on_progress: Callable[..., None] | None = None,
        **kwargs: Any,
    ) -> None:
        """Encrypt and upload a backup."""

        def progress(done: int) -> None:
            if on_progress is not None:
                on_progress(bytes_uploaded=done)

        LOGGER.debug("Uploading backup %s (%s bytes)", backup.backup_id, backup.size)
        try:
            stream = await open_stream()
            async with self._client() as client:
                written = await client.upload(backup.backup_id, backup.as_dict(), stream, progress)
        except StorageBoxError as err:
            raise BackupAgentError(f"Upload to Storage Box failed: {err}") from err
        LOGGER.info(
            "Uploaded encrypted backup %s to %s (%d bytes)",
            backup.backup_id,
            self._entry.runtime_data.config.host,
            written,
        )
        self._refresh()

    async def async_download_backup(self, backup_id: str, **kwargs: Any) -> AsyncIterator[bytes]:
        """Download and decrypt a backup."""
        client = self._client()
        try:
            await client.open()
            return await client.iter_decrypted(backup_id)
        except BackupFileNotFound as err:
            await client.close()
            raise _not_found(backup_id) from err
        except StorageBoxError as err:
            await client.close()
            raise BackupAgentError(f"Download failed: {err}") from err
        except BaseException:
            await client.close()
            raise

    async def async_delete_backup(self, backup_id: str, **kwargs: Any) -> None:
        """Delete a backup."""
        try:
            async with self._client() as client:
                await client.delete(backup_id)
        except BackupFileNotFound as err:
            raise _not_found(backup_id) from err
        except StorageBoxError as err:
            raise BackupAgentError(f"Delete failed: {err}") from err
        self._refresh()

    async def async_list_backups(self, **kwargs: Any) -> list[AgentBackup]:
        """List backups."""
        try:
            async with self._client() as client:
                return [AgentBackup.from_dict(m) for m in await client.list_backups()]
        except StorageBoxError as err:
            raise BackupAgentError(f"Listing backups failed: {err}") from err

    async def async_get_backup(self, backup_id: str, **kwargs: Any) -> AgentBackup:
        """Return one backup."""
        try:
            async with self._client() as client:
                return AgentBackup.from_dict(await client.get_backup(backup_id))
        except BackupFileNotFound as err:
            raise _not_found(backup_id) from err
        except DecryptionError as err:
            raise BackupAgentError(
                f"Backup {backup_id} cannot be decrypted with the configured passphrase"
            ) from err
        except StorageBoxError as err:
            raise BackupAgentError(f"Reading backup failed: {err}") from err
