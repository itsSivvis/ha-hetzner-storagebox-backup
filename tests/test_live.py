"""Live test against a real Hetzner Storage Box (skipped unless configured).

    export HSBX_HOST=u123456            # or full host name / sub-account
    export HSBX_PASSWORD='...'          # or HSBX_KEY_FILE=~/.ssh/id_ed25519
    pytest -s tests/test_live.py

Uses (and removes afterwards) the directory ``ha-backup-livetest-<random>``.
"""

from __future__ import annotations

import asyncio
import io
import os
from pathlib import Path
import secrets
import tarfile

import pytest

from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.setup import async_setup_component

from custom_components.hetzner_storagebox_backup.backup import StorageBoxBackupAgent
from custom_components.hetzner_storagebox_backup.const import DOMAIN


@pytest.fixture
def real_network(socket_enabled, monkeypatch):
    """Allow DNS and outbound connections (the HA test harness blocks them)."""
    import socket

    import pytest_socket
    from pytest_homeassistant_custom_component import plugins

    pytest_socket._remove_restrictions()
    monkeypatch.setattr(socket, "getaddrinfo", plugins._real_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", pytest_socket._true_gethostbyname)


pytestmark = pytest.mark.skipif(
    not os.environ.get("HSBX_HOST"), reason="HSBX_HOST not set (live test)"
)


async def test_live_storagebox(hass: HomeAssistant, real_network, hass_ws_client) -> None:
    path = f"ha-backup-livetest-{secrets.token_hex(4)}"
    user_input = {
        "host": os.environ["HSBX_HOST"],
        "username": os.environ.get("HSBX_USER", ""),
        "port": int(os.environ.get("HSBX_PORT", "23")),
        "path": path,
        "encryption_passphrase": secrets.token_urlsafe(16),
    }
    if pw := os.environ.get("HSBX_PASSWORD"):
        user_input["password"] = pw
    if key_file := os.environ.get("HSBX_KEY_FILE"):
        user_input["private_key"] = Path(key_file).expanduser().read_text()

    assert await async_setup_component(hass, "backup", {})
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], user_input)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    await hass.async_block_till_done()
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.state is ConfigEntryState.LOADED
    print(f"\nConnected to {entry.data['host']} as {entry.data['username']}")
    print(f"Pinned host key: {entry.data['host_key'][:40]}...")
    for state in hass.states.async_all("sensor"):
        print(f"  {state.entity_id} = {state.state} {state.attributes.get('unit_of_measurement')}")
    usage = entry.runtime_data.coordinator.data.usage
    assert usage.total, f"Storage usage could not be read: {usage}"

    agent_id = f"{DOMAIN}.{entry.entry_id}"
    agent = StorageBoxBackupAgent(hass, entry)
    client = await hass_ws_client(hass)
    try:
        await client.send_json_auto_id(
            {
                "type": "backup/generate",
                "agent_ids": [agent_id],
                "include_homeassistant": True,
                "include_database": False,
                "password": "ha-own-password",
                "name": "live-test",
            }
        )
        assert (await client.receive_json())["success"]
        backups = []
        for _ in range(600):
            await asyncio.sleep(0.2)
            backups = await agent.async_list_backups()
            if backups:
                break
        assert len(backups) == 1, "backup did not arrive on the Storage Box"
        print(f"Uploaded backup {backups[0].backup_id} ({backups[0].size} bytes)")

        stream = await agent.async_download_backup(backups[0].backup_id)
        data = b"".join([c async for c in stream])
        assert len(data) == backups[0].size
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            assert any(n.endswith("backup.json") for n in tar.getnames())
        print("Download + decryption OK, valid Home Assistant backup tar")

        await agent.async_delete_backup(backups[0].backup_id)
        assert await agent.async_list_backups() == []
        print("Delete OK")
    finally:
        rt = entry.runtime_data
        async with rt.client(hass) as c:
            for name in await c.sftp.listdir(path):
                if name not in (".", ".."):
                    await c.sftp.remove(f"{path}/{name}")
            await c.sftp.rmdir(path)
        await hass.async_block_till_done()
