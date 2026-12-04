"""End-to-end tests against a local SFTP server."""

from __future__ import annotations

import io
import os
import subprocess
import sys
from pathlib import Path

import asyncssh
from homeassistant.components.backup import AgentBackup, BackupNotFound
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.const import CONF_HOST, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.hetzner_storagebox_backup import crypto
from custom_components.hetzner_storagebox_backup.backup import StorageBoxBackupAgent
from custom_components.hetzner_storagebox_backup.config_flow import _normalize
from custom_components.hetzner_storagebox_backup.const import (
    CONF_HOST_KEY,
    CONF_PASSPHRASE,
    DOMAIN,
)

from .conftest import PASSPHRASE, FakeBox
import contextlib

REPO = Path(__file__).parent.parent


def _agent_backup(backup_id: str, size: int) -> AgentBackup:
    return AgentBackup(
        addons=[],
        backup_id=backup_id,
        database_included=True,
        date="2026-12-04T10:00:00.000000+01:00",
        extra_metadata={"with_automatic_settings": True},
        folders=[],
        homeassistant_included=True,
        homeassistant_version="2026.10.4",
        name="Automatic backup 2026.10.4",
        protected=True,
        size=size,
    )


async def _setup(hass: HomeAssistant, box: FakeBox) -> MockConfigEntry:
    assert await async_setup_component(hass, "backup", {})
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], box.user_input())
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    await hass.async_block_till_done()
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.state is ConfigEntryState.LOADED
    return entry


def test_normalize_box_id() -> None:
    data = _normalize({CONF_HOST: "U123456", CONF_PASSWORD: "x", CONF_PASSPHRASE: "p"})
    assert data[CONF_HOST] == "u123456.your-storagebox.de"
    assert data["username"] == "u123456"
    assert data["port"] == 23
    data = _normalize({CONF_HOST: "u1-sub2", CONF_PASSPHRASE: "p"})
    assert data[CONF_HOST] == "u1-sub2.your-storagebox.de"
    assert data["username"] == "u1-sub2"


async def test_config_flow_pins_host_key(hass: HomeAssistant, fake_box: FakeBox) -> None:
    entry = await _setup(hass, fake_box)
    assert entry.data[CONF_HOST_KEY] == (fake_box.host_key.export_public_key().decode().strip())
    assert (fake_box.root / "homeassistant-backups").is_dir()
    # sensors from df fallback / statvfs
    states = {s.entity_id: s.state for s in hass.states.async_all("sensor")}
    assert states, "no sensors created"
    assert any(e.endswith("_backups") and v == "0" for e, v in states.items()), states


async def test_config_flow_errors(hass: HomeAssistant, fake_box: FakeBox) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    flow = result["flow_id"]
    result = await hass.config_entries.flow.async_configure(
        flow, fake_box.user_input(password="wrong")
    )
    assert result["errors"] == {"base": "invalid_auth"}
    result = await hass.config_entries.flow.async_configure(
        flow, fake_box.user_input(encryption_passphrase="short")
    )
    assert result["errors"] == {CONF_PASSPHRASE: "passphrase_too_short"}
    result = await hass.config_entries.flow.async_configure(flow, fake_box.user_input(port=1))
    assert result["errors"] == {"base": "cannot_connect"}


async def test_agent_roundtrip(hass: HomeAssistant, fake_box: FakeBox) -> None:
    entry = await _setup(hass, fake_box)
    agent = StorageBoxBackupAgent(hass, entry)
    payload = os.urandom(3 * 1024 * 1024 + 12345)

    async def open_stream():
        async def gen():
            for i in range(0, len(payload), 65536):
                yield payload[i : i + 65536]

        return gen()

    progress: list[int] = []
    meta = _agent_backup("abc123", len(payload))
    await agent.async_upload_backup(
        open_stream=open_stream,
        backup=meta,
        on_progress=lambda *, bytes_uploaded, **kw: progress.append(bytes_uploaded),
    )
    assert progress[-1] == len(payload)

    files = sorted(p.name for p in (fake_box.root / "homeassistant-backups").iterdir())
    assert files == ["abc123.meta.enc", "abc123.tar.enc"]
    raw = (fake_box.root / "homeassistant-backups" / "abc123.tar.enc").read_bytes()
    assert raw.startswith(crypto.MAGIC) and payload[:4096] not in raw
    meta_raw = (fake_box.root / "homeassistant-backups" / "abc123.meta.enc").read_bytes()
    assert b"Automatic backup" not in meta_raw

    backups = await agent.async_list_backups()
    assert backups == [meta]
    assert await agent.async_get_backup("abc123") == meta

    stream = await agent.async_download_backup("abc123")
    assert b"".join([c async for c in stream]) == payload

    # Recovery tool decrypts the same file without Home Assistant.
    out = subprocess.run(
        [
            sys.executable,
            str(REPO / "tools" / "hsbx_decrypt.py"),
            str(fake_box.root / "homeassistant-backups" / "abc123.tar.enc"),
            "-",
        ],
        env={**os.environ, "HSBX_PASSPHRASE": PASSPHRASE},
        capture_output=True,
        check=True,
    )
    assert out.stdout == payload

    await agent.async_delete_backup("abc123")
    assert await agent.async_list_backups() == []
    try:
        await agent.async_get_backup("abc123")
    except BackupNotFound:
        pass
    else:
        raise AssertionError("expected BackupNotFound")
    await hass.async_block_till_done()


async def test_failed_upload_leaves_nothing(hass: HomeAssistant, fake_box: FakeBox) -> None:
    entry = await _setup(hass, fake_box)
    agent = StorageBoxBackupAgent(hass, entry)

    async def open_stream():
        async def gen():
            yield b"x" * 100000
            raise OSError("boom")

        return gen()

    with contextlib.suppress(OSError):
        await agent.async_upload_backup(
            open_stream=open_stream, backup=_agent_backup("broken", 1), on_progress=lambda **k: None
        )
    assert list((fake_box.root / "homeassistant-backups").iterdir()) == []
    assert await agent.async_list_backups() == []


async def test_second_entry_wrong_passphrase(hass: HomeAssistant, fake_box: FakeBox) -> None:
    entry = await _setup(hass, fake_box)
    agent = StorageBoxBackupAgent(hass, entry)

    async def open_stream():
        async def gen():
            yield b"data"

        return gen()

    await agent.async_upload_backup(
        open_stream=open_stream, backup=_agent_backup("one", 4), on_progress=lambda **k: None
    )
    await hass.config_entries.async_remove(entry.entry_id)
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], fake_box.user_input(encryption_passphrase="another long passphrase")
    )
    assert result["errors"] == {CONF_PASSPHRASE: "wrong_passphrase"}


async def test_host_key_change_blocks(hass: HomeAssistant, fake_box: FakeBox) -> None:
    entry = await _setup(hass, fake_box)
    other = asyncssh.generate_private_key("ssh-ed25519")
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_HOST_KEY: other.export_public_key().decode()}
    )
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR


async def test_full_backup_via_manager(
    hass: HomeAssistant, fake_box: FakeBox, hass_ws_client
) -> None:
    """Create a real backup with the HA backup manager and restore-download it."""
    entry = await _setup(hass, fake_box)
    agent_id = f"{DOMAIN}.{entry.entry_id}"
    client = await hass_ws_client(hass)
    await client.send_json_auto_id({"type": "backup/agents/info"})
    resp = await client.receive_json()
    assert agent_id in [a["agent_id"] for a in resp["result"]["agents"]], resp

    await client.send_json_auto_id(
        {
            "type": "backup/generate",
            "agent_ids": [agent_id],
            "include_homeassistant": True,
            "include_database": False,
            "password": "ha-own-password",
            "name": "e2e",
        }
    )
    resp = await client.receive_json()
    assert resp["success"], resp
    for _ in range(300):
        await hass.async_block_till_done()
        files = list((fake_box.root / "homeassistant-backups").glob("*.meta.enc"))
        if files:
            break
        import asyncio

        await asyncio.sleep(0.1)
    assert files, "backup was not uploaded"

    await client.send_json_auto_id({"type": "backup/info"})
    resp = await client.receive_json()
    backups = resp["result"]["backups"]
    ours = [b for b in backups if agent_id in b["agents"]]
    assert ours and ours[0]["name"] == "e2e", backups
    assert ours[0]["agents"][agent_id]["protected"] is True

    # Download through the agent and check it is a valid tar
    import tarfile

    agent = StorageBoxBackupAgent(hass, entry)
    stream = await agent.async_download_backup(ours[0]["backup_id"])
    data = b"".join([c async for c in stream])
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        names = tar.getnames()
    assert "./backup.json" in names or "backup.json" in names, names
