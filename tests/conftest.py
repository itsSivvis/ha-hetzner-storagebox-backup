"""Fixtures: a real local SFTP server (asyncssh) acting as the Storage Box."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import asyncssh
import pytest

from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME

from custom_components.hetzner_storagebox_backup.const import (
    CONF_PASSPHRASE,
    CONF_PATH,
)

USER = "u123456"
PASSWORD = "storagebox-pw"
PASSPHRASE = "correct horse battery staple"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable custom integrations."""
    return


@dataclass
class FakeBox:
    """Handle to the local SFTP server."""

    port: int
    root: Path
    host_key: asyncssh.SSHKey
    server: asyncssh.SSHAcceptor

    def user_input(self, **overrides) -> dict:
        data = {
            CONF_HOST: "127.0.0.1",
            CONF_USERNAME: USER,
            CONF_PASSWORD: PASSWORD,
            CONF_PORT: self.port,
            CONF_PATH: "homeassistant-backups",
            CONF_PASSPHRASE: PASSPHRASE,
        }
        data.update(overrides)
        return data


class _Server(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == USER and password == PASSWORD


async def _start(root: Path, key: asyncssh.SSHKey) -> asyncssh.SSHAcceptor:
    def sftp_factory(chan):
        return asyncssh.SFTPServer(chan, chroot=str(root).encode())

    async def process_factory(process):
        # Minimal "df -k" like the Storage Box restricted shell.
        if process.command == "df -k":
            process.stdout.write(
                "Filesystem 1K-blocks Used Available Use% Mounted on\n"
                "u123456 1073741824 10485760 1063256064 1% /home\n"
            )
            process.exit(0)
        else:
            process.exit(127)

    return await asyncssh.listen(
        "127.0.0.1",
        0,
        # RSA listed first, like servers offering several host key types.
        server_host_keys=[asyncssh.generate_private_key("ssh-rsa", 2048), key],
        server_factory=_Server,
        sftp_factory=sftp_factory,
        process_factory=process_factory,
        allow_scp=False,
    )


@pytest.fixture
async def fake_box(tmp_path: Path, socket_enabled) -> AsyncIterator[FakeBox]:
    """Start a local SFTP server."""
    root = tmp_path / "box"
    root.mkdir()
    key = asyncssh.generate_private_key("ssh-ed25519")
    server = await _start(root, key)
    port = server.sockets[0].getsockname()[1]
    yield FakeBox(port=port, root=root, host_key=key, server=server)
    server.close()
    await server.wait_closed()
