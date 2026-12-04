"""SFTP client for the Hetzner Storage Box."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field
import json
import posixpath
import re
from types import TracebackType
from typing import Any, Self
import uuid

import asyncssh
from asyncssh import SFTPClient, SSHClientConnection

from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME

from . import crypto
from .const import (
    BACKUP_SUFFIX,
    CONF_HOST_KEY,
    CONF_PASSPHRASE,
    CONF_PATH,
    CONF_PRIVATE_KEY,
    CONNECT_TIMEOUT,
    LOGGER,
    META_SUFFIX,
    PART_SUFFIX,
    READ_CHUNK,
)
import contextlib

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class StorageBoxError(Exception):
    """Base error."""


class CannotConnect(StorageBoxError):
    """Network / SSH level failure."""


class InvalidAuth(StorageBoxError):
    """Authentication failed."""


class HostKeyMismatch(StorageBoxError):
    """The server presented an unexpected host key."""


class PathError(StorageBoxError):
    """Backup directory unusable."""


class BackupFileNotFound(StorageBoxError):
    """Requested backup does not exist."""


@dataclass(kw_only=True)
class StorageBoxConfig:
    """Connection settings."""

    host: str
    port: int
    username: str
    password: str | None = field(default=None, repr=False)
    private_key: str | None = field(default=None, repr=False)
    path: str
    passphrase: str = field(repr=False)
    host_key: str | None = None

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> Self:
        """Build from config entry data."""
        return cls(
            host=data[CONF_HOST],
            port=data[CONF_PORT],
            username=data[CONF_USERNAME],
            password=data.get(CONF_PASSWORD) or None,
            private_key=data.get(CONF_PRIVATE_KEY) or None,
            path=data[CONF_PATH],
            passphrase=data[CONF_PASSPHRASE],
            host_key=data.get(CONF_HOST_KEY),
        )


@dataclass
class StorageUsage:
    """Disk usage of the Storage Box."""

    total: int | None
    used: int | None
    free: int | None


def safe_backup_id(backup_id: str) -> str:
    """Validate a backup id so it can be used as file name."""
    if not _SAFE_ID.match(backup_id) or backup_id in {".", ".."}:
        raise BackupFileNotFound(f"Invalid backup id: {backup_id}")
    return backup_id


class StorageBoxClient:
    """One SSH/SFTP session to the Storage Box.

    Use as async context manager. ``key_cache`` maps salts to derived keys so
    the expensive scrypt run is only done once per file.
    """

    def __init__(
        self,
        cfg: StorageBoxConfig,
        run_in_executor: Callable[..., Any],
        key_cache: dict[bytes, bytes] | None = None,
    ) -> None:
        """Initialize."""
        self.cfg = cfg
        self._run = run_in_executor
        self._keys = key_cache if key_cache is not None else {}
        self._ssh: SSHClientConnection | None = None
        self._sftp: SFTPClient | None = None
        self.server_host_key: str | None = None

    # ------------------------------------------------------------------ setup
    def _options(self) -> asyncssh.SSHClientConnectionOptions:
        # Empty list (not None): never load default keys from ~/.ssh.
        client_keys: list[asyncssh.SSHKey] = []
        if self.cfg.private_key:
            try:
                client_keys = [asyncssh.import_private_key(self.cfg.private_key)]
            except (asyncssh.KeyImportError, ValueError) as err:
                raise InvalidAuth("Private key cannot be read") from err
        known_hosts: Any = None
        extra: dict[str, Any] = {}
        if self.cfg.host_key:
            # asyncssh negotiates the algorithm matching the pinned key.
            known_hosts = ([asyncssh.import_public_key(self.cfg.host_key)], [], [])
        else:
            # First contact: prefer the modern Ed25519 host key for pinning.
            extra["server_host_key_algs"] = [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
            ]
        return asyncssh.SSHClientConnectionOptions(
            username=self.cfg.username,
            password=self.cfg.password,
            client_keys=client_keys,
            known_hosts=known_hosts,
            connect_timeout=CONNECT_TIMEOUT,
            keepalive_interval=30,
            # Never pick up keys or agents of the Home Assistant host.
            agent_path=None,
            config=None,  # ignore ~/.ssh/config of the host
            ignore_encrypted=True,
            preferred_auth="publickey,password,keyboard-interactive"
            if client_keys
            else "password,keyboard-interactive",
            **extra,
        )

    async def open(self) -> Self:
        """Connect and start the SFTP session."""
        options = await self._run(self._options)
        try:
            self._ssh = await asyncssh.connect(self.cfg.host, port=self.cfg.port, config=None, options=options)
        except asyncssh.PermissionDenied as err:
            raise InvalidAuth(str(err)) from err
        except asyncssh.HostKeyNotVerifiable as err:
            raise HostKeyMismatch(str(err)) from err
        except (OSError, asyncssh.Error, TimeoutError) as err:
            raise CannotConnect(str(err) or type(err).__name__) from err

        if (key := self._ssh.get_server_host_key()) is not None:
            self.server_host_key = key.export_public_key().decode().strip()

        try:
            self._sftp = await self._ssh.start_sftp_client()
        except (OSError, asyncssh.Error) as err:
            self._ssh.close()
            raise CannotConnect(f"SFTP session failed: {err}") from err
        return self

    async def close(self) -> None:
        """Close the connection."""
        if self._sftp is not None:
            self._sftp.exit()
            self._sftp = None
        if self._ssh is not None:
            self._ssh.close()
            await self._ssh.wait_closed()
            self._ssh = None

    async def __aenter__(self) -> Self:
        """Enter."""
        try:
            return await self.open()
        except BaseException:
            await self.close()
            raise

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Exit."""
        await self.close()

    @property
    def sftp(self) -> SFTPClient:
        """Return the SFTP client."""
        if self._sftp is None:
            raise RuntimeError("Not connected")
        return self._sftp

    def _p(self, name: str) -> str:
        return posixpath.join(self.cfg.path, name)

    async def _key(self, salt: bytes) -> bytes:
        if (key := self._keys.get(salt)) is None:
            key = await self._run(crypto.derive_key, self.cfg.passphrase, salt)
            self._keys[salt] = key
        return key

    # --------------------------------------------------------------- checks
    async def ensure_directory(self) -> None:
        """Create the backup directory and check that it is writable."""
        try:
            await self.sftp.makedirs(self.cfg.path, exist_ok=True)
            probe = self._p(f".write-test-{uuid.uuid4().hex}")
            async with self.sftp.open(probe, "wb") as f:
                await f.write(b"ok")
            await self.sftp.remove(probe)
        except (asyncssh.SFTPError, OSError) as err:
            raise PathError(f"{self.cfg.path}: {err}") from err

    async def check_passphrase(self) -> int:
        """Try to decrypt existing metadata with the passphrase.

        Returns the number of existing backups. Raises crypto.DecryptionError
        if backups exist that cannot be decrypted with the passphrase.
        """
        names = await self._meta_files()
        if not names:
            return 0
        await self._read_meta(names[0])
        return len(names)

    async def usage(self) -> StorageUsage:
        """Return Storage Box disk usage.

        Tries the statvfs@openssh.com SFTP extension first, then ``df``
        through the restricted Storage Box shell.
        """
        try:
            st = await self.sftp.statvfs(self.cfg.path)
        except (asyncssh.SFTPError, OSError):
            LOGGER.debug("statvfs not supported, falling back to df")
        else:
            if st.blocks:
                frsize = st.frsize or st.bsize
                total = st.blocks * frsize
                free = st.bavail * frsize
                return StorageUsage(total=total, used=total - st.bfree * frsize, free=free)
        assert self._ssh is not None
        try:
            result = await self._ssh.run("df -k", check=False, timeout=30)
        except (asyncssh.Error, OSError, TimeoutError) as err:
            LOGGER.debug("df failed: %s", err)
            return StorageUsage(None, None, None)
        return parse_df(str(result.stdout or ""))

    # -------------------------------------------------------------- backups
    async def _meta_files(self) -> list[str]:
        try:
            names = await self.sftp.listdir(self.cfg.path)
        except asyncssh.SFTPNoSuchFile:
            return []
        return sorted(n for n in names if n.endswith(META_SUFFIX))

    async def _read_meta(self, name: str) -> dict[str, Any]:
        async with self.sftp.open(self._p(name), "rb") as f:
            raw: bytes = await f.read()
        salt, _, _ = crypto.parse_header(raw[: crypto.HEADER_LEN])
        dec = crypto.Decryptor(await self._key(salt))
        data = dec.update(raw) + dec.finalize()
        return json.loads(data)

    async def list_backups(self) -> list[dict[str, Any]]:
        """Return the stored metadata dicts (``AgentBackup.as_dict()``)."""
        result = []
        for name in await self._meta_files():
            try:
                meta = await self._read_meta(name)
            except crypto.DecryptionError:
                LOGGER.warning(
                    "Skipping %s: cannot be decrypted with the configured passphrase",
                    name,
                )
                continue
            except (asyncssh.SFTPError, ValueError, KeyError) as err:
                LOGGER.warning("Skipping unreadable metadata %s: %s", name, err)
                continue
            result.append(meta["backup"])
        return result

    async def get_backup(self, backup_id: str) -> dict[str, Any]:
        """Return the metadata of one backup."""
        name = safe_backup_id(backup_id) + META_SUFFIX
        try:
            return (await self._read_meta(name))["backup"]
        except asyncssh.SFTPNoSuchFile as err:
            raise BackupFileNotFound(backup_id) from err

    async def upload(
        self,
        backup_id: str,
        metadata: dict[str, Any],
        stream: AsyncIterator[bytes],
        on_progress: Callable[[int], None],
    ) -> int:
        """Encrypt and upload a backup, then write its metadata.

        The archive is written to a temporary name and renamed when complete,
        so an interrupted upload never shows up as a backup.
        """
        bid = safe_backup_id(backup_id)
        header, salt = crypto.new_header()
        key = await self._key(salt)
        final = self._p(bid + BACKUP_SUFFIX)
        part = final + PART_SUFFIX
        plain = 0
        written = 0
        try:
            async with self.sftp.open(part, "wb") as f:
                enc = crypto.Encryptor(key, header)
                async for chunk in stream:
                    plain += len(chunk)
                    if out := enc.update(chunk):
                        await f.write(out)
                        written += len(out)
                    on_progress(plain)
                out = enc.finalize()
                await f.write(out)
                written += len(out)
            await self._replace(part, final)

            meta_header, meta_salt = crypto.new_header()
            blob = crypto.encrypt_bytes(
                await self._key(meta_salt),
                meta_header,
                json.dumps(
                    {"version": 1, "file": bid + BACKUP_SUFFIX, "backup": metadata}
                ).encode(),
            )
            meta = self._p(bid + META_SUFFIX)
            async with self.sftp.open(meta + PART_SUFFIX, "wb") as f:
                await f.write(blob)
            await self._replace(meta + PART_SUFFIX, meta)
        except BaseException:
            await self._silent_remove(part)
            raise
        return written

    async def _replace(self, src: str, dst: str) -> None:
        try:
            await self.sftp.posix_rename(src, dst)
        except (asyncssh.SFTPOpUnsupported, asyncssh.SFTPError):
            await self._silent_remove(dst)
            await self.sftp.rename(src, dst)

    async def _silent_remove(self, path: str) -> None:
        if self._sftp is None:
            return
        with contextlib.suppress(asyncssh.SFTPError, OSError, asyncssh.Error):
            await asyncio.shield(self._sftp.remove(path))

    async def delete(self, backup_id: str) -> None:
        """Delete archive and metadata."""
        bid = safe_backup_id(backup_id)
        found = False
        for name in (bid + BACKUP_SUFFIX, bid + META_SUFFIX):
            try:
                await self.sftp.remove(self._p(name))
                found = True
            except asyncssh.SFTPNoSuchFile:
                continue
        if not found:
            raise BackupFileNotFound(backup_id)

    async def iter_decrypted(self, backup_id: str) -> AsyncIterator[bytes]:
        """Yield the decrypted archive. Closes the connection when done."""
        bid = safe_backup_id(backup_id)
        try:
            f = await self.sftp.open(self._p(bid + BACKUP_SUFFIX), "rb")
        except asyncssh.SFTPNoSuchFile as err:
            raise BackupFileNotFound(backup_id) from err
        return self._decrypt_gen(f)

    async def _decrypt_gen(self, f: Any) -> AsyncIterator[bytes]:
        try:
            dec = crypto.Decryptor()
            while data := await f.read(READ_CHUNK):
                out = dec.update(data)
                if dec.needs_key:
                    assert dec.salt is not None
                    dec.set_key(await self._key(dec.salt))
                    out += dec.update(b"")
                if out:
                    yield out
            yield dec.finalize()
        finally:
            try:
                await f.close()
            finally:
                await self.close()


def parse_df(output: str) -> StorageUsage:
    """Parse ``df -k`` output of the Storage Box shell."""
    for line in output.splitlines()[1:]:
        parts = line.split()
        nums = [p for p in parts if p.isdigit()]
        if len(nums) >= 3:
            total, used, free = (int(n) * 1024 for n in nums[:3])
            return StorageUsage(total=total, used=used, free=free)
    return StorageUsage(None, None, None)
