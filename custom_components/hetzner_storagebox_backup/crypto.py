"""Streaming authenticated encryption for backup archives.

File format ("HSBX1"), all integers big endian:

    header  = MAGIC (8) | salt (16) | nonce_prefix (8) | chunk_size (u32)
    chunk_i = AES-256-GCM(key, nonce_prefix | i (u32), plaintext_i, aad)
              aad = header | final_flag (1 byte: 0x00 or 0x01)

The key is derived from the passphrase with scrypt (N=2**15, r=8, p=1)
and the per-file random salt. Every full chunk holds exactly ``chunk_size``
plaintext bytes; the last chunk is flagged as final and holds fewer than
``chunk_size`` bytes (possibly zero). Reordering, truncation, appending or
modification of any byte makes decryption fail.

This module only depends on ``cryptography`` so it can also be used by the
standalone ``tools/hsbx_decrypt.py`` recovery script.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"HSBXENC1"
SALT_LEN = 16
NONCE_PREFIX_LEN = 8
TAG_LEN = 16
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_PREFIX_LEN + 4
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
MAX_CHUNKS = 2**32 - 1

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1


class DecryptionError(Exception):
    """Raised when data cannot be decrypted (wrong passphrase or corrupt)."""


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256 bit key from passphrase and salt (CPU bound, ~0.1 s)."""
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )


def new_header(chunk_size: int = DEFAULT_CHUNK_SIZE) -> tuple[bytes, bytes]:
    """Return a fresh (header, salt)."""
    salt = os.urandom(SALT_LEN)
    header = MAGIC + salt + os.urandom(NONCE_PREFIX_LEN) + struct.pack(">I", chunk_size)
    return header, salt


def parse_header(header: bytes) -> tuple[bytes, bytes, int]:
    """Return (salt, nonce_prefix, chunk_size) of a header."""
    if len(header) != HEADER_LEN or not header.startswith(MAGIC):
        raise DecryptionError("Not an encrypted Hetzner Storage Box backup file")
    pos = len(MAGIC)
    salt = header[pos : pos + SALT_LEN]
    pos += SALT_LEN
    prefix = header[pos : pos + NONCE_PREFIX_LEN]
    pos += NONCE_PREFIX_LEN
    (chunk_size,) = struct.unpack(">I", header[pos : pos + 4])
    if not 0 < chunk_size <= MAX_CHUNK_SIZE:
        raise DecryptionError("Invalid chunk size in header")
    return salt, prefix, chunk_size


def encrypted_size(plain_size: int, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Return the size of the encrypted file for a given plaintext size."""
    full, rest = divmod(plain_size, chunk_size)
    return HEADER_LEN + full * (chunk_size + TAG_LEN) + rest + TAG_LEN


class Encryptor:
    """Incremental encryptor. Feed plaintext, collect ciphertext."""

    def __init__(self, key: bytes, header: bytes) -> None:
        """Initialize with a derived key and the header created with its salt."""
        _, self._prefix, self._chunk_size = parse_header(header)
        self._aead = AESGCM(key)
        self._header = header
        self._buf = bytearray()
        self._counter = 0
        self._started = False
        self._finished = False

    def _seal(self, data: bytes, final: bool) -> bytes:
        if self._counter > MAX_CHUNKS:
            raise ValueError("File too large")
        nonce = self._prefix + struct.pack(">I", self._counter)
        self._counter += 1
        aad = self._header + (b"\x01" if final else b"\x00")
        return self._aead.encrypt(nonce, data, aad)

    def update(self, data: bytes) -> bytes:
        """Add plaintext, return ciphertext ready to be written."""
        if self._finished:
            raise ValueError("Encryptor already finalized")
        self._buf += data
        out = bytearray()
        if not self._started:
            out += self._header
            self._started = True
        cs = self._chunk_size
        while len(self._buf) >= cs:
            out += self._seal(bytes(self._buf[:cs]), final=False)
            del self._buf[:cs]
        return bytes(out)

    def finalize(self) -> bytes:
        """Return the final chunk."""
        out = b"" if self._started else self._header
        self._started = True
        self._finished = True
        final = self._seal(bytes(self._buf), final=True)
        self._buf.clear()
        return out + final


class Decryptor:
    """Incremental decryptor. Feed ciphertext, collect plaintext.

    The key is obtained lazily through ``key_for_salt`` once the header has
    been read, so callers can derive it (in an executor) only when needed.
    """

    def __init__(self, key: bytes | None = None) -> None:
        """Initialize, optionally with a known key."""
        self._key = key
        self._buf = bytearray()
        self._header: bytes | None = None
        self._aead: AESGCM | None = None
        self._prefix = b""
        self._chunk_size = 0
        self._counter = 0
        self._finished = False

    @property
    def needs_key(self) -> bool:
        """Return True when the header is known but no key is set yet."""
        return self._header is not None and self._aead is None

    @property
    def salt(self) -> bytes | None:
        """Return the salt from the header, once read."""
        if self._header is None:
            return None
        return self._header[len(MAGIC) : len(MAGIC) + SALT_LEN]

    def set_key(self, key: bytes) -> None:
        """Set the key derived from ``salt``."""
        self._key = key
        if self._header is not None:
            self._aead = AESGCM(key)

    def _open(self, data: bytes, final: bool) -> bytes:
        assert self._aead is not None and self._header is not None
        nonce = self._prefix + struct.pack(">I", self._counter)
        self._counter += 1
        aad = self._header + (b"\x01" if final else b"\x00")
        try:
            return self._aead.decrypt(nonce, data, aad)
        except InvalidTag as err:
            raise DecryptionError("Decryption failed: wrong passphrase or corrupted file") from err

    def update(self, data: bytes) -> bytes:
        """Add ciphertext, return plaintext that could be authenticated."""
        if self._finished:
            raise DecryptionError("Data after end of file")
        self._buf += data
        if self._header is None:
            if len(self._buf) < HEADER_LEN:
                return b""
            self._header = bytes(self._buf[:HEADER_LEN])
            del self._buf[:HEADER_LEN]
            _, self._prefix, self._chunk_size = parse_header(self._header)
            if self._key is not None:
                self._aead = AESGCM(self._key)
        if self._aead is None:
            return b""
        out = bytearray()
        full = self._chunk_size + TAG_LEN
        # Strictly greater: a chunk is only non-final if more data follows.
        while len(self._buf) > full:
            out += self._open(bytes(self._buf[:full]), final=False)
            del self._buf[:full]
        return bytes(out)

    def finalize(self) -> bytes:
        """Authenticate and return the final chunk."""
        if self._header is None:
            raise DecryptionError("File is truncated (no header)")
        if self._aead is None:
            raise DecryptionError("No key set")
        if not TAG_LEN <= len(self._buf) <= self._chunk_size + TAG_LEN - 1:
            raise DecryptionError("File is truncated or corrupted")
        out = self._open(bytes(self._buf), final=True)
        self._buf.clear()
        self._finished = True
        return out


def encrypt_bytes(key: bytes, header: bytes, data: bytes) -> bytes:
    """Encrypt a small in-memory blob."""
    enc = Encryptor(key, header)
    return enc.update(data) + enc.finalize()


def decrypt_bytes(passphrase: str, data: bytes) -> bytes:
    """Decrypt a small in-memory blob (derives the key, CPU bound)."""
    salt, _, _ = parse_header(data[:HEADER_LEN])
    dec = Decryptor(derive_key(passphrase, salt))
    return dec.update(data) + dec.finalize()


def iter_decrypt_file(passphrase: str, fileobj, read_size: int = 1 << 20) -> Iterator[bytes]:
    """Synchronously decrypt a file object (used by the recovery tool)."""
    dec = Decryptor()
    while True:
        data = fileobj.read(read_size)
        if not data:
            break
        out = dec.update(data)
        if dec.needs_key:
            assert dec.salt is not None
            dec.set_key(derive_key(passphrase, dec.salt))
            out += dec.update(b"")
        if out:
            yield out
    if dec.needs_key:
        assert dec.salt is not None
        dec.set_key(derive_key(passphrase, dec.salt))
        yield dec.update(b"")
    yield dec.finalize()


async def aiter_encrypt(
    key: bytes, header: bytes, source: AsyncIterator[bytes]
) -> AsyncIterator[bytes]:
    """Encrypt an async byte stream."""
    enc = Encryptor(key, header)
    async for data in source:
        if out := enc.update(data):
            yield out
    yield enc.finalize()
