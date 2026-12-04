"""Tests for the encryption format."""

import io
import os

import pytest

from custom_components.hetzner_storagebox_backup import crypto

PW = "a very secret passphrase"


def _encrypt(data: bytes, chunk: int, feed: int = 7777) -> bytes:
    header, salt = crypto.new_header(chunk)
    enc = crypto.Encryptor(crypto.derive_key(PW, salt), header)
    out = b"".join(enc.update(data[i : i + feed]) for i in range(0, len(data), feed))
    return out + enc.finalize()


@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 4096, 50_000])
def test_roundtrip(size: int) -> None:
    data = os.urandom(size)
    blob = _encrypt(data, 1024)
    assert len(blob) == crypto.encrypted_size(size, 1024)
    assert size < 64 or data[:64] not in blob
    assert b"".join(crypto.iter_decrypt_file(PW, io.BytesIO(blob), 333)) == data


def test_wrong_passphrase() -> None:
    blob = _encrypt(b"hello" * 1000, 1024)
    with pytest.raises(crypto.DecryptionError):
        b"".join(crypto.iter_decrypt_file("wrong passphrase!", io.BytesIO(blob)))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b[:-1],  # truncated tail
        lambda b: b[: crypto.HEADER_LEN + 1040],  # cut at chunk boundary
        lambda b: b + b"x",  # appended
        lambda b: b[:100] + bytes([b[100] ^ 1]) + b[101:],  # bit flip
        lambda b: b[:10] + bytes([b[10] ^ 1]) + b[11:],  # header salt flip
    ],
)
def test_tamper_detected(mutate) -> None:
    blob = _encrypt(os.urandom(3000), 1024)
    with pytest.raises(crypto.DecryptionError):
        b"".join(crypto.iter_decrypt_file(PW, io.BytesIO(mutate(blob))))


def test_chunk_reorder_detected() -> None:
    blob = _encrypt(os.urandom(1024 * 3 + 5), 1024)
    h, c = crypto.HEADER_LEN, 1024 + crypto.TAG_LEN
    swapped = blob[:h] + blob[h + c : h + 2 * c] + blob[h : h + c] + blob[h + 2 * c :]
    with pytest.raises(crypto.DecryptionError):
        b"".join(crypto.iter_decrypt_file(PW, io.BytesIO(swapped)))


def test_not_encrypted() -> None:
    with pytest.raises(crypto.DecryptionError):
        b"".join(crypto.iter_decrypt_file(PW, io.BytesIO(b"plain tar data" * 10)))
