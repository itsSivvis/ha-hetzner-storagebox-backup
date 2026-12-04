#!/usr/bin/env python3
"""Decrypt a Hetzner Storage Box Backup file without Home Assistant.

Disaster recovery: download ``<id>.tar.enc`` from the Storage Box (e.g. with
``sftp -P 23 u123456@u123456.your-storagebox.de``) and run

    python3 hsbx_decrypt.py <id>.tar.enc backup.tar

The resulting ``backup.tar`` is a regular Home Assistant backup that can be
uploaded during onboarding ("Restore from backup"). It may still be protected
by Home Assistant's own backup encryption key, which you will be asked for.

``.meta.enc`` files decrypt to JSON describing the backup.

Requires: pip install cryptography
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import os
from pathlib import Path
import sys


def _load_crypto():
    here = Path(__file__).resolve().parent
    candidates = [
        here / "crypto.py",
        here.parent / "custom_components" / "hetzner_storagebox_backup" / "crypto.py",
    ]
    for path in candidates:
        if path.exists():
            spec = importlib.util.spec_from_file_location("hsbx_crypto", path)
            module = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(module)
            return module
    sys.exit("crypto.py not found (keep this script inside the repository)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("input", type=Path, help="encrypted .tar.enc or .meta.enc file")
    parser.add_argument("output", type=Path, help="output file ('-' for stdout)")
    args = parser.parse_args()

    crypto = _load_crypto()
    passphrase = os.environ.get("HSBX_PASSPHRASE") or getpass.getpass("Encryption passphrase: ")
    tmp = (
        None
        if str(args.output) == "-"
        else args.output.with_suffix(args.output.suffix + ".partial")
    )
    try:
        with args.input.open("rb") as src:
            out = sys.stdout.buffer if tmp is None else tmp.open("wb")
            try:
                for chunk in crypto.iter_decrypt_file(passphrase, src):
                    out.write(chunk)
            finally:
                if tmp is not None:
                    out.close()
    except crypto.DecryptionError as err:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        print(f"Error: {err}", file=sys.stderr)
        return 1
    if tmp is not None:
        tmp.replace(args.output)
        print(f"Decrypted to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
