# Hetzner Storage Box Backup for Home Assistant

Custom integration that adds a [Hetzner Storage Box](https://www.hetzner.com/storage/storage-box/)
as a **backup location** in Home Assistant (Settings → System → Backups) – with
**client-side encryption** before anything leaves your Home Assistant.

*Deutsch weiter unten.*

## Features

- Backup agent for the native Home Assistant backup system: automatic backups,
  retention ("keep N backups"), manual backups, download and restore all work
  from the normal backup UI.
- **End-to-end encryption**: every archive is encrypted with AES-256-GCM
  (key derived with scrypt from your own passphrase) *in addition to* Home
  Assistant's own backup encryption. Backup names and metadata are encrypted too;
  the Storage Box only sees random file names like `a1b2c3d4.tar.enc`.
- Tamper detection: modified, truncated or reordered data is rejected.
- SFTP over SSH (port 23) with password or SSH key, **host key pinning**
  (trust on first use) against man-in-the-middle attacks.
- Atomic uploads: interrupted uploads never show up as backups.
- Sensors: used / free / total space, usage %, number and size of backups.
- Hetzner shortcuts: just type `u123456` (or `u123456-sub1` for a sub-account).
- Standalone recovery tool (`tools/hsbx_decrypt.py`) to decrypt a backup
  without Home Assistant.

## Requirements

- Home Assistant 2025.4 or newer
- Storage Box with **SSH support** enabled (Hetzner Console → Storage Box →
  Settings). A dedicated **sub-account** restricted to one directory is recommended.

## Installation

### HACS
1. HACS → ⋮ → *Custom repositories* → `https://github.com/itsSivvis/ha-hetzner-storagebox-backup`, type *Integration*.
2. Install **Hetzner Storage Box Backup**, restart Home Assistant.

### Manual
Copy `custom_components/hetzner_storagebox_backup` to `<config>/custom_components/` and restart.

## Setup

Settings → Devices & Services → *Add integration* → **Hetzner Storage Box Backup**

| Field | Example |
|---|---|
| Host or Storage Box ID | `u123456` |
| Username | empty (derived from the ID) |
| Password / SSH private key | one of them |
| Port | `23` |
| Backup directory | `homeassistant-backups` |
| Encryption passphrase | ≥ 12 characters – **keep it safe!** |

Then: Settings → System → Backups → *Backup settings* → enable the new location.

> ⚠️ **Without the encryption passphrase your backups cannot be restored.**
> Store it in a password manager, separate from Home Assistant. It cannot be changed later
> (create a new entry with a new directory instead).

## Restore

- **Running Home Assistant**: Settings → System → Backups → pick the backup → *Restore*.
- **Fresh installation**: download the `<id>.tar.enc` file from the Storage Box
  (`sftp -P 23 u123456@u123456.your-storagebox.de`), then
  ```bash
  pip install cryptography
  python3 tools/hsbx_decrypt.py <id>.tar.enc backup.tar
  ```
  and upload `backup.tar` in the onboarding screen (*Restore from backup*). Home Assistant then asks
  for its own backup encryption key.

## Encryption format

`HSBXENC1 | salt(16) | nonce prefix(8) | chunk size(u32)`, followed by AES-256-GCM chunks of 1 MiB.
Nonce = prefix ‖ chunk counter; the header and a "final chunk" flag are authenticated data.
Key = scrypt(passphrase, salt, N=2¹⁵, r=8, p=1). See [`crypto.py`](custom_components/hetzner_storagebox_backup/crypto.py).

## Development

```bash
uv venv && uv pip install -r requirements_test.txt
pytest                                  # local tests with an embedded SFTP server
HSBX_HOST=u123456 HSBX_PASSWORD=... pytest -s tests/test_live.py   # real Storage Box
```

---

## Deutsch

Fügt eine Hetzner Storage Box als **Backup-Speicherort** in Home Assistant hinzu
(Einstellungen → System → Backups). Backups werden **vor dem Upload** mit AES-256-GCM und deiner
eigenen Passphrase verschlüsselt – zusätzlich zur HA-eigenen Verschlüsselung. Auch Backup-Namen
und Metadaten liegen nur verschlüsselt auf der Box.

**Einrichtung:** In der Hetzner Console SSH-Support für die Storage Box (am besten einen
Sub-Account) aktivieren → Integration hinzufügen → `u123456`, Passwort, Passphrase eintragen →
unter *Backup-Einstellungen* den neuen Speicherort aktivieren.

**Wichtig:** Ohne die Passphrase sind die Backups nicht wiederherstellbar. Im Passwortmanager
ablegen. Für eine Neuinstallation: `.tar.enc` herunterladen, mit `tools/hsbx_decrypt.py`
entschlüsseln und `backup.tar` im Onboarding hochladen.

## License

MIT
