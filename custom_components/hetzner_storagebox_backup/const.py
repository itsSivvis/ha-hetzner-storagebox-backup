"""Constants for the Hetzner Storage Box Backup integration."""

from __future__ import annotations

import logging
from typing import Final

DOMAIN: Final = "hetzner_storagebox_backup"
LOGGER = logging.getLogger(__package__)

CONF_PRIVATE_KEY: Final = "private_key"
CONF_PATH: Final = "path"
CONF_PASSPHRASE: Final = "encryption_passphrase"
CONF_HOST_KEY: Final = "host_key"

DEFAULT_PORT: Final = 23
DEFAULT_PATH: Final = "homeassistant-backups"
STORAGEBOX_DOMAIN: Final = "your-storagebox.de"

MIN_PASSPHRASE_LENGTH: Final = 12

# Remote file naming
BACKUP_SUFFIX: Final = ".tar.enc"
META_SUFFIX: Final = ".meta.enc"
PART_SUFFIX: Final = ".part"

DATA_BACKUP_AGENT_LISTENERS: Final = f"{DOMAIN}.backup_agent_listeners"

UPDATE_INTERVAL_MINUTES: Final = 30
CONNECT_TIMEOUT: Final = 30
READ_CHUNK: Final = 1024 * 1024
