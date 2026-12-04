"""Config flow for the Hetzner Storage Box Backup integration."""

from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .client import (
    CannotConnect,
    HostKeyMismatch,
    InvalidAuth,
    PathError,
    StorageBoxClient,
    StorageBoxConfig,
)
from .const import (
    CONF_HOST_KEY,
    CONF_PASSPHRASE,
    CONF_PATH,
    CONF_PRIVATE_KEY,
    DEFAULT_PATH,
    DEFAULT_PORT,
    DOMAIN,
    LOGGER,
    MIN_PASSPHRASE_LENGTH,
    STORAGEBOX_DOMAIN,
)
from .crypto import DecryptionError

_BOX_ID = re.compile(r"^u\d+(-sub\d+)?$")

_PASSWORD = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
_MULTILINE = TextSelector(TextSelectorConfig(multiline=True))
_PORT = NumberSelector(NumberSelectorConfig(min=1, max=65535, mode=NumberSelectorMode.BOX))


def _normalize(user_input: dict[str, Any]) -> dict[str, Any]:
    """Fill in Hetzner defaults: 'u123456' -> host u123456.your-storagebox.de."""
    data = dict(user_input)
    host = data[CONF_HOST].strip().lower()
    host = re.sub(r"^(sftp|ssh)://", "", host).rstrip("/")
    if _BOX_ID.match(host):
        if not data.get(CONF_USERNAME):
            data[CONF_USERNAME] = host
        host = f"{host}.{STORAGEBOX_DOMAIN}"
    data[CONF_HOST] = host
    data[CONF_USERNAME] = (data.get(CONF_USERNAME) or "").strip()
    data[CONF_PORT] = int(data.get(CONF_PORT, DEFAULT_PORT))
    path = (data.get(CONF_PATH) or DEFAULT_PATH).strip()
    data[CONF_PATH] = path.rstrip("/") or "."
    for key in (CONF_PASSWORD, CONF_PRIVATE_KEY):
        if not data.get(key):
            data.pop(key, None)
    if CONF_PRIVATE_KEY in data:
        data[CONF_PRIVATE_KEY] = data[CONF_PRIVATE_KEY].strip() + "\n"
    return data


class StorageBoxConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow."""

    VERSION = 1

    async def _validate(
        self, data: dict[str, Any], *, pin_new_host_key: bool
    ) -> tuple[dict[str, str], dict[str, Any]]:
        """Connect, check the directory and passphrase. Return (errors, data)."""
        errors: dict[str, str] = {}
        if not data.get(CONF_PASSWORD) and not data.get(CONF_PRIVATE_KEY):
            return {"base": "missing_credentials"}, data
        if not data.get(CONF_USERNAME):
            return {CONF_USERNAME: "missing_username"}, data
        if len(data.get(CONF_PASSPHRASE, "")) < MIN_PASSPHRASE_LENGTH:
            return {CONF_PASSPHRASE: "passphrase_too_short"}, data

        cfg_data = dict(data)
        if pin_new_host_key:
            cfg_data.pop(CONF_HOST_KEY, None)
        cfg = StorageBoxConfig.from_mapping(cfg_data)
        client = StorageBoxClient(cfg, self.hass.async_add_executor_job)
        try:
            async with client:
                await client.ensure_directory()
                await client.check_passphrase()
        except InvalidAuth:
            errors["base"] = "invalid_auth"
        except HostKeyMismatch:
            errors["base"] = "host_key_mismatch"
        except CannotConnect as err:
            LOGGER.debug("Cannot connect: %s", err)
            errors["base"] = "cannot_connect"
        except PathError as err:
            LOGGER.debug("Path error: %s", err)
            errors[CONF_PATH] = "path_error"
        except DecryptionError:
            errors[CONF_PASSPHRASE] = "wrong_passphrase"
        except Exception:  # noqa: BLE001
            LOGGER.exception("Unexpected error")
            errors["base"] = "unknown"
        else:
            if client.server_host_key:
                data = {**data, CONF_HOST_KEY: client.server_host_key}
        return errors, data

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            data = _normalize(user_input)
            await self.async_set_unique_id(
                f"{data[CONF_USERNAME]}@{data[CONF_HOST]}:{data[CONF_PATH]}"
            )
            self._abort_if_unique_id_configured()
            errors, data = await self._validate(data, pin_new_host_key=True)
            if not errors:
                return self.async_create_entry(
                    title=f"Storage Box {data[CONF_USERNAME]}", data=data
                )
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema(
                    {
                        vol.Required(CONF_HOST): str,
                        vol.Optional(CONF_USERNAME): str,
                        vol.Optional(CONF_PASSWORD): _PASSWORD,
                        vol.Optional(CONF_PRIVATE_KEY): _MULTILINE,
                        vol.Required(CONF_PORT, default=DEFAULT_PORT): _PORT,
                        vol.Required(CONF_PATH, default=DEFAULT_PATH): str,
                        vol.Required(CONF_PASSPHRASE): _PASSWORD,
                    }
                ),
                {k: v for k, v in (user_input or {}).items() if k != CONF_PASSPHRASE},
            ),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """Start reauthentication."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for new credentials."""
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            data = {**entry.data}
            data.pop(CONF_PASSWORD, None)
            data.pop(CONF_PRIVATE_KEY, None)
            data.update({k: v for k, v in user_input.items() if v})
            data = _normalize(data)
            errors, data = await self._validate(data, pin_new_host_key=False)
            if not errors:
                return self.async_update_reload_and_abort(entry, data=data)
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_PASSWORD): _PASSWORD,
                    vol.Optional(CONF_PRIVATE_KEY): _MULTILINE,
                }
            ),
            description_placeholders={"username": entry.data[CONF_USERNAME]},
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change connection settings (not the encryption passphrase).

        The server host key is pinned anew, so this is also the way to accept
        a legitimately changed host key.
        """
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            data = {**entry.data}
            for key in (CONF_PASSWORD, CONF_PRIVATE_KEY):
                if user_input.get(key):
                    data[key] = user_input[key]
            for key in (CONF_HOST, CONF_USERNAME, CONF_PORT, CONF_PATH):
                data[key] = user_input[key]
            data = _normalize(data)
            errors, data = await self._validate(data, pin_new_host_key=True)
            if not errors:
                await self.async_set_unique_id(
                    f"{data[CONF_USERNAME]}@{data[CONF_HOST]}:{data[CONF_PATH]}"
                )
                self._abort_if_unique_id_mismatch(reason="wrong_storagebox")
                return self.async_update_reload_and_abort(entry, data=data)
        current = user_input or entry.data
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema(
                    {
                        vol.Required(CONF_HOST): str,
                        vol.Required(CONF_USERNAME): str,
                        vol.Optional(CONF_PASSWORD): _PASSWORD,
                        vol.Optional(CONF_PRIVATE_KEY): _MULTILINE,
                        vol.Required(CONF_PORT): _PORT,
                        vol.Required(CONF_PATH): str,
                    }
                ),
                {k: current.get(k) for k in (CONF_HOST, CONF_USERNAME, CONF_PORT, CONF_PATH)},
            ),
            errors=errors,
        )
