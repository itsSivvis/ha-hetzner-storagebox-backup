"""Sensors for the Hetzner Storage Box Backup integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory, UnitOfInformation
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import StorageBoxConfigEntry, StorageBoxCoordinator, StorageBoxData
from .const import DOMAIN


@dataclass(frozen=True, kw_only=True)
class StorageBoxSensorDescription(SensorEntityDescription):
    """Describes a Storage Box sensor."""

    value_fn: Callable[[StorageBoxData], float | int | None]


def _pct(d: StorageBoxData) -> float | None:
    if not d.usage.total or d.usage.used is None:
        return None
    return round(d.usage.used / d.usage.total * 100, 1)


_BYTES = {
    "device_class": SensorDeviceClass.DATA_SIZE,
    "native_unit_of_measurement": UnitOfInformation.BYTES,
    "suggested_unit_of_measurement": UnitOfInformation.GIGABYTES,
    "suggested_display_precision": 2,
    "state_class": SensorStateClass.MEASUREMENT,
}

SENSORS: tuple[StorageBoxSensorDescription, ...] = (
    StorageBoxSensorDescription(
        key="used", translation_key="used", value_fn=lambda d: d.usage.used, **_BYTES
    ),
    StorageBoxSensorDescription(
        key="free", translation_key="free", value_fn=lambda d: d.usage.free, **_BYTES
    ),
    StorageBoxSensorDescription(
        key="total",
        translation_key="total",
        value_fn=lambda d: d.usage.total,
        entity_category=EntityCategory.DIAGNOSTIC,
        **_BYTES,
    ),
    StorageBoxSensorDescription(
        key="usage_percent",
        translation_key="usage_percent",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=_pct,
    ),
    StorageBoxSensorDescription(
        key="backup_count",
        translation_key="backup_count",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.backup_count,
    ),
    StorageBoxSensorDescription(
        key="backup_size",
        translation_key="backup_size",
        value_fn=lambda d: d.backup_bytes,
        **_BYTES,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: StorageBoxConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up sensors."""
    coordinator = entry.runtime_data.coordinator
    async_add_entities(StorageBoxSensor(coordinator, d) for d in SENSORS)


class StorageBoxSensor(CoordinatorEntity[StorageBoxCoordinator], SensorEntity):
    """A Storage Box sensor."""

    _attr_has_entity_name = True
    entity_description: StorageBoxSensorDescription

    def __init__(
        self, coordinator: StorageBoxCoordinator, description: StorageBoxSensorDescription
    ) -> None:
        """Initialize."""
        super().__init__(coordinator)
        entry = coordinator.config_entry
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        cfg = entry.runtime_data.config
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="Hetzner",
            model="Storage Box",
            entry_type=DeviceEntryType.SERVICE,
            configuration_url="https://console.hetzner.com/",
            serial_number=cfg.username,
        )

    @property
    def native_value(self) -> float | int | None:
        """Return the value."""
        return self.entity_description.value_fn(self.coordinator.data)
