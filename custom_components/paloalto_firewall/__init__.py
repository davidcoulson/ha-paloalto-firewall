"""Palo Alto Networks firewall integration (standalone or active/passive HA pair)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import importlib.util
import json
import sys
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

from homeassistant.const import (
    CONF_NAME,
    CONF_PASSWORD,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
    EVENT_HOMEASSISTANT_STOP,
)
from homeassistant.core import Event, HomeAssistant, ServiceCall, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import (
    BASE_PRELOAD_PLATFORMS,
    DATA_CUSTOM_COMPONENTS,
    DATA_INTEGRATIONS,
    async_get_custom_components,
)

try:
    from homeassistant.helpers.translation import async_invalidate_translations
except ImportError:  # Home Assistant before 2026.11
    from homeassistant.helpers.translation import _async_get_translations_cache

    def async_invalidate_translations(hass: HomeAssistant, integrations: set[str]) -> None:
        """Forget the names read from translations, so the next use reads the files again."""
        data = _async_get_translations_cache(hass).cache_data
        for loaded in data.loaded.values():
            loaded.difference_update(integrations)
        for categories in data.cache.values():
            for components in categories.values():
                for domain in integrations:
                    components.pop(domain, None)


from .api import PanOSClient
from .const import (
    CONF_INTERFACES,
    CONF_SCAN_INTERVAL,
    CONF_UNITS,
    CONF_UPDATE_INTERVAL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_UPDATE_INTERVAL,
    DOMAIN,
    MANUFACTURER,
    PLATFORMS,
    lr_identifier,
    pair_identifier,
)
from .coordinator import (
    PanOSConfigEntry,
    PanOSDeviceCoordinator,
    PanOSPairTracker,
    PanOSRuntimeData,
    PanOSUnit,
    PanOSUpdatesCoordinator,
    UnitConfig,
    unit_device_fields,
)
from .devices import ensure_device
from .network import (
    LR_DEVICE_FIELDS,
    PanOSNetworkCoordinator,
    cert_uid_suffix,
    migrate_network_unique_ids,
    name_key,
    pm_key_suffix,
    safe_key,
)
from .repairs import PanOSRepairs, async_remove_issues
from .services import async_setup_services
from .threats import PanOSThreatCoordinator

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async_setup_services(hass)
    _register_reload_code(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: PanOSConfigEntry) -> bool:
    units: list[PanOSUnit] = []
    try:
        return await _async_setup_entry(hass, entry, units)
    except BaseException:
        for unit in units:
            unit.client.close()
        raise


async def _async_setup_entry(hass: HomeAssistant, entry: PanOSConfigEntry, units: list[PanOSUnit]) -> bool:
    session = async_get_clientsession(hass, verify_ssl=entry.data[CONF_VERIFY_SSL])
    scan = timedelta(seconds=entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
    update_every = timedelta(hours=entry.options.get(CONF_UPDATE_INTERVAL, DEFAULT_UPDATE_INTERVAL))

    # API keys from the previous run: keygen is slow on small firewalls, and
    # an expired key is simply regenerated. Keys belong to the credentials
    # that made them, so new credentials (reauth) start fresh.
    key_store = _key_store(hass, entry.entry_id)
    credential = hashlib.sha256(
        f"{entry.data[CONF_USERNAME]}\0{entry.data[CONF_PASSWORD]}".encode()
    ).hexdigest()
    stored = await key_store.async_load() or {}
    keys: dict[str, str] = dict(stored.get("keys") or {}) if stored.get("credential") == credential else {}

    def _remember_key(serial: str) -> Callable[[str], None]:
        @callback
        def _save(key: str) -> None:
            keys[serial] = key
            key_store.async_delay_save(lambda: {"credential": credential, "keys": dict(keys)}, 1)

        return _save

    for index, raw in enumerate(entry.data[CONF_UNITS]):
        unit = UnitConfig(
            index=index,
            host=raw["host"],
            serial=raw["serial"],
            hostname=raw["hostname"],
            model=raw.get("model"),
        )
        client = PanOSClient(
            session,
            unit.host,
            entry.data[CONF_USERNAME],
            entry.data[CONF_PASSWORD],
            api_key=keys.get(unit.serial),
            on_new_key=_remember_key(unit.serial),
        )
        units.append(
            PanOSUnit(
                config=unit,
                client=client,
                coordinator=PanOSDeviceCoordinator(hass, entry, client, unit, scan),
                updates=PanOSUpdatesCoordinator(hass, entry, client, unit, update_every),
            )
        )

    @callback
    def _on_stop(_event: Event) -> None:
        # Don't hold up shutdown with in-flight requests (update checks and
        # log queries can take a minute).
        for pan_unit in units:
            pan_unit.client.close()

    entry.async_on_unload(hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, _on_stop))
    for pan_unit in units:
        entry.async_on_unload(pan_unit.client.close)

    # The only reads setup waits for: each unit's status (system info, HA
    # state), run in parallel. One unit being down (e.g. mid-upgrade) must
    # not stop the pair loading.
    results = await asyncio.gather(
        *(u.coordinator.async_config_entry_first_refresh() for u in units),
        return_exceptions=True,
    )
    errors = [r for r in results if isinstance(r, BaseException)]
    if len(errors) == len(units):
        # Save any key made before failing, now, so no timer outlives this
        # attempt (it could recreate the file after the entry is removed).
        await key_store.async_save({"credential": credential, "keys": dict(keys)})
        for err in errors:
            if isinstance(err, ConfigEntryAuthFailed):
                raise err
        raise ConfigEntryNotReady(str(errors[0])) from errors[0]
    if any(isinstance(err, ConfigEntryAuthFailed) for err in errors):
        # The other unit loaded, so the pair is set up, but the failed unit's credentials
        # are bad: first refresh raises auth errors rather than starting reauth itself.
        entry.async_start_reauth(hass)

    runtime = PanOSRuntimeData(name=entry.data[CONF_NAME], units=units)
    runtime.key_store = key_store
    runtime.keys = {"credential": credential, "keys": keys}
    pair_device = None
    if len(units) == 2:
        pair_device = ensure_device(
            hass,
            entry,
            (DOMAIN, pair_identifier(entry.entry_id)),
            name=f"{entry.data[CONF_NAME]} HA pair",
            manufacturer=MANUFACTURER,
            model="High-availability pair",
        )
    unit_devices = [
        ensure_device(hass, entry, (DOMAIN, u.config.serial), pair_device, **unit_device_fields(u.config))
        for u in units
    ]
    if len(units) == 2:
        runtime.pair = PanOSPairTracker(hass, entry, units)
        runtime.pair.async_start()
    entry.runtime_data = runtime

    runtime.network = PanOSNetworkCoordinator(hass, entry, scan, entry.options.get(CONF_INTERFACES))
    runtime.threats = PanOSThreatCoordinator(hass, entry, scan)
    lr_parent = pair_device or unit_devices[0]

    lr_devices: set[str] = set()

    @callback
    def _sync_lr_devices() -> None:
        # Logical routers hang off the HA pair (or the lone firewall). Runs on
        # every poll (before the platforms' listeners) so routers that appear
        # later get a device before their entities are added.
        if runtime.network.data is None:
            return
        for lr in runtime.network.data["egress"]:
            if lr not in lr_devices:
                lr_devices.add(lr)
                ensure_device(
                    hass,
                    entry,
                    (DOMAIN, lr_identifier(entry.entry_id, lr)),
                    lr_parent,
                    name=lr,
                    **LR_DEVICE_FIELDS,
                )

    _sync_lr_devices()
    entry.async_on_unload(runtime.network.async_add_listener(_sync_lr_devices))
    # Stale-entity cleanup once, from the first poll that has data.
    entry.async_on_unload(
        runtime.network.async_when_ready(lambda: _remove_stale_network_entities(hass, entry))
    )

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    PanOSRepairs(hass, entry).async_start()

    # Network data (interfaces, routing, BGP, certificates...) is read in the
    # background; its devices and entities are added when the first poll
    # lands.
    entry.async_create_background_task(hass, runtime.network.async_refresh(), f"{DOMAIN} first network poll")

    @callback
    def _start_slow_reads(_hass: HomeAssistant) -> None:
        # Update checks contact the update server and the threat log is a
        # log query; both wait until Home Assistant has finished starting.
        for pan_unit in units:
            entry.async_create_background_task(
                hass, pan_unit.updates.async_refresh(), f"{DOMAIN} update check {pan_unit.config.host}"
            )
        entry.async_create_background_task(hass, runtime.threats.async_start(), f"{DOMAIN} threat log")

    entry.async_on_unload(async_at_started(hass, _start_slow_reads))

    _clear_marketplace_restart(hass)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: PanOSConfigEntry) -> bool:
    # Repair issues stay through a reload (so an "ignore" sticks); the next
    # successful poll withdraws any that no longer apply. They're removed
    # with the entry.
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded and (store := entry.runtime_data.key_store) is not None:
        # Write now rather than on a timer that could outlive the entry
        # (and recreate the file after it's removed).
        await store.async_save(dict(entry.runtime_data.keys))
    return unloaded


async def async_remove_entry(hass: HomeAssistant, entry: PanOSConfigEntry) -> None:
    async_remove_issues(hass, entry.entry_id)
    await _key_store(hass, entry.entry_id).async_remove()


def _key_store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.keys", private=True)


def _remove_stale_network_entities(hass: HomeAssistant, entry: PanOSConfigEntry) -> None:
    """Drop entities for deselected interfaces, vanished path monitors and BGP peers."""
    network = entry.runtime_data.network
    if network.data is None:
        return
    migrate_network_unique_ids(entry)
    data = network.data
    ok = data.get("sources_ok", {})
    # Interface entities: exact ids, and only prune auto-selected interfaces
    # when the reads that drive auto-selection (FIB, path monitors) worked.
    prefix = f"{entry.entry_id}_if_"
    # Configured interfaces are kept even if a poll didn't list them.
    wanted = (
        network.configured_interfaces
        if network.configured_interfaces is not None
        else network.selected_interfaces(data)
    )
    if_keep = {
        f"{prefix}{name.replace('/', '_').replace('.', '_')}_{suffix}"
        for name in wanted
        for suffix in ("link", "in", "out", "speed")
    }
    prune_ifs = network.configured_interfaces is not None or (ok.get("fib") and ok.get("path_monitors"))
    pm_prefix = f"{entry.entry_id}_pm_"
    pm_keep = {f"{pm_prefix}{pm_key_suffix(k)}" for k in data["path_groups"]}
    bgp_prefix = f"{entry.entry_id}_bgp_"
    bgp_keep = {f"{bgp_prefix}{lr}_established" for lr in data.get("bgp", {})}
    bgp_keep |= {
        f"{bgp_prefix}{name_key(lr, peer)}"
        for lr, info in data.get("bgp", {}).items()
        if info["ok"]
        for peer in info["peers"]
    }
    prune_bgp = ok.get("bgp") and all(info["ok"] for info in data.get("bgp", {}).values())
    cert_prefix = f"{entry.entry_id}_cert_"
    certs = data.get("certificates")
    cert_keep = {f"{cert_prefix}expiring"}
    for c in (certs or {}).get("device") or []:
        cert_keep.add(f"{entry.entry_id}_{cert_uid_suffix(c['name'], c.get('vsys'))}")
        # Pre-0.7.4 id; the sensor platform migrates it to the one above.
        cert_keep.add(f"{cert_prefix}{safe_key(c['name'])}")
    # Logical routers: only judged gone when interfaces and the FIB (which
    # together define the router list) were both read fresh.
    prune_lrs = ok.get("interfaces") and ok.get("fib")
    lrs = set(data["egress"])
    lr_prefix = f"{entry.entry_id}_lr_"
    if prune_lrs:
        devices = dr.async_get(hass)
        current = {lr_identifier(entry.entry_id, lr) for lr in lrs}
        for device in dr.async_entries_for_config_entry(devices, entry.entry_id):
            for domain, ident in device.identifiers:
                if domain == DOMAIN and ident.startswith(lr_prefix) and ident not in current:
                    # Removes the device and every entity on it (egress, routes,
                    # BGP) - the logical router was deleted or renamed.
                    devices.async_remove_device(device.id)
                    break
    lr_keep = {
        f"{lr_prefix}{lr}_{suffix}" for lr in lrs for suffix in ("egress_ipv4", "egress_ipv6", "routes")
    }
    registry = er.async_get(hass)
    for ent in er.async_entries_for_config_entry(registry, entry.entry_id):
        uid = ent.unique_id
        stale_lr = uid.startswith(lr_prefix) and prune_lrs and uid not in lr_keep
        stale_if = uid.startswith(prefix) and prune_ifs and uid not in if_keep
        if stale_lr or stale_if:
            registry.async_remove(ent.entity_id)
        elif uid.startswith(pm_prefix) and ok.get("path_monitors") and uid not in pm_keep:
            # Path monitor whose next hop no longer exists (e.g. renumbered).
            registry.async_remove(ent.entity_id)
        elif uid.startswith(bgp_prefix) and prune_bgp and uid not in bgp_keep:
            # BGP peer removed from the configuration.
            registry.async_remove(ent.entity_id)
        elif uid.startswith(cert_prefix) and ok.get("certs_device") and uid not in cert_keep:
            # Certificate deleted or renamed in the firewall config.
            registry.async_remove(ent.entity_id)


def _import_code(package: str) -> None:
    """Import the new code in the import executor, not the event loop.

    After an unload HA still lists "<domain>.<platform>" as loaded, so it
    would import the new modules in the event loop (and warn about it);
    once they are in sys.modules its own import is a cache hit.
    """
    module = importlib.import_module(package)
    # The new module's list, plus what HA preloads with a package (diagnostics, ...).
    for name in (*module.PLATFORMS, *BASE_PRELOAD_PLATFORMS):
        if importlib.util.find_spec(f"{package}.{name}") is not None:
            importlib.import_module(f"{package}.{name}")


def _forget_code(hass: HomeAssistant, package: str, domain: str) -> None:
    """Drop a package's modules so the next setup imports them from disk again.

    Home Assistant keeps its own copy of each imported integration module
    (hass.data["components"], keyed "<domain>" and "<domain>.<platform>") next
    to Python's sys.modules; both have to go.
    """
    for cache, root in (
        (sys.modules, package),
        (hass.data.get("components", {}), domain),
        (hass.data.get("missing_platforms", {}), domain),
    ):
        for name in [n for n in cache if n == root or n.startswith(root + ".")]:
            del cache[name]
    importlib.invalidate_caches()  # a file added since the last import may not be found


_CODE_VERSION = json.loads((Path(__file__).parent / "manifest.json").read_text())["version"]


def _clear_marketplace_restart(hass: HomeAssistant) -> None:
    """Drop Marketplace's "restart to finish the update" repairs for Palo Alto Firewall.

    Marketplace cannot see reload_code, so they would stay until a restart. Called from
    entry setup, it uses the new code's version even when the old handler did the reload;
    a repair for any other version still waits.
    """
    for (domain, issue_id), issue in list(ir.async_get(hass).issues.items()):
        if (
            domain == "marketplace"
            and issue_id.startswith("restart_required_")
            and issue.issue_domain == DOMAIN
            and issue_id.rsplit("/", 1)[-1].removeprefix("v") == _CODE_VERSION
        ):
            ir.async_delete_issue(hass, domain, issue_id)


@callback
def _register_reload_code(hass: HomeAssistant) -> None:
    """Dev: paloalto_firewall.reload_code loads the Python files from disk without a restart."""

    async def _reload_code(call: ServiceCall) -> None:
        # Before anything is unloaded, so a rejected folder leaves the old code running.
        hass.data.pop(DATA_CUSTOM_COMPONENTS, None)  # so the next line scans the folder again
        integration = (await async_get_custom_components(hass)).get(DOMAIN)
        if integration is None:
            raise HomeAssistantError(
                f"{DOMAIN} was not reloaded: Home Assistant does not accept the files on disk; "
                "see the log. The running code is unchanged"
            )
        # Disabled and ignored entries are never set up, so they are not ours to reload.
        entries = hass.config_entries.async_entries(DOMAIN, include_ignore=False, include_disabled=False)
        for entry in entries:
            if not await hass.config_entries.async_unload(entry.entry_id):
                raise HomeAssistantError(f"{DOMAIN} did not unload; restart Home Assistant instead")
        _forget_code(hass, __name__, DOMAIN)
        # Home Assistant's record lists the files from startup and keeps the entity names it has
        # read: without this, a new platform cannot load. Replaced in one step, never popped.
        hass.data[DATA_INTEGRATIONS][DOMAIN] = integration
        async_invalidate_translations(hass, {DOMAIN})
        try:
            await hass.async_add_import_executor_job(_import_code, __name__)
            component = sys.modules[__name__]
            # Registers the services again, so they run the new code
            await component.async_setup(hass, {})
        except Exception as err:
            # This handler stays registered, so the action works again once the code is fixed.
            raise HomeAssistantError(
                f"{DOMAIN} is unloaded: the new code did not load ({err}). Fix it and call {DOMAIN}.reload_code again"
            ) from err
        failed = [e.title for e in entries if not await hass.config_entries.async_setup(e.entry_id)]
        if failed:
            raise HomeAssistantError(f"{DOMAIN} did not set up again for {failed}; see the log")

    async_register_admin_service(hass, DOMAIN, "reload_code", _reload_code)
