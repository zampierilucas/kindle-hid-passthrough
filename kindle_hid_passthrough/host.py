#!/usr/bin/env python3
"""HID Host — runs BLE + Classic handlers on a single Bumble device."""

import asyncio
import time
import weakref
from dataclasses import dataclass, field
from typing import List, Optional

from bumble.core import InvalidStateError
from bumble.hci import (
    HCI_CONNECTION_FAILED_TO_BE_ESTABLISHED_ERROR,
    HCI_CONNECTION_TIMEOUT_ERROR,
    HCI_LE_SET_PRIVACY_MODE_COMMAND,
    HCI_SUCCESS,
    HCI_UNACCEPTABLE_CONNECTION_PARAMETERS_ERROR,
    HCI_UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
    HCI_Constant,
    HCI_Disconnection_Complete_Event,
    HCI_Error,
    HCI_LE_Set_Privacy_Mode_Command,
    HCI_Read_RSSI_Command,
    HCI_StatusAndConnectionHandleReturnParameters,
    HCI_SyncCommand,
    HCI_Write_Class_Of_Device_Command,
    HCI_Write_Local_Name_Command,
    HCI_Write_Scan_Enable_Command,
    Role,
    metadata,
)

from ble import BLEMixin
from bt_setup import chip, ensure_uhid
from classic import ClassicMixin
from config import Protocol, clean_device_name, config, get_version, normalize_addr
from device_cache import DeviceCache
from logging_utils import errstr, log
from media_remote import MEDIA_REMOTE_COD, MediaRemote
from pairing import create_keystore, create_pairing_config, install_legacy_pin_handler
from transport import create_bumble_device
from uhid_handler import (
    Bus,
    UHIDDevice,
    descriptor_has_relative_input,
    descriptor_is_pointer,
    fix_xbox_buttons,
    sanitize_digitizer,
)

__all__ = ['HIDHost']


@HCI_SyncCommand.sync_command(HCI_StatusAndConnectionHandleReturnParameters)
@dataclass
class HCI_Write_Link_Supervision_Timeout_Command(
        HCI_SyncCommand[HCI_StatusAndConnectionHandleReturnParameters]):
    """Bluetooth spec 7.3.42, not defined by bumble. Timeout in 0.625ms slots."""
    handle: int = field(metadata=metadata(2))
    link_supervision_timeout: int = field(metadata=metadata(2))


@dataclass
class DeviceConfig:
    """Device configuration from devices.conf."""
    address: str
    protocol: Protocol
    name: Optional[str] = None


# Controllers whose indicator lights never settle until a host tells them to.
# Matched on the device name, since Bluetooth HID hands us no vendor id. The
# last two fields are the byte holding the light mask, which the toggle
# rewrites, and the byte holding the packet counter, or None where there is
# none.
DEFAULT_OUTPUT_REPORTS = (
    # Nintendo Joy-Con and Pro Controller. Report 0x01 carries a packet
    # counter, eight neutral rumble bytes, then subcommand 0x30 (player
    # lights) lighting player 1. Left alone they chase all four forever.
    (('joy-con', 'pro controller'),
     bytes.fromhex('01000001404000014040' '3001'), 11, 1),
)

# Light mask values, low nibble is the lights held solid.
LIGHTS_ON = 0x01
LIGHTS_OFF = 0x00


class DeviceSession:
    """Live state for one connected device, keyed by normalized address."""

    def __init__(self, address: str, protocol: Protocol, connection):
        self.address = address
        self.raw_address = str(connection.peer_address)
        self.protocol = protocol
        self.connection = connection
        self.connected_at = time.monotonic()
        self.drop_reason = None
        self.peer = None
        self.channels = None
        self.uhid_loop = None
        self.lights_on = None
        self.report_counter = 0
        self.name = None
        self.report_map: Optional[bytes] = None
        self.hid_reports = []
        self.output_reports = {}
        self.uhid_device = None
        self.is_pointer = False
        self.skip_repeats = False
        self.last_report = None
        self.last_change_at = 0.0
        self.setup_task = None
        self.closed = False
        self.teardown_done = asyncio.Event()
        self.auth_failure = False
        self.vc_unplug = False
        self.battery_level: Optional[int] = None
        self.battery_updated: Optional[float] = None
        self.battery_char = None

    def is_alive(self) -> bool:
        conn = self.connection
        if conn is None:
            return False
        if not hasattr(conn, 'handle') or conn.handle is None:
            return False
        if self.drop_reason is not None:
            return False
        return True

    def state_dict(self) -> dict:
        entry = {
            "address": self.address,
            "protocol": self.protocol.value,
            "name": self.name,
            "hid_ready": self.uhid_device is not None,
        }
        if self.uhid_device:
            entry["uhid_name"] = self.uhid_device.name
            if self.uhid_device.input_paths:
                entry["input_paths"] = self.uhid_device.input_paths
        if self.report_map:
            entry["descriptor_size"] = len(self.report_map)
        if self.battery_level is not None:
            entry["battery_level"] = self.battery_level
            entry["battery_updated"] = self.battery_updated
        if self.lights_on is not None:
            entry["lights"] = self.lights_on
        return entry

    async def cleanup(self):
        """Idempotent release of session-owned resources."""
        if self.closed:
            await self.teardown_done.wait()
            return
        self.closed = True
        try:
            if self.uhid_device:
                if self.uhid_loop and self.uhid_device.fd is not None:
                    self.uhid_loop.remove_reader(self.uhid_device.fd)
                    self.uhid_loop = None
                try:
                    self.uhid_device.destroy()
                except Exception:
                    pass
                self.uhid_device = None
            if self.channels:
                if self.is_alive():
                    await self.channels.disconnect()
                self.channels = None
            if self.is_alive():
                try:
                    await asyncio.wait_for(self.connection.disconnect(), timeout=2.0)
                except asyncio.TimeoutError:
                    log.warning(f"Disconnect timed out for {self.address}")
                except Exception as e:
                    log.debug(f"Disconnect cleanup: {e}")
            self.connection = None
            self.peer = None
        finally:
            self.teardown_done.set()


class HIDHost(ClassicMixin, BLEMixin):
    """HID Host supporting both BLE and Classic Bluetooth.

    Protocol-specific handlers live in ClassicMixin and BLEMixin.
    This class owns init, start, run, sessions, pairing dispatch, and cleanup.
    """

    PROTOCOL_NAME = "HID"

    ACTIVE_DELAY = 2.0
    ACTIVE_RETRY_INTERVAL = 5.0
    ACTIVE_RETRY_INTERVAL_CONNECTED = 60.0
    ACTIVE_CONNECT_TIMEOUT = 10
    FIRST_SESSION_TIMEOUT = 60.0
    SETUP_TIMEOUT = 45.0
    LINK_PROBE_INTERVAL = 30.0
    CLASSIC_LINK_TIMEOUT = 2.0
    CLASSIC_LINK_TIMEOUT_DELAY = 1.0
    CLASSIC_LINK_TIMEOUT_TRIES = 5
    CLASSIC_DROP_RETRY_DELAY = 0.5

    def __init__(self, transport_spec: str = None):
        self.transport_spec = transport_spec or config.transport
        self.transport = None
        self.device = None

        self.sessions = {}
        self._pairing_session = None
        self._classic_psm_registered = False
        self._closing_connections = set()

        self._connection_tasks: set = set()
        self._ble_param_updates: dict = {}
        self._ble_param_requested = weakref.WeakSet()
        self._ble_strict = set()
        self._ble_wake = asyncio.Event()

        self.classic_devices: List[DeviceConfig] = []
        self.ble_devices: List[DeviceConfig] = []
        self._keystore_addresses: set = set()
        self._keystore_address_types: dict = {}

        self.keystore = create_keystore(config.pairing_keys_file)
        self.device_cache = DeviceCache(config.cache_dir)
        self.media_remote = (MediaRemote(self._notify_sessions_changed)
                             if config.media_remote_enabled else None)
        self._discoverable_task = None

        # Set by the daemon: called with True when the first pointer device
        # gets its UHID device, False when the last goes away (drives the cursor).
        self.on_pointer_change = None

        self._sessions_changed = None
        self._classic_dropped = None
        self._radio_lock = None

    @property
    def connection_state(self) -> dict:
        """Current connection state as a dict for API consumers."""
        connections = [s.state_dict() for s in list(self.sessions.values())
                       if s.is_alive()]
        if self.media_remote:
            connections += self.media_remote.state_list()
        return {"connected": bool(connections), "connections": connections}

    def send_output_report(self, session: DeviceSession, payload: bytes) -> bool:
        """Send one output report to a connected device, True if it went out.

        Classic takes the whole payload on the interrupt channel. BLE splits
        it, because hidraw always prefixes the report id while HID over GATT
        carries the id in the Report Reference descriptor and the
        characteristic holds the body alone.
        """
        if session.channels:
            # ponytail: Classic reports True on any write. HIDP DATA is
            # fire-and-forget, so a device that ignores the report looks the
            # same as one that took it. Switch to a GET_REPORT read-back if a
            # controller ever needs the distinction.
            session.channels.send_output_report(payload)
            return True
        if session.peer:
            char = session.output_reports.get(payload[0])
            if char is None:
                log.debug(f"No BLE output report {payload[0]}")
                return False
            asyncio.ensure_future(
                session.peer.write_value(char, payload[1:], with_response=False))
            return True
        return False

    def _on_uhid_output(self, session: DeviceSession):
        """Pass a hidraw write on to the device it was written for."""
        payload = session.uhid_device.read_output_report() if session.uhid_device else None
        if not payload:
            return
        try:
            self.send_output_report(session, payload)
        except Exception as e:
            log.debug(f"Output report not forwarded: {e}")

    def _light_entry(self, session: DeviceSession):
        """This device's built-in light report, its mask and counter offsets."""
        name = (self._configured_name(session.address) or session.name or '').lower()
        for names, payload, mask_index, counter_index in DEFAULT_OUTPUT_REPORTS:
            if any(n in name for n in names):
                return payload, mask_index, counter_index
        return None

    @staticmethod
    def _build_light_report(session: DeviceSession, entry, on: bool) -> bytes:
        """Set the light mask, and stamp the packet counter where there is one.

        Nintendo firmware expects that counter to advance, and ignores a
        subcommand that repeats the previous value.
        """
        payload, mask_index, counter_index = entry
        out = bytearray(payload)
        out[mask_index] = LIGHTS_ON if on else LIGHTS_OFF
        if counter_index is not None:
            out[counter_index] = session.report_counter & 0x0F
            session.report_counter += 1
        return bytes(out)

    def set_lights(self, address: str, on: bool):
        """Toggle a controller's lights. Returns (sent, saved).

        Nothing is written until the request is known to be answerable, so a
        device with no lights never leaves a stale option behind.
        """
        address = normalize_addr(address)
        session = self.sessions.get(address)
        if session is None:
            raise ValueError("device is not connected")
        if config.get_device_options(address).get('report'):
            raise ValueError("device has a configured report=, edit that instead")

        entry = self._light_entry(session)
        if entry is None:
            raise ValueError("device has no controllable lights")

        saved = config.set_device_option(address, 'lights', 'on' if on else 'off')
        if not saved:
            log.warning(f"No devices.conf line for {address}, lights not remembered")

        session.lights_on = on
        sent = self.send_output_report(session, self._build_light_report(session, entry, on))
        return sent, saved

    def send_init_output_report(self, session: DeviceSession):
        """Settle the device's lights once it is connected, and on reconnect.

        A raw 'report=' wins over the built-in table, and its bytes mean
        whatever the user meant, so the toggle stays out of its way.
        """
        options = config.get_device_options(session.address)
        raw = options.get('report')
        entry = None

        if raw:
            try:
                payload = bytes.fromhex(raw.replace(':', ''))
            except ValueError:
                log.warning(f"Bad hex in report= for {session.address}")
                return
        else:
            entry = self._light_entry(session)
            if entry is None:
                return
            payload = self._build_light_report(session, entry,
                                               options.get('lights') != 'off')

        if not payload:
            return
        try:
            if not self.send_output_report(session, payload):
                log.info(f"Device takes no report {payload[0]}, init skipped")
                return
        except Exception as e:
            log.warning(f"Init report failed: {e}")
            return

        log.info(f"Sent init report {payload.hex()}")
        # Only offer the toggle once the report has actually gone out. A name
        # can match the table while the device has no such report, and a
        # control that does nothing is worse than no control.
        if entry:
            session.lights_on = payload[entry[1]] != LIGHTS_OFF

    def _parse_devices(self):
        """Parse devices from config and group by protocol."""
        devices = config.get_all_devices()
        self.classic_devices = []
        self.ble_devices = []

        for addr, protocol, name in devices:
            dev = DeviceConfig(address=addr, protocol=protocol, name=name)
            if protocol == Protocol.CLASSIC:
                self.classic_devices.append(dev)
            else:
                self.ble_devices.append(dev)

        log.info(f"Devices: {len(self.classic_devices)} Classic, {len(self.ble_devices)} BLE")

    async def start(self, pairing: bool = False):
        """Initialize the Bumble device with both protocols."""
        log.info(f"HID Host v{get_version()}")

        def configure(device):
            device.classic_enabled = (bool(self.classic_devices)
                                      or bool(self.media_remote))
            device.le_enabled = bool(self.ble_devices)
            device.discoverable = False
            if pairing:
                # No inbound links while pairing; run mode re-enables page scan.
                device.connectable = False
            device.keystore = self.keystore
            device.pairing_config_factory = create_pairing_config
            if device.classic_enabled:
                device.classic_ssp_enabled = True
                device.classic_sc_enabled = True

        self.transport, self.device = await create_bumble_device(
            self.transport_spec, configure=configure)
        self.device.l2cap_channel_manager.on_l2cap_connection_parameter_update_request = \
            self._on_l2cap_conn_param_request
        self.device.host.on_hci_le_remote_connection_parameter_request_event = \
            self._on_ll_conn_param_request
        if pairing:
            install_legacy_pin_handler(self.device)

        if self.device.address_resolution_offload:
            await self._set_device_privacy_modes()
            log.info("Controller address resolution enabled")

        # Classic-specific setup
        if self.classic_devices or self.media_remote:
            class_of_device = (MEDIA_REMOTE_COD if self.media_remote
                               else 0x000104)
            await self.device.host.send_command(
                HCI_Write_Class_Of_Device_Command(class_of_device=class_of_device),
                check_result=True
            )
            log.info(f"Classic enabled: CoD 0x{class_of_device:06X}")

            local_name_bytes = config.device_name.encode('utf-8') + b'\x00'
            await self.device.host.send_command(
                HCI_Write_Local_Name_Command(local_name=local_name_bytes),
                check_result=True
            )

        if self.media_remote:
            self.media_remote.setup(self.device)

        if self.ble_devices:
            log.info("BLE enabled")

        # Load keystore addresses
        await self._load_keystore_addresses()


    async def _set_device_privacy_modes(self):
        """Keep bonded peers visible when they advertise with their
        identity address instead of an RPA."""
        if not self.device.host.supports_command(HCI_LE_SET_PRIVACY_MODE_COMMAND):
            return
        for _, address in await self.keystore.get_resolving_keys():
            try:
                await self.device.send_command(
                    HCI_LE_Set_Privacy_Mode_Command(
                        peer_identity_address_type=address.address_type,
                        peer_identity_address=address,
                        privacy_mode=HCI_LE_Set_Privacy_Mode_Command.PrivacyMode.DEVICE_PRIVACY_MODE,
                    ), check_result=True)
            except Exception as e:
                log.warning(f"Privacy mode for {address}: {e}")

    async def _load_keystore_addresses(self):
        """Load addresses from keystore for connection filtering."""
        self._keystore_addresses = set()
        self._keystore_address_types = {}
        if self.keystore:
            try:
                keys = await self.keystore.get_all()
                if keys:
                    for entry in keys:
                        addr = str(entry[0]) if isinstance(entry, (list, tuple)) else str(entry)
                        self._keystore_addresses.add(normalize_addr(addr))
                        pairing_keys = entry[1] if isinstance(entry, (list, tuple)) and len(entry) > 1 else None
                        if pairing_keys is not None and pairing_keys.address_type is not None:
                            self._keystore_address_types[normalize_addr(addr)] = pairing_keys.address_type
                    log.info(f"Keystore has {len(self._keystore_addresses)} entries")
            except Exception as e:
                log.warning(f"Failed to load keystore: {e}")

    def _configured_name(self, addr: str) -> Optional[str]:
        """Return the configured devices.conf name for addr, if any."""
        if not addr:
            return None
        norm = normalize_addr(addr)
        for dev in self.classic_devices + self.ble_devices:
            if normalize_addr(dev.address) == norm and dev.name:
                return dev.name
        return None

    def _format_device(self, addr: str) -> str:
        """Format device address with name if available."""
        name = self._configured_name(addr)
        return f"{name} ({addr})" if name else addr

    async def run(self):
        """Main run loop - serve all configured devices concurrently."""
        self._sessions_changed = asyncio.Event()
        self._classic_dropped = asyncio.Event()
        self._radio_lock = asyncio.Lock()

        self._parse_devices()
        await self.start()

        for dev in self.classic_devices + self.ble_devices:
            if dev.address != '*':
                cache = self.device_cache.load(dev.address)
                if cache and 'report_map' in cache:
                    log.info(f"Cached descriptor for {self._format_device(dev.address)}")

        await self._serve()

    async def _serve(self):
        """Run the protocol handlers and watchdog until failure or cancel."""
        tasks = []

        if self.classic_devices or self.media_remote:
            tasks.append(asyncio.create_task(
                self._run_classic_handler(),
                name="classic_handler"
            ))

        if self.ble_devices:
            tasks.append(asyncio.create_task(
                self._run_ble_handler(),
                name="ble_handler"
            ))
            tasks.append(asyncio.create_task(
                self._run_ble_battery_poller(),
                name="ble_battery_poller"
            ))

        if not tasks:
            log.error("No devices configured")
            return

        log.info(f"Serving devices (Classic: {len(self.classic_devices)}, BLE: {len(self.ble_devices)})")

        if self.classic_devices or self.ble_devices:
            tasks.append(asyncio.create_task(
                self._session_watchdog(), name="session_watchdog"))
            tasks.append(asyncio.create_task(
                self._link_probe(), name="link_probe"))

        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            raise InvalidStateError(
                f"{next(iter(done)).get_name()} exited unexpectedly")
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass

    async def _session_watchdog(self):
        """Ask the daemon for a transport rebuild if nothing ever connects.

        Once a device has connected, an empty session set is a device that
        went to sleep, not a broken transport: the handlers keep initiating
        on the open radio, so rebuilding would only make us deaf for a while.
        """
        had_session = False
        while True:
            self._sessions_changed.clear()
            media_alive = bool(self.media_remote
                               and self.media_remote.connections)
            if self.sessions or media_alive or had_session:
                had_session = True
                await self._sessions_changed.wait()
                continue
            try:
                await asyncio.wait_for(
                    self._sessions_changed.wait(),
                    timeout=self.FIRST_SESSION_TIMEOUT)
            except asyncio.TimeoutError:
                log.warning("Connection timeout - no device connected")
                raise InvalidStateError("No device connected within timeout")

    async def _link_probe(self):
        """Drop sessions whose link died without a disconnection event.

        Every teardown path hangs off that event, so a session that never
        gets one is served forever: the API keeps reporting it connected and
        the handlers never re-initiate. On MTK the controller stays quiet
        across a suspend we did not bracket, which is any suspend whose
        powerd event we missed (#180). Asking the controller about the
        handle is the only answer that does not depend on being told.
        """
        while True:
            await asyncio.sleep(self.LINK_PROBE_INTERVAL)
            if await asyncio.to_thread(chip().transport_stolen):
                raise InvalidStateError("Stock Bluetooth took the chip back")
            for session in list(self.sessions.values()):
                if session.closed or not session.is_alive():
                    continue
                if await self._handle_is_live(session.connection.handle):
                    continue
                proto = session.protocol.value.upper()
                log.warning(f"[{proto}] Link is gone for "
                            f"{self._format_device(session.address)}, "
                            f"dropping the session")
                self._synthesize_disconnection(session.connection.handle)

    async def _handle_is_live(self, handle) -> bool:
        """Ask the controller whether it still knows this connection handle."""
        try:
            await self.device.host.send_command(
                HCI_Read_RSSI_Command(handle=handle), check_result=True)
            return True
        except HCI_Error as e:
            # An unsupported command or a busy controller says nothing about
            # the link, so only the unknown handle counts as proof.
            return e.error_code != HCI_UNKNOWN_CONNECTION_IDENTIFIER_ERROR
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.debug(f"Link probe for handle {handle}: {errstr(e)}")
            return True

    async def _limit_link_timeout(self, session: DeviceSession):
        """Have the controller give up on a silent Classic link sooner.

        The default of 20s outlasts a quick power cycle, and a device that
        pages us while its old link still counts as up does not get in. Only
        the central may change it, so take that role if the peer paged us. An
        Xbox controller refuses the switch on some tries and allows the next.
        """
        error = None
        for _ in range(self.CLASSIC_LINK_TIMEOUT_TRIES):
            await asyncio.sleep(self.CLASSIC_LINK_TIMEOUT_DELAY)
            connection = session.connection
            if session.closed or connection is None:
                return
            try:
                if connection.role != Role.CENTRAL:
                    await asyncio.wait_for(
                        connection.switch_role(Role.CENTRAL), timeout=5.0)
                await self.device.host.send_command(
                    HCI_Write_Link_Supervision_Timeout_Command(
                        handle=connection.handle,
                        link_supervision_timeout=round(self.CLASSIC_LINK_TIMEOUT / 0.000625)),
                    check_result=True)
            except Exception as e:
                error = e
                continue
            log.info(f"[Classic] Link timeout set to {self.CLASSIC_LINK_TIMEOUT:g}s "
                     f"for {self._format_device(session.address)}")
            return
        log.info(f"[Classic] Link timeout left at the default: {errstr(error)}")

    def _synthesize_disconnection(self, handle):
        """Hand Bumble the event the controller owed us for this handle.

        Bumble drops the connection and emits it on to the listener that
        `_register_session` already installed, so the session leaves by the
        one path every other disconnect uses, rather than through a second
        teardown entry point that would have to keep up with it.
        """
        self.device.host.on_hci_disconnection_complete_event(
            HCI_Disconnection_Complete_Event(
                status=HCI_SUCCESS,
                connection_handle=handle,
                reason=HCI_CONNECTION_TIMEOUT_ERROR,
            ))

    def _notify_sessions_changed(self):
        if self._sessions_changed:
            self._sessions_changed.set()

    def _update_read_batching(self):
        """Batch HCI reads while devices only stream reports, read per packet otherwise.

        Setup is one request and reply at a time, so batching would slow each step.
        """
        reads = getattr(self.transport, 'reads', None)
        if reads is None:
            return
        sessions = self.sessions.values()
        settled = all(s.setup_task is None or s.setup_task.done() for s in sessions)
        if settled and any(s.uhid_device for s in sessions):
            reads.start()
        else:
            reads.stop()

    def _track_task(self, task):
        self._connection_tasks.add(task)
        task.add_done_callback(self._connection_tasks.discard)
        return task

    # ==================== SESSIONS ====================

    def _new_session(self, address: str, protocol: Protocol, connection) -> DeviceSession:
        """Session factory for the protocol mixins (avoids circular imports)."""
        session = DeviceSession(address, protocol, connection)
        connection.on(
            'disconnection',
            lambda reason: setattr(session, 'drop_reason', reason))
        return session

    def _register_session(self, session: DeviceSession):
        self.sessions[session.address] = session
        self._notify_sessions_changed()
        session.connection.on(
            'disconnection',
            lambda reason: self._on_session_disconnection(session, reason))

    async def _reject_connection(self, connection):
        try:
            await connection.disconnect()
        except Exception:
            pass

    def _on_session_disconnection(self, session: DeviceSession, reason):
        proto = session.protocol.value.upper()
        uptime = time.monotonic() - session.connected_at
        state = "encrypted" if getattr(session.connection, 'is_encrypted', False) \
            else "unencrypted"
        log.warning(f"[{proto}] Device disconnected: {session.address} "
                    f"(reason={reason} {HCI_Constant.error_name(reason)}) "
                    f"after {uptime:.1f}s {state}")
        params = getattr(session.connection, 'parameters', None)
        if session.protocol == Protocol.BLE and params is not None:
            log.info(f"[BLE] Link had interval {params.connection_interval}ms, "
                     f"latency {params.peripheral_latency}, "
                     f"timeout {params.supervision_timeout}ms")
        if reason == HCI_UNACCEPTABLE_CONNECTION_PARAMETERS_ERROR:
            self._ble_strict.add(session.address)

        if reason == 5 and session.protocol == Protocol.CLASSIC:
            log.info("[Classic] Authentication failure - will clear stale key and retry")
            session.auth_failure = True

        # end_session drops the session first, so this is only a lost link.
        if session.protocol == Protocol.CLASSIC and self._classic_dropped \
                and self.sessions.get(session.address) is session:
            self._classic_dropped.set()

        self._track_task(asyncio.create_task(self._teardown_session(session)))

    def _start_session_setup(self, session: DeviceSession, setup):
        session.setup_task = self._track_task(
            asyncio.create_task(self._run_session_setup(session, setup)))
        session.setup_task.add_done_callback(lambda _: self._update_read_batching())
        # Not inline: stopping drains the transport, and Classic gets here from its parser.
        asyncio.get_running_loop().call_soon(self._update_read_batching)

    async def _run_session_setup(self, session: DeviceSession, setup):
        """Drive a session's HID setup, tearing it down on failure."""
        try:
            await asyncio.wait_for(setup, timeout=self.SETUP_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            log.warning(f"Setup timed out for {self._format_device(session.address)}")
            await self._teardown_session(session)
        except Exception as e:
            log.warning(f"Setup failed for {self._format_device(session.address)}: {e}")
            await self._teardown_session(session)

    async def _teardown_session(self, session: DeviceSession):
        """End one session and apply its post-disconnect policy."""
        if self.sessions.get(session.address) is session:
            del self.sessions[session.address]
            self._notify_sessions_changed()
            self._update_read_batching()

        setup = session.setup_task
        if setup and not setup.done() and setup is not asyncio.current_task():
            setup.cancel()
            try:
                await setup
            except (asyncio.CancelledError, Exception):
                pass

        if session.closed:
            await session.teardown_done.wait()
            return
        was_up = session.uhid_device is not None
        was_pointer = session.is_pointer and was_up
        self._closing_connections.add(session.connection)
        try:
            await session.cleanup()
        finally:
            self._closing_connections.discard(session.connection)
        if was_pointer and self._pointer_count() == 0:
            self._notify_pointer(False)

        if session.auth_failure:
            log.info(f"Auth failure for {session.address}, clearing stale key")
            config.remove_pairing_key(session.address)
        if session.vc_unplug:
            log.info(f"Virtual cable unplugged by {session.address}, removing device")
            config.remove_device(session.address)

        self._parse_devices()
        await self._load_keystore_addresses()
        # Cleanup disconnects the old handle, which a new link could reuse, so
        # wake only now. Failed setups keep the polling delay, unless the radio
        # just missed the first packets.
        if was_up or session.drop_reason == HCI_CONNECTION_FAILED_TO_BE_ESTABLISHED_ERROR:
            self._ble_wake.set()

    async def end_session(self, address: str = None):
        """Disconnect one session by address, or all when address is None."""
        if address is None:
            targets = list(self.sessions.values())
        else:
            session = self.sessions.get(normalize_addr(address))
            targets = [session] if session else []
        if not targets:
            log.info("No matching connection to disconnect")
            return
        for session in targets:
            await self._teardown_session(session)

    async def make_discoverable(self, duration: float) -> bool:
        """Open a pairing window: inquiry scan on for duration seconds."""
        if not self.media_remote or not self.device:
            return False
        if self._discoverable_task and not self._discoverable_task.done():
            self._discoverable_task.cancel()
            try:
                await self._discoverable_task
            except (asyncio.CancelledError, Exception):
                pass
        self._discoverable_task = self._track_task(asyncio.create_task(
            self._discoverable_window(duration)))
        return True

    async def _discoverable_window(self, duration: float):
        try:
            await self.device.host.send_command(
                HCI_Write_Scan_Enable_Command(scan_enable=0x03),
                check_result=True)
            log.info(f"[Media] Discoverable as {config.device_name} "
                     f"for {duration:.0f}s")
            await asyncio.sleep(duration)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning(f"[Media] Discoverable window failed: {e}")
        finally:
            if self.device:
                try:
                    await asyncio.wait_for(
                        self.device.host.send_command(
                            HCI_Write_Scan_Enable_Command(scan_enable=0x02),
                            check_result=True),
                        timeout=2.0)
                    log.info("[Media] Discoverable window closed")
                except Exception:
                    pass

    # ==================== PAIRING ====================

    async def pair_device(self, address: str, protocol: Protocol = None, name: str = None) -> bool:
        """Pair with a device (first-time setup)."""
        if protocol is None:
            protocol = Protocol.BLE

        self._parse_devices()

        bucket = self.classic_devices if protocol == Protocol.CLASSIC else self.ble_devices
        norm = normalize_addr(address)
        if not any(d.address != '*' and normalize_addr(d.address) == norm for d in bucket):
            bucket.append(DeviceConfig(address=address, protocol=protocol, name=name))

        await self.start(pairing=True)

        pair = self._pair_classic if protocol == Protocol.CLASSIC else self._pair_ble
        try:
            return await pair(address)
        except asyncio.CancelledError:
            session = self._pairing_session
            if session is None or session.drop_reason is None:
                raise
            reason = session.drop_reason
            log.error(f"[{protocol.value.upper()}] Pairing failed: device disconnected "
                      f"(reason={reason} {HCI_Constant.error_name(reason)}) "
                      f"after {time.monotonic() - session.connected_at:.1f}s")
            session.connection = None
            await session.cleanup()
            self._pairing_session = None
            return False

    async def continue_after_pairing(self):
        """Serve all configured devices, adopting the paired session."""
        session = self._pairing_session
        if not session:
            raise InvalidStateError("No paired device - call pair_device first")
        self._pairing_session = None

        self._sessions_changed = asyncio.Event()
        self._classic_dropped = asyncio.Event()
        self._radio_lock = asyncio.Lock()

        if session.is_alive():
            self._register_session(session)
            if session.protocol == Protocol.CLASSIC:
                await self._continue_classic_after_pairing(session)
            else:
                await self._continue_ble_after_pairing(session)
            proto_name = session.protocol.value.upper()
            log.success(f"\n[{proto_name}] Paired and receiving HID reports.")
        else:
            log.info("Paired device disconnected; the connect loops will pick it up")

        self._parse_devices()
        await self._load_keystore_addresses()
        await self._serve()

    # ==================== COMMON ====================

    def _forward_report(self, session: DeviceSession, data: bytes):
        """Forward an HID report to UHID, dropping repeats when the device has no relative inputs."""
        if data == session.last_report:
            if session.skip_repeats:
                return
        else:
            log.debug(f"Report: {data.hex()}")
            now = time.monotonic()
            if session.last_change_at and now - session.last_change_at >= 1.0:
                log.info(f"Input after {now - session.last_change_at:.1f}s idle: {data.hex()}")
            session.last_change_at = now
            session.last_report = data
        if session.uhid_device:
            try:
                session.uhid_device.send_input(data)
            except Exception as e:
                log.warning(f"UHID send failed: {e}")

    def _load_cached_descriptor(self, session: DeviceSession) -> bool:
        """Load report descriptor and device name from cache. Returns True if found."""
        cache = self.device_cache.load(session.address) or \
            self.device_cache.load(session.raw_address)
        if cache and 'report_map' in cache:
            session.report_map = bytes.fromhex(cache['report_map'])
            session.name = clean_device_name(cache.get('device_name') or '') or None
            log.success(f"Loaded cached descriptor ({len(session.report_map)} bytes)")
            return True
        return False

    def _create_uhid_device(self, session: DeviceSession):
        """Create UHID virtual device."""
        if not session.report_map:
            log.warning("No report descriptor for UHID")
            return

        if not ensure_uhid():
            log.error("uhid unavailable; connected device will have no input path")
            return

        try:
            name = self._configured_name(session.address) or session.name or "HID Device"
            descriptor = fix_xbox_buttons(sanitize_digitizer(session.report_map))
            session.uhid_device = UHIDDevice(
                name=name,
                report_descriptor=descriptor,
                bus=Bus.BLUETOOTH,
                vendor=0,
                product=0,
                uniq=session.address,
            )
            log.success(f"UHID device created: {name}")
            session.uhid_loop = asyncio.get_event_loop()
            session.uhid_loop.add_reader(
                session.uhid_device.fd, self._on_uhid_output, session)
            session.uhid_loop.call_later(
                0.5, session.uhid_device.discover_input_paths)
            session.last_report = None
            session.skip_repeats = not descriptor_has_relative_input(descriptor)
            self._update_read_batching()
            session.is_pointer = descriptor_is_pointer(descriptor)
            if session.is_pointer:
                log.info("Pointer device: cursor overlay on")
                if self._pointer_count() == 1:
                    self._notify_pointer(True)
        except Exception as e:
            log.error(f"Failed to create UHID device: {e}")

    def _pointer_count(self) -> int:
        return sum(1 for s in self.sessions.values()
                   if s.is_pointer and s.uhid_device)

    def _notify_pointer(self, active: bool):
        """Tell the daemon a pointer device appeared/left, so it can toggle the cursor."""
        if not self.on_pointer_change:
            return
        try:
            self.on_pointer_change(active)
        except Exception as e:
            log.warning(f"cursor hook failed: {e}")

    async def cleanup(self):
        """Clean up resources."""
        if self._connection_tasks:
            pending = list(self._connection_tasks)
            for task in pending:
                if not task.done():
                    task.cancel()
            try:
                await asyncio.gather(*pending, return_exceptions=True)
            except Exception:
                pass
            self._connection_tasks.clear()

        had_pointer = self._pointer_count() > 0
        for session in list(self.sessions.values()):
            self.sessions.pop(session.address, None)
            try:
                await session.cleanup()
            except Exception:
                pass
        if had_pointer:
            self._notify_pointer(False)

        if self._pairing_session:
            try:
                await self._pairing_session.cleanup()
            except Exception:
                pass
            self._pairing_session = None

        if self.media_remote:
            self.media_remote.close()

        if hasattr(self, '_classic_connection_listener') and self._classic_connection_listener:
            try:
                self.device.remove_listener('connection', self._classic_connection_listener)
            except Exception:
                pass
            self._classic_connection_listener = None

        if self.transport:
            try:
                await asyncio.wait_for(self.transport.close(), timeout=3.0)
            except asyncio.TimeoutError:
                log.warning("Transport close timed out, fd may leak")
            except Exception:
                pass
            self.transport = None
            chip().on_transport_close()
