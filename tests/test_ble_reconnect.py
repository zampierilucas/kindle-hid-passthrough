import asyncio
import sys
import weakref
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip('bumble')
sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

import ble
from host import HIDHost
from bumble.hci import Role
from bumble.utils import EventEmitter


class Connection(EventEmitter):
    role = Role.CENTRAL
    peer_address = 'AA:BB:CC:DD:EE:FF'
    handle = 1
    EVENT_CONNECTION_PARAMETERS_UPDATE = 'update'
    EVENT_CONNECTION_PARAMETERS_UPDATE_FAILURE = 'failure'
    EVENT_DISCONNECTION = 'disconnection'

    def __init__(self, interval=11.25):
        super().__init__()
        self.parameters = SimpleNamespace(connection_interval=interval)


def param_host(on_update=None):
    host = ble.BLEMixin()
    host.sent = []
    host.sessions = {}
    host.tasks = []
    host._ble_param_updates = {}
    host._ble_param_requested = weakref.WeakSet()
    host._track_task = lambda task: host.tasks.append(task) or task

    async def send(command, check_status):
        host.sent.append((command.connection_interval_min, command.connection_interval_max,
                          command.max_latency))
        if on_update:
            on_update(host)
        asyncio.get_running_loop().call_soon(host.connection.emit, 'update')
        return 0
    host.device = SimpleNamespace(
        host=SimpleNamespace(send_async_command=send),
        l2cap_channel_manager=SimpleNamespace(send_control_frame=lambda *a: None))
    return host


def request(latency):
    return SimpleNamespace(identifier=1, interval_min=16, interval_max=24, latency=latency, timeout=600)


async def settle(host):
    while host.tasks:
        await host.tasks.pop()


def test_interval_relaxes_when_the_peripheral_never_asks():
    async def run():
        host = param_host()
        host.connection = Connection()
        host._relax_ble_interval(host.connection)
        await settle(host)
        return host
    host = asyncio.run(run())
    assert host.sent == [(*ble.BLEMixin.BLE_IDLE_INTERVAL, 0)]
    assert not host._ble_param_updates


def test_interval_is_left_alone_when_already_slow():
    host = param_host()
    host._relax_ble_interval(Connection(interval=15.0))
    assert not host.tasks


def test_peripheral_request_wins_over_relaxing():
    async def run():
        host = param_host()
        host.connection = Connection()
        host._on_l2cap_conn_param_request(host.connection, 5, request(10))
        await settle(host)
        host._relax_ble_interval(host.connection)
        assert not host.tasks
        return host
    assert asyncio.run(run()).sent == [(16, 24, 10)]


def test_request_during_an_update_is_applied_after_it():
    def ask_once(host):
        if len(host.sent) == 1:
            host._on_l2cap_conn_param_request(host.connection, 5, request(10))

    async def run():
        host = param_host(ask_once)
        host.connection = Connection()
        host._relax_ble_interval(host.connection)
        await settle(host)
        return host
    host = asyncio.run(run())
    assert host.sent == [(*ble.BLEMixin.BLE_IDLE_INTERVAL, 0), (16, 24, 10)]
    assert not host._ble_param_updates


def test_handler_wakes_when_a_device_drops():
    async def run():
        host = ble.BLEMixin()
        host.ACTIVE_RETRY_INTERVAL = 30
        host._ble_wake = asyncio.Event()
        missing = []
        host._ble_missing_addresses = lambda: missing
        seeded = asyncio.Event()

        async def seed(addresses):
            seeded.set()
            await asyncio.sleep(30)
        host._seed_accept_list = seed
        handler = asyncio.create_task(host._run_ble_accept_list_handler())
        await asyncio.sleep(0)
        assert not seeded.is_set()
        missing.append('AA:BB:CC:DD:EE:FF')
        host._ble_wake.set()
        await asyncio.wait_for(seeded.wait(), 1)
        handler.cancel()
    asyncio.run(run())


def test_reads_are_not_batched_until_setup_is_done():
    async def run():
        batching = []
        host = HIDHost.__new__(HIDHost)
        host._connection_tasks = set()
        host.transport = SimpleNamespace(reads=SimpleNamespace(
            start=lambda: batching.append(True), stop=lambda: batching.append(False)))
        session = SimpleNamespace(uhid_device=None, setup_task=None, address='AA:BB:CC:DD:EE:FF')
        streaming = SimpleNamespace(uhid_device=object(), setup_task=None)
        host.sessions = {'a': streaming, 'b': session}

        async def setup():
            await asyncio.sleep(0)
            session.uhid_device = object()
            host._update_read_batching()
            await asyncio.sleep(0)
        host._start_session_setup(session, setup())
        await session.setup_task
        await asyncio.sleep(0)
        return batching
    batching = asyncio.run(run())
    assert batching[-1] is True and not any(batching[:-1])


@pytest.mark.parametrize('uhid_device, drop_reason, wakes', [
    (object(), 19, True),
    (None, 62, True),
    (None, 19, False),
])
def test_teardown_wakes_the_handler_only_when_a_retry_makes_sense(uhid_device, drop_reason, wakes):
    async def run():
        host = HIDHost.__new__(HIDHost)
        host.sessions = {}
        host._closing_connections = set()
        host._ble_wake = asyncio.Event()
        host._parse_devices = lambda: None

        async def cleanup():
            session.uhid_device = None
            assert not host._ble_wake.is_set()

        async def load():
            pass
        host._load_keystore_addresses = load
        session = SimpleNamespace(
            address='AA:BB:CC:DD:EE:FF', setup_task=None, closed=False, is_pointer=False,
            uhid_device=uhid_device, drop_reason=drop_reason, connection=object(),
            auth_failure=False, vc_unplug=False, cleanup=cleanup)
        await host._teardown_session(session)
        return host._ble_wake.is_set()
    assert asyncio.run(run()) is wakes
