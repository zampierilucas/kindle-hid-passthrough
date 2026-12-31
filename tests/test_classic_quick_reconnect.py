import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip('bumble')
sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

import host as host_module
from bumble.hci import HCI_COMMAND_DISALLOWED_ERROR, HCI_Error, Role
from config import Protocol

ADDR = '98:B9:EA:01:67:68'


class FakeLink:
    """A controller that, like the spec, only lets the central set the timeout."""

    def __init__(self, role, refusals=0):
        self.handle = 50
        self.role = role
        self.peer_address = ADDR
        self.refusals = refusals
        self.sent = []
        self.switches = 0

    async def send_command(self, command, check_result=False):
        if self.role != Role.CENTRAL:
            raise HCI_Error(HCI_COMMAND_DISALLOWED_ERROR)
        self.sent.append(bytes(command))

    async def switch_role(self, role):
        self.switches += 1
        if self.switches <= self.refusals:
            raise HCI_Error(0x35)
        self.role = role


def make_host(link):
    host = host_module.HIDHost.__new__(host_module.HIDHost)
    host.CLASSIC_LINK_TIMEOUT_DELAY = 0
    host.device = SimpleNamespace(host=link)
    host.sessions = {}
    host.classic_devices = []
    host.ble_devices = []
    session = SimpleNamespace(address=ADDR, connection=link, closed=False,
                              protocol=Protocol.CLASSIC, connected_at=0,
                              auth_failure=False)
    return host, session


# opcode 0x0C37, 4 bytes, handle 50, 3200 slots of 0.625ms = 2s
TWO_SECONDS = bytes.fromhex('01370c04' '3200' '800c')


@pytest.mark.parametrize('role, refusals, switches', [
    (Role.CENTRAL, 0, 0), (Role.PERIPHERAL, 0, 1), (Role.PERIPHERAL, 2, 3)])
def test_link_timeout_is_set_from_either_role(role, refusals, switches):
    link = FakeLink(role, refusals)
    host, session = make_host(link)
    asyncio.run(host._limit_link_timeout(session))
    assert link.sent == [TWO_SECONDS]
    assert link.switches == switches


def test_gives_up_when_the_role_switch_is_always_refused():
    link = FakeLink(Role.PERIPHERAL, refusals=99)
    host, session = make_host(link)
    asyncio.run(host._limit_link_timeout(session))
    assert link.sent == []
    assert link.switches == host.CLASSIC_LINK_TIMEOUT_TRIES


def test_link_timeout_skips_a_closed_session():
    link = FakeLink(Role.CENTRAL)
    host, session = make_host(link)
    session.closed = True
    asyncio.run(host._limit_link_timeout(session))
    assert link.sent == []


def run_retry_loop(ended_by_us):
    """Drop the only session mid-wait and return how many pages followed."""
    link = FakeLink(Role.CENTRAL)
    host, session = make_host(link)
    pages = []

    async def connect(target, transport):
        pages.append(str(target))
        await asyncio.sleep(60)

    async def teardown(_session):
        pass

    async def scenario():
        host.ACTIVE_DELAY = host.CLASSIC_DROP_RETRY_DELAY = 0.01
        host._classic_dropped = asyncio.Event()
        host._radio_lock = asyncio.Lock()
        host._connection_tasks = set()
        host._closing_connections = set()
        host._teardown_session = teardown
        host.device.connect = connect
        host.classic_devices = [host_module.DeviceConfig(ADDR, Protocol.CLASSIC)]
        host.sessions[ADDR] = session
        loop_task = asyncio.create_task(host._classic_active_connect_loop())
        await asyncio.sleep(0.05)
        assert pages == []
        if ended_by_us:
            del host.sessions[ADDR]
        host._on_session_disconnection(session, 8)
        host.sessions.pop(ADDR, None)
        await asyncio.sleep(0.1)
        loop_task.cancel()
        await asyncio.gather(loop_task, return_exceptions=True)

    asyncio.run(scenario())
    return len(pages)


def test_lost_link_is_paged_without_the_connected_wait():
    assert run_retry_loop(ended_by_us=False) == 1


def test_our_own_disconnect_keeps_the_connected_wait():
    assert run_retry_loop(ended_by_us=True) == 0


@pytest.mark.parametrize('dropped', [True, False])
def test_cleanup_only_disconnects_a_link_that_is_still_up(dropped):
    """A dropped handle may already belong to the device's next link."""
    calls = []

    class Connection:
        handle = 50
        peer_address = ADDR

        async def disconnect(self):
            calls.append(self.handle)

    async def scenario():
        session = host_module.DeviceSession(ADDR, Protocol.CLASSIC, Connection())
        if dropped:
            session.drop_reason = 8
        await session.cleanup()

    asyncio.run(scenario())
    assert calls == ([] if dropped else [50])
