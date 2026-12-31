#!/usr/bin/env python3
"""Tests for the Broadcom warm handoff (issue #349). Run: python3 tests/test_brcm_handoff.py"""

import asyncio
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'kindle_hid_passthrough'))

import bt_brcm  # noqa: E402
import controller as controller_mod  # noqa: E402
from controller import DaemonController  # noqa: E402


class FakeSerial:
    reply = b''
    calls = []

    def __init__(self):
        self.cts = False
        self._pending = self.reply

    def open(self):
        self.calls.append('open')

    def close(self):
        self.calls.append('close')

    def reset_input_buffer(self):
        pass

    def reset_output_buffer(self):
        self.calls.append('flush')

    def write(self, data):
        return len(data)

    def read(self, size):
        data, self._pending = self._pending, b''
        return data


@pytest.fixture
def chip(monkeypatch):
    now = [0.0]
    clock = types.SimpleNamespace(
        monotonic=lambda: now[0],
        sleep=lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(bt_brcm, 'time', clock)
    monkeypatch.setattr(bt_brcm, 'CpuLatencyHold', lambda baud: types.SimpleNamespace(
        acquire=lambda: None, release=lambda: None))
    monkeypatch.setattr(FakeSerial, 'calls', [])
    monkeypatch.setitem(sys.modules, 'serial', types.SimpleNamespace(
        Serial=FakeSerial, SerialTimeoutException=OSError))
    c = bt_brcm.BrcmChip(types.SimpleNamespace(
        device_path=os.devnull, baud_rate=2000000, flow_control='rtscts'))
    c.power_offs = 0

    def power_off():
        c.power_offs += 1
        c._warm = False

    c.power_off = power_off
    c._assert_wake = c._wake_pulse = lambda: None
    return c


def test_handoff_reports_missing_bsa(monkeypatch, chip):
    monkeypatch.setattr(bt_brcm, 'free_device', lambda path: True)
    monkeypatch.setattr(bt_brcm.os, 'kill', lambda pid, sig: None)
    monkeypatch.setattr(bt_brcm, '_pgrep_x', lambda name: [1] if name == 'btd' else [])
    assert bt_brcm._handoff_from_bsa('/dev/x') is False
    monkeypatch.setattr(bt_brcm, '_pgrep_x', lambda name: [1])
    assert bt_brcm._handoff_from_bsa('/dev/x') is True


def test_dead_bsa_leaves_chip_cold(monkeypatch, chip):
    monkeypatch.setattr(bt_brcm, '_warm_up_chip', lambda: True)
    monkeypatch.setattr(bt_brcm, '_handoff_from_bsa', lambda path: False)
    assert chip.prepare() is False
    assert not chip._warm and chip.power_offs == 1
    with pytest.raises(RuntimeError):
        chip.pre_open()
    assert FakeSerial.calls == []


def fake_btfd(monkeypatch, stops_btd):
    """Record commands; btd exits on BTenable 0:1 only if stops_btd."""
    cmds, alive = [], [True]

    def run(cmd, **kwargs):
        cmds.append(cmd)
        if cmd == bt_brcm.BTDISABLE_LIPC and stops_btd:
            alive[0] = False
        return True

    monkeypatch.setattr(bt_brcm, 'run', run)
    monkeypatch.setattr(bt_brcm, '_thaw_btd', lambda: cmds.append('thaw'))
    monkeypatch.setattr(bt_brcm, '_pgrep_x',
                        lambda name: [1] if name == 'btd' and alive[0] else [])
    return cmds


def test_power_off_goes_through_btfd(monkeypatch, chip, tmp_path):
    cmds = fake_btfd(monkeypatch, stops_btd=True)
    bt_brcm.BrcmChip.power_off(chip)
    assert cmds == ['thaw', bt_brcm.BTDISABLE_LIPC]


def test_power_off_falls_back_when_btfd_refuses(monkeypatch, chip, tmp_path):
    cmds = fake_btfd(monkeypatch, stops_btd=False)
    enable = tmp_path / 'btenable'
    enable.write_text('1')
    monkeypatch.setattr(bt_brcm, 'BT_ENABLE_PATH', str(enable))
    bt_brcm.BrcmChip.power_off(chip)
    assert enable.read_text() == '0'
    assert cmds[-1] == ['initctl', 'restart', 'btd']


def test_recovery_does_not_restart_btd(monkeypatch, chip):
    cmds = fake_btfd(monkeypatch, stops_btd=True)
    bt_brcm._recover_btd()
    assert cmds == ['thaw', bt_brcm.BTDISABLE_LIPC, bt_brcm.BTENABLE_LIPC]


def test_stolen_transport(monkeypatch, chip):
    monkeypatch.setattr(bt_brcm, '_pgrep_x', lambda name: [1])
    assert chip.transport_stolen() is False
    chip._warm = True
    assert chip.transport_stolen() is True
    monkeypatch.setattr(bt_brcm, '_pgrep_x', lambda name: [])
    assert chip.transport_stolen() is False


def test_deaf_chip_is_powered_off(chip):
    chip._warm = True
    with pytest.raises(RuntimeError):
        chip.pre_open()
    assert not chip._warm and chip.power_offs == 1
    assert FakeSerial.calls == ['open', 'flush', 'close'] * bt_brcm.WAKE_VERIFY_ATTEMPTS


def test_awake_chip_opens(monkeypatch, chip):
    monkeypatch.setattr(FakeSerial, 'reply', bt_brcm.HCI_RESET_OK)
    chip._warm = True
    chip.pre_open()
    assert chip._warm and chip.power_offs == 0


def test_scan_is_visible_while_queued(monkeypatch):
    class Daemon:
        running = True
        _suspended = False

        async def suspend(self):
            pass

        async def resume(self):
            pass

        async def scan(self, duration, on_device_found):
            pass

    monkeypatch.setattr(controller_mod, 'chip', lambda: types.SimpleNamespace(
        ensure_powered=lambda: None))
    monkeypatch.setattr(controller_mod.config, 'validate_keystore', lambda: None)

    async def run():
        ctrl = DaemonController(Daemon())
        ctrl.loop = asyncio.get_running_loop()
        async with ctrl._op_lock:
            ctrl.request_scan()
            await asyncio.sleep(0)
            assert ctrl.is_scanning and ctrl.scan_result is None
        while ctrl.is_scanning:
            await asyncio.sleep(0)
        assert ctrl.scan_result == {'ok': True, 'devices': []}

    asyncio.run(run())


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-q']))
