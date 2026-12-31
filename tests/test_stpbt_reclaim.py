import asyncio
import errno
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

pytest.importorskip('bumble')

import bt_mtk
import bt_setup
import transport

NODE = '/dev/stpbt'
SPEC = f'file:{NODE}'


def _holder(comm, pid='9306'):
    return {'pid': pid, 'comm': comm, 'cmdline': comm, 'exe': '', 'uid': 1003}


def _open_with(results, chip, leaked=0):
    calls = []

    async def fake_open(spec):
        calls.append(spec)
        r = results[len(calls) - 1]
        if isinstance(r, Exception):
            raise r
        return r

    with patch.object(transport, '_open', fake_open), \
         patch.object(transport, '_release_leaked_fds', return_value=leaked), \
         patch.object(bt_setup, 'chip', return_value=chip):
        try:
            return asyncio.run(transport._open_transport_with_recovery(SPEC)), calls
        except OSError as e:
            return e, calls


def _busy():
    return OSError(errno.EBUSY, 'Device or resource busy', NODE)


def test_ebusy_reclaims_node_and_retries():
    chip = MagicMock()
    chip.reclaim.return_value = True
    result, calls = _open_with([_busy(), 'transport'], chip)
    assert result == 'transport'
    assert len(calls) == 2
    assert [c[0] for c in chip.method_calls] == ['reclaim', 'pre_open']


def test_ebusy_raises_when_node_stays_held():
    chip = MagicMock()
    chip.reclaim.return_value = False
    result, calls = _open_with([_busy()], chip)
    assert isinstance(result, OSError) and result.errno == errno.EBUSY
    assert len(calls) == 1
    chip.pre_open.assert_not_called()


def test_own_leaked_fd_does_not_evict_anyone():
    chip = MagicMock()
    result, _ = _open_with([_busy(), 'transport'], chip, leaked=1)
    assert result == 'transport'
    chip.reclaim.assert_not_called()


def test_other_errors_do_not_evict_anyone():
    chip = MagicMock()
    result, _ = _open_with([OSError(errno.EIO, 'io')], chip)
    assert result.errno == errno.EIO
    chip.reclaim.assert_not_called()


def test_reclaim_stops_stock_stack_through_upstart():
    held = [_holder('acsbtfd')]
    stopped = []

    def fake_run(cmd, **_):
        stopped.append(cmd[-1])
        held.clear()
        return True

    with patch.object(bt_mtk, '_find_holders', lambda _: list(held)), \
         patch.object(bt_mtk, 'run', fake_run), \
         patch.object(bt_mtk.time, 'sleep'), \
         patch.object(bt_mtk.os, 'kill') as kill:
        assert bt_mtk.MtkChip(types.SimpleNamespace(device_path=NODE)).reclaim()
    assert set(stopped) == {'acsbtfd', 'btmanagerd'}
    kill.assert_not_called()


def test_reclaim_leaves_wifi_processes_alone():
    with patch.object(bt_mtk, '_find_holders', lambda _: [_holder('wmt_service')]), \
         patch.object(bt_mtk, 'run') as run, \
         patch.object(bt_mtk.time, 'sleep'), \
         patch.object(bt_mtk.os, 'kill') as kill:
        assert not bt_mtk.MtkChip(None).reclaim()
    run.assert_not_called()
    kill.assert_not_called()
