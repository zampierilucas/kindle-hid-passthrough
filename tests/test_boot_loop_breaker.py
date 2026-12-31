import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CONFS = ['assets/hid-passthrough.upstart',
         'kindle_hid_passthrough/hid-passthrough-dev.upstart']


@pytest.fixture(params=CONFS)
def start(request, tmp_path):
    conf = (ROOT / request.param).read_text()
    script = re.search(r'^pre-start script\n(.*?)^end script', conf, re.S | re.M).group(1)
    boot_id = tmp_path / 'boot_id'
    script = script.replace('/mnt/us/kindle_hid_passthrough', str(tmp_path))
    script = script.replace('/proc/sys/kernel/random/boot_id', str(boot_id))
    script = 'stop() { echo STOPPED; }\n' + script

    def run(boot, stable=0):
        if boot is None:
            boot_id.unlink(missing_ok=True)
        else:
            boot_id.write_text(f'{boot}\n')
        res = subprocess.run(['sh', '-e', '-c', script], capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        for delay, name in ((120, 'boot_attempts'), (300, 'boot_count')):
            if stable >= delay:
                (tmp_path / name).unlink(missing_ok=True)
        return 'STOPPED' not in res.stdout

    run.base = tmp_path
    return run


def test_slow_boot_loop_is_stopped(start):
    assert [start(f'b{i}', stable=150) for i in range(5)] == [True] * 3 + [False] * 2


def test_fast_boot_loop_is_stopped(start):
    assert [start(f'b{i}') for i in range(4)] == [True] * 3 + [False]


def test_stable_boots_keep_autostart(start):
    assert all(start(f'b{i}', stable=300) for i in range(10))


def test_restarts_in_one_boot_do_not_count_as_boots(start):
    assert start('a', stable=150)
    assert start('b', stable=150)
    assert all(start('c', stable=150) for _ in range(6))
    assert not start('d', stable=150)


def test_crash_loop_in_one_boot_is_stopped(start):
    assert [start('a') for _ in range(4)] == [True] * 3 + [False]


def test_missing_boot_id_counts_every_start(start):
    assert [start(None, stable=150) for _ in range(4)] == [True] * 3 + [False]


@pytest.mark.parametrize('content', ['', 'junk\n', '\0\0\0', '3x abc\n'])
def test_corrupt_counter_starts_over(start, content):
    (start.base / 'boot_count').write_text(content)
    assert start('a', stable=150)
    assert (start.base / 'boot_count').read_text() == '1 a\n'
