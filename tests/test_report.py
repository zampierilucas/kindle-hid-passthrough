import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

import diagnostics
import report


def test_mask_serial_keeps_six_char_prefix():
    assert diagnostics.mask_serial('G001PX123456789A') == 'G001PX**********'
    assert diagnostics.mask_serial('B0170123456789AB') == 'B01701**********'
    assert diagnostics.mask_serial('') == '<unreadable>'
    assert diagnostics.mask_serial(None) == '<unreadable>'


def test_scrub_text_redacts_serials_tokens_and_ansi():
    raw = (
        '\x1b[31mERR\x1b[0m '
        'serial (usid) : G001PX123456789A '
        'inline G001PX9988776655 '
        'ghp_abcdefghijklmnopqrstuvwxyz123456'
    )
    cleaned = report.scrub_text(raw)
    assert '123456789A' not in cleaned
    assert '9988776655' not in cleaned
    assert 'G001PX**********' in cleaned
    assert '[REDACTED_TOKEN]' in cleaned
    assert '\x1b[' not in cleaned


def test_submit_report_save_only_writes_redacted_file(tmp_path):
    log_file = tmp_path / 'hid.log'
    log_file.write_text('2026-12-29 10:00:00 ERROR failed for G001PX9988776655\n')
    out_file = tmp_path / 'hid-report.txt'

    with patch.object(report, 'collect_diagnostics', return_value='serial (usid) : G001PX**********\nkernel : 4.9.77'), \
         patch.object(report, 'get_system_meta', return_value={'model': 'Kindle PW5', 'firmware': '5.16.2', 'version': '3.21.1'}):
        res = report.submit_report(
            category='pairing',
            summary='8BitDo failed',
            upload=False,
            local_path=str(out_file),
            log_file=str(log_file),
        )

    assert res['ok'] is True
    assert res['uploaded'] is False
    assert res['saved_path'] == str(out_file)
    content = out_file.read_text()
    assert 'Kindle PW5' in content
    assert '8BitDo failed' in content
    assert 'G001PX**********' in content
    assert '9988776655' not in content


def test_submit_report_upload_success(tmp_path):
    out_file = tmp_path / 'hid-report.txt'
    fake_proc = subprocess.CompletedProcess(
        args=['curl'],
        returncode=0,
        stdout=json.dumps({
            'ok': True,
            'issue_number': 404,
            'url': 'https://github.com/zampierilucas/kindle-hid-passthrough/issues/404',
        }) + '\n201',
        stderr='',
    )

    with patch.object(report, 'collect_diagnostics', return_value='Kindle HID diagnostics\nkernel : 4.9.77'), \
         patch.object(report, 'get_system_meta', return_value={'model': 'Kindle PW5', 'firmware': '5.16.2', 'version': '3.21.1'}), \
         patch.object(report.subprocess, 'run', return_value=fake_proc) as mock_run:
        res = report.submit_report(
            category='connect',
            summary='drops after sleep',
            upload=True,
            endpoint='https://example.invalid/v1/report',
            local_path=str(out_file),
        )

    assert res['ok'] is True
    assert res['uploaded'] is True
    assert res['issue_number'] == 404
    assert res['url'].endswith('/issues/404')
    assert out_file.exists()
    assert mock_run.called


def test_submit_report_offline_still_saves_local_file(tmp_path):
    out_file = tmp_path / 'hid-report.txt'
    fake_proc = subprocess.CompletedProcess(
        args=['curl'],
        returncode=6,
        stdout='',
        stderr='curl: (6) Could not resolve host',
    )

    with patch.object(report, 'collect_diagnostics', return_value='Kindle HID diagnostics\nkernel : 4.9.77'), \
         patch.object(report, 'get_system_meta', return_value={'model': 'Kindle PW5', 'firmware': '5.16.2', 'version': '3.21.1'}), \
         patch.object(report.subprocess, 'run', return_value=fake_proc):
        res = report.submit_report(
            category='crash',
            upload=True,
            local_path=str(out_file),
        )

    assert res['ok'] is False
    assert res['uploaded'] is False
    assert 'Airplane Mode' in res['error']
    assert res['saved_path'] == str(out_file)
    assert out_file.exists()
