import http.client
import json
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent / 'kindle_hid_passthrough'))

import api_server
import diagnostics
import report


def test_mask_serial_keeps_six_char_prefix():
    assert diagnostics.mask_serial('G001PX123456789A') == 'G001PX**********'
    assert diagnostics.mask_serial('B0170123456789AB') == 'B01701**********'
    assert diagnostics.mask_serial('') == '<unreadable>'
    assert diagnostics.mask_serial(None) == '<unreadable>'


def test_scrub_text_redacts_serials_macs_ble_irk_pins_ips_tokens_and_hci_debug():
    raw = '\n'.join([
        '\x1b[31mERR\x1b[0m \x1b]0;title\x1b\\ \u202espoof',
        'serial (usid) : G001PX12345678YZ',
        'androidboot.serialno=g892ap123456789z',
        'inline G001PY99887766ZZ 90230123456789AB b0170123456789ab',
        'Device powered on: AA:BB:CC:11:22:33/P',
        'peer 98:b9:ea:01:67:68 ip 192.168.1.42 fw 5.16.2.1.1 loop 127.0.0.1',
        'Display PIN: 123456 user@example.com ssid="HomeWifi" psk=mysecret',
        'ghp_abcdefghijklmnopqrstuvwxyz123456 Authorization: Basic dXNlcjpwYXNz Cookie: a=b',
        'https://alice:hunter2@ha.local/api',
        '2026-12-29 bumble.hci DEBUG <<< HCI_LE_LONG_TERM_KEY=deadbeef',
        'Executing command: /mnt/us/my-scripts/notify.sh token=abc123',
    ])
    cleaned = report.scrub_text(raw)
    for forbidden in (
        '12345678YZ', '123456789z', '99887766ZZ', '11:22:33', '01:67:68',
        '192.168.1.42', '123456', 'user@example.com', 'HomeWifi', 'mysecret',
        'ghp_', 'dXNlcjpwYXNz', 'a=b', 'hunter2', 'deadbeef', 'notify.sh',
        '\x1b', '\u202e',
    ):
        assert forbidden not in cleaned, f"leaked {forbidden!r}"
    assert 'G001PX**********' in cleaned
    assert 'G892AP**********' in cleaned
    assert '98:B9:EA:**:**:**' in cleaned
    assert 'Device powered on: [REDACTED_BT_ADDR]' in cleaned
    assert '5.16.2.1.1' in cleaned
    assert '127.0.0.1' in cleaned


def test_submit_report_save_only_writes_redacted_file(tmp_path):
    log_file = tmp_path / 'hid.log'
    log_file.write_text('2026-12-29 10:00:00 ERROR failed for G001PX99887766ZZ\n')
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
    assert '99887766ZZ' not in content


def test_submit_report_upload_pipes_stdin_and_validates_url(tmp_path):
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
    cmd = mock_run.call_args[0][0]
    assert '--proto' in cmd and '=https' in cmd
    assert '@-' in cmd and '--' in cmd
    assert 'input' in mock_run.call_args[1]


def test_submit_report_rejects_untrusted_qr_url_and_non_https_endpoint(tmp_path):
    out_file = tmp_path / 'hid-report.txt'
    phish_proc = subprocess.CompletedProcess(
        args=['curl'],
        returncode=0,
        stdout=json.dumps({
            'ok': True,
            'issue_number': 1,
            'url': 'https://evil.example/phish',
        }) + '\n201',
        stderr='',
    )
    with patch.object(report, 'collect_diagnostics', return_value='Kindle HID diagnostics\nkernel : 4.9.77'), \
         patch.object(report, 'get_system_meta', return_value={'model': 'Kindle PW5', 'firmware': '5.16.2', 'version': '3.21.1'}), \
         patch.object(report.subprocess, 'run', return_value=phish_proc):
        res = report.submit_report(
            category=123,  # non-string must not crash
            upload=True,
            endpoint='https://example.invalid/v1/report',
            local_path=str(out_file),
        )
    assert res['ok'] is True
    assert res['url'] is None

    with patch.object(report, 'collect_diagnostics', return_value='Kindle HID diagnostics\nkernel : 4.9.77'), \
         patch.object(report, 'get_system_meta', return_value={'model': 'Kindle PW5', 'firmware': '5.16.2', 'version': '3.21.1'}):
        bad = report.submit_report(
            upload=True,
            endpoint='http://insecure.invalid/v1/report',
            local_path=str(out_file),
        )
    assert bad['ok'] is False
    assert 'HTTPS' in bad['error']


def test_api_server_blocks_csrf_foreign_origin_and_dns_rebinding():
    server = api_server.APIServer(('127.0.0.1', 0), api_server.RequestHandler)
    port = server.socket.getsockname()[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    orig_port = api_server.PORT
    api_server.PORT = port
    try:
        # 1. Foreign Origin -> 403
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('GET', '/health', headers={'Origin': 'https://evil.example'})
        assert conn.getresponse().status == 403
        conn.close()

        # 2. DNS rebinding Host -> 403
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('GET', '/health', headers={'Host': f'evil.example:{port}'})
        assert conn.getresponse().status == 403
        conn.close()

        # 3. text/plain POST /report -> 415
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('POST', '/report', body='{}', headers={'Content-Type': 'text/plain'})
        assert conn.getresponse().status == 415
        conn.close()

        # 4. Missing X-Kindle-App header -> 403
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('POST', '/report', body='{"upload":true}', headers={'Content-Type': 'application/json'})
        assert conn.getresponse().status == 403
        conn.close()

        # 5. Mesquite file:// Origin: null succeeds and gets ACAO: null (not *)
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('GET', '/health', headers={'Origin': 'null'})
        resp = conn.getresponse()
        assert resp.status == 200
        assert resp.getheader('Access-Control-Allow-Origin') == 'null'
        conn.close()
    finally:
        api_server.PORT = orig_port
        server.shutdown()
        server.server_close()
