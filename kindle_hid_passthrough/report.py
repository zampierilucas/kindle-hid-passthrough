#!/usr/bin/env python3
"""Opt-in failure report bundler, local USB saver, and relay uploader.

Never runs automatically in the background: invoked only when the user taps
"Send Report" / "Save to USB" in BT Manager or runs --save-report.

Uses system curl via stdin piping (--data-binary @-) rather than Python's
ssl/urllib or /tmp temp files, keeping --nofollow-import-to=ssl intact and
avoiding temp-file symlink races.
"""

import json
import os
import re
import subprocess
import tempfile
import threading

from config import config
from diagnostics import collect_diagnostics, get_system_meta

__all__ = [
    'REPORT_ENDPOINT',
    'LOCAL_REPORT_PATH',
    'VALID_CATEGORIES',
    'ALLOWED_ISSUE_URL_RE',
    'scrub_text',
    'build_report',
    'format_local_report',
    'save_local_report',
    'submit_report',
]

REPORT_ENDPOINT = os.environ.get(
    'KINDLE_REPORT_URL',
    'https://kindle-reports.lzampier.com/v1/report',
)
LOCAL_REPORT_PATH = '/mnt/us/hid-report.txt'
MAPPER_LOG_PATH = '/var/log/kindle-button-mapper.log'
MAPPER_WAF_LOG_PATH = '/var/log/kindle-button-mapper-waf.log'

VALID_CATEGORIES = ('pairing', 'connect', 'no-input', 'crash', 'mapping', 'other')
ALLOWED_ISSUE_URL_RE = re.compile(
    r'^https://github\.com/zampierilucas/kindle-hid-passthrough/issues/\d+$'
)

MAX_LOG_BYTES = 20000
MAX_EXTRA_LOG_BYTES = 10000
MAX_CURL_RESPONSE_BYTES = 65536

_REPORT_LOCK = threading.Lock()

_ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
_CTRL_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]')
_PEM_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'
)
_POWER_ON_ADDR_RE = re.compile(
    r'(Device powered on:\s*)([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?:/[PR])?)',
    re.IGNORECASE,
)
_LABELED_SERIAL_RE = re.compile(
    r'((?:androidboot\.serialno|serial(?:\s*\(usid\))?|serialno|usid|dsn|pcbsn)\s*[:=]\s*)'
    r'([0-9A-Za-z]{6})([0-9A-Za-z]{6,14})',
    re.IGNORECASE,
)
_STANDALONE_SERIAL_RE = re.compile(
    r'\b((?:G[089N]|B0|90)[0-9A-HJ-NP-Z]{4})[0-9A-HJ-NP-Z]{10}\b',
    re.IGNORECASE,
)
_MAC_RE = re.compile(
    r'\b([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}):[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}\b'
)
_PIN_RE = re.compile(
    r'((?:Display PIN|Confirm number|pairing PIN|PIN)\s*[:=]\s*|type\s+)\d{4,8}\b',
    re.IGNORECASE,
)
_WIFI_SECRET_RE = re.compile(
    r'(\b(?:ssid|psk|passphrase|wpa_psk|wifi_pass(?:word)?)\s*[:=]\s*)("[^"]*"|\'[^\']*\'|\S+)',
    re.IGNORECASE,
)
_URL_CRED_RE = re.compile(r'(https?://)([^/\s:@]+:[^/\s@]+)@', re.IGNORECASE)
_TOKEN_RE = re.compile(r'\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b')
_AUTH_RE = re.compile(r'(\bAuthorization\s*:\s*\S+\s+)\S+', re.IGNORECASE)
_COOKIE_RE = re.compile(r'(\b(?:Set-)?Cookie\s*:\s*)[^\n]+', re.IGNORECASE)
_GENERIC_SECRET_RE = re.compile(
    r'(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|bot[_-]?token|token|password|passwd|secret)\s*[:=]\s*)'
    r'("[^"]*"|\'[^\']*\'|\S+)',
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
_IPV4_RE = re.compile(
    r'(?<![.\dvV])\b(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)'
    r'(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b(?!\.)'
)
_HCI_DEBUG_LINE_RE = re.compile(
    r'^.*(?:bumble\.hci.*DEBUG|HCI_.*_KEY|LTK|Link Key|<<<\s*HCI|>>>\s*HCI).*$',
    re.IGNORECASE | re.MULTILINE,
)
_CUSTOM_MAPPER_CMD_RE = re.compile(
    r'(Executing(?: command)?:\s*|->\s*command\s+)(?!/mnt/us/kindle-button-mapper/scripts/(?:auto|kindle|koreader|key|tap)\.sh\b)[^\n]+',
    re.IGNORECASE,
)


def scrub_text(text: str) -> str:
    """Strip ANSI/control/BiDi bytes, serials, MACs, BLE IRK addr, PINs, IPs, and secrets."""
    if not text:
        return ''
    text = _ANSI_RE.sub('', str(text))
    text = _CTRL_RE.sub('', text)
    text = _PEM_RE.sub('[REDACTED_PRIVATE_KEY]', text)
    text = _HCI_DEBUG_LINE_RE.sub('[REDACTED_HCI_DEBUG_LINE]', text)
    text = _CUSTOM_MAPPER_CMD_RE.sub(r'\1[REDACTED_CUSTOM_CMD]', text)
    text = _POWER_ON_ADDR_RE.sub(r'\1[REDACTED_BT_ADDR]', text)
    text = _LABELED_SERIAL_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2).upper()}**********",
        text,
    )
    text = _STANDALONE_SERIAL_RE.sub(
        lambda m: f"{m.group(1).upper()}**********",
        text,
    )
    text = _MAC_RE.sub(lambda m: f"{m.group(1).upper()}:**:**:**", text)
    text = _PIN_RE.sub(r'\1[REDACTED_PIN]', text)
    text = _WIFI_SECRET_RE.sub(r'\1[REDACTED]', text)
    text = _URL_CRED_RE.sub(r'\1[REDACTED]@', text)
    text = _TOKEN_RE.sub('[REDACTED_TOKEN]', text)
    text = _AUTH_RE.sub(r'\1[REDACTED]', text)
    text = _COOKIE_RE.sub(r'\1[REDACTED]', text)
    text = _GENERIC_SECRET_RE.sub(r'\1[REDACTED]', text)
    text = _EMAIL_RE.sub('[REDACTED_EMAIL]', text)
    text = _IPV4_RE.sub('[REDACTED_IP]', text)
    return text


def _tail_file(path: str, max_bytes: int) -> str:
    if not path or not os.path.exists(path):
        return ''
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            start = max(0, size - max_bytes)
            f.seek(start)
            data = f.read().decode('utf-8', errors='replace')
            if start > 0:
                nl = data.find('\n')
                if nl != -1:
                    data = data[nl + 1:]
            return scrub_text(data).strip()
    except OSError:
        return ''


def _collect_extra_logs(mapper_log=MAPPER_LOG_PATH, mapper_waf_log=MAPPER_WAF_LOG_PATH) -> str:
    parts = []
    half = MAX_EXTRA_LOG_BYTES // 2
    main_log = _tail_file(mapper_log, half)
    if main_log:
        parts.append(f"--- {mapper_log} ---\n{main_log}")
    waf_log = _tail_file(mapper_waf_log, half)
    if waf_log:
        parts.append(f"--- {mapper_waf_log} ---\n{waf_log}")
    return '\n\n'.join(parts)


def build_report(
    category='other',
    summary='',
    extra_error=None,
    log_file=None,
    mapper_log_file=MAPPER_LOG_PATH,
    mapper_waf_log_file=MAPPER_WAF_LOG_PATH,
) -> dict:
    """Gather redacted diagnostics and logs into the relay JSON schema."""
    cat = category.strip().lower() if isinstance(category, str) else 'other'
    if cat not in VALID_CATEGORIES:
        cat = 'other'

    raw_summary = summary if isinstance(summary, str) else ''
    clean_summary = scrub_text(raw_summary).replace('\r', ' ').replace('\n', ' ').strip()[:300]
    meta = get_system_meta()
    diag = scrub_text(collect_diagnostics(redact_serial=True))
    if extra_error:
        diag = f"Last error: {scrub_text(str(extra_error))}\n\n{diag}"

    daemon_log = _tail_file(log_file or config.log_file, MAX_LOG_BYTES)
    extra_logs = _collect_extra_logs(mapper_log_file, mapper_waf_log_file)

    return {
        'project': 'hid',
        'version': meta['version'],
        'category': cat,
        'summary': clean_summary,
        'model': meta['model'],
        'firmware': meta['firmware'],
        'diagnostics': diag,
        'logs': daemon_log,
        'extra_logs': extra_logs,
    }


def format_local_report(payload: dict) -> str:
    """Format a report payload as a plain text file suitable for USB attachment."""
    lines = [
        "Kindle HID Passthrough — Diagnostic Report",
        f"Model   : {payload.get('model', 'Unknown')}",
        f"Firmware: {payload.get('firmware', 'Unknown')}",
        f"Version : {payload.get('version', 'Unknown')}",
        f"Category: {payload.get('category', 'other')}",
    ]
    if payload.get('summary'):
        lines.append(f"Note    : {payload['summary']}")
    lines.extend([
        "",
        "================ DIAGNOSTICS ================",
        payload.get('diagnostics', ''),
    ])
    if payload.get('logs'):
        lines.extend([
            "",
            "================ DAEMON LOG ================",
            payload['logs'],
        ])
    if payload.get('extra_logs'):
        lines.extend([
            "",
            "============= BUTTON MAPPER LOG =============",
            payload['extra_logs'],
        ])
    lines.append("")
    return '\n'.join(lines)


def save_local_report(payload: dict, path: str = LOCAL_REPORT_PATH):
    """Atomically write the redacted report to USB storage using a unique temp file."""
    tmp_path = None
    try:
        parent = os.path.dirname(path) or '.'
        if not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            'w',
            dir=parent,
            prefix='.hid-report-',
            suffix='.tmp',
            delete=False,
            encoding='utf-8',
        ) as f:
            tmp_path = f.name
            f.write(format_local_report(payload))
        os.replace(tmp_path, path)
        tmp_path = None
        return True, path
    except OSError as e:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False, str(e)


def _validate_issue_url(url):
    if isinstance(url, str) and ALLOWED_ISSUE_URL_RE.match(url):
        return url
    return None


def _post_with_curl(payload: dict, endpoint: str, timeout: int = 20):
    """POST JSON payload via system curl stdin piping. Returns (ok, parsed_json, error_str)."""
    if not isinstance(endpoint, str) or not endpoint.startswith('https://'):
        return False, None, 'Report endpoint must use HTTPS'

    body_str = json.dumps(payload)
    try:
        proc = subprocess.run(
            [
                'curl', '-sS',
                '--proto', '=https',
                '--connect-timeout', '10',
                '--max-time', str(timeout),
                '--max-filesize', str(MAX_CURL_RESPONSE_BYTES),
                '-H', 'Content-Type: application/json',
                '-X', 'POST',
                '--data-binary', '@-',
                '-w', '\n%{http_code}',
                '--',
                endpoint,
            ],
            input=body_str,
            capture_output=True,
            text=True,
            timeout=timeout + 5,
        )
    except FileNotFoundError:
        return False, None, 'curl is not available on this device'
    except subprocess.TimeoutExpired:
        return False, None, 'Upload timed out (check WiFi)'
    except OSError as e:
        return False, None, f'Could not run curl: {e}'

    if proc.returncode != 0:
        err = scrub_text((proc.stderr or '').strip())
        if proc.returncode in (6, 7):
            return False, None, 'No internet connection (is Airplane Mode on?)'
        if proc.returncode == 28:
            return False, None, 'Upload timed out (check WiFi)'
        if proc.returncode in (35, 51, 60):
            return False, None, f'HTTPS error (curl {proc.returncode})'
        return False, None, err[-160:] if err else f'Upload failed (curl {proc.returncode})'

    raw = (proc.stdout or '')[:MAX_CURL_RESPONSE_BYTES]
    body, _, code_str = raw.rpartition('\n')
    try:
        status = int(code_str.strip())
    except ValueError:
        return False, None, 'Unexpected response from report relay'

    parsed = None
    try:
        parsed = json.loads(body) if body.strip() else None
    except ValueError:
        parsed = None

    if status in (200, 201) and isinstance(parsed, dict) and parsed.get('ok') is True:
        return True, parsed, None

    if isinstance(parsed, dict) and isinstance(parsed.get('error'), str):
        return False, parsed, scrub_text(parsed['error'])[:200]
    return False, parsed, f'Relay returned HTTP {status}'


def submit_report(
    category='other',
    summary='',
    upload=False,
    extra_error=None,
    endpoint=None,
    local_path=LOCAL_REPORT_PATH,
    log_file=None,
) -> dict:
    """Save a redacted report locally and (only when upload is explicitly True) send it."""
    if not _REPORT_LOCK.acquire(blocking=False):
        return {
            'ok': False,
            'uploaded': False,
            'error': 'A report is already in progress',
        }
    try:
        payload = build_report(
            category=category,
            summary=summary,
            extra_error=extra_error,
            log_file=log_file,
        )
        saved_ok, saved_info = save_local_report(payload, path=local_path)
        saved_path = saved_info if saved_ok else None

        if upload is not True:
            if saved_ok:
                return {
                    'ok': True,
                    'uploaded': False,
                    'saved_path': saved_path,
                }
            return {
                'ok': False,
                'uploaded': False,
                'error': f'Could not save report: {saved_info}',
            }

        ok, parsed, err = _post_with_curl(payload, endpoint or REPORT_ENDPOINT)
        if ok:
            issue_num = parsed.get('issue_number')
            if not isinstance(issue_num, int) or isinstance(issue_num, bool):
                issue_num = None
            return {
                'ok': True,
                'uploaded': True,
                'issue_number': issue_num,
                'url': _validate_issue_url(parsed.get('url')),
                'duplicate': parsed.get('duplicate') is True,
                'saved_path': saved_path,
            }

        return {
            'ok': False,
            'uploaded': False,
            'error': err or 'Upload failed',
            'saved_path': saved_path,
        }
    finally:
        _REPORT_LOCK.release()
