#!/usr/bin/env python3
"""Opt-in failure report bundler, local USB saver, and relay uploader.

Never runs automatically in the background: invoked only when the user taps
"Send Report" / "Save to USB" in BT Manager or runs --save-report.

Uses system curl rather than Python's ssl/urllib so the Nuitka standalone build
keeps --nofollow-import-to=ssl and stays slim.
"""

import json
import os
import re
import subprocess
import tempfile

from config import config
from diagnostics import collect_diagnostics, get_system_meta

__all__ = [
    'REPORT_ENDPOINT',
    'LOCAL_REPORT_PATH',
    'VALID_CATEGORIES',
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

MAX_LOG_BYTES = 20000
MAX_EXTRA_LOG_BYTES = 10000

_ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07')
_CTRL_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]')
_LABELED_SERIAL_RE = re.compile(
    r'((?:serial(?:\s*\(usid\))?|usid)\s*:\s*)([BG][0-9A-Za-z]{5})([0-9A-Za-z]{6,14})',
    re.IGNORECASE,
)
_G_SERIAL_RE = re.compile(r'\b(G0[0-9A-HJ-NP-X]{4})[0-9A-HJ-NP-X]{10}\b')
_B_SERIAL_RE = re.compile(r'\b(B0[0-9A-Fa-f]{4})[0-9A-Fa-f]{10}\b')
_TOKEN_RE = re.compile(r'\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b')


def scrub_text(text: str) -> str:
    """Strip ANSI escapes, control bytes, Kindle serial tails, and tokens."""
    if not text:
        return ''
    text = _ANSI_RE.sub('', str(text))
    text = _CTRL_RE.sub('', text)
    text = _LABELED_SERIAL_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2).upper()}**********",
        text,
    )
    text = _G_SERIAL_RE.sub(r'\1**********', text)
    text = _B_SERIAL_RE.sub(r'\1**********', text)
    text = _TOKEN_RE.sub('[REDACTED_TOKEN]', text)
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
    cat = (category or 'other').strip().lower()
    if cat not in VALID_CATEGORIES:
        cat = 'other'

    clean_summary = scrub_text(summary or '').replace('\r', ' ').replace('\n', ' ').strip()[:300]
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
    """Write the redacted report to USB storage so users can attach it offline."""
    try:
        parent = os.path.dirname(path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        tmp = f"{path}.tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(format_local_report(payload))
        os.replace(tmp, path)
        return True, path
    except OSError as e:
        return False, str(e)


def _post_with_curl(payload: dict, endpoint: str, timeout: int = 20):
    """POST JSON payload via system curl. Returns (ok, parsed_json_or_none, error_str)."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as tf:
            json.dump(payload, tf)
            tmp_path = tf.name

        proc = subprocess.run(
            [
                'curl', '-sS',
                '--connect-timeout', '10',
                '--max-time', str(timeout),
                '-H', 'Content-Type: application/json',
                '-X', 'POST',
                '--data-binary', f'@{tmp_path}',
                '-w', '\n%{http_code}',
                endpoint,
            ],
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
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    if proc.returncode != 0:
        err = (proc.stderr or '').strip()
        if proc.returncode in (6, 7):
            return False, None, 'No internet connection (is Airplane Mode on?)'
        if proc.returncode == 28:
            return False, None, 'Upload timed out (check WiFi)'
        if proc.returncode in (35, 51, 60):
            return False, None, f'HTTPS error (curl {proc.returncode})'
        return False, None, err[-160:] if err else f'Upload failed (curl {proc.returncode})'

    raw = proc.stdout or ''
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

    if status in (200, 201) and isinstance(parsed, dict) and parsed.get('ok'):
        return True, parsed, None

    if isinstance(parsed, dict) and parsed.get('error'):
        return False, parsed, str(parsed['error'])
    return False, parsed, f'Relay returned HTTP {status}'


def submit_report(
    category='other',
    summary='',
    upload=True,
    extra_error=None,
    endpoint=None,
    local_path=LOCAL_REPORT_PATH,
    log_file=None,
) -> dict:
    """Save a redacted report locally and (when upload=True) send it to the relay."""
    payload = build_report(
        category=category,
        summary=summary,
        extra_error=extra_error,
        log_file=log_file,
    )
    saved_ok, saved_info = save_local_report(payload, path=local_path)
    saved_path = saved_info if saved_ok else None

    if not upload:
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
        return {
            'ok': True,
            'uploaded': True,
            'issue_number': parsed.get('issue_number'),
            'url': parsed.get('url'),
            'duplicate': bool(parsed.get('duplicate', False)),
            'saved_path': saved_path,
        }

    return {
        'ok': False,
        'uploaded': False,
        'error': err or 'Upload failed',
        'saved_path': saved_path,
    }
