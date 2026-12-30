#!/usr/bin/env python3
"""Check GitHub Releases for a newer version of Kindle HID Passthrough.

Uses system curl (HEAD on /releases/latest) rather than Python's ssl/urllib
so the Nuitka standalone build keeps --nofollow-import-to=ssl, and avoids
GitHub REST API rate limits.
"""

import re
import subprocess
import threading
import time
from typing import Optional, Tuple

from config import __version__

__all__ = [
    'RELEASES_LATEST_URL',
    'parse_semver',
    'is_newer_version',
    'extract_tag_from_headers',
    'check_for_update',
]

RELEASES_LATEST_URL = (
    'https://github.com/zampierilucas/kindle-hid-passthrough/releases/latest'
)
SUCCESS_CACHE_TTL = 3600.0
FAILURE_CACHE_TTL = 300.0

_cache_lock = threading.Lock()
_cached_result: Optional[dict] = None
_cached_at: float = 0.0
_cached_ok: bool = False


def parse_semver(version: str) -> Optional[Tuple[int, ...]]:
    """Parse 'v3.21.1', '3.21.1-ef34434', or '1.9' into a tuple of ints."""
    if not version:
        return None
    s = str(version).strip()
    if s.startswith(('v', 'V')):
        s = s[1:]
    # Drop pre-release / build sha suffix (-ef34434, +meta)
    s = re.split(r'[-+]', s, maxsplit=1)[0].strip()
    if not s:
        return None
    parts = s.split('.')
    nums = []
    for part in parts:
        if not part.isdigit():
            return None
        nums.append(int(part))
    return tuple(nums)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True iff semver `latest` is strictly greater than `current`."""
    lv = parse_semver(latest)
    cv = parse_semver(current)
    if lv is None or cv is None:
        return False
    width = max(len(lv), len(cv))
    lv = lv + (0,) * (width - len(lv))
    cv = cv + (0,) * (width - len(cv))
    return lv > cv


def extract_tag_from_headers(headers: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract (tag, location_url) from HTTP HEAD response headers."""
    if not headers:
        return None, None
    for line in headers.splitlines():
        if line.lower().startswith('location:'):
            url = line.split(':', 1)[1].strip()
            marker = '/releases/tag/'
            idx = url.find(marker)
            if idx != -1:
                tag = url[idx + len(marker):].split('?', 1)[0].split('#', 1)[0].strip('/')
                if tag:
                    return tag, url
    return None, None


def _fetch_latest_release(url: str = RELEASES_LATEST_URL, timeout: int = 8):
    """Fetch the latest release tag via curl HEAD redirect.

    Returns (tag, release_url, error_str).
    """
    try:
        proc = subprocess.run(
            [
                'curl', '-sS', '-I',
                '--connect-timeout', '5',
                '--max-time', str(timeout),
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 3,
        )
    except FileNotFoundError:
        return None, None, 'curl not available'
    except subprocess.TimeoutExpired:
        return None, None, 'timeout'
    except OSError as e:
        return None, None, str(e)

    if proc.returncode != 0:
        return None, None, f'offline (curl {proc.returncode})'

    tag, release_url = extract_tag_from_headers(proc.stdout or '')
    if not tag:
        return None, None, 'no release tag found'
    return tag, release_url, None


def check_for_update(
    force: bool = False,
    current_version: Optional[str] = None,
    url: str = RELEASES_LATEST_URL,
) -> dict:
    """Check whether a newer GitHub release is available (with in-memory cache)."""
    global _cached_result, _cached_at, _cached_ok

    now = time.monotonic()
    use_cache = (current_version is None and url == RELEASES_LATEST_URL)
    if use_cache and not force:
        with _cache_lock:
            if _cached_result is not None:
                ttl = SUCCESS_CACHE_TTL if _cached_ok else FAILURE_CACHE_TTL
                if (now - _cached_at) < ttl:
                    return dict(_cached_result)

    current = (current_version or __version__).lstrip('vV')
    tag, release_url, err = _fetch_latest_release(url=url)

    if err or not tag:
        result = {
            'ok': False,
            'current': current,
            'update_available': False,
            'error': err or 'check failed',
        }
        if use_cache:
            with _cache_lock:
                _cached_result = dict(result)
                _cached_at = time.monotonic()
                _cached_ok = False
        return result

    latest = tag.lstrip('vV')
    result = {
        'ok': True,
        'current': current,
        'latest': latest,
        'update_available': is_newer_version(latest, current),
        'url': release_url,
    }
    if use_cache:
        with _cache_lock:
            _cached_result = dict(result)
            _cached_at = time.monotonic()
            _cached_ok = True
    return result
