"""Unit tests for update_check."""

import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'kindle_hid_passthrough'))

import update_check


def test_parse_semver_variants():
    assert update_check.parse_semver('v3.21.1') == (3, 21, 1)
    assert update_check.parse_semver('3.21.1-ef34434') == (3, 21, 1)
    assert update_check.parse_semver('V1.9') == (1, 9)
    assert update_check.parse_semver('') is None
    assert update_check.parse_semver('dev-abc123') is None


def test_is_newer_version():
    assert update_check.is_newer_version('v3.22.0', '3.21.1') is True
    assert update_check.is_newer_version('v3.21.2', '3.21.1-ef34434') is True
    assert update_check.is_newer_version('v3.21.1', '3.21.1-ef34434') is False
    assert update_check.is_newer_version('v3.20.9', '3.21.1') is False
    assert update_check.is_newer_version('v4.0', '3.21.1') is True
    assert update_check.is_newer_version('bad', '3.21.1') is False


def test_extract_tag_from_headers():
    headers = (
        "HTTP/2 302 \r\n"
        "server: github.com\r\n"
        "location: https://github.com/zampierilucas/kindle-hid-passthrough/releases/tag/v3.22.0\r\n"
    )
    tag, url = update_check.extract_tag_from_headers(headers)
    assert tag == 'v3.22.0'
    assert url == 'https://github.com/zampierilucas/kindle-hid-passthrough/releases/tag/v3.22.0'
    assert update_check.extract_tag_from_headers("HTTP/2 200\r\n") == (None, None)


def test_check_for_update_available():
    with patch.object(
        update_check,
        '_fetch_latest_release',
        return_value=('v3.22.0', 'https://github.com/zampierilucas/kindle-hid-passthrough/releases/tag/v3.22.0', None),
    ):
        res = update_check.check_for_update(force=True, current_version='3.21.1')
    assert res['ok'] is True
    assert res['current'] == '3.21.1'
    assert res['latest'] == '3.22.0'
    assert res['update_available'] is True


def test_check_for_update_offline():
    with patch.object(
        update_check,
        '_fetch_latest_release',
        return_value=(None, None, 'offline (curl 6)'),
    ):
        res = update_check.check_for_update(force=True, current_version='3.21.1')
    assert res['ok'] is False
    assert res['update_available'] is False
