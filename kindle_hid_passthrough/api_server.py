#!/usr/bin/env python3
"""
API Server for BTManager WAF app

HTTP server that exposes daemon operations via a REST-like API.
Runs embedded in the daemon process; all operations go through DaemonController.

Port 8321 on localhost.

/status shape:
    {
      "ok": true, "version": "...",
      "daemon_running": bool, "scanning": bool, "pairing": bool,
      "devices": [{"address", "protocol", "name"?}, ...],   # devices.conf
      "device_count": int,
      "connections": [                                      # live sessions
        {"address", "protocol", "name", "hid_ready",
         "uhid_name"?, "input_paths"?, "descriptor_size"?}, ...]
    }

/disconnect takes an optional addr param: with it, only that device's
session is dropped; without it, every session is dropped.
"""

import json
import os
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

from config import Protocol, config, get_version, normalize_addr

__all__ = ['APIServer', 'RequestHandler', 'PORT']

PORT = 8321
UPSTART_CONF = '/etc/upstart/hid-passthrough.conf'


class APIServer(ThreadingMixIn, HTTPServer):
    """Threaded HTTP server that skips FQDN lookup (fails on Kindle without idna codec)."""
    allow_reuse_address = True
    daemon_threads = True
    controller = None  # Set by daemon.main()

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        host, port = self.server_address[:2]
        self.server_name = host or 'localhost'
        self.server_port = port


class RequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for BTManager API."""

    timeout = 15

    def log_message(self, _format, *args):
        """Suppress default stderr logging."""
        pass

    def _allowed_origin(self):
        """Only accept absent Origin or Mesquite's local file:// Origin ('null' / 'file://')."""
        origin = self.headers.get('Origin')
        if origin is None:
            return None
        if origin in ('null', 'file://'):
            return origin
        return False

    def _check_request_origin(self):
        """Block cross-origin webpages and DNS rebinding attacks."""
        host = (self.headers.get('Host') or '').strip().lower()
        allowed_hosts = {
            f'localhost:{PORT}',
            f'127.0.0.1:{PORT}',
            'localhost',
            '127.0.0.1',
        }
        if host and host not in allowed_hosts:
            self._send_json({"ok": False, "error": "Forbidden host"}, status=403)
            return False
        if self._allowed_origin() is False:
            self._send_json({"ok": False, "error": "Forbidden origin"}, status=403)
            return False
        return True

    def _send_json(self, data, status=200):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        allowed_origin = self._allowed_origin()
        if allowed_origin:
            self.send_header('Access-Control-Allow-Origin', allowed_origin)
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-Kindle-App')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if not self._check_request_origin():
            return
        self.send_response(204)
        allowed_origin = self._allowed_origin()
        if allowed_origin:
            self.send_header('Access-Control-Allow-Origin', allowed_origin)
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-Kindle-App')
        self.send_header('Connection', 'close')
        self.end_headers()

    def do_POST(self):
        if not self._check_request_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            length = int(self.headers.get('Content-Length') or '0')
        except ValueError:
            length = -1
        if length < 0 or length > 8192:
            self._send_json({"ok": False, "error": "Request body too large"}, status=413)
            return
        raw = self.rfile.read(length) if length > 0 else b''

        match path:
            case '/report':
                self._handle_report(raw)
            case _:
                self._send_json({"ok": False, "error": "Not found"}, status=404)

    def do_GET(self):
        if not self._check_request_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        # Extract single values from query params
        def param(name):
            vals = params.get(name, [])
            return vals[0] if vals else None

        match path:
            case '/health':
                self._send_json({"ok": True})
            case '/status':
                self._handle_status()
            case '/start':
                self._handle_start()
            case '/stop':
                self._handle_stop()
            case '/devices':
                self._handle_devices()
            case '/remove':
                self._handle_remove(param('addr'))
            case '/clear-cache':
                self._handle_clear_cache()
            case '/autostart':
                self._handle_autostart(param('enable'))
            case '/scan':
                self._handle_scan()
            case '/scan-status':
                self._handle_scan_status()
            case '/pair':
                self._handle_pair(param('addr'), param('protocol'), param('name'))
            case '/pair-status':
                self._handle_pair_status()
            case '/connect':
                self._handle_connect(param('addr'), param('protocol'))
            case '/disconnect':
                self._handle_disconnect(param('addr'))
            case '/lights':
                self._handle_lights(param('addr'), param('on'))
            case '/discoverable':
                self._handle_discoverable(param('duration'))
            case '/logs':
                self._handle_logs(param('lines'))
            case '/update-check':
                self._handle_update_check(param('force'))
            case '/diagnostics':
                self._handle_diagnostics()
            case _:
                self._send_json({"ok": False, "error": "Not found"})

    @property
    def _controller(self):
        """Get controller from server instance."""
        return self.server.controller

    def _handle_status(self):
        status = self._controller.get_status()
        status["ok"] = True
        status["version"] = get_version()
        status["autostart"] = os.path.exists(UPSTART_CONF)
        self._send_json(status)

    def _handle_autostart(self, enable):
        if enable is None:
            self._send_json({"ok": True, "enabled": os.path.exists(UPSTART_CONF)})
            return

        want = enable not in ('0', 'false', 'off')
        script = os.path.join(config.base_path, 'scripts', 'install.sh')
        action = 'installUpstart' if want else 'removeUpstart'
        try:
            result = subprocess.run(['/bin/sh', script, action],
                                    capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            self._send_json({"ok": False, "error": str(e)})
            return

        enabled = os.path.exists(UPSTART_CONF)
        if enabled == want:
            self._send_json({"ok": True, "enabled": enabled})
        else:
            err = (result.stderr or result.stdout or 'failed').strip()
            self._send_json({"ok": False, "enabled": enabled, "error": err[-200:]})

    def _handle_start(self):
        controller = self._controller
        controller.bt_enabled = True
        controller.request_connect()
        self._send_json({"ok": True, "message": "Bluetooth on"})

    def _handle_stop(self):
        controller = self._controller
        controller.bt_enabled = False
        controller.request_disconnect(suspend=True)
        self._send_json({"ok": True, "message": "Bluetooth off"})

    def _handle_devices(self):
        status = self._controller.get_status()
        self._send_json({"ok": True, "devices": status["devices"]})

    def _handle_remove(self, address):
        if not address:
            self._send_json({"ok": False, "error": "No address provided"})
            return

        result = self._controller.request_remove(address)
        if result["removed"]:
            self._send_json({
                "ok": True,
                "message": "Device removed",
                "address": normalize_addr(address),
                "keys_removed": result["keys_removed"],
            })
        else:
            self._send_json({"ok": False, "error": f"Device not found: {normalize_addr(address)}"})

    def _handle_clear_cache(self):
        count = self._controller.request_clear_cache()
        self._send_json({"ok": True, "message": "Cache cleared", "files_removed": count})

    def _handle_scan(self):
        controller = self._controller
        if controller.is_scanning:
            self._send_json({"ok": True, "message": "Scan already in progress"})
            return
        controller.request_scan()
        self._send_json({"ok": True, "message": "Scan started"})

    def _handle_scan_status(self):
        controller = self._controller
        if controller.is_scanning:
            self._send_json({
                "ok": True,
                "scanning": True,
                "devices": controller._scan_live_devices,
            })
            return
        if controller.scan_result is not None:
            self._send_json(controller.scan_result)
        else:
            self._send_json({"ok": False, "error": "No scan in progress"})

    def _handle_pair(self, address, protocol_str, name=None):
        controller = self._controller

        if not address:
            self._send_json({"ok": False, "error": "No address provided"})
            return

        protocol = Protocol.CLASSIC if protocol_str == 'classic' else Protocol.BLE

        if controller.is_pairing:
            self._send_json({"ok": True, "message": "Pairing already in progress"})
            return
        controller.request_pair(address, protocol, name)
        self._send_json({"ok": True, "message": "Pairing started"})

    def _handle_pair_status(self):
        controller = self._controller
        if controller.is_pairing:
            pin = config.pairing_pin
            self._send_json({"ok": True, "pairing": True, **({"pin": pin} if pin else {})})
            return
        if controller.pair_result is not None:
            self._send_json(controller.pair_result)
        else:
            self._send_json({"ok": False, "error": "No pairing in progress"})

    def _handle_connect(self, address, protocol_str):
        controller = self._controller

        if not address:
            self._send_json({"ok": False, "error": "No address provided"})
            return

        controller.request_connect(address, protocol_str or 'ble')
        self._send_json({"ok": True, "message": f"Connecting to {address}"})

    def _handle_disconnect(self, address=None):
        controller = self._controller
        controller.request_disconnect(address=address)
        self._send_json({"ok": True, "message": "Disconnecting"})

    def _handle_discoverable(self, duration_str):
        duration = 60
        if duration_str:
            try:
                duration = max(10, min(int(duration_str), 300))
            except ValueError:
                pass
        if self._controller.request_discoverable(duration):
            self._send_json({"ok": True, "duration": duration})
        else:
            self._send_json({"ok": False,
                             "error": "Media remote off or Bluetooth stopped"})

    def _handle_lights(self, address, on):
        """Toggle a controller's lights, remembered across reconnects."""
        if not address or on not in ('0', '1'):
            self._send_json({"ok": False, "error": "addr and on=0|1 are required"})
            return
        wanted = on == '1'
        try:
            sent, saved = self._controller.request_set_lights(address, wanted)
        except Exception as e:
            self._send_json({"ok": False, "error": f"{type(e).__name__}: {e}"})
            return
        self._send_json({"ok": True, "lights": wanted, "sent": sent, "saved": saved})

    def _handle_logs(self, lines_str):
        log_file = config.log_file
        num_lines = 50
        if lines_str:
            try:
                num_lines = max(1, min(int(lines_str), 200))
            except ValueError:
                pass

        if not os.path.exists(log_file):
            self._send_json({"ok": True, "lines": [], "file": log_file})
            return

        try:
            with open(log_file, 'rb') as f:
                f.seek(0, 2)
                size = f.tell()
                chunk_size = min(size, num_lines * 200)
                f.seek(max(0, size - chunk_size))
                data = f.read().decode('utf-8', errors='replace')

            all_lines = data.splitlines()
            tail = all_lines[-num_lines:]
            # Shorten for small screens: strip date, ms, abbreviate level
            # "2026-02-21 19:08:33,922 INFO name:" -> "19:08:33 I name:"
            short = []
            for line in tail:
                # Strip "YYYY-MM-DD " prefix (11 chars)
                if len(line) > 11 and line[4] == '-' and line[10] == ' ':
                    line = line[11:]
                # Strip ",NNN" milliseconds after time
                if len(line) > 8 and line[8] == ',':
                    line = line[:8] + line[12:]
                # Shorten level names
                line = line.replace(' INFO ', ' I ')
                line = line.replace(' WARNING ', ' W ')
                line = line.replace(' ERROR ', ' E ')
                line = line.replace(' DEBUG ', ' D ')
                short.append(line)
            self._send_json({"ok": True, "lines": short})
        except OSError as e:
            self._send_json({"ok": False, "error": str(e)})

    def _handle_update_check(self, force_str):
        from update_check import check_for_update
        force = force_str in ('1', 'true', 'yes')
        self._send_json(check_for_update(force=force))

    def _handle_diagnostics(self):
        from diagnostics import collect_diagnostics, get_system_meta
        meta = get_system_meta()
        self._send_json({
            "ok": True,
            "model": meta["model"],
            "firmware": meta["firmware"],
            "version": meta["version"],
            "diagnostics": collect_diagnostics(redact_serial=True),
        })

    def _handle_report(self, raw_body: bytes):
        from report import submit_report

        content_type = (self.headers.get('Content-Type') or '').lower()
        if not content_type.startswith('application/json'):
            self._send_json({"ok": False, "error": "Content-Type must be application/json"}, status=415)
            return

        if (self.headers.get('X-Kindle-App') or '').strip() != 'btmanager':
            self._send_json({"ok": False, "error": "Missing X-Kindle-App header"}, status=403)
            return

        if not raw_body:
            self._send_json({"ok": False, "error": "Empty request body"}, status=400)
            return

        try:
            data = json.loads(raw_body.decode('utf-8', errors='replace'))
        except ValueError:
            self._send_json({"ok": False, "error": "Invalid JSON body"}, status=400)
            return

        if not isinstance(data, dict):
            self._send_json({"ok": False, "error": "JSON body must be an object"}, status=400)
            return

        category = data.get('category', 'other')
        summary = data.get('summary', '')
        upload = data.get('upload') is True
        if not isinstance(category, str) or not isinstance(summary, str):
            self._send_json({"ok": False, "error": "Invalid field types"}, status=400)
            return

        extra_error = None
        if self._controller is not None:
            extra_error = self._controller.init_error or self._controller.last_error

        result = submit_report(
            category=category,
            summary=summary,
            upload=upload,
            extra_error=extra_error,
        )
        self._send_json(result)
