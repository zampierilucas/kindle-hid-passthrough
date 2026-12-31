"""Runs the KOReader plugin's mapper.lua against a real local HTTP server.

The server applies the rule from kindle-button-mapper's src/waf_helper.rs,
route():

    if method == "POST" {
        let app_ok = req.app_header.as_deref().map(str::trim) == Some("mappermanager");
        if !app_ok {
            return (403, json_err("missing X-Kindle-App header"));
        }
    }

KOReader's Lua modules are replaced by small shims, with socket.http sending
the request mapper.lua built over a real connection. Needs lupa for the Lua
runtime:

    uv run --no-project --with pytest --with lupa \\
        python -m pytest tests/test_koreader_mapper_http.py
"""
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

lua51 = pytest.importorskip('lupa.lua51')

MAPPER = (Path(__file__).parent.parent / 'koreader-plugin'
          / 'hidpassthrough.koplugin' / 'mapper.lua')

SHIMS = """
local send, decode = ...
package.preload["socket"] = function() return {} end
package.preload["ltn12"] = function()
    return {
        sink = { table = function(t) return t end },
        source = { string = function(s) return s end },
    }
end
package.preload["socket.http"] = function()
    return { request = function(req)
        local code, text = send(req.method, req.url, req.source, req.headers)
        table.insert(req.sink, text)
        return 1, code
    end }
end
package.preload["rapidjson"] = function() return { decode = decode } end
"""


class Helper(BaseHTTPRequestHandler):
    def _handle(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.server.seen.append((self.command, self.path, dict(
            (k.lower(), v) for k, v in self.headers.items()), body.decode()))
        app = (self.headers.get('X-Kindle-App') or '').strip()
        if self.command == 'POST' and app != 'mappermanager':
            self._reply(403, {'ok': False, 'error': 'missing X-Kindle-App header'})
        else:
            self._reply(200, {'ok': True})

    do_GET = do_POST = _handle

    def _reply(self, status, data):
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def send(method, url, body, headers):
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        conn.request(method, parts.path, body=body,
                     headers=dict(headers.items()) if headers else {})
        resp = conn.getresponse()
        return resp.status, resp.read().decode()
    finally:
        conn.close()


@pytest.fixture
def client():
    """(mapper module, list of requests the server received)"""
    server = HTTPServer(('127.0.0.1', 0), Helper)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    lua = lua51.LuaRuntime(unpack_returned_tuples=True)
    lua.execute(SHIMS, send, lambda text: lua.table_from(json.loads(text)))
    mapper = lua.execute(MAPPER.read_text(encoding='utf-8'))
    mapper.PORT = server.server_port
    try:
        yield mapper, server.seen
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize('call, path, body', [
    (lambda m: m.setConfig('[settings]\n'), '/config', '[settings]\n'),
    (lambda m: m.reload(), '/reload', ''),
])
def test_posts_are_accepted_by_the_helper(client, call, path, body):
    mapper, seen = client
    result = call(mapper)
    assert not isinstance(result, tuple), result  # (nil, err) on failure
    assert result.ok is True
    method, got_path, headers, got_body = seen[0]
    assert (method, got_path, got_body) == ('POST', path, body)
    assert headers['x-kindle-app'] == 'mappermanager'
    assert headers['content-type'] == 'text/plain'
    assert headers['content-length'] == str(len(body))


def test_gets_do_not_send_the_app_header(client):
    mapper, seen = client
    assert json.loads(mapper.getConfig()) == {'ok': True}
    method, path, headers, _ = seen[0]
    assert (method, path) == ('GET', '/config')
    assert 'x-kindle-app' not in headers
