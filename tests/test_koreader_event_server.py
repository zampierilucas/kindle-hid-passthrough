"""Runs the KOReader plugin's eventserver.lua against a fake window stack.

    uv run --no-project --with pytest --with lupa \\
        python -m pytest tests/test_koreader_event_server.py
"""
from pathlib import Path

import pytest

lua51 = pytest.importorskip('lupa.lua51')

EVENT_SERVER = (Path(__file__).parent.parent / 'koreader-plugin'
                / 'hidpassthrough.koplugin' / 'eventserver.lua')

SHIMS = """
table.unpack = table.unpack or unpack
seen = {}
stack = {}
local function widget(name, extra)
    local w = extra or {}
    w.handleEvent = function(_, event)
        table.insert(seen, name .. ":" .. event.name)
        if w.devicelistener then w.devicelistener:handleEvent(event) end
        return false
    end
    return w
end
function show(name, extra)
    local w = widget(name, extra)
    table.insert(stack, { widget = w })
    return w
end
function show_ui(module)
    local ui = show("ui", { devicelistener = widget("devicelistener") })
    package.loaded[module] = { instance = ui }
end

local UIManager = { _window_stack = stack }
function UIManager:nextTick(f) f() end
function UIManager:insertZMQ() end
function UIManager:unschedule() end
function UIManager:close() end
function UIManager:getNthTopWidget(n)
    local entry = stack[#stack - n + 1]
    return entry and entry.widget
end
function UIManager:sendEvent(event)
    for i = #stack, 1, -1 do
        local w = stack[i].widget
        w:handleEvent(event)
        if not w.toast then return end
    end
end

local modules = {
    ["ui/event"] = { new = function(_, name) return { name = name } end },
    ["bit"] = {},
    ["ffi"] = { C = {} },
    ["ffi/util"] = {},
    ["ffi/posix_h"] = {},
    ["ui/widget/notification"] = { resetNotifySource = function() end },
    ["ui/uimanager"] = UIManager,
    ["logger"] = { dbg = function() end, info = function() end, warn = function() end },
    ["util"] = { urlDecode = function(s) return s end },
    ["ui/message/simpletcpserver"] = { new = function(_, o)
        receive = o.receiveCallback
        o.server = { getfd = function() return -1 end }
        o.start = function() return true end
        o.send = function(_, data) reply = data end
        return o
    end },
}
for name, module in pairs(modules) do
    package.preload[name] = function() return module end
end
"""


@pytest.fixture
def lua():
    runtime = lua51.LuaRuntime(unpack_returned_tuples=True)
    runtime.execute(SHIMS)
    runtime.execute(EVENT_SERVER.read_text(encoding='utf-8')).start('test')
    return runtime


def send(lua, event):
    lua.globals().receive(f'GET /koreader/event/{event} HTTP/1.1\r\n', None)
    assert lua.globals().reply.startswith('HTTP/1.0 200 OK')
    return list(lua.globals().seen.values())


UIS = pytest.mark.parametrize('module', [
    'apps/reader/readerui', 'apps/filemanager/filemanager'])


@UIS
def test_device_action_works_under_a_menu(lua, module):
    lua.globals().show_ui(module)
    lua.globals().show('menu')
    assert send(lua, 'ToggleNightMode') == [
        'menu:ToggleNightMode', 'devicelistener:ToggleNightMode']


@UIS
def test_device_action_runs_once_with_nothing_on_top(lua, module):
    lua.globals().show_ui(module)
    assert send(lua, 'ToggleNightMode') == [
        'ui:ToggleNightMode', 'devicelistener:ToggleNightMode']


@UIS
def test_toast_does_not_count_as_covering(lua, module):
    lua.globals().show_ui(module)
    lua.globals().show('toast', lua.table(toast=True))
    assert send(lua, 'ToggleNightMode').count('devicelistener:ToggleNightMode') == 1


def test_no_reader_or_file_browser(lua):
    lua.globals().show('menu')
    assert send(lua, 'ToggleNightMode') == ['menu:ToggleNightMode']
