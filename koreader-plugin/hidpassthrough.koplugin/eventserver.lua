local Event = require("ui/event")
local bit = require("bit")
local ffi = require("ffi")
local ffiutil = require("ffi/util")
local Notification = require("ui/widget/notification")
local UIManager = require("ui/uimanager")
local logger = require("logger")
local util = require("util")
local C = ffi.C
require("ffi/posix_h")

local M = {
    HOST = "127.0.0.1",
    PORT = 8323,
}

local server
local owner

local function parseArgs(uri)
    local args, n = {}, 0
    local i, len = 1, #uri
    while i <= len do
        local c = uri:sub(i, i)
        if c == "/" then
            i = i + 1
        elseif c == '"' or c == "'" then
            local close = uri:find(c, i + 1, true) or len + 1
            n = n + 1
            args[n] = uri:sub(i + 1, close - 1)
            i = close + 1
        else
            local stop = uri:find("/", i, true) or len + 1
            local text = uri:sub(i, stop - 1)
            n = n + 1
            if text == "true" then
                args[n] = true
            elseif text == "false" then
                args[n] = false
            elseif text == "nil" then
                args[n] = nil
            else
                args[n] = tonumber(text) or text
            end
            i = stop + 1
        end
    end
    return args, n
end

function M.parseRequest(data)
    local method, path = data:match("^(%u+) (%S+)")
    if method ~= "GET" or not path then return nil end
    local uri = util.urlDecode(path):match("^/koreader/event/(.+)$")
    if not uri then return nil end
    local args, n = parseArgs(uri)
    if n == 0 or type(args[1]) ~= "string" then return nil end
    return args, n
end

-- A held or quickly repeated button sends one event per press. Close the
-- notifications already on screen so each new one replaces the last instead
-- of stacking below it.
local function closeNotifications()
    local shown = {}
    local n = 1
    local widget = UIManager:getNthTopWidget(n)
    while widget do
        if getmetatable(widget) == Notification then
            table.insert(shown, widget)
        end
        n = n + 1
        widget = UIManager:getNthTopWidget(n)
    end
    for dummy, notification in ipairs(shown) do -- luacheck: ignore dummy
        UIManager:close(notification)
    end
end

local function topWidget()
    for i = #UIManager._window_stack, 1, -1 do
        local widget = UIManager._window_stack[i].widget
        if not widget.toast then return widget end
    end
end

-- Page buttons send GotoViewRel, which only the reader handles. When a menu,
-- list or the file browser is on top instead, turn its page: those widgets
-- answer NextPage/PrevPage, the events physical page keys raise.
local function sendPageEvent(args, n)
    if args[1] ~= "GotoViewRel" or n ~= 2 or type(args[2]) ~= "number" then
        return false
    end
    local top = topWidget()
    local ReaderUI = package.loaded["apps/reader/readerui"]
    if not top or (ReaderUI and top == ReaderUI.instance) then
        return false
    end
    local name = args[2] > 0 and "NextPage" or "PrevPage"
    for dummy = 1, math.abs(args[2]) do -- luacheck: ignore dummy
        if not top:handleEvent(Event:new(name)) then
            return false
        end
    end
    return true
end

local function sendEvent(event)
    local ReaderUI = package.loaded["apps/reader/readerui"]
    local FileManager = package.loaded["apps/filemanager/filemanager"]
    local ui = ReaderUI and ReaderUI.instance or FileManager and FileManager.instance
    local covered = ui and topWidget() ~= ui
    UIManager:sendEvent(event)
    if covered and ui.devicelistener then
        ui.devicelistener:handleEvent(event)
    end
end

local function onRequest(data, client)
    local args, n = M.parseRequest(data)
    local code, body
    if args then
        UIManager:nextTick(function()
            closeNotifications()
            -- Report mapped buttons as "all other sources", so KOReader's
            -- Notifications setting decides whether their popups show.
            -- Until a gesture or the bottom menu sets a source, it is nil
            -- and KOReader drops every popup.
            Notification:resetNotifySource()
            if not sendPageEvent(args, n) then
                sendEvent(Event:new(table.unpack(args, 1, n)))
            end
        end)
        code, body = "200 OK", "OK"
    else
        code, body = "400 Bad Request", "Bad request"
    end
    if server then
        server:send(string.format(
            "HTTP/1.0 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
            code, #body, body), client)
    end
    return Event:new("InputEvent")
end

------------------------------------------------------------------------------
-- Keeping child processes off the port
--
-- A child process that inherits the listening socket keeps the port in
-- LISTEN after we close it, so the next plugin instance fails to bind with
-- "address already in use" until that child exits. Two kinds of child get it:
--   * runInSubProcess children (CoverBrowser cover extraction and the like),
--     which fork without exec and so inherit every open fd;
--   * os.execute/io.popen children (tailscaled, our own daemon) on KOReader
--     before v2026.07, where luasocket sockets are not close-on-exec.
--     koreader-base#2428 fixed that for v2026.07 and later, so there
--     setCloseOnExec only repeats what luasocket already did.
------------------------------------------------------------------------------

local FORK_HOOK_ID = "hidpassthrough_eventserver"

-- Linux values, the same on every architecture. Older KOReader posix_h
-- (v2026.03 and earlier) declares fcntl but not these constants.
local F_GETFD, F_SETFD, FD_CLOEXEC = 1, 2, 1

local function setCloseOnExec(sock)
    local fd = sock:getfd()
    if not fd or fd < 0 then return end
    local flags = C.fcntl(fd, F_GETFD)
    if flags == -1
        or C.fcntl(fd, F_SETFD, ffi.cast("int", bit.bor(flags, FD_CLOEXEC))) == -1 then
        logger.warn("HIDPassthrough: event server: cannot set close-on-exec, errno",
            ffi.errno())
    end
end

local function closeInForkedChildren(sock)
    if not ffiutil.addRunInSubProcessAfterForkFunc then return end
    ffiutil.addRunInSubProcessAfterForkFunc(FORK_HOOK_ID, function()
        pcall(sock.close, sock)
    end)
end

local function stopClosingInForkedChildren()
    if not ffiutil.removeRunInSubProcessAfterForkFunc then return end
    ffiutil.removeRunInSubProcessAfterForkFunc(FORK_HOOK_ID)
end

------------------------------------------------------------------------------
-- Retrying a failed bind
--
-- If something else still holds the port (a child forked before we could
-- protect the socket, or another program), keep trying instead of staying
-- dead until the next resume or mapper config change: 11 bind attempts in
-- all, the last one 180 seconds after the first.
------------------------------------------------------------------------------

local RETRY_DELAYS = { 1, 2, 4, 8, 15, 30, 30, 30, 30, 30 }

-- The plugin instance that asked for the server while binds keep failing.
local waiting_owner

local retryStart -- defined below, once tryStart exists

local function scheduleRetry(who, attempt, err)
    local delay = RETRY_DELAYS[attempt]
    if not delay then
        logger.warn("HIDPassthrough: event server: giving up:", err)
        waiting_owner = nil
        return
    end
    if attempt == 1 then
        logger.warn("HIDPassthrough: event server:", err, "- retrying")
    end
    waiting_owner = who
    UIManager:scheduleIn(delay, retryStart, attempt + 1)
end

local function cancelRetry()
    UIManager:unschedule(retryStart)
    waiting_owner = nil
end

------------------------------------------------------------------------------
-- Server lifecycle
------------------------------------------------------------------------------

local function newServer()
    local SimpleTCPServer = require("ui/message/simpletcpserver")
    return SimpleTCPServer:new{
        host = M.HOST,
        port = M.PORT,
        receiveCallback = onRequest,
    }
end

local function serve(bound, who)
    setCloseOnExec(bound.server)
    closeInForkedChildren(bound.server)
    UIManager:insertZMQ(bound)
    server, owner = bound, who
end

local function shutdown()
    UIManager:removeZMQ(server)
    stopClosingInForkedChildren()
    server:stop()
    server, owner = nil, nil
end

local function tryStart(who, attempt)
    local candidate = newServer()
    local ok, err = candidate:start()
    if not ok then
        scheduleRetry(who, attempt, err)
        return false
    end
    waiting_owner = nil
    serve(candidate, who)
    if attempt > 1 then
        logger.info("HIDPassthrough: event server bound after", attempt, "attempts")
    end
    logger.dbg("HIDPassthrough: event server on port", M.PORT)
    return true
end

retryStart = function(attempt)
    if server or not waiting_owner then return end
    tryStart(waiting_owner, attempt)
end

-- stop() with no instance stops unconditionally; otherwise only the
-- instance that holds (or is waiting for) the server may stop it.
local function mayStop(who, holder)
    return who == nil or who == holder
end

function M.start(who)
    if server then
        owner = who
        return true
    end
    cancelRetry()
    return tryStart(who, 1)
end

function M.stop(who)
    if server then
        if mayStop(who, owner) then shutdown() end
    elseif waiting_owner and mayStop(who, waiting_owner) then
        cancelRetry()
    end
end

return M
