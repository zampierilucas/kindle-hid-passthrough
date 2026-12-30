#!/bin/sh
# Name: BT Manager
# Author: Lucas Zampieri
# Icon: data:image/png;base64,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
# BTManager.sh - Illusion scriptlet for BT Manager WAF app

APP_ID="com.lzampier.btmanager"
APP_NAME="BT Manager"
APP_DIR="/mnt/us/kindle_hid_passthrough/illusion/BTManager"
BINARY="/mnt/us/kindle_hid_passthrough/kindle-hid-passthrough"
LD_PROCESS="ld-linux-armhf."
APPREG_DB="/var/local/appreg.db"

# ---- Helpers ----

log_msg() {
    logger -t btmanager "$1"
}

alert() {
    TITLE="$1"
    TEXT="$2"
    TITLE_ESC=$(printf '%s' "$TITLE" | sed 's/"/\\"/g')
    TEXT_ESC=$(printf '%s' "$TEXT" | sed 's/"/\\"/g')
    JSON='{ "clientParams":{ "alertId":"appAlert1", "show":true, "customStrings":[ { "matchStr":"alertTitle", "replaceStr":"'"$TITLE_ESC"'" }, { "matchStr":"alertText", "replaceStr":"'"$TEXT_ESC"'" } ] } }'
    lipc-set-prop com.lab126.pillow pillowAlert "$JSON" 2>/dev/null
}

# ---- Install WAF ----

install_waf() {
    log_msg "Installing BTManager WAF"

    # Rewritten every launch so an update that moves the app or changes the
    # command line takes effect without a reinstall.
    if [ -f "$APPREG_DB" ]; then
        log_msg "Registering $APP_ID in appreg.db"
        sqlite3 "$APPREG_DB" <<EOF
INSERT OR IGNORE INTO interfaces (interface) VALUES ('application');
INSERT OR IGNORE INTO handlerIds (handlerId) VALUES ('$APP_ID');
INSERT OR IGNORE INTO associations (handlerId, interface, contentId, defaultAssoc)
    VALUES ('$APP_ID', 'application', 'GL:$APP_ID', 0);
INSERT OR REPLACE INTO properties (handlerId, name, value)
    VALUES ('$APP_ID', 'lipcId', '$APP_ID');
INSERT OR REPLACE INTO properties (handlerId, name, value)
    VALUES ('$APP_ID', 'command', '/usr/bin/mesquite -l $APP_ID -c file://$APP_DIR/');
INSERT OR REPLACE INTO properties (handlerId, name, value)
    VALUES ('$APP_ID', 'supportedOrientation', 'U');
EOF
        log_msg "Registration complete"
    fi
}

# ---- Purge stale WAF cache ----

purge_waf_cache() {
    # mesquite caches the parsed chrome config and rendered assets per-app under
    # /var/local/mesquite. That cache survives reinstalls and in-place upgrades,
    # so an old entry keeps the previous chrome (e.g. a hidden status bar) even
    # after the app files change. The app persists no client state, so purge on
    # every launch to guarantee config.xml changes take effect.
    MESQUITE_DIR="/var/local/mesquite"
    # Ask appmgrd to unload the app so the next launch spawns fresh and re-reads
    # config.xml. Use the graceful stop, not pkill: killing mesquite out from
    # under appmgrd makes it report a crash ("Application Error") to the user.
    lipc-set-prop com.lab126.appmgrd stop "app://$APP_ID" 2>/dev/null
    sleep 1
    [ -d "$MESQUITE_DIR" ] || return
    for d in "$MESQUITE_DIR"/*[Bb][Tt][Mm]anager* "$MESQUITE_DIR/$APP_NAME" "$MESQUITE_DIR/$APP_ID"; do
        [ -e "$d" ] || continue
        rm -rf "$d"
        log_msg "Purged WAF cache: $d"
    done
}

# ---- Start helper daemon ----

start_helper() {
    if pgrep -f "$LD_PROCESS" >/dev/null 2>&1 || pgrep -f 'main.py --daemon' >/dev/null 2>&1; then
        log_msg "Daemon already running"
        return
    fi

    if [ -f "$BINARY" ]; then
        log_msg "Starting daemon"
        "$BINARY" --daemon >/dev/null 2>&1 &
        DAEMON_PID=$!
        sleep 1
        if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
            log_msg "Daemon exited immediately; saving local report to /mnt/us/hid-report.txt"
            "$BINARY" --save-report >/dev/null 2>&1 || true
        else
            log_msg "Daemon started"
        fi
    else
        log_msg "WARNING: binary not found at $BINARY"
    fi
}

# ---- Launch app ----

launch_app() {
    log_msg "Launching $APP_NAME"
    lipc-set-prop com.lab126.appmgrd start "app://com.lab126.booklet.home"
    sleep 1
    lipc-set-prop com.lab126.appmgrd start "app://$APP_ID"
}

# ---- Main ----

log_msg "BTManager scriptlet starting"

# Install/update WAF files
install_waf

# Drop stale WAF cache so config.xml chrome changes render
purge_waf_cache

# Start the HTTP helper
start_helper

# Launch the app
launch_app

log_msg "BTManager scriptlet done"
