#!/bin/sh
# install.sh: smoketrace as a systemd service on Debian or Ubuntu, from a release of ST-DEVPT/smoketrace.
#
#   sudo sh install.sh [VERSION]                   the server; VERSION such as 0.18.0 (default: the latest release)
#   sudo env TOKEN=... sh install.sh --agent --server URL [--name NAME] [VERSION]
#   sudo env TOKEN=... sh install.sh --agent --listen HOST:PORT [--name NAME] [VERSION]
#   sudo sh install.sh --uninstall                 removes the program and the service; keeps the data and settings
#
# What you give is checked before anything is installed. The server asks for PASSWORD (or makes one) unless
# /etc/smoketrace.env has one; every other line of that file is kept. An agent takes TOKEN from the environment, so
# it stays out of the process list (--token also works). Running the script again updates the program and, for an
# agent, changes only what is given. The archive comes over https from github.com and is unpacked, never piped into
# a shell. SMOKETRACE_SRC=<directory> installs from that directory instead (for tests, no download).
set -eu

REPO="ST-DEVPT/smoketrace"
PREFIX="/opt/smoketrace"
UNIT="/etc/systemd/system/smoketrace.service"
ENVFILE="/etc/smoketrace.env"
DATA="/var/lib/smoketrace"
TMP=""

die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

cleanup() {
    stty echo 2>/dev/null || true          # a Ctrl+C at the password prompt must not leave the terminal silent
    if [ -n "$TMP" ]; then
        rm -rf "$TMP"
    fi
    return 0
}

# ---------- checks: nothing is changed here ----------

check_system() {
    [ "$(id -u)" -eq 0 ] || die "run it as root, for example: sudo sh install.sh"
    [ -r /etc/os-release ] || die "this needs Debian or Ubuntu (no /etc/os-release)"
    # shellcheck disable=SC1091
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *" debian "*|*" ubuntu "*) ;;
        *) die "this installer is for Debian and Ubuntu, not ${PRETTY_NAME:-this system}; see docs/nas.md or README.md" ;;
    esac
    [ -d /run/systemd/system ] || die "systemd is not running here: the service needs it (see README.md for Docker)"
    command -v apt-get > /dev/null 2>&1 || die "apt-get not found"
}

check_value() {                        # $1: the name, $2: the value; systemd reads one line in single quotes
    case "$2" in
        *"'"*) die "$1 must not contain a single quote" ;;
    esac
    case "$2" in
        *"
"*) die "$1 must be on one line" ;;
    esac
}

env_has() {                            # $1: a key: is there a line for it in the settings file?
    [ -f "$ENVFILE" ] && grep -q "^$1=" "$ENVFILE"
}

env_get() {                            # $1: a key: its value, without the single quotes this script writes
    [ -f "$ENVFILE" ] || return 0
    sed -n "s/^$1=//p" "$ENVFILE" | tail -n 1 | sed "s/^'//; s/'\$//"
}

gen_hex() {
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n'     # 48 hex characters
}

ask_password() {
    printf 'PASSWORD for the page, at least 8 characters (empty to make one): ' >&2
    stty -echo 2>/dev/null || true
    read -r pw || pw=""
    stty echo 2>/dev/null || true
    printf '\n' >&2
}

plan_server() {
    if env_has SERVER || env_has LISTEN; then
        die "$ENVFILE is an agent's settings (SERVER or LISTEN): this machine is an agent, so it cannot be a server too"
    fi
    if env_has PASSWORD; then
        keep_password=1
        return
    fi
    pw="${PASSWORD:-}"
    if [ -z "$pw" ] && [ -t 0 ]; then
        ask_password
    fi
    if [ -z "$pw" ]; then
        pw=$(gen_hex)
        made_password=1
    else
        [ "${#pw}" -ge 8 ] || die "PASSWORD needs at least 8 characters"
        [ "$pw" != "change-me" ] || die "change-me is the sample password: choose another"
    fi
    check_value PASSWORD "$pw"
}

plan_agent() {
    if env_has PASSWORD; then
        die "$ENVFILE holds a PASSWORD: this machine is a server, and an agent needs a machine of its own"
    fi
    tok="${TOKEN:-}"
    if [ -z "$tok" ]; then
        tok=$(env_get TOKEN)               # an earlier run's token, when none is given now
    fi
    [ "${#tok}" -ge 16 ] || die "an agent needs TOKEN (16 characters or more): the token the server lists in AGENTS"
    case "$tok" in
        paste-*) die "TOKEN is the sample from the example files: use the real one" ;;
    esac
    check_value TOKEN "$tok"
    if [ -n "$server" ] && [ -n "$listen" ]; then
        die "give --server or --listen, not both"
    fi
    if [ -n "$server" ]; then
        case "$server" in
            http://*|https://*) ;;
            *) die "--server must start with http:// or https://" ;;
        esac
        check_value SERVER "$server"
        link_key="SERVER"; link_val="$server"
    elif [ -n "$listen" ]; then
        case "$listen" in
            *:*) ;;
            *) die "--listen must be HOST:PORT, for example 0.0.0.0:8100" ;;
        esac
        check_value LISTEN "$listen"
        link_key="LISTEN"; link_val="$listen"
    elif env_has SERVER; then
        link_key="SERVER"; link_val=$(env_get SERVER)
    elif env_has LISTEN; then
        link_key="LISTEN"; link_val=$(env_get LISTEN)
    else
        die "an agent needs --server URL (it sends its rounds) or --listen HOST:PORT (the server fetches them)"
    fi
    if [ -n "$name" ]; then
        check_value NAME "$name"
    fi
}

check_version() {
    if [ -n "$version" ]; then
        case "$version" in
            v*) ;;
            *) version="v$version" ;;
        esac
        case "$version" in
            v[0-9]*.[0-9]*.[0-9]*) ;;
            *) die "not a release version: $version (use a version such as 0.18.0)" ;;
        esac
    fi
}

# ---------- changes ----------

install_packages() {
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates python3 fping mtr-tiny > /dev/null
}

fetch_source() {                       # sets SRC to a directory holding this release's files
    if [ -n "${SMOKETRACE_SRC:-}" ]; then
        SRC="$SMOKETRACE_SRC"
    else
        TMP=$(mktemp -d)
        tag="$version"
        if [ -z "$tag" ]; then
            url=$(curl --proto '=https' --tlsv1.2 -fsSIL -o /dev/null -w '%{url_effective}' \
                "https://github.com/$REPO/releases/latest") || die "could not reach github.com for the latest release"
            tag="${url##*/}"
            case "$tag" in
                v[0-9]*.[0-9]*.[0-9]*) ;;
                *) die "no release found (got $tag)" ;;
            esac
        fi
        curl --proto '=https' --tlsv1.2 --proto-redir '=https' -fsSL -o "$TMP/smoketrace.tar.gz" \
            "https://github.com/$REPO/archive/refs/tags/$tag.tar.gz" || die "could not download release $tag"
        tar -xzf "$TMP/smoketrace.tar.gz" -C "$TMP"
        set -- "$TMP"/*/
        SRC="${1%/}"
        printf 'downloaded release %s\n' "$tag"
    fi
    [ -f "$SRC/smoketrace.py" ] && [ -f "$SRC/index.html" ] && [ -f "$SRC/smoketrace.service" ] && [ -d "$SRC/fonts" ] \
        && [ -f "$SRC/targets.ini" ] || die "the source has no smoketrace files: $SRC"
}

install_program() {
    install -d -m 755 "$PREFIX" "$PREFIX/fonts"
    install -m 644 "$SRC/smoketrace.py" "$SRC/index.html" "$PREFIX/"
    # the example the first start writes to $DATA; one that is already here may be yours, so it stays
    [ -f "$PREFIX/targets.ini" ] || install -m 644 "$SRC/targets.ini" "$PREFIX/"
    cp -R "$SRC/fonts/." "$PREFIX/fonts/"
    chmod -R a+rX "$PREFIX"
}

install_unit() {
    if [ -f "$UNIT" ] && ! cmp -s "$UNIT" "$SRC/smoketrace.service"; then
        kept="$UNIT.bak"
        [ ! -e "$kept" ] || kept="$UNIT.bak.$(date +%s)"
        mv -f "$UNIT" "$kept"
        printf 'your earlier %s differed from this release: kept as %s, compare the two\n' "$UNIT" "$kept"
    fi
    install -m 644 "$SRC/smoketrace.service" "$UNIT"
}

update_env() {                         # $1: keys to replace; then the lines to add
    drop="$1"; shift
    umask 077
    new="$ENVFILE.new"
    : > "$new"
    if [ -f "$ENVFILE" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            key="${line%%=*}"
            case " $drop " in
                *" $key "*) continue ;;
            esac
            printf '%s\n' "$line" >> "$new"
        done < "$ENVFILE"
    fi
    for line in "$@"; do
        printf '%s\n' "$line" >> "$new"
    done
    chmod 600 "$new"
    mv -f "$new" "$ENVFILE"
}

start_service() {
    systemctl daemon-reload
    systemctl enable smoketrace > /dev/null 2>&1
    systemctl restart smoketrace
    sleep 2
    systemctl is-active --quiet smoketrace || die "the service did not start: journalctl -u smoketrace -n 30"
}

configure_server() {
    if [ "${keep_password:-0}" = 1 ]; then
        chmod 600 "$ENVFILE"
        printf 'kept the PASSWORD and the other settings in %s\n' "$ENVFILE"
    else
        update_env "" "PASSWORD='$pw'"
        if [ "${made_password:-0}" = 1 ]; then
            printf 'made a PASSWORD and wrote it to %s (read it with: sudo cat %s)\n' "$ENVFILE" "$ENVFILE"
        fi
    fi
    start_service
    printf 'smoketrace is running at http://127.0.0.1:8099, this computer only.\n'
    printf 'To open it to your network: sudo systemctl edit smoketrace, add under [Service]:\n'
    printf '  Environment=BIND=0.0.0.0\n'
    printf 'then sudo systemctl restart smoketrace. Sign in with the PASSWORD in %s\n' "$ENVFILE"
}

configure_agent() {
    drop="SERVER LISTEN TOKEN"
    add="$link_key='$link_val'"
    if [ -n "$name" ]; then
        drop="$drop NAME"
    fi
    if [ -n "$name" ]; then
        update_env "$drop" "$add" "TOKEN='$tok'" "NAME='$name'"
    else
        update_env "$drop" "$add" "TOKEN='$tok'"
    fi
    start_service
    if [ "$link_key" = SERVER ]; then
        printf 'the agent is running and sends its rounds to %s\n' "$link_val"
    else
        printf 'the agent is running and listens on %s for the server to fetch from\n' "$link_val"
    fi
    printf 'The site must also be in the server AGENTS setting, with this same token.\n'
}

uninstall() {
    systemctl disable --now smoketrace > /dev/null 2>&1 || true
    rm -f "$UNIT"
    systemctl daemon-reload
    rm -rf "$PREFIX"
    printf 'removed the program (%s) and the service.\n' "$PREFIX"
    printf 'kept the data in %s and the settings in %s; delete them yourself if you no longer need them.\n' "$DATA" "$ENVFILE"
}

# ---------- main ----------

mode=server; server=""; listen=""; name=""; version=""; action=install
while [ "$#" -gt 0 ]; do
    case "$1" in
        --agent) mode=agent ;;
        --server) server="${2:?--server needs a URL}"; shift ;;
        --listen) listen="${2:?--listen needs HOST:PORT}"; shift ;;
        --name) name="${2:?--name needs a name}"; shift ;;
        --token) TOKEN="${2:?--token needs a value}"; shift ;;
        --uninstall) action=uninstall ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option: $1 (see sh install.sh --help)" ;;
        *) version="$1" ;;
    esac
    shift
done

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

check_system
if [ "$action" = uninstall ]; then
    uninstall
    exit 0
fi
check_version
if [ "$mode" = agent ]; then
    plan_agent
else
    plan_server
fi

install_packages
fetch_source
install_program
install_unit
if [ "$mode" = agent ]; then
    configure_agent
else
    configure_server
fi
