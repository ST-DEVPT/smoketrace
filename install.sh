#!/bin/sh
# install.sh: smoketrace as a systemd service on Debian or Ubuntu, from a release of ST-DEVPT/smoketrace.
#
#   sudo sh install.sh [VERSION]                   the server; VERSION such as 0.18.0 (default: the latest release)
#   sudo env TOKEN=... sh install.sh --agent --server URL [--name NAME] [VERSION]
#   sudo env TOKEN=... sh install.sh --agent --listen HOST:PORT [--name NAME] [VERSION]
#   sudo sh install.sh --uninstall                 removes the program and the service; keeps the data
#
# The server asks for PASSWORD (or makes one) and writes it to /etc/smoketrace.env, readable by root only. The
# agent takes its TOKEN from the environment, so it stays out of the process list; --token works too.
# The archive comes over https from github.com and is unpacked, never piped into a shell. Running it twice is safe.
# SMOKETRACE_SRC=<directory> installs from that directory instead (for tests, no download).
set -eu

REPO="ST-DEVPT/smoketrace"
PREFIX="/opt/smoketrace"
UNIT="/etc/systemd/system/smoketrace.service"
ENVFILE="/etc/smoketrace.env"
DATA="/var/lib/smoketrace"

die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
}

# ---------- what this machine is ----------

check_system() {
    [ "$(id -u)" -eq 0 ] || die "run it as root, for example: sudo sh install.sh"
    [ -r /etc/os-release ] || die "this needs Debian or Ubuntu (no /etc/os-release)"
    # shellcheck disable=SC1091
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *" debian "*|*" ubuntu "*) ;;
        *) die "this installer is for Debian and Ubuntu, not ${PRETTY_NAME:-this system}; see README.md for Docker" ;;
    esac
    [ -d /run/systemd/system ] || die "systemd is not running here: the service needs it (see README.md for Docker)"
    command -v apt-get > /dev/null 2>&1 || die "apt-get not found"
}

# ---------- values ----------

gen_hex() {
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n'     # 48 hex characters
}

no_newline() {
    case "$1" in
        *"
"*) die "$2 must be on one line" ;;
    esac
}

# ---------- files ----------

fetch_source() {
    # $1: a release tag (such as v0.18.0) or empty for the latest release; sets SRC to the unpacked tree
    if [ -n "${SMOKETRACE_SRC:-}" ]; then
        [ -f "$SMOKETRACE_SRC/smoketrace.py" ] || die "SMOKETRACE_SRC has no smoketrace.py"
        SRC="$SMOKETRACE_SRC"
        return
    fi
    tag="$1"
    if [ -z "$tag" ]; then
        tag=$(curl -fsSIL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
        tag="${tag##*/}"
    fi
    case "$tag" in
        v[0-9]*.[0-9]*.[0-9]*) ;;
        *) die "not a release tag: $tag (use a version such as 0.18.0)" ;;
    esac
    TMP=$(mktemp -d)
    curl -fsSL -o "$TMP/smoketrace.tar.gz" "https://github.com/$REPO/archive/refs/tags/$tag.tar.gz" \
        || die "could not download release $tag"
    tar -xzf "$TMP/smoketrace.tar.gz" -C "$TMP"
    set -- "$TMP"/*/
    [ -f "$1smoketrace.py" ] || die "release $tag has no smoketrace.py"
    SRC="${1%/}"
    printf 'downloaded release %s\n' "$tag"
}

install_files() {
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 fping mtr-tiny > /dev/null
    install -d -m 755 "$PREFIX" "$PREFIX/fonts"
    install -m 644 "$SRC/smoketrace.py" "$SRC/index.html" "$PREFIX/"
    cp -R "$SRC/fonts/." "$PREFIX/fonts/"
    chmod -R a+rX "$PREFIX"
    install -m 644 "$SRC/smoketrace.service" "$UNIT"
}

write_env() {
    # $1: the new file's content; an existing file is replaced atomically and always ends up mode 600
    umask 077
    printf '%s\n' "$1" > "$ENVFILE.new"
    chmod 600 "$ENVFILE.new"
    mv -f "$ENVFILE.new" "$ENVFILE"
}

start_service() {
    systemctl daemon-reload
    systemctl enable smoketrace > /dev/null 2>&1
    systemctl restart smoketrace
    sleep 2
    systemctl is-active --quiet smoketrace || die "the service did not start: journalctl -u smoketrace -n 30"
}

cleanup() {
    [ -n "${TMP:-}" ] && rm -rf "$TMP"
    return 0
}

# ---------- modes ----------

install_server() {
    pw="${PASSWORD:-}"
    if [ -f "$ENVFILE" ] && grep -q '^PASSWORD=' "$ENVFILE"; then
        printf 'keeping the PASSWORD already in %s\n' "$ENVFILE"
        chmod 600 "$ENVFILE"
    else
        if [ -z "$pw" ] && [ -t 0 ]; then
            printf 'PASSWORD for the page, at least 8 characters (empty to make one): ' >&2
            stty -echo 2>/dev/null || true
            read -r pw || pw=""
            stty echo 2>/dev/null || true
            printf '\n' >&2
        fi
        if [ -z "$pw" ]; then
            pw=$(gen_hex)
            generated=1
        fi
        no_newline "$pw" "PASSWORD"
        [ "${#pw}" -ge 8 ] || die "PASSWORD needs at least 8 characters"
        [ "$pw" != "change-me" ] || die "change-me is the sample password: choose another"
        write_env "PASSWORD=$pw"
        if [ "${generated:-0}" = 1 ]; then
            printf 'made a PASSWORD and wrote it to %s (read it there with: sudo cat %s)\n' "$ENVFILE" "$ENVFILE"
        fi
    fi
    start_service
    printf 'smoketrace is running on 127.0.0.1:8099, this computer only.\n'
    printf 'To open it to your network, run: sudo systemctl edit smoketrace  (add BIND=0.0.0.0 under [Service])\n'
    printf 'Sign in at http://127.0.0.1:8099 with the PASSWORD in %s\n' "$ENVFILE"
}

install_agent() {
    token="${TOKEN:-}"
    [ "${#token}" -ge 16 ] || die "TOKEN must be set in the environment (16 characters or more): the token the server lists in AGENTS"
    case "$token" in paste-*) die "TOKEN is the sample from the example files: use the real one" ;; esac
    no_newline "$token" "TOKEN"
    if [ -n "$server" ]; then
        case "$server" in http://*|https://*) ;; *) die "--server must start with http:// or https://" ;; esac
        link="SERVER=$server"
    else
        [ -n "$listen" ] || die "an agent needs --server URL (it sends its rounds) or --listen HOST:PORT (the server fetches them)"
        link="LISTEN=$listen"
    fi
    if [ -f "$ENVFILE" ] && grep -q '^PASSWORD=' "$ENVFILE"; then
        die "$ENVFILE holds a PASSWORD, so this machine is a server: an agent needs a machine of its own"
    fi
    content="$link
TOKEN=$token"
    if [ -n "$name" ]; then
        no_newline "$name" "--name"
        content="$content
NAME=$name"
    fi
    write_env "$content"
    start_service
    if [ -n "$server" ]; then
        printf 'the agent is running and sends its rounds to %s\n' "$server"
    else
        printf 'the agent is running and listens on %s for the server to fetch from\n' "$listen"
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
check_system
if [ "$action" = uninstall ]; then
    uninstall
    exit 0
fi
fetch_source "$version"
install_files
if [ "$mode" = agent ]; then
    install_agent
else
    install_server
fi
