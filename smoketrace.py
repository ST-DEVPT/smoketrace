#!/usr/bin/env python3
"""smoketrace: SmokePing-style latency plus an mtr traceroute every round, per target, in one stdlib-only process.

  python3 smoketrace.py                                 server: probes, stores, alerts, serves the dashboard
  python3 smoketrace.py --agent https://server:8099 --token T
                                                        agent that pushes its rounds to the server
  python3 smoketrace.py --listen 0.0.0.0:8100 --token T
                                                        agent the server pulls from (when it cannot reach the server)
  python3 smoketrace.py --import-rrd /var/lib/smokeping --smokeping /etc/smokeping/config
                                                        one-off: SmokePing's RRD history into the database
  python3 smoketrace.py --demo                          synthetic data, any OS, no probes
  DB=mariadb://user:password@host/smoketrace python3 smoketrace.py
                                                        the history in MariaDB instead of SQLite (needs PyMySQL)

Every flag also reads an environment variable; README.md lists them.
"""
import argparse
import gzip
import http.client
import base64
import bisect
import configparser
import functools
import hashlib
import hmac
import ipaddress
import itertools
import json
import math
import os
import random
import re
import shutil
import signal
import socket
import sqlite3
import statistics
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from collections import Counter, OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from operator import itemgetter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import randbelow
from urllib.parse import parse_qs, unquote, urlparse

VERSION = "0.18.0"         # the top of CHANGELOG.md says the same; a test checks
HERE = Path(__file__).resolve().parent
STEP = DEFAULT_STEP = 300   # seconds per round (SmokePing default); SmokePing's *** Database *** can change it
PINGS = DEFAULT_PINGS = 20  # pings per round (SmokePing default); likewise
MTR_CYCLES = 10
TRACE_PARALLEL = 16         # mtr at once at most: each raw socket sees every ICMP reply of the others (CPU ~ n²)
TRACE_STEP = None           # seconds between two traceroutes of a target (TRACE_STEP); None: every round
STEP_ENV = None             # STEP from the environment: wins over SmokePing's *** Database *** step
RETENTION_DAYS = 30         # ponytail: raw rows, no RRD consolidation; ~1 KB per trace, a few GB at 500 targets
LOSS_WARN, LOSS_CRIT = 10.0, 20.0       # % lost in the last round: 2 of 20 pings warn, 4 are critical; per target too
LAT_FACTOR, LAT_MARGIN = 1.5, 10.0      # warn when median > 24 h baseline * 1.5 + 10 ms
MAX_POINTS = 600            # chart points per request; longer ranges are bucketed
RANGES = (3 * 3600, 86400, 7 * 86400, RETENTION_DAYS * 86400)
AGENT_BACKLOG = 288         # rounds an agent keeps while the server is unreachable (one day)
PULL_BATCH = 24             # rounds per pull; the server pulls again while an agent has more
MAX_PUSH = 8 << 20          # bytes per pushed round (a round is about 1 MB; 8 MB leaves room for a long trace)
ALERT_QUEUE = 200            # alerts waiting for their channels; when full, the oldest one that is not "down" goes
ALERT_ROUNDS = 2            # a new status or route must hold this many rounds before it is alerted
SESSION_DAYS = 30
PROBES = ("icmp", "tcp", "dns")
STATUS_CODE = {"ok": 0, "warn": 1, "crit": 2, "down": 3, "stale": 4}
# no leading "-": a host must never parse as a probe option; IPv6 literals start with ":" or a digit
HOST_RE = re.compile(r"[A-Za-z0-9_:][A-Za-z0-9_.:-]{0,252}")
NAME_RE = re.compile(r"(?!all$)[A-Za-z0-9][A-Za-z0-9_-]{0,31}")   # site names, case kept; `all` is every site's board
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,199}")
LOOKUP_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")
IP_RE = re.compile(r"[0-9A-Fa-f.:]{2,45}")
ASN_RE = re.compile(r"AS\d{1,10}")

# set by main() from the environment
PASSWORD = METRICS_TOKEN = PUBLIC_URL = None
ASN_LOOKUP = True
RDNS = True                 # reverse DNS names for the hops (RDNS=0, or ASN=0: none are asked)
PTR_RE = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
UPDATE_CHECK = True         # ask GitHub every 6 h whether a newer release is out (UPDATE_CHECK=0: never)
UPDATE_URL = UPDATE_TOKEN = None    # an updater's webhook the page's Update button calls (Portainer, Komodo, ...)
REPO = "ST-DEVPT/smoketrace"
VERSION_RE = re.compile(r"\d{1,4}\.\d{1,5}\.\d{1,6}")


def log(msg):
    print(time.strftime("%F %T"), msg, file=sys.stderr, flush=True)


# ---------- targets ----------

def slug(s):
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()   # "Serviços" -> "servicos"
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def target_id(group, name):
    """The id of a target: its slug, or a hash when the name has no ASCII letters or digits (東京 -> t-xxxxxxxxxx).
    Only names that could not be an id before change; every id that worked stays as it was."""
    s = f"{group}-{name}"
    return slug(s)[:200].strip("-") or "t-" + hashlib.sha1(s.encode()).hexdigest()[:10]


def bad_char(c):
    """Control, format, surrogate and line/paragraph separator characters: they reach the page, logs and alerts as
    text that hides or reorders what it says (bidi overrides, NUL). A zero-width joiner or non-joiner stays: it is
    part of real words in some scripts."""
    return c not in "\u200c\u200d" and unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp")


def has_bad(s):
    return any(bad_char(c) for c in s)


def tidy(s):
    """The text with each such character replaced by a space: what a file with one in it is loaded as."""
    return "".join(" " if bad_char(c) else c for c in s)


def make_target(tid, group, name, host, probe="icmp", port=None, lookup=None, slaves=None, master=True,
                loss_warn=None, loss_crit=None, latency_warn=None, family=None):
    """slaves None: every agent probes it; master: the server's own probe does too. Thresholds None: the defaults.
    family 6: an ICMP target measured over IPv6 (FPing6); None: whatever the system picks."""
    t = {"id": tid, "group": tidy(group), "name": tidy(name), "host": host, "probe": probe, "port": port, "lookup": lookup,
         "slaves": slaves, "master": master, "loss_warn": loss_warn, "loss_crit": loss_crit, "latency_warn": latency_warn,
         "family": family}
    check_target(t)
    return t


def check_target(t):
    """Everything that reaches a probe's command line or socket is checked here, on the server and on agents."""
    if not ID_RE.fullmatch(str(t.get("id"))):
        raise ValueError(f"bad id {t.get('id')!r}")
    if not isinstance(t.get("host"), str) or not HOST_RE.fullmatch(t["host"]):
        raise ValueError(f"invalid host {t.get('host')!r}")
    if t.get("probe") not in PROBES:
        raise ValueError(f"unknown probe {t.get('probe')!r}")
    if t.get("family") not in (None, 6) or (t.get("family") and t["probe"] != "icmp"):
        raise ValueError(f"bad family {t.get('family')!r}")
    if t["probe"] == "tcp" and not (type(t.get("port")) is int and 1 <= t["port"] <= 65535):
        raise ValueError(f"bad TCP port {t.get('port')!r}")
    if t["probe"] == "dns" and not (isinstance(t.get("lookup"), str) and LOOKUP_RE.fullmatch(t["lookup"])):
        raise ValueError(f"bad DNS lookup {t.get('lookup')!r}")
    return t


def duration(value, name):
    """`180`, `180s`, `3m` or `1h` -> seconds; SystemExit names the variable when it is not one."""
    m = re.fullmatch(r"\s*(\d+)\s*([smh]?)\s*", str(value).lower())
    if not m:
        raise SystemExit(f"{name}={value!r}: seconds, or a number with s, m or h (180, 3m, 1h)")
    return int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[m[2]]


def parse_host(value):
    """`host`, `icmp6://host` (IPv6 only), `tcp://host:port` or `dns://server/name` -> probe fields. IPv6 literals
    may be in [brackets]; the bracket-less form is only for ICMP and DNS, where no port follows."""
    v = value.strip()
    if v.startswith("tcp://"):
        host, _, port = v[6:].rpartition(":")
        return {"host": host.strip("[]"), "probe": "tcp", "port": int(port) if port.isdecimal() else None}
    if v.startswith("dns://"):
        host, _, name = v[6:].partition("/")
        return {"host": host.strip("[]"), "probe": "dns", "lookup": name or "example.com"}
    if v.startswith("icmp6://"):
        return {"host": v[8:].strip("[]"), "probe": "icmp", "family": 6}
    return {"host": v.strip("[]"), "probe": "icmp"}


def load_targets(path):
    """INI file: [Group] sections, one `Name = host` per line (or tcp://host:port, dns://server/name)."""
    cp = configparser.ConfigParser(delimiters=("=",), inline_comment_prefixes=("#", ";"), interpolation=None)
    cp.optionxform = str
    try:
        found = cp.read(path, encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError) as e:     # a typo must not escape as a traceback every round
        raise SystemExit(f"{path}: {e}")
    if not found:
        raise SystemExit(f"no targets file: {path}")
    targets, seen = [], set()
    for group in cp.sections():
        for name, value in cp[group].items():
            tid = target_id(group, name)
            try:
                t = make_target(tid, group, name, **parse_host(value))
            except ValueError as e:
                raise SystemExit(f"{path}: {group}/{name}: {e}")
            if tid in seen:          # two names that slug alike ("東京" and "大阪"): the later one gets a hash suffix
                tid = f"{tid[:193]}-{hashlib.sha1(f'{group}-{name}'.encode()).hexdigest()[:6]}"
                t["id"] = tid
            seen.add(tid)
            targets.append(t)
    return targets


def address(t):
    """A target's address as it is written: host, icmp6://host, tcp://host:port or dns://server/name."""
    if t["probe"] == "tcp":
        return f"tcp://{'[' + t['host'] + ']' if ':' in t['host'] else t['host']}:{t['port']}"
    if t["probe"] == "dns":
        return f"dns://{t['host']}/{t['lookup']}"
    return f"icmp6://{t['host']}" if t.get("family") == 6 else t["host"]


EDITABLE = ("group", "name", "address", "slaves", "master", "loss_warn", "loss_crit", "latency_warn")


def target_from(d, tid, strict=True):
    """A target from the page's fields (or a targets.json entry); ValueError names the field that is wrong.
    strict=False keeps the label rules off: a targets.json written before they existed still loads."""
    group, name = str(d.get("group") or "").strip(), str(d.get("name") or "").strip()
    if not group or (strict and (len(group) > 120 or any(c in group for c in "[]\n\r"))):
        raise ValueError("group: a name without [ ] or line breaks, up to 120 characters")
    if not name or (strict and (len(name) > 120 or any(c in name for c in "=\n\r"))):
        raise ValueError("name: a name without = or line breaks, up to 120 characters")
    for field, value in (("group", group), ("name", name)):
        if strict and has_bad(value):
            raise ValueError(f"{field}: no control or format characters (a NUL, a tab or a bidi mark such as U+202E)")
    slaves = d.get("slaves")
    if slaves is not None and not (isinstance(slaves, list) and all(isinstance(x, str) and NAME_RE.fullmatch(x) for x in slaves)):
        raise ValueError("slaves: a list of agent names")
    limits = {}
    for k in ("loss_warn", "loss_crit", "latency_warn"):
        v = d.get(k)
        if v in (None, ""):
            limits[k] = None
        elif isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= (100 if k != "latency_warn" else 60000):
            limits[k] = float(v)
        else:
            raise ValueError(f"{k}: a number" + (" from 0 to 100" if k != "latency_warn" else " of ms"))
    addr = str(d.get("address") or "")
    if strict and re.match(r"tcp://[^\[\]/]*:[^\[\]/]*:", addr):   # tcp://2001:db8::1 would read as port 1
        raise ValueError("address: an IPv6 address in tcp:// goes in brackets, tcp://[2001:db8::1]:443")
    try:
        return make_target(tid, group, name, **parse_host(addr), slaves=slaves,
                           master=d.get("master", True) is not False, **limits)
    except ValueError as e:
        raise ValueError(f"address: {e}")


def load_json_targets(path):
    """targets.json, the list the page edits: {"targets": [{id, group, name, address, ...}], "agents": [...]}.
    -> (targets, the agents it already knew, or None when it predates that list)"""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        targets = [target_from(d, d["id"], strict=False) for d in body["targets"]]
        known = body.get("agents")
        if known is not None and not (isinstance(known, list) and all(isinstance(x, str) for x in known)):
            raise ValueError("agents: a list of agent names")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise SystemExit(f"{path}: {e}")
    if len({t["id"] for t in targets}) != len(targets):
        raise SystemExit(f"{path}: two targets share an id")
    return targets, known


def save_json_targets(path, targets, agents=()):
    """Written whole and swapped in, so a reader never sees half a file. `agents`: the agents it has seen, so one
    added later is told apart from one taken off a target on purpose."""
    body = {"targets": [{"id": t["id"], **{k: (address(t) if k == "address" else t[k]) for k in EDITABLE}} for t in targets],
            "agents": sorted(set(agents))}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def edit_targets(targets, op, d):
    """-> the new list. Ids stay with their targets through renames and moves, so their history stays too."""
    out = list(targets)
    i = next((k for k, t in enumerate(out) if t["id"] == d.get("id")), None)
    if op == "delete":
        if i is None:
            raise ValueError("id: no such target")
        del out[i]
        return out
    if op != "save":
        raise ValueError("op: save or delete")
    if d.get("id") and i is None:
        raise ValueError("id: no such target")
    tid = out[i]["id"] if i is not None else target_id(str(d.get("group")), str(d.get("name")))
    taken = {t["id"] for k, t in enumerate(out) if k != i}
    base, n = tid, 2
    while tid in taken:                    # a new target never takes an old one's id (nor its history)
        tid, n = f"{base}-{n}", n + 1
    t = target_from(d, tid)
    if t["loss_warn"] is not None and t["loss_crit"] is not None and t["loss_warn"] > t["loss_crit"]:
        raise ValueError("loss_warn: must not be above loss_crit")    # a warning above the critical level never shows
    if any((x["group"], x["name"]) == (t["group"], t["name"]) for k, x in enumerate(out) if k != i):
        raise ValueError("name: this group already has a target with that name")
    if i is None:
        out.append(t)
    else:
        out[i] = t
    return out


def parse_agents(spec, local):
    """"porto=token,office=token@http://office:8100" -> {name: {token, url}}; a url means the server pulls."""
    agents = {}
    for item in filter(None, (s.strip() for s in spec.split(","))):
        name, sep, rest = item.partition("=")
        token, _, url = rest.partition("@")
        if not sep or not NAME_RE.fullmatch(name) or name == local:
            raise SystemExit(f"AGENTS: {name!r} must be a name of letters, digits, _ and - other than {local!r}")
        if len(token) < 16:
            raise SystemExit(f"AGENTS: the token for {name!r} must be at least 16 characters")
        if token.startswith("paste-"):
            raise SystemExit(f"AGENTS: the token for {name!r} is the sample from the example files: make your own")
        if url and not url.startswith(("http://", "https://")):
            raise SystemExit(f"AGENTS: the address of {name!r} must start with http:// or https://")
        agents[name] = {"token": token, "url": url or None}
    return agents


# ---------- SmokePing's config ----------

SECTION_RE = re.compile(r"\*\*\*\s*(\w+)\s*\*\*\*")
NODE_RE = re.compile(r"(\++)\s*(.+)")     # a node name may hold spaces: a line that fails here would take the next host
PROBE_KINDS = {"FPing": "icmp", "FPing6": "icmp", "TCPPing": "tcp", "DNS": "dns"}
INHERITED = ("probe", "slaves", "nomasterpoll", "port", "lookup", "loss_warn", "loss_crit", "latency_warn")


SECTION_FILES = ("General", "Database", "Probes", "Slaves", "Targets")   # split layouts (Debian, linuxserver)
SMOKEPING_ROOTS = ("/etc/smokeping", "/config", "/usr/local/etc/smokeping", "/opt/smokeping")   # includes may live here


def locate(path, base):
    """A path from SmokePing's config, found here. Paths are often absolute for the machine or container SmokePing
    ran in (/etc/smokeping/..., /config/...); when one is not here, try it under the folder the config is in,
    dropping leading parts: /config/target/dns.conf -> <base>/target/dns.conf."""
    rooted = str(path).startswith(("/", "\\"))           # absolute for a Linux SmokePing, wherever we run
    path = Path(path)
    if not (path.is_absolute() or rooted):
        return base / path
    if path.exists():
        return path
    parts = path.parts[1:]
    for i in range(len(parts)):
        candidate = base.joinpath(*parts[i:])
        if candidate.exists():
            return candidate
    return path


def smokeping_main(path):
    """SMOKEPING_CONFIG may be the main file or the folder: its `config` file, or the split files themselves."""
    path = Path(path)
    if not path.is_dir():
        return path, None
    if (path / "config").is_file():
        return path / "config", None
    found = [f for f in SECTION_FILES if (path / f).is_file()]
    if "Targets" not in found:
        raise SystemExit(f"{path}: no `config` file and no `Targets` file in this folder")
    return None, [path / f for f in found]


def read_file(path, base, depth):
    """Text of a SmokePing file. An include or the secrets file must be a regular file of up to 4 MB under the
    config's folder or a SMOKEPING_ROOTS folder: a path written in the config cannot make us read /dev/zero or
    /etc/passwd. The main config itself (depth 0) is read wherever it is."""
    if depth and path.exists():
        real = path.resolve()
        roots = [base.resolve(), *(Path(r).resolve() for r in SMOKEPING_ROOTS)]
        if not (real.is_file() and real.stat().st_size <= 4 << 20 and any(real.is_relative_to(r) for r in roots)):
            raise OSError("not a regular file of up to 4 MB under the config's folder or a SmokePing folder")
    return path.read_text(encoding="utf-8", errors="replace")


def read_smokeping(path, files, depth=0, base=None, chain=()):
    """The config's lines with every @include expanded; `files` collects each file read (for reloads). Like SmokePing,
    a comment is cut at #, a line ending in \\ continues on the next, and an include is relative to the file that
    names it (the config's own folder is the fallback)."""
    if depth > 10:
        raise SystemExit(f"{path}: @include nested too deep")
    path = Path(path)
    base = base or path.parent
    if path in chain:
        log(f"@include {path} skipped: it includes itself")
        return []
    files.append(path)
    try:
        text = read_file(path, base, depth)
    except OSError as e:
        if depth == 0:
            raise SystemExit(f"cannot read {path}: {e}")
        log(f"@include {path} skipped: {e.strerror or e}")      # one missing include must not stop the rest
        return []
    lines, it = [], iter(text.splitlines())
    for line in it:
        s = re.sub(r"\s*#.*", "", line).strip()
        while s.endswith("\\"):
            s = s[:-1] + " " + re.sub(r"\s*#.*", "", next(it, "")).strip()
        if s.startswith("@include"):
            inc = s[len("@include"):].strip().strip("\"'")
            near = path.parent / inc
            target = near if not inc.startswith(("/", "\\")) and near.exists() else locate(inc, base)
            lines += read_smokeping(target, files, depth + 1, base, chain + (path,))
        else:
            lines.append(s)
    return lines


def read_smokeping_config(path, files):
    """Lines of the whole config: from its main file, or from a folder of split section files."""
    main, parts = smokeping_main(path)
    if main:
        return read_smokeping(main, files), main.parent
    base = parts[0].parent
    return [line for f in parts for line in read_smokeping(f, files, base=base)], base


def parse_smokeping(lines):
    """-> {section: (attributes before the first node, [(level, name, attributes)])}.
    A file with no *** Section *** header is a bare Targets file."""
    secs, cur = {}, None
    for s in lines:
        if not s or s.startswith("#"):
            continue
        m = SECTION_RE.fullmatch(s)
        if m:
            cur = secs.setdefault(m.group(1), ({}, []))
            continue
        if cur is None:
            cur = secs.setdefault("Targets", ({}, []))
        m = NODE_RE.fullmatch(s)
        if m:
            cur[1].append((len(m.group(1)), m.group(2), {}))
            continue
        key, sep, value = s.partition("=")
        if sep:
            (cur[1][-1][2] if cur[1] else cur[0])[key.strip()] = value.strip()
    return secs


def clean(s):
    """A label the target page and targets.json can hold: no [ ] = or line breaks, at most 120 characters."""
    return re.sub(r"[\[\]=\r\n]+", " ", tidy(str(s))).strip()[:120]


def smokeping_targets(secs):
    """Targets with a host and a supported probe; groups from the + / ++ tree; probe settings inherited."""
    probes, parent = {}, None   # probe name -> (kind of probe, its attributes)
    for level, name, attrs in secs.get("Probes", ({}, []))[1]:
        if level == 1:
            parent = name
            probes[name] = (name, attrs)
        elif parent:          # ++FPingFast under +FPing is an FPing, with FPing's settings unless it sets its own
            probes[name] = (parent, {**probes[parent][1], **attrs})
    root, nodes = secs.get("Targets", ({}, []))
    stack = [(0, [], [], {"probe": "FPing", **{k: root[k] for k in INHERITED if k in root}})]
    targets, skipped, seen = [], [], set()
    for level, name, attrs in nodes:
        while stack[-1][0] >= level:
            stack.pop()
        _, path, labels, inherit = stack[-1]
        path, labels = path + [name], labels + [clean(attrs.get("menu") or attrs.get("title") or name) or name]
        inherit = {**inherit, **{k: attrs[k] for k in INHERITED if k in attrs}}
        stack.append((level, path, labels, inherit))
        host = attrs.get("host")
        if not host:
            continue
        where = "/" + "/".join(path)
        kind_name, pattrs = probes.get(inherit["probe"], (inherit["probe"], {}))
        kind = PROBE_KINDS.get(kind_name)
        if host.startswith("/"):
            skipped.append(f"{where} (multi-host graph)")
            continue
        if not kind:
            skipped.append(f"{where} (probe {inherit['probe']})")
            continue
        tid = slug("-".join(path))

        def num(k):      # a limit the page could not use is dropped with a log line; nan fails the range check
            if inherit.get(k) is None:
                return None
            try:
                v = float(inherit[k])
            except ValueError:
                v = None
            if v is None or not 0 <= v <= (60000 if k == "latency_warn" else 100):
                log(f"{where}: {k} = {inherit[k]!r} ignored")
                return None
            return v
        try:
            port = inherit.get("port") or pattrs.get("port") or "80"
            t = make_target(tid, " / ".join(labels[:-1]) or "Targets", labels[-1], host, probe=kind,
                            port=int(port) if kind == "tcp" else None,
                            lookup=(inherit.get("lookup") or pattrs.get("lookup") or "example.com") if kind == "dns" else None,
                            slaves=[x for x in inherit.get("slaves", "").split() if NAME_RE.fullmatch(x)],
                            master=inherit.get("nomasterpoll", "no").lower() not in ("yes", "true", "1"),
                            family=6 if kind_name == "FPing6" else None,
                            loss_warn=num("loss_warn"), loss_crit=num("loss_crit"), latency_warn=num("latency_warn"))
        except ValueError as e:
            skipped.append(f"{where} ({e})")
            continue
        if tid in seen:
            skipped.append(f"{where} (duplicate)")
            continue
        seen.add(tid)
        targets.append(t)
    if skipped:
        log(f"not probed: {', '.join(skipped)}")
    return targets


def smokeping_agents(secs, base, files):
    """*** Slaves *** names with their secrets from the `secrets` file (name:secret per line); `url` = pull mode."""
    root, nodes = secs.get("Slaves", ({}, []))
    slaves = [(n, attrs) for level, n, attrs in nodes if level == 1]
    if not slaves:
        return {}
    path = locate(root.get("secrets", "smokeping_secrets"), base)
    files.append(path)
    try:
        lines = read_file(path, base, 1).splitlines()
    except OSError as e:
        log(f"cannot read the slaves' secrets ({e}): set AGENTS instead")
        return {}
    secrets = dict(line.strip().split(":", 1) for line in lines if ":" in line and not line.lstrip().startswith("#"))
    agents = {}
    for n, attrs in slaves:
        if attrs.get("url") and not attrs["url"].startswith(("http://", "https://")):   # a url that cannot be fetched
            log(f"slave {n!r} ignored: its url must start with http:// or https://")
        elif not NAME_RE.fullmatch(n):
            log(f"slave {n!r} ignored: agent names are letters, digits, _ and -")
        elif not secrets.get(n, "").strip():
            log(f"slave {n!r} ignored: no secret for it in {path}")
        else:
            agents[n] = {"token": secrets[n].strip(), "url": attrs.get("url") or None}
            if len(agents[n]["token"]) < 16:
                log(f"slave {n!r}: its secret is short ({len(agents[n]['token'])} characters); a longer one is safer")
    return agents


def add_new_agents(targets, agents, known):
    """An agent the targets do not know yet probes all of them: it is added to every target that lists its agents
    (a target with no list is probed by every agent already). `known`: the agents seen before, or None for the
    ones some target names. -> the new agents, if a target had to take them"""
    if known is None:
        known = {n for t in targets for n in t["slaves"] or ()}
    new, listed = [n for n in agents if n not in known], [t for t in targets if t["slaves"] is not None]
    for t in listed if new else ():
        t["slaves"] = t["slaves"] + [n for n in new if n not in t["slaves"]]
    return new if listed else []


def default_gateway(route, own=""):
    """The gateway of the default route in the text of /proc/net/route, or None. The lowest metric among the rows
    with destination 0 and the gateway flag wins. None too when that gateway is public (a cloud VPS: its router is
    not one this machine should watch) or when it is Docker's bridge: 172.17.0.1, or an address on the same /16 as
    `own`, this container's address when that is in 172.16.0.0/12 (Docker's default pools)."""
    best = None
    for row in route.splitlines()[1:]:
        f = row.split()
        try:
            if len(f) < 7 or f[1] != "00000000" or not int(f[3], 16) & 2:
                continue
            gw, metric = ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1]), int(f[6])     # little-endian hex
        except ValueError:
            continue
        if gw.is_unspecified:            # a PPP link with gateway 0.0.0.0 has no router to watch
            continue
        if best is None or metric < best[0]:
            best = (metric, gw)
    if best is None or not best[1].is_private:
        return None
    gw = best[1]
    if str(gw) == "172.17.0.1":
        return None
    try:
        own_ip = ipaddress.IPv4Address(own)
    except ValueError:
        return gw
    if own_ip in ipaddress.ip_network("172.16.0.0/12") and gw in ipaddress.ip_network(f"{own}/16", strict=False):
        return None
    return gw


def example_targets(text, route="", own=""):
    """The example targets file with its router set to this machine's default gateway (default_gateway). With no
    usable gateway the [LAN] group goes, so the first start does not watch an address that is not ours."""
    gw = default_gateway(route, own)
    if gw is None:
        return re.sub(r"\[LAN\]\nRouter = 192\.168\.1\.1\n\n?", "", text)
    return text.replace("Router = 192.168.1.1", f"Router = {gw}")


def local_address():
    """This machine's address on its default route. No packet is sent; "" when there is no route."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))     # UDP connect only picks the interface
            return s.getsockname()[0]
    except OSError:
        return ""


def proc_route():
    try:
        return Path("/proc/net/route").read_text(encoding="utf-8")
    except OSError:
        return ""


def load_config(a):
    """-> {targets, agents, step, pings, files}, from SmokePing's config or targets.ini, plus AGENTS."""
    files, step, pings, agents = [], DEFAULT_STEP, DEFAULT_PINGS, {}
    edited = a.targets.with_suffix(".json")       # once targets are edited on the page, they live here
    if a.smokeping:
        lines, base = read_smokeping_config(a.smokeping, files)
        secs = parse_smokeping(lines)
        targets = None if edited.exists() else smokeping_targets(secs)   # its slaves, step and pings still count
        agents = smokeping_agents(secs, base, files)
        db = secs.get("Database", ({}, []))[0]
        try:
            step = int(db.get("step", DEFAULT_STEP))
            pings = int(db.get("pings", DEFAULT_PINGS))
        except ValueError:
            raise SystemExit("*** Database ***: step and pings must be whole numbers")
        if not (60 <= step <= 3600 and 1 <= pings <= 100):
            raise SystemExit("*** Database ***: step must be 60-3600 s and pings 1-100")
    elif not edited.exists():
        if not a.targets.exists() and (HERE / "targets.ini").exists():
            a.targets.write_text(example_targets((HERE / "targets.ini").read_text(encoding="utf-8"), proc_route(),
                                                 local_address()), encoding="utf-8")
            log(f"wrote an example targets file to {a.targets}: put your targets in it")
        targets = load_targets(a.targets)
        files.append(a.targets)
    source, known = "smokeping" if a.smokeping else "ini", None
    if edited.exists():
        (targets, known), source = load_json_targets(edited), "page"
        files.append(edited)
    sp = set(agents)                                   # SmokePing's own slaves: its config already says who probes what
    agents.update(parse_agents(a.agents, a.name))      # AGENTS adds to (or overrides) SmokePing's slaves
    agents.pop(a.name, None)
    if known is not None:
        known = set(known)
    elif source == "smokeping":                        # a slave no target names probes nothing, as in SmokePing
        known = sp | {n for t in targets for n in t["slaves"] or ()}
    new = add_new_agents(targets, agents, known)
    if new:
        log(f"new agent{'s' if len(new) > 1 else ''} {', '.join(new)}: probing all {len(targets)} targets")
    if source == "page" and (new or known is None):    # remember them, so unticking one later sticks
        try:
            save_json_targets(edited, targets, {*(known or ()), *agents})
        except OSError as e:
            log(f"cannot write {edited}: {e}")
    return {"targets": targets, "agents": agents, "step": STEP_ENV or step, "pings": pings, "files": files,
            "source": source, "edited": edited}


def stamp(files):
    return tuple(f.stat().st_mtime_ns if f.exists() else None for f in files)


# ---------- probes ----------

def parse_fping(text):
    """`fping -C` stderr -> {host: [rtt_ms or None, ...]}; other stderr lines are ignored."""
    out = {}
    for line in text.splitlines():
        host, sep, rest = line.partition(" : ")
        if not sep:
            continue
        try:
            out[host.strip()] = [None if v == "-" else float(v) for v in rest.split()]
        except ValueError:
            continue
    return out


def run(cmd, timeout):
    """subprocess.run in a process group of its own: a timeout kills the whole group, so mtr's helpers
    (mtr-packet, the child that looks up AS numbers) go with it instead of piling up until no process or thread
    can start. Every process is waited for here; tini, PID 1 in the image, reaps whatever escapes."""
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                          start_new_session=True) as p:
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL) if hasattr(os, "killpg") else p.kill()   # Windows: no groups
            except OSError:                  # already gone (ProcessLookupError), or not ours to signal
                pass
            try:                             # an escaped helper may hold the pipe open: do not wait for it for ever
                p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def fping_timeout(n_hosts):
    """-i10 spaces every packet 10 ms apart across all hosts, so a round needs at least hosts*pings*10ms."""
    return min(max(PINGS * 3 + 30, n_hosts * PINGS * 0.015 + 30), max(STEP - 10, PINGS * 3 + 30))


def fping(hosts, family=None):
    # Same flags as SmokePing's FPing probe; one fping call covers every ICMP target of one family (-6: IPv6 only).
    hosts = sorted(set(hosts))
    r = run(["fping", *(["-6"] if family == 6 else []), "-C", str(PINGS), "-q", "-B1", "-r1", "-i10", "--", *hosts],
            fping_timeout(len(hosts)))
    out = parse_fping(r.stderr)
    # 0: all answered; 1: some host did not answer; 2: some name did not resolve (both still print their rows).
    # Anything else, or 1 with no rows, is fping failing to run (no raw socket, no network): not "down".
    if r.returncode not in (0, 1, 2) or (r.returncode == 1 and not out):
        raise RuntimeError(r.stderr.strip()[-300:] or f"fping exit {r.returncode}")
    return out


def spaced(n, fn):
    """n samples of fn(), one per second like fping -C; a failure is None."""
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        try:
            fn()
            out.append(round((time.perf_counter() - t0) * 1000, 3))
        except OSError:
            out.append(None)
        time.sleep(max(0.0, 1 - (time.perf_counter() - t0)))
    return out


def tcp_ping(t):
    """Time to open a TCP connection, like SmokePing's TCPPing; the name is resolved once, outside the timing."""
    try:
        fam, _, _, _, addr = socket.getaddrinfo(t["host"], t["port"], type=socket.SOCK_STREAM)[0]
    except (OSError, UnicodeError):          # a label over 63 characters is a UnicodeError, not an OSError
        return [None] * PINGS

    def connect():
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(addr)
    return spaced(PINGS, connect)


def dns_query(server, name, qtype=1, timeout=2.0):
    """One query over UDP -> the response; raises OSError on timeout. Any answer counts, even NXDOMAIN. Replies with
    another id, or from anyone but the server, are ignored; the deadline holds however many of them come."""
    labels = [p.encode() for p in name.strip(".").split(".")]
    if not all(0 < len(p) < 64 for p in labels) or sum(len(p) + 1 for p in labels) > 254:
        raise OSError(f"bad DNS name {name!r}")          # a label over 63 bytes would send a malformed query
    qid = randbelow(65536)                               # unpredictable: a spoofed reply must guess it
    q = (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
         + b"".join(bytes([len(p)]) + p for p in labels) + b"\0" + struct.pack(">HH", qtype, 1))
    fam, _, _, _, addr = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
    end = time.monotonic() + timeout
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.connect(addr)                                  # the kernel drops other senders; a refused port fails at once
        s.send(q)
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            data = s.recv(4096)
            if len(data) >= 12 and data[:2] == q[:2] and data[2] & 0x80:
                return data
    raise TimeoutError("no answer")


def dns_ping(t):
    """Time to an answer from a DNS server, like SmokePing's DNS probe; the server's name is resolved once, outside
    the timing, as TCP targets are."""
    try:
        ip = socket.getaddrinfo(t["host"], 53, type=socket.SOCK_DGRAM)[0][4][0]
    except (OSError, UnicodeError):
        return [None] * PINGS
    return spaced(PINGS, lambda: dns_query(ip, t["lookup"]))


def real_ping(targets, _ts):
    """{target id: rtts}: one fping for every ICMP target, TCP connects and DNS queries in threads."""
    icmp = [t for t in targets if t["probe"] == "icmp"]
    out, failed = {}, None
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {t["id"]: pool.submit(tcp_ping if t["probe"] == "tcp" else dns_ping, t)
                for t in targets if t["probe"] != "icmp"}
        for family in (None, 6):           # one fping per address family: FPing6 must not be measured over IPv4
            group = [t for t in icmp if (t.get("family") == 6) == (family == 6)]
            if not group:
                continue
            try:
                by_host = fping([t["host"] for t in group], family)
                out.update({t["id"]: by_host.get(t["host"]) or [None] * PINGS for t in group})
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:      # fping missing, killed or late: TCP and DNS still count
                log(f"fping failed: {e}")
                failed = e
        if failed and not futs and not out:
            raise failed
        for tid, f in futs.items():
            try:
                out[tid] = f.result()
            except Exception as e:      # one bad target leaves a gap for itself; the others keep their numbers
                log(f"{tid}: probe failed: {e}")
    return out


def parse_mtr(text):
    """`mtr --json` -> [{ttl, ip, asn, loss, avg, best, wrst, sd}]; silent hops ("???") get ip None."""
    hops = []
    for h in json.loads(text)["report"]["hubs"]:
        ip = None if h["host"] == "???" else h["host"]
        loss = float(h["Loss%"])
        live = ip is not None and loss < 100
        asn = str(h.get("ASN", ""))
        hops.append({"ttl": int(h["count"]), "ip": ip, "asn": asn if ASN_RE.fullmatch(asn) else None, "loss": loss,
                     **{k: round(float(h[src]), 3) if live else None
                        for k, src in (("avg", "Avg"), ("best", "Best"), ("wrst", "Wrst"), ("sd", "StDev"))}})
    return hops


def mtr_command(t):
    cmd = ["mtr", "--json", "-n", "-c", str(MTR_CYCLES), *(["-6"] if t.get("family") == 6 else [])]
    if ASN_LOOKUP:
        cmd.append("-z")                     # the AS of every hop (asks origin.asn.cymru.com over DNS)
    if t["probe"] == "tcp":
        cmd += ["-T", "-P", str(t["port"])]  # the same port the latency is measured on
    elif t["probe"] == "dns":
        # TCP to port 53: a UDP probe gets no answer from a DNS server (the port is open, the payload is not
        # a query), so the trace would end in silence; every DNS server must answer on TCP 53 too (RFC 7766)
        cmd += ["-T", "-P", "53"]
    return cmd + ["--", t["host"]]


def mtr(t, _ts):
    # ponytail: mtr cannot pin a flow (its --localport gets no UDP answers back); ECMP shows as routes taking turns
    r = run(mtr_command(t), MTR_CYCLES * 4 + 60)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"mtr exit {r.returncode}")
    hops = parse_mtr(r.stdout)
    if not hops:
        raise RuntimeError("mtr answered with no hops")
    return hops


def summarize(rtts):
    """-> (median, loss %, jitter, sorted replies). Jitter = mean |delta| between consecutive replies."""
    seq = [r for r in rtts if r is not None]
    loss = 100.0 * (len(rtts) - len(seq)) / len(rtts) if rtts else 100.0
    med = statistics.median(seq) if seq else None
    jit = statistics.fmean(abs(a - b) for a, b in zip(seq, seq[1:])) if len(seq) > 1 else None
    return med, loss, jit, sorted(seq)


def trace_workers(n_traces):
    """mtr runs at least MTR_CYCLES seconds (one cycle a second, more for silent hops): enough of them in
    parallel that the round's traces fit in two thirds of the step, from 4 up to TRACE_PARALLEL at once."""
    return min(TRACE_PARALLEL, max(4, math.ceil(n_traces * (MTR_CYCLES + 5) / (STEP * 2 / 3))))


def trace_capacity():
    """Traces that fit in one round with TRACE_PARALLEL mtr at once."""
    return max(1, int(TRACE_PARALLEL * (STEP * 2 / 3) // (MTR_CYCLES + 5)))


def trace_rounds():
    """Rounds between two traceroutes of a target that TRACE_STEP asks for (1: every round)."""
    return max(1, round(TRACE_STEP / STEP)) if TRACE_STEP else 1


def trace_plan(targets, ts, lossy=(), turn=None):
    """The targets traced this round: all of them when they fit and TRACE_STEP asks for no fewer, else each in
    turn every k rounds, plus (in the room left) those that started losing packets in the last round, where a
    traceroute says the most. `turn` counts rounds; the default is the step's number, which skips a slot
    whenever a round takes two steps (every second round then traces the same half of the targets)."""
    room = trace_capacity()
    k = max(trace_rounds(), math.ceil(len(targets) / max(1, room * 3 // 4)) if len(targets) > room else 1)
    if k == 1:
        return targets
    ordered = sorted(targets, key=lambda t: t["id"])
    plan = ordered[(ts // STEP if turn is None else turn) % k::k]
    ids = {t["id"] for t in plan}
    return plan + [t for t in ordered if t["id"] in lossy and t["id"] not in ids][:room - len(plan)]


def lost(pings):
    """Targets that lost at least one ping this round."""
    return {tid for tid, rtts in (pings or {}).items() if None in rtts}


class Lossy:
    """The targets that started losing pings last round: traced the next one out of turn. One that loses pings
    every round (a router that rate-limits ICMP) is traced when it starts, then in its turn like the rest."""
    def __init__(self):
        self.before, self.fresh = set(), set()

    def update(self, pings):
        """A round without numbers (None) changes nothing: its targets keep the state they had."""
        pings = pings or {}
        now = lost(pings)
        self.fresh, self.before = now - self.before, (self.before - set(pings)) | now


# turns taken, from the clock's own number so that a restart does not begin with the same slice every time
ROUNDS = itertools.count(int(time.time()) // STEP)     # ponytail: one count per process; the server and an agent run one collector each


def probe_round(targets, ts, ping_fn, trace_fn, lossy=(), turn=None, on_pings=None):
    """Latency and traceroutes go out together, so both describe the same minutes; with many targets only
    some are traced each round (trace_plan). on_pings(pings) runs as soon as the latency is measured, while the
    traces are still going. -> ({target id: rtts} or None when the latency probe itself failed, {target id: hops})"""
    traced = trace_plan(targets, ts, lossy, next(ROUNDS) if turn is None else turn)
    with ThreadPoolExecutor(max_workers=trace_workers(len(traced))) as pool:
        futs = {t["id"]: pool.submit(trace_fn, t, ts) for t in traced}
        try:
            pings = ping_fn(targets, ts) if targets else {}
        except Exception as e:      # collector failure: leave a gap, never fake 100 % loss
            log(f"latency probe failed: {e}")
            pings = None
        if on_pings and pings is not None:
            on_pings(pings)
        traces = {}
        for tid, f in futs.items():
            try:
                traces[tid] = f.result()
            except Exception as e:
                log(f"mtr {tid} failed: {e}")
    return pings, traces


# ---------- AS names ----------

def skip_name(data, i):
    while True:
        n = data[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += n + 1


def dns_txt(name, server):
    """TXT records of `name`, asked of `server`."""
    data = dns_query(server, name, qtype=16, timeout=3)
    qd, an = struct.unpack(">HH", data[4:8])
    i = 12
    for _ in range(qd):
        i = skip_name(data, i) + 4
    out = []
    for _ in range(an):
        i = skip_name(data, i)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        if rtype == 16:
            j, end = i, i + rdlen
            while j < end:
                out.append(data[j + 1:j + 1 + data[j]].decode("utf-8", "replace"))
                j += 1 + data[j]
        i += rdlen
    return out


MYIP = ("216.239.32.10", "o-o.myaddr.l.google.com")    # Google's name server answers with the asker's address
MY_IP = {"at": 0, "ip": None}


def site_ip(v):
    """v if it is a public address (what a site may say it has), else None."""
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v, str) and ipaddress.ip_address(v).is_global else None
    except ValueError:
        return None


def my_ip(now=None):
    """This machine's public IPv4 address as the internet sees it, asked once an hour; None with ASN=0 or offline.
    One DNS question straight to one of Google's name servers, which answers with the address it came from."""
    now = now or time.time()
    if ASN_LOOKUP and now - MY_IP["at"] >= 3600:
        try:
            got = site_ip((dns_txt(MYIP[1], MYIP[0]) or [""])[0])
        except (OSError, struct.error, IndexError):
            got = None
        MY_IP.update(at=now if got else now - 3000, ip=got or MY_IP["ip"])     # a failure is retried in 10 min
    return MY_IP["ip"]


def origin(ip):
    """(AS, prefix, country) the address is announced from, by Team Cymru: ("AS3243", "1.2.3.0/24", "PT")."""
    rev = ipaddress.ip_address(ip).reverse_pointer.rsplit(".", 2)[0]
    zone = "origin.asn.cymru.com" if ipaddress.ip_address(ip).version == 4 else "origin6.asn.cymru.com"
    txt = dns_txt(f"{rev}.{zone}", resolver())
    if not txt:
        return "", None, None                  # announced by nobody: not looked up again
    asn, prefix, cc = [x.strip() for x in txt[0].split("|")[:3]]
    return f"AS{asn.split()[0]}", prefix, cc if re.fullmatch(r"[A-Z]{2}", cc) else None


def resolver():
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) > 1 and parts[0] == "nameserver":
                return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def asn_namer(path):
    """Fill in the names of AS numbers seen in traces: "AS13335" -> "CLOUDFLARENET - Cloudflare, Inc., US"."""
    while True:
        try:
            with db_open(path) as db:     # sites first: their AS gets its name below
                sites = db.execute("SELECT name, ip FROM site WHERE ip IS NOT NULL AND asn IS NULL").fetchall()
            for name, ip in sites:
                try:
                    asn, prefix, cc = origin(ip)
                except (OSError, ValueError, IndexError, struct.error):
                    continue                    # asked again in a minute
                def write(asn=asn, prefix=prefix, cc=cc, name=name, ip=ip):
                    with db_open(path, write=True) as db:
                        db.execute("UPDATE site SET asn=?, prefix=?, cc=? WHERE name=? AND ip=?",
                                   (asn, prefix, cc, name, ip))
                        if asn:
                            db.execute("INSERT OR IGNORE INTO asn (asn, ts) VALUES (?, ?)", (asn, 0))
                with_retry(write)
            with db_open(path) as db:
                todo = [r[0] for r in db.execute(
                    "SELECT asn FROM asn WHERE name IS NULL OR (name = '' AND ts < ?) LIMIT 50", (time.time() - 86400,))]
            for asn in todo:
                try:
                    txt = dns_txt(f"{asn}.asn.cymru.com", resolver())
                    name = txt[0].split("|")[-1].strip() if txt else ""
                except (OSError, IndexError, struct.error):
                    name = ""
                def write_name(name=name, asn=asn):
                    with db_open(path, write=True) as db:
                        db.execute("UPDATE asn SET name=?, ts=? WHERE asn=?", (name, int(time.time()), asn))
                with_retry(write_name)
        except Exception as e:
            log(f"AS names: {e}")
        time.sleep(60)


# ---------- reverse DNS names of hops ----------

def ptr_name(ip, lookup=socket.gethostbyaddr):
    """The name of a hop's address, or "". Whoever owns the reverse zone chooses it, so only host-name characters
    are kept, and an address answered as its own name counts as none."""
    try:
        name = lookup(ip)[0].rstrip(".").lower()
    except (OSError, UnicodeError):
        return ""
    return name if name != ip and len(name) <= 253 and PTR_RE.fullmatch(name) else ""


def name_hops(path, lookup=socket.gethostbyaddr, now=None):
    """Name the hops not looked up yet, or a day ago; "no name" is remembered too. Only public addresses are asked:
    the server would answer an agent's 192.168.x with its own network's name, confidently wrong."""
    now = int(now or time.time())
    with db_open(path) as db:
        todo = [r[0] for r in db.execute("SELECT ip FROM ptr WHERE ts < ? ORDER BY ts LIMIT 500", (now - 86400,))]
    public = [ip for ip in todo if site_ip(ip)]
    with ThreadPoolExecutor(max_workers=16) as pool:
        names = dict(zip(public, pool.map(lambda ip: ptr_name(ip, lookup), public)))
    def write():
        with db_open(path, write=True) as db:
            db.executemany("UPDATE ptr SET name=?, ts=? WHERE ip=?", [(n, now, ip) for ip, n in names.items() if n])
            # nothing answered: "no name" only where none was known, so a resolver blip does not wipe the names
            db.executemany("UPDATE ptr SET name=COALESCE(name, ''), ts=? WHERE ip=?",
                           [(now, ip) for ip in todo if not names.get(ip)])
    with_retry(write)


def ptr_namer(path):
    while True:
        try:
            name_hops(path)
        except Exception as e:
            log(f"hop names: {e}")
        time.sleep(30)


def ptr_of(db, ips):
    """{ip: name} for those of ips that have one."""
    ips = sorted({ip for ip in ips if ip}) if RDNS else []
    if not ips:
        return {}
    marks = ",".join("?" * len(ips))
    return dict(db.execute(f"SELECT ip, name FROM ptr WHERE ip IN ({marks}) AND name <> ''", ips))


# ---------- new releases ----------

LATEST = {"version": None, "url": None, "at": 0}    # the newest release on GitHub, as last asked
UPDATE_WAIT = 5                                     # seconds the updater has to answer before it counts as asked
AGENT_VERSIONS = {}                                 # agent -> the version it last said it runs


def vtuple(v):
    return tuple(int(x) for x in v.split("."))


def newer(v, than=None):
    """Is v a version above `than` (this one)?"""
    return bool(isinstance(v, str) and VERSION_RE.fullmatch(v)) and vtuple(v) > vtuple(than or VERSION)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an error for everything that carries a token or posts: urllib would follow it, copy the
    Authorization header to the new host, and turn a POST into a GET. The caller logs where it pointed."""
    def redirect_request(self, *_):
        return None


class Prompt:
    """A connection whose status and headers must all arrive within its timeout. urllib's timeout is per read, so a
    server sending a byte now and then would hold the caller (the one alert sender, the pull loop) without end."""
    def getresponse(self):
        late, sock = threading.Event(), self.sock

        def stop():
            late.set()
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)      # the plain one, under TLS too: it only wakes the read
            except OSError:
                pass
        timer = threading.Timer(self.timeout, stop)
        timer.daemon = True
        timer.start()
        try:
            r = super().getresponse()
        except Exception as e:
            raise TimeoutError("answer too slow") if late.is_set() else e
        finally:
            timer.cancel()
        if late.is_set():
            r.close()
            raise TimeoutError("answer too slow")
        return r


class PromptHTTP(Prompt, http.client.HTTPConnection):
    pass


class PromptHTTPS(Prompt, http.client.HTTPSConnection):
    pass


class PromptHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(PromptHTTP, req)


class PromptSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(PromptHTTPS, req, context=self._context)


OPENER = urllib.request.build_opener(NoRedirect, PromptHandler, PromptSHandler)
HTTP_TOTAL = 60             # seconds one answer may take in all: a socket timeout is per read, a trickle never ends


def read_json(r, limit):
    """The whole answer as JSON, at most `limit` bytes and HTTP_TOTAL seconds."""
    deadline, out = time.monotonic() + HTTP_TOTAL, bytearray()
    while chunk := r.read1(65536):
        out += chunk
        if len(out) > limit:
            raise ValueError("answer too large")
        if time.monotonic() > deadline:
            raise TimeoutError("answer too slow")
    return json.loads(out)


def read_body(rfile, size, total=HTTP_TOTAL):
    """`size` bytes of a request, within `total` seconds: a socket timeout is per read, so a trickle never ends."""
    deadline, out = time.monotonic() + total, bytearray()
    while len(out) < size:
        chunk = rfile.read1(min(65536, size - len(out)))
        if not chunk:
            break
        out += chunk
        if time.monotonic() > deadline:
            raise TimeoutError("request body too slow")
    return bytes(out)


def redirected(e, server):
    """A server that redirects is not followed: say where it points, so its address can be put in SERVER."""
    if 300 <= e.code < 400:
        log(f"{server} answered {e.code} with a redirect to {e.headers.get('Location')}: put that address in SERVER")


def fetch_latest():
    """The newest published release (drafts and pre-releases are not "latest"): {version, url}."""
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                 headers={"User-Agent": f"smoketrace/{VERSION}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        d = read_json(r, 1 << 20)
    v = str(d.get("tag_name", "")).removeprefix("v")
    if not VERSION_RE.fullmatch(v):
        raise ValueError(f"tag {d.get('tag_name')!r} is not a version")
    url = str(d.get("html_url") or "")
    return {"version": v, "url": url if url.startswith("https://github.com/") else None}


def check_release(path, fetch=fetch_latest, now=None):
    """One look for a newer release: kept for the page, and alerted once per version (remembered in the database,
    so a restart does not alert it again)."""
    got = fetch()
    LATEST.update(got, at=now or time.time())
    if not newer(got["version"]):
        return
    with db_open(path) as db:
        row = db.execute("SELECT v FROM meta WHERE k='alerted_release'").fetchone()
    if row and row[0] == got["version"]:
        return
    log(f"smoketrace {got['version']} is out (this server runs {VERSION})")
    if ALERTS.enabled():
        ALERTS.send({"kind": "release", "level": "release", "source": Handler.sources[0], "target": None,
                     "title": f"smoketrace {got['version']} is out", "url": got["url"] or PUBLIC_URL,
                     "lines": [f"This server runs {VERSION}.", "Update: docker compose pull && docker compose up -d "
                               "(on the server and at every site)"]})
    with db_open(path) as db:           # marked only now: if the send raised, the next look tries again
        db.execute("INSERT OR REPLACE INTO meta VALUES ('alerted_release', ?)", (got["version"],))


def release_checker(path):
    failing = False
    while True:
        try:
            check_release(path)
            failing = False
        except Exception as e:
            if not failing:             # once, not every 6 hours
                log(f"cannot check for a new release: {e}")
            failing = True
        time.sleep(6 * 3600)


def agent_version(user_agent):
    """'smoketrace-agent/0.15.0' -> '0.15.0'; an agent older than 0.15 says no version."""
    m = re.fullmatch(r"smoketrace-agent/(\S{1,20})", user_agent or "")
    return m[1] if m and VERSION_RE.fullmatch(m[1]) else None


def request_update():
    """Ask the updater to update (its webhook, UPDATE_URL). -> (asked, what it said). An updater that restarts this
    container before it answers is the usual case: no answer within a few seconds counts as asked."""
    headers = {"User-Agent": f"smoketrace/{VERSION}", "Content-Type": "application/json"}
    if UPDATE_TOKEN:
        headers["Authorization"] = f"Bearer {UPDATE_TOKEN}"
    req = urllib.request.Request(UPDATE_URL, data=b"{}", headers=headers, method="POST")
    try:
        with OPENER.open(req, timeout=UPDATE_WAIT) as r:
            return True, f"the updater answered {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"the updater answered {e.code} {e.reason}"
    except urllib.error.URLError as e:      # urllib wraps a failed connect in this: the request never went out
        return False, f"cannot reach the updater: {e.reason}"
    except (TimeoutError, ConnectionResetError, http.client.RemoteDisconnected):
        return True, "asked; no answer yet"


# ---------- route logic ----------

def path_of(hops):
    """IP per TTL; silent hops are None; trailing silent hops are dropped."""
    p = [h["ip"] for h in sorted(hops, key=lambda h: h["ttl"])]
    while p and p[-1] is None:
        p.pop()
    return p


def path_key(hops):
    """The route stored next to a trace, 'ip,ip,,ip': comparing routes then needs no JSON."""
    return ",".join(ip or "" for ip in path_of(hops))


def split_path(key):
    return [ip or None for ip in key.split(",")] if key else []


def same_path(a, b):
    """Same route = same IP at every TTL; a silent hop matches anything (ICMP-silent routers come and go)."""
    return len(a) == len(b) and all(x == y or x is None or y is None for x, y in zip(a, b))


def same_route(a, b):
    """same_path as far as both go: a trace that stops early (an outage) is not a change of route."""
    n = min(len(a), len(b))
    return same_path(a[:n], b[:n])


def fuller(old, new):
    """Does new name every hop old names? Then it can stand for the route, and it was really seen as a whole."""
    return len(new) >= len(old) and all(y or not x for x, y in zip(old, new))


def route_segments(traces):
    """[(ts, path key)] sorted -> (segments, known paths). Each segment: {route, from, to, end}."""
    known, segs, last = [], [], None
    for ts, key in traces:
        if key != last:         # most rounds repeat the last path: only a different one is looked at
            p, last = split_path(key), key
            cur = segs[-1]["route"] if segs else None
            cands = [k for k, q in enumerate(known) if same_route(q, p)]
            if cur in cands:                 # still the route it was on: a silent hop or a cut trace is no change
                i = cur
            elif len(cands) == 1:
                i = cands[0]
            elif cands:                      # several routes fit a partial trace and it is not the current one: undecided
                i = cur
            else:                            # no known route fits: a new one (never a merge of two partial traces)
                known.append(p)
                i = len(known) - 1
            if i != cur:
                segs.append({"route": i, "from": ts, "to": ts})
            # a partial trace never overwrites a fuller one of its route, nor an undecided one the route it is not
            if same_route(known[i], p) and fuller(known[i], p):
                known[i] = p
        segs[-1]["to"] = ts
    for a, b in zip(segs, segs[1:]):
        a["end"] = b["from"]
    if segs:
        segs[-1]["end"] = segs[-1]["to"] + STEP
    return segs, known


def label(i):
    return chr(65 + i) if i < 26 else f"R{i + 1}"


def loss_origin(hops, min_loss=1.0):
    """TTL where loss starts and persists to the last answering hop, else None.
    Loss on an earlier hop that does not carry on is ICMP rate-limiting, not real loss."""
    origin = None
    for h in sorted(hops, key=lambda h: h["ttl"], reverse=True):
        if h["ip"] is None:
            continue
        if h["loss"] < min_loss:
            break
        origin = h["ttl"]
    return origin


def diff_hops(prev, cur):
    """Align two traces by TTL. state: same | changed | added | removed | unknown (one side silent)."""
    a = {h["ttl"]: h for h in prev or []}
    b = {h["ttl"]: h for h in cur or []}
    rows = []
    for ttl in range(1, max([*a, *b, 0]) + 1):
        pa, pb = a.get(ttl), b.get(ttl)
        if prev is None:
            state = None
        elif pa is None:
            state = "added"
        elif pb is None:
            state = "removed"
        elif pa["ip"] == pb["ip"]:
            state = "same"
        elif pa["ip"] is None or pb["ip"] is None:
            state = "unknown"
        else:
            state = "changed"
        rows.append({"ttl": ttl, "state": state, "prev": pa, "cur": pb})
    return rows


def threshold(t, key, default):
    v = (t or {}).get(key)
    return default if v is None else v


def status_fn(t, baseline):
    """(median, loss) -> status of one round of one target; its limits are looked up once, not per round."""
    crit, warn = threshold(t, "loss_crit", LOSS_CRIT), threshold(t, "loss_warn", LOSS_WARN)
    lat = threshold(t, "latency_warn", None)
    slow = baseline * LAT_FACTOR + LAT_MARGIN if baseline else None

    def status(median, loss):
        if loss >= 100:
            return "down"
        if loss >= crit:
            return "crit"
        if loss >= warn or median is not None and (lat is not None and median > lat or slow is not None and median > slow):
            return "warn"
        return "ok"
    return status


def status_of(now, last_ts, median, loss, baseline, t=None):
    if last_ts is None or now - last_ts > 3 * STEP:
        return "stale"
    return status_fn(t, baseline)(median, loss)


def bucketize(rows, bucket):
    """rows (ts, median, loss, jitter, rtts_json) -> [[ts, median, loss, jitter, smoke]]; smoke = sorted replies."""
    r2 = lambda v: None if v is None else round(v, 2)
    if bucket <= STEP:
        return [[ts, r2(med), loss, r2(jit), json.loads(rtts)] for ts, med, loss, jit, rtts in rows]
    groups = {}
    for row in rows:
        groups.setdefault(row[0] // bucket * bucket, []).append(row)
    out = []
    for ts, g in groups.items():
        allr = sorted(v for row in g for v in json.loads(row[4]))
        n = len(allr)
        smoke = [allr[round(i * (n - 1) / max(1, PINGS - 1))] for i in range(PINGS)] if n else []
        jits = [row[3] for row in g if row[3] is not None]
        out.append([ts, r2(statistics.median(allr)) if n else None, round(statistics.fmean(row[2] for row in g), 1),
                    r2(statistics.fmean(jits)) if jits else None, smoke])
    return out


# ---------- agents: what a round from an agent may contain ----------

def _num(v, lo, hi, required=False):
    if v is None and not required:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise ValueError(f"bad number {v!r}")
    return float(v)


def _int(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"bad integer {v!r}")
    return v


def clean_hops(hops):
    """One target's traceroute from an agent, rebuilt from known fields; ValueError when any of it is wrong."""
    if not isinstance(hops, list) or len(hops) > 64:
        raise ValueError("not a list of up to 64 hops")
    out = []
    for h in hops:
        ip = h.get("ip") if isinstance(h, dict) else ""
        asn = h.get("asn")
        if ip is not None and not (isinstance(ip, str) and IP_RE.fullmatch(ip)):
            raise ValueError("bad hop address")
        if asn is not None and not (isinstance(asn, str) and ASN_RE.fullmatch(asn)):
            raise ValueError("bad AS")
        if ip is not None:
            ipaddress.ip_address(ip)         # IP_RE lets "....": only a real address (ValueError) may be stored
        out.append({"ttl": _int(h.get("ttl"), 1, 64), "ip": ip, "asn": asn, "loss": _num(h.get("loss"), 0, 100, True),
                    **{k: _num(h.get(k), 0, 60000) for k in ("avg", "best", "wrst", "sd")}})
    if len({h["ttl"] for h in out}) != len(out):
        raise ValueError("two hops share a ttl")         # position is the hop's TTL in path_of: a repeat would mix routes
    return out


CLOCK_TOLD = set()     # agents told, once each, that their clock is off


def clock_skew(p, now, name):
    """Whole steps an agent's clock is off, from the "sent" that new agents add to a push or a pull answer: its
    rounds move by that many steps. Under a step is not a wrong clock (a late round keeps its time), and an old agent
    sends no "sent", so its rounds keep their own times."""
    sent = sane_ts(p.get("sent"))
    off = now - sent if sent is not None else 0
    if abs(off) < STEP:
        return 0
    skew = round(off / STEP) * STEP
    if name not in CLOCK_TOLD:
        CLOCK_TOLD.add(name)
        log(f"{name}'s clock is {off:+d} s off this server's; its rounds are moved by {skew:+d} s")
    return skew


def clean_round(p, ids, now, name=""):
    """Validate an agent's round and rebuild it from known fields only. -> (ts, pings or None, traces, dropped).
    Only a round that is wrong as a whole is refused (ValueError). A target the agent is no longer given (edited
    out between its fetch and its push) or one target's bad figures drop that part alone, named in `dropped`:
    one refused round used to stop an agent's every round after it."""
    if not isinstance(p, dict):
        raise ValueError("round must be an object")
    raw = _int(p.get("ts"), 0, 2 ** 40)
    ts = raw + clock_skew(p, now, name)
    if not now - RETENTION_DAYS * 86400 + 1 <= ts <= now + STEP:
        d = raw - now       # the agent's own time, as the 400 answer and the log say it: how far off its clock is
        raise ValueError(f"round time is {abs(d)} s {'ahead of' if d > 0 else 'behind'} this server's clock")
    ts = ts // STEP * STEP
    if not isinstance(p.get("pings") if p.get("pings") is not None else {}, dict):
        raise ValueError("pings must be an object")
    if not isinstance(p.get("traces") or {}, dict):
        raise ValueError("traces must be an object")
    dropped, pings, traces = [], None, {}
    if p.get("pings") is not None:
        pings = {}
        for tid, rtts in p["pings"].items():
            try:
                if tid not in ids:
                    raise ValueError("not probed by this agent")
                if not isinstance(rtts, list) or not 0 < len(rtts) <= 100:
                    raise ValueError("not a list of 1 to 100 replies")
                pings[tid] = [_num(v, 0, 60000) for v in rtts]
            except ValueError as e:
                dropped.append(f"pings for {str(tid)[:64]!r}: {e}")
    for tid, hops in (p.get("traces") or {}).items():
        try:
            if tid not in ids:
                raise ValueError("not probed by this agent")
            traces[tid] = clean_hops(hops)
        except (ValueError, AttributeError) as e:
            dropped.append(f"trace for {str(tid)[:64]!r}: {e}")
    return ts, pings, traces, dropped


def agent_view(t):
    """What an agent needs to know about a target. An agent that predates `family` ignores it and probes over IPv4."""
    view = {k: t[k] for k in ("id", "host", "probe", "port", "lookup")}
    return {**view, "family": 6} if t.get("family") == 6 else view


def agent_targets(got):
    """An agent re-checks every target it is given before it reaches a probe."""
    out = []
    for t in got:
        try:
            out.append(check_target(dict(t)))
        except (ValueError, TypeError, AttributeError) as e:
            log(f"target ignored: {e}")
    return out


# ---------- storage ----------

TABLES = ("ping", "trace", "path", "asn", "rounds", "site", "meta", "ptr", "alert_state")
MARIADB_IDLE = {}           # url -> connections kept for the next db_open (they cost a TCP handshake and a login)
MARIADB_LOCK = threading.Lock()
MARIADB_KEEP = 8            # idle connections kept per database at most


def db_kind(path):
    """'mariadb' for DB=mariadb://user:password@host:3306/name (mysql:// too), else 'sqlite': a file."""
    return "mariadb" if str(path).startswith(("mariadb://", "mysql://")) else "sqlite"


@functools.lru_cache(maxsize=512)
def mariadb_sql(sql):
    """The SQLite this file writes, as MariaDB takes it: %s placeholders, INSERT IGNORE, REPLACE."""
    sql = sql.replace("%", "%%").replace("?", "%s")
    return re.sub(r"^(\s*)INSERT OR (IGNORE|REPLACE)\b",
                  lambda m: m[1] + ("INSERT IGNORE" if m[2] == "IGNORE" else "REPLACE"), sql)


class MariaDB:
    """A MariaDB connection that answers like sqlite3's: execute() and executemany() return the cursor."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=()):
        cur = self.conn.cursor()
        cur.execute(mariadb_sql(sql), tuple(params))
        return cur

    def executemany(self, sql, rows):
        cur, rows = self.conn.cursor(), [tuple(r) for r in rows]
        if rows:
            cur.executemany(mariadb_sql(sql), rows)
        return cur


def mariadb_connect(url):
    """mariadb://user:password@host:port/database, ?socket=/run/mysqld/mysqld.sock for a local socket; the
    password may be left out of the address and given in DB_PASSWORD instead."""
    try:
        import pymysql
    except ImportError:
        raise SystemExit("DB=mariadb://... needs PyMySQL: pip install PyMySQL (the Docker image has it)") from None
    class Cursor(pymysql.cursors.Cursor):
        def fetchall(self):           # a list, as sqlite3 gives (PyMySQL: a tuple)
            return list(super().fetchall())

    u = urlparse(url)
    q = {k: v[-1] for k, v in parse_qs(u.query).items()}
    password = unquote(u.password) if u.password is not None else os.environ.get("DB_PASSWORD", "")
    return pymysql.connect(host=u.hostname or "127.0.0.1", port=u.port or 3306, unix_socket=q.get("socket"),
                           user=unquote(u.username or "smoketrace"), password=password,
                           database=unquote(u.path.lstrip("/")) or "smoketrace", charset="utf8mb4",
                           autocommit=False, connect_timeout=10, cursorclass=Cursor,
                           # fewer gap locks: agents storing rounds at the same minute do not deadlock each other
                           init_command="SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")


@contextmanager
def db_open(path, write=False):
    """One transaction: committed when the block ends, rolled back when it raises. SQLite or MariaDB (db_kind).
    write=True takes SQLite's write lock at the start (BEGIN IMMEDIATE): a writer waits for it there, not after its
    reads, where another writer's commit would fail it. Readers leave it off, or every page view would queue behind
    every round."""
    if db_kind(path) == "sqlite":
        db = sqlite3.connect(path, timeout=30)
        try:
            db.execute("PRAGMA synchronous=NORMAL")     # WAL: a crash may lose the last commits, never the file
            if write:
                db.execute("BEGIN IMMEDIATE")
            with db:
                yield db
        finally:
            db.close()
        return
    url = str(path)
    with MARIADB_LOCK:
        idle = MARIADB_IDLE.setdefault(url, [])
        conn = idle.pop() if idle else None
    if conn is not None:
        try:
            conn.ping(False)            # the server may have closed it meanwhile (wait_timeout, a restart)
        except Exception:
            conn = None                 # dropped: closing a dead connection only raises again
    if conn is None:
        conn = mariadb_connect(url)
    try:
        yield MariaDB(conn)
        conn.commit()
    except BaseException:
        try:                            # not kept: after an error its state is unknown
            conn.rollback()
            conn.close()
        except Exception:
            pass
        raise
    with MARIADB_LOCK:
        if len(idle) < MARIADB_KEEP:
            idle.append(conn)
            conn = None
    if conn is not None:
        conn.close()


def transient(e):
    """A lock that a moment later may be free (SQLite busy; MariaDB deadlock, lock wait timeout) or a connection
    dropped under us (MariaDB gone away, lost): another try, with a new connection, can get past it."""
    code = (e.args or (None,))[0]
    return code in (1205, 1213, 2006, 2013) or (isinstance(e, sqlite3.OperationalError)      # no error code in 3.10
                                                and "database is locked" in str(e))


def with_retry(fn, tries=5):
    """fn() again after a transient error (see transient). Every write it is used for repeats safely: rows are
    replaced or ignored by key, and deletes are windows."""
    for attempt in range(tries):
        try:
            return fn()
        except Exception as e:
            if not transient(e) or attempt == tries - 1:
                raise
            time.sleep(random.uniform(0.05, 0.5) * (attempt + 1))


def reset_db(path):
    """Everything gone (the demo starts from nothing): the SQLite file, or smoketrace's tables in MariaDB."""
    if db_kind(path) == "sqlite":
        for suffix in ("", "-wal", "-shm"):
            Path(f"{path}{suffix}").unlink(missing_ok=True)
        return
    with db_open(path) as db:
        for t in TABLES:
            db.execute(f"DROP TABLE IF EXISTS {t}")


def table_columns(db, t):
    """The columns of table t, or None when the database has no such table (a version before it existed)."""
    try:
        return [d[0] for d in db.execute(f"SELECT * FROM {t} LIMIT 0").description]
    except Exception as e:                  # only "no such table" is news here; a lost connection must still raise
        if (e.args or (None,))[0] == 1146 or "no such table" in str(e):
            return None
        raise


def after_key(keys, vals):
    """SQL for the rows after the key vals (keys in order): k1 > ? OR (k1 = ? AND (k2 > ? OR ...))."""
    if len(keys) == 1:
        return f"{keys[0]}>?", [vals[0]]
    rest, params = after_key(keys[1:], vals[1:])
    return f"({keys[0]}>? OR ({keys[0]}=? AND {rest}))", [vals[0], vals[0], *params]


def copy_db(src, dst):
    """One-off: every row of another smoketrace database (SQLite or MariaDB) into this one; rows already here win.
    Only the columns the destination has are copied (an older or newer source may differ), and a table the source
    does not have is skipped with a line in the log."""
    for t in TABLES:
        if t == "alert_state":        # what the alerts already said: a new install starts from there, not from this copy
            continue
        with db_open(src) as s:
            have = table_columns(s, t)
        if have is None:
            log(f"{t}: not in {src}, skipped")
            continue
        with db_open(dst) as d:
            cols = [c for c in table_columns(d, t) if c in have]
        keys = {"asn": ["asn"], "site": ["name"], "meta": ["k"], "ptr": ["ip"], "rounds": ["source", "ts"]}.get(
            t, ["source", "target", "ts"])
        if not all(k in cols for k in keys):
            raise SystemExit(f"{t}: {src} has no {', '.join(keys)} to copy by")
        n, after = 0, None
        while True:                   # a primary key's worth at a time: a month of traces does not fit in memory
            where, params = "", ()
            if after:                 # a range on the first key, which MariaDB reads as one, then the rows past the key
                pred, params = after_key(keys, after)
                where = f"WHERE {keys[0]}>=? AND {pred} "
                params = (after[0], *params)
            with db_open(src) as s:
                rows = s.execute(f"SELECT {', '.join(cols)} FROM {t} {where}ORDER BY {', '.join(keys)} LIMIT 5000",
                                 params).fetchall()
            if not rows:
                break
            def write(rows=rows):
                with db_open(dst, write=True) as d:
                    d.executemany(f"INSERT OR IGNORE INTO {t} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                                  rows)
            with_retry(write)
            n += len(rows)
            after = tuple(rows[-1][cols.index(k)] for k in keys)
        log(f"{t}: {n} rows copied")
    def unmark():                 # the route backfill ran for the rows already there, not these: it runs once more
        with db_open(dst, write=True) as d:
            d.execute("DELETE FROM meta WHERE k='path_backfill_v1'")
    with_retry(unmark)


MARIADB_SCHEMA = (   # the SQLite tables below, with lengths: NAME_RE, ID_RE and ASN_RE bound what goes in a key
    "CREATE TABLE IF NOT EXISTS ping (source VARCHAR(32) NOT NULL, target VARCHAR(200) NOT NULL, ts BIGINT NOT NULL,"
    " median DOUBLE, loss DOUBLE, jitter DOUBLE, rtts TEXT, PRIMARY KEY (source, target, ts))",
    "CREATE TABLE IF NOT EXISTS trace (source VARCHAR(32) NOT NULL, target VARCHAR(200) NOT NULL, ts BIGINT NOT NULL,"
    " hops MEDIUMTEXT, PRIMARY KEY (source, target, ts))",
    "CREATE TABLE IF NOT EXISTS path (source VARCHAR(32) NOT NULL, target VARCHAR(200) NOT NULL, ts BIGINT NOT NULL,"
    " path TEXT, PRIMARY KEY (source, target, ts))",
    "CREATE TABLE IF NOT EXISTS asn (asn VARCHAR(16) NOT NULL PRIMARY KEY, name TEXT, ts BIGINT)",
    "CREATE TABLE IF NOT EXISTS rounds (source VARCHAR(32) NOT NULL, ts BIGINT NOT NULL, PRIMARY KEY (source, ts))",
    "CREATE TABLE IF NOT EXISTS site (name VARCHAR(32) NOT NULL PRIMARY KEY, ip VARCHAR(45), asn VARCHAR(16),"
    " prefix VARCHAR(64), cc VARCHAR(8), place VARCHAR(255), country VARCHAR(8), provider VARCHAR(255), note TEXT)",
    "CREATE TABLE IF NOT EXISTS meta (k VARCHAR(64) NOT NULL PRIMARY KEY, v TEXT)",
    "CREATE TABLE IF NOT EXISTS ptr (ip VARCHAR(45) NOT NULL PRIMARY KEY, name VARCHAR(255), ts BIGINT)",
    "CREATE TABLE IF NOT EXISTS alert_state (source VARCHAR(32) NOT NULL, target VARCHAR(200) NOT NULL,"
    " status VARCHAR(16), at BIGINT, hops MEDIUMTEXT, PRIMARY KEY (source, target))",
)


def init_db(path, source):
    if db_kind(path) == "mariadb":
        with db_open(path, write=True) as db:
            for ddl in MARIADB_SCHEMA:    # _bin: names compare as SQLite compares them, case and all
                db.execute(ddl + " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin")
            if not db.execute("SELECT 1 FROM rounds LIMIT 1").fetchone():
                db.execute("INSERT OR IGNORE INTO rounds SELECT DISTINCT source, ts FROM ping")
        return
    with db_open(path) as db:             # the journal mode cannot change inside a transaction
        db.execute("PRAGMA journal_mode=WAL")
    with db_open(path, write=True) as db:  # the upgrade is one transaction: a crash part-way leaves the old schema
        old = [r[1] for r in db.execute("PRAGMA table_info(ping)")]
        if old and "source" not in old:      # 0.1 schema: one probe, no source column; it becomes this one
            db.execute("ALTER TABLE ping RENAME TO ping_v1")
            db.execute("ALTER TABLE trace RENAME TO trace_v1")
        db.execute("CREATE TABLE IF NOT EXISTS ping (source TEXT, target TEXT, ts INTEGER, median REAL, loss REAL,"
                   " jitter REAL, rtts TEXT, PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
        db.execute("CREATE TABLE IF NOT EXISTS trace (source TEXT, target TEXT, ts INTEGER, hops TEXT,"
                   " PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
        # each trace's route as 'ip,ip,,ip', apart from its hops: route history reads ~30 bytes a row, not ~1 KB
        db.execute("CREATE TABLE IF NOT EXISTS path (source TEXT, target TEXT, ts INTEGER, path TEXT,"
                   " PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
        db.execute("CREATE TABLE IF NOT EXISTS asn (asn TEXT PRIMARY KEY, name TEXT, ts INTEGER) WITHOUT ROWID")
        # one row per stored round: "when did each source last report" without scanning every ping
        db.execute("CREATE TABLE IF NOT EXISTS rounds (source TEXT, ts INTEGER, PRIMARY KEY (source, ts)) WITHOUT ROWID")
        # each site (this server, its agents): its public address and what that is announced from (found), and
        # where it is as typed in on the Sites page (place, country, provider, note: these win over what was found)
        db.execute("CREATE TABLE IF NOT EXISTS site (name TEXT PRIMARY KEY, ip TEXT, asn TEXT, prefix TEXT, cc TEXT,"
                   " place TEXT, country TEXT, provider TEXT, note TEXT) WITHOUT ROWID")
        # the server's own small state: the last release it alerted
        db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID")
        # each hop address's reverse DNS name ('' : it has none), filled in by ptr_namer
        db.execute("CREATE TABLE IF NOT EXISTS ptr (ip TEXT PRIMARY KEY, name TEXT, ts INTEGER) WITHOUT ROWID")
        # what each alert last said about a target ('' : the agent itself): survives a restart, so it is not repeated
        db.execute("CREATE TABLE IF NOT EXISTS alert_state (source TEXT, target TEXT, status TEXT, at INTEGER, hops TEXT,"
                   " PRIMARY KEY (source, target)) WITHOUT ROWID")
        if old and "source" not in old:
            db.execute("INSERT INTO ping SELECT ?, * FROM ping_v1", (source,))
            db.execute("INSERT INTO trace (source, target, ts, hops) SELECT ?, * FROM trace_v1", (source,))
            db.execute("DROP TABLE ping_v1")
            db.execute("DROP TABLE trace_v1")
            log(f"database upgraded: existing data now belongs to {source!r}")
        if not db.execute("SELECT 1 FROM rounds LIMIT 1").fetchone():
            db.execute("INSERT OR IGNORE INTO rounds SELECT DISTINCT source, ts FROM ping")


def fill_paths(path):
    """Traces stored before 0.6 have no row in `path`: add them, for every stored (source, target), once. The meta
    row says it was done; copy_db clears it, since the rows it brings may have no route either."""
    with db_open(path) as db:
        if db.execute("SELECT 1 FROM meta WHERE k='path_backfill_v1'").fetchone():
            return
        pairs = stored_pairs(db, "trace")
    n = 0
    for src, tid in pairs:
        def write(src=src, tid=tid):
            with db_open(path, write=True) as db:
                first = db.execute("SELECT MIN(ts) FROM path WHERE source=? AND target=?", (src, tid)).fetchone()[0]
                rows = db.execute("SELECT ts, hops FROM trace WHERE source=? AND target=? AND ts<?",
                                  (src, tid, 2 ** 62 if first is None else first)).fetchall()
                db.executemany("INSERT OR IGNORE INTO path VALUES (?,?,?,?)",
                               [(src, tid, ts, path_key(json.loads(h))) for ts, h in rows])
            return len(rows)
        n += with_retry(write)
    with_retry(lambda: _mark_paths_filled(path))
    if n:
        log(f"{n} older traces indexed by route")


def _mark_paths_filled(path):
    with db_open(path, write=True) as db:
        db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('path_backfill_v1', '1')")


def note_site(path, name, ip):
    """A site's public address; a new one is looked up again (its network and country) by the AS namer."""
    if not ip:
        return

    def write():
        with db_open(path, write=True) as db:     # written so SQLite and MariaDB both take it: no ON CONFLICT
            db.execute("INSERT OR IGNORE INTO site (name) VALUES (?)", (name,))
            db.execute("UPDATE site SET ip=?, asn=NULL, prefix=NULL, cc=NULL WHERE name=? AND (ip IS NULL OR ip<>?)",
                       (ip, name, ip))
    with_retry(write)


SITE_FIELDS = {"place": 60, "country": 2, "provider": 60, "note": 200}


def edit_site(path, sources, d):
    """What the Sites page typed in for one site; empty fields fall back to what was found."""
    if not isinstance(d, dict) or d.get("name") not in sources:
        raise ValueError("name: no such site")
    vals = {}
    for k, n in SITE_FIELDS.items():
        v = d.get(k) if d.get(k) is not None else ""
        if not isinstance(v, str):
            raise ValueError(f"{k}: text only")
        if has_bad(v):
            raise ValueError(f"{k}: no control or format characters")
        v = " ".join(v.split())
        if len(v) > n:
            raise ValueError(f"{k}: at most {n} characters")
        vals[k] = v or None
    if vals["country"]:
        vals["country"] = vals["country"].upper()
        if not re.fullmatch(r"[A-Z]{2}", vals["country"]):
            raise ValueError("country: two letters, like PT")
    def write():
        with db_open(path, write=True) as db:
            db.execute("INSERT OR IGNORE INTO site (name) VALUES (?)", (d["name"],))
            db.execute("UPDATE site SET place=?, country=?, provider=?, note=? WHERE name=?", (*vals.values(), d["name"]))
    with_retry(write)


def site_info(db, sources):
    """name -> what is known of each site: found (ip, asn, prefix, as_name, found_cc), typed in (place, country,
    provider, note), and what the page shows (cc, network): typed in, else found."""
    rows = {r[0]: r[1:] for r in db.execute("SELECT name, ip, asn, prefix, cc, place, country, provider, note FROM site")}
    names = dict(db.execute("SELECT asn, name FROM asn WHERE asn IN (SELECT asn FROM site)"))
    out = {}
    for s in sources:
        ip, asn, prefix, cc, place, country, provider, note = rows.get(s, (None,) * 8)
        m = re.fullmatch(r"(?:.* - )?(.*?)(?:, ([A-Z]{2}))?", names.get(asn) or "")
        out[s] = {"ip": ip, "asn": asn or None, "prefix": prefix, "as_name": m.group(1) or None, "found_cc": cc,
                  "place": place, "country": country, "provider": provider, "note": note,
                  "cc": country or cc, "network": provider or m.group(1) or None}
    return out


def round_rows(source, ts, pings, traces):
    rp = []
    for tid, rtts in (pings or {}).items():
        med, loss, jit, ok = summarize(rtts)
        rp.append((source, tid, ts, med, loss, jit, json.dumps(ok)))
    rt = [(source, tid, ts, json.dumps(h, separators=(",", ":")), path_key(h)) for tid, h in traces.items() if h]
    return rp, rt


def store(path, rp, rt, now):
    """One round's rows, in one write. Old rows are not deleted here: prune does that, in the background."""
    hops = [h for row in rt for h in json.loads(row[3])]
    asns = sorted({h["asn"] for h in hops if h.get("asn")})
    ips = sorted({h["ip"] for h in hops if h.get("ip")})

    def write():
        with db_open(path, write=True) as db:
            db.executemany("INSERT OR REPLACE INTO ping VALUES (?,?,?,?,?,?,?)", rp)
            db.executemany("INSERT OR REPLACE INTO trace (source, target, ts, hops) VALUES (?,?,?,?)",
                           [r[:4] for r in rt])
            db.executemany("INSERT OR REPLACE INTO path VALUES (?,?,?,?)", [(*r[:3], r[4]) for r in rt])
            # every value a placeholder: PyMySQL then sends these as one batch, not a round trip per row
            db.executemany("INSERT OR IGNORE INTO asn (asn, ts) VALUES (?, ?)", [(a, 0) for a in asns])
            db.executemany("INSERT OR IGNORE INTO ptr (ip, ts) VALUES (?, ?)", [(ip, 0) for ip in ips])
            db.executemany("INSERT OR IGNORE INTO rounds VALUES (?, ?)", sorted({(r[0], r[2]) for r in rp}))
    me = threading.get_ident()
    STORING.add(me)             # a clean stop waits for this write, not for the probes
    try:
        with_retry(write)       # deadlocks, lock timeouts and busy files: the rows are idempotent, so try again
    finally:
        STORING.discard(me)


STOP = threading.Event()        # set on SIGTERM or SIGINT: the loops end, and the process exits (see run_main)
STORING = set()                 # the threads in the middle of a store


def stored_pairs(db, table):
    """(source, target) of every row of a table, found by seeks on its primary key: no scan of the whole table."""
    out, s = [], ""
    while r := db.execute(f"SELECT source FROM {table} WHERE source>? ORDER BY source LIMIT 1", (s,)).fetchone():
        s, t = r[0], ""
        while r := db.execute(f"SELECT target FROM {table} WHERE source=? AND target>? ORDER BY target LIMIT 1",
                              (s, t)).fetchone():
            t = r[0]
            out.append((s, t))
    return out


def drop_window(path, table, where, key, cut):
    """Delete the oldest window of one table's rows older than cut (500 rounds at most). False when none is left."""
    with db_open(path, write=True) as db:
        lo = db.execute(f"SELECT MIN(ts) FROM {table} WHERE {where} AND ts<?", (*key, cut)).fetchone()[0]
        if lo is None:
            return False
        db.execute(f"DELETE FROM {table} WHERE {where} AND ts<?", (*key, min(cut, lo + 500 * STEP)))
    return True


def prune(path, now):
    """Rows older than RETENTION_DAYS, one window of time at a time, each window its own short write: a round that
    is waiting gets in between. Per (source, target), so no statement reads a whole table; then the hop names
    that no stored route uses any more (prune_names)."""
    cut = now - RETENTION_DAYS * 86400
    for table in ("ping", "trace", "path"):      # trace before path: fill_paths would bring the old routes back
        with db_open(path) as db:
            pairs = stored_pairs(db, table)
        for s, t in pairs:
            while with_retry(lambda: drop_window(path, table, "source=? AND target=?", (s, t), cut)):
                time.sleep(.01)
    with db_open(path) as db:
        sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM rounds")]
    for s in sources:
        while with_retry(lambda: drop_window(path, "rounds", "source=?", (s,), cut)):
            time.sleep(.01)
    prune_names(path)


def prune_names(path):
    """Hop names (ptr) that no stored route passes through, deleted 500 at a time. Only when there are more than
    10,000 of them: the check reads every route, which is not worth doing for a few hundred names.
    ponytail: reads every stored route at once for the set of live hops; per-site sets if this ever gets slow."""
    with db_open(path) as db:
        if db.execute("SELECT COUNT(*) FROM ptr").fetchone()[0] <= 10000:
            return
        live = set()
        for s, t in stored_pairs(db, "path"):
            for (p,) in db.execute("SELECT DISTINCT path FROM path WHERE source=? AND target=?", (s, t)).fetchall():
                live.update(p.split(","))
        gone = [ip for (ip,) in db.execute("SELECT ip FROM ptr WHERE ts>0") if ip not in live]
    for i in range(0, len(gone), 500):
        chunk = gone[i:i + 500]

        def write():
            with db_open(path, write=True) as db:
                db.executemany("DELETE FROM ptr WHERE ip=?", [(ip,) for ip in chunk])
        with_retry(write)      # a hop that answers again is stored again, and named again


def prune_daily(path):
    """The old rows go on a daily cycle in the background, the first time a minute after start: a round never
    waits for them. Ends with STOP."""
    STOP.wait(60)
    while not STOP.is_set():
        try:
            prune(path, int(time.time()))
        except Exception as e:      # the next day tries again
            log(f"pruning old rows: {e}")
        STOP.wait(86400)


def every_round(fn):
    """fn(ts) once per step, ts the start of the step; ends with STOP. A step this loop has run is never run again,
    even when the clock goes back to it: the loop waits, and says so once. No sleep is longer than a step."""
    done, warned = set(), False
    while not STOP.is_set():
        ts = int(time.time()) // STEP * STEP
        if ts in done:
            if not warned:
                log(f"the clock is back at step {ts}, which already ran: waiting for the next one")
                warned = True
            STOP.wait(min(STEP, max(1.0, max(done) + STEP - time.time())))
            continue
        warned, done = False, {x for x in done if x > ts - 86400} | {ts}
        started = time.monotonic()
        try:
            fn(ts)
        except Exception as e:
            log(f"round {ts} failed: {e}")
        took = time.monotonic() - started
        if took > STEP:
            log(f"round {ts} took {took:.0f} s, longer than the {STEP} s step")
        STOP.wait(min(STEP, max(1.0, ts + STEP - time.time())))


def checkpoint(path):
    """SQLite: fold the write-ahead log into the file, so the file alone holds the history after a stop."""
    if db_kind(path) == "sqlite":
        with db_open(path) as db:
            db.execute("PRAGMA busy_timeout=2000")      # a stop must not wait the 30 s a round may wait
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def run_main(work, server=None, path=None):
    """Run the main thread's loop (serve_forever, or an agent's rounds) until SIGTERM or Ctrl-C. Then the loops see
    STOP, a store in progress gets 5 s, the database is checkpointed, and the process exits at once: sys.exit would
    wait for every traceroute still queued. Returns when work ends by itself (nothing to clean up then)."""
    if threading.current_thread() is not threading.main_thread():
        return work()
    previous = signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))    # raised in this thread, out of the loop
    try:
        work()
    except (SystemExit, KeyboardInterrupt):
        pass
    else:
        signal.signal(signal.SIGTERM, previous)
        return
    STOP.set()
    if server:
        server.server_close()
    end = time.time() + 5
    while (STORING or ALERTS.queue or ALERTS.busy) and time.time() < end:    # an alert being sent should leave too
        time.sleep(.05)
    if path:
        try:
            checkpoint(path)
        except Exception as e:
            log(f"checkpoint: {e}")
    log("stopped")
    sys.stdout.flush()
    os._exit(0)


def collector(path, source, targets_fn, ping_fn, trace_fn, before=lambda: None, after=lambda ts: None):
    lossy, first = Lossy(), [True]

    def one(ts):
        before()

        def early(pings):          # the pings are on disk before the traces end: a new install's first chart needs no mtr
            try:
                store(path, *round_rows(source, ts, pings, {}), ts)
            except Exception as e:  # the full write below still happens
                log(f"round {ts}: storing the pings early failed: {e}")
        # only the first round: later rounds would write their pings twice for nothing
        pings, traces = probe_round(targets_fn(), ts, ping_fn, trace_fn, lossy.fresh, on_pings=early if first[0] else None)
        first[0] = False
        lossy.update(pings)
        store(path, *round_rows(source, ts, pings, traces), ts)     # the same rows again: INSERT OR REPLACE
        after(ts)
    every_round(one)


# ---------- remote agents ----------

def steps():
    """What the server tells its agents about timing: they probe on its clock."""
    return {"step": STEP, "pings": PINGS, "trace_step": TRACE_STEP}


def take_steps(got):
    """An agent takes the server's step, pings and TRACE_STEP (a server older than TRACE_STEP sends none)."""
    global STEP, PINGS, TRACE_STEP
    STEP, PINGS = _int(got["step"], 60, 3600), _int(got["pings"], 1, 100)
    TRACE_STEP = _int(got["trace_step"], 60, 86400) if got.get("trace_step") else None


def refused(code, body):
    """Did the server refuse this round for what it holds? Only then is it dropped: smoketrace's own answer
    ({"error": "bad round..."}, every version), or a round too large to ever pass. Any other 400 may be a proxy in
    front (HTTP sent to an HTTPS port, a firewall), and the round waits until that is fixed."""
    if code == 413:
        return True
    try:
        return code == 400 and str(json.loads(body).get("error", "")).startswith("bad round")
    except (ValueError, AttributeError):
        return False


def run_agent(server, token, ping_fn, trace_fn):
    """Push mode: probe from here, push each round to the server; keep rounds while it is unreachable."""
    def call(path, body=None):
        req = urllib.request.Request(server + path, data=body,
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                                              "User-Agent": f"smoketrace-agent/{VERSION}"})
        try:
            with OPENER.open(req, timeout=30) as r:
                return read_json(r, 8 << 20)
        except urllib.error.HTTPError as e:
            redirected(e, server)
            raise

    backlog = deque(maxlen=AGENT_BACKLOG)   # ponytail: in memory, lost on restart; a file if that ever matters
    targets, lossy, told = [], Lossy(), {}

    def one(ts):
        nonlocal targets
        try:
            got = call("/api/agent/targets")
            targets = agent_targets(got["targets"])
            take_steps(got)                 # the primary decides
            if newer(got.get("latest")) and told.get("v") != got["latest"]:
                told["v"] = got["latest"]
                log(f"smoketrace {got['latest']} is out; this agent runs {VERSION}: docker compose pull && docker compose up -d")
        except Exception as e:
            log(f"cannot fetch targets from {server}: {e}" + (" (using the last list)" if targets else ""))
        if targets:
            pings, traces = probe_round(targets, ts, ping_fn, trace_fn, lossy.fresh)
            lossy.update(pings)
            payload = json.dumps({"ts": ts, "pings": pings, "traces": traces, "ip": my_ip()}, separators=(",", ":"))
            backlog.append((ts, payload.encode()))       # "ip": 0.13; kept as the bytes that go on the wire
        while backlog:
            body = backlog[0][1][:-1] + b',"sent":%d}' % int(time.time())   # the clock now, spliced in, not re-encoded
            try:
                call("/api/agent/push", body)
            except urllib.error.HTTPError as e:
                why = e.read(4000).decode("utf-8", "replace")
                if not refused(e.code, why):     # a wrong token, a server in trouble, a proxy: keep it for later
                    log(f"push to {server} failed, {len(backlog)} round(s) kept: {e} {why[:300]}")
                    break
                # refused for what it holds: sending it again cannot help, and it must not hold up the rest
                log(f"push to {server}: the round of {backlog[0][0]} was refused and is dropped: {e} {why[:300]}")
            except Exception as e:
                log(f"push to {server} failed, {len(backlog)} round(s) kept: {e}")
                break
            backlog.popleft()

    log(f"smoketrace agent: pushing to {server}")
    worker = threading.Thread(target=every_round, args=(one,), daemon=True)   # its probes may be queued for minutes
    worker.start()
    run_main(lambda: wait_for(worker))


def wait_for(thread):
    """Join in slices, so the main thread can take a signal while a daemon thread works."""
    while thread.is_alive():
        thread.join(1)


def run_listener(listen, token, ping_fn, trace_fn):
    """Pull mode: the server comes to us each round with our targets and takes the rounds we have."""
    host, _, port = listen.rpartition(":")
    state = {"targets": [], "backlog": deque(maxlen=AGENT_BACKLOG), "lossy": Lossy(), "ip": None}
    lock, got_targets = threading.Lock(), threading.Event()

    class Pull(BaseHTTPRequestHandler):
        timeout = 30            # a silent server does not hold a thread

        def do_GET(self):
            self.reply(200, b"ok") if self.path == "/livez" else self.reply(404, b"not found")

        def do_POST(self):
            given = self.headers.get("Authorization", "").removeprefix("Bearer ").encode()
            if self.path != "/api/agent/pull" or not hmac.compare_digest(given, token.encode()):
                return self.reply(401, b'{"error":"bad token"}')
            try:
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(read_body(self.rfile, min(max(size, 0), MAX_PUSH)))
                with lock:
                    state["targets"] = agent_targets(body["targets"])
                    got_targets.set()
                    take_steps(body)
                    ack = _int(body.get("ack") or 0, 0, 2 ** 40)
                    while state["backlog"] and state["backlog"][0][0] <= ack:
                        state["backlog"].popleft()      # the server has these: drop them only now
                    # a round stamped ahead of this clock was stamped by a clock that was wrong: it is dropped, not
                    # sent (the server would never take it, and it would hold back the rounds behind it)
                    kept = deque((e for e in state["backlog"] if e[0] <= int(time.time()) + STEP), maxlen=AGENT_BACKLOG)
                    if len(kept) < len(state["backlog"]):
                        log(f"dropped {len(state['backlog']) - len(kept)} round(s) stamped ahead of this clock")
                    state["backlog"] = kept
                    rounds, ip = [p for _, p in list(kept)[:PULL_BATCH]], state["ip"]
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
                return self.reply(400, json.dumps({"error": str(e)}).encode())
            # the rounds are JSON already: they are joined into the answer, not encoded again
            tail = json.dumps({"ip": ip, "version": VERSION, "sent": int(time.time())}, separators=(",", ":"))
            self.reply(200, b'{"rounds":[' + b",".join(rounds) + b"]," + tail[1:].encode())

        def reply(self, code, body):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    def one(ts):
        # until the server has asked, there are no targets: the first round waits for them (up to the step's end)
        # instead of giving its step away
        got_targets.wait(max(0, ts + STEP - time.time() - 1))
        state["ip"] = my_ip()
        with lock:
            targets = list(state["targets"])
        if targets:
            pings, traces = probe_round(targets, ts, ping_fn, trace_fn, state["lossy"].fresh)
            state["lossy"].update(pings)
            payload = json.dumps({"ts": ts, "pings": pings, "traces": traces}, separators=(",", ":")).encode()
            with lock:
                state["backlog"].append((ts, payload))

    threading.Thread(target=every_round, args=(one,), daemon=True).start()
    log(f"smoketrace agent: waiting for the server on {listen}")
    server = Server((host or "0.0.0.0", int(port)), Pull)
    run_main(server.serve_forever, server)


PULL_ACK = {}
PULL_LOCKS = {}


def pull_agent(path, name, agent):
    """Pull an agent's rounds, one pull at a time: a pull still running (a slow agent) is not piled on by the next.
    A database error is logged; the rounds it did not acknowledge are pulled again next time."""
    if not PULL_LOCKS.setdefault(name, threading.Lock()).acquire(blocking=False):
        return
    try:
        pull_rounds(path, name, agent)
    except Exception as e:
        log(f"pull from {name} failed, its rounds are pulled again next time: {e!r}")
    finally:
        PULL_LOCKS[name].release()


def sane_ts(v):
    """v as a round time or ack: a whole number of seconds since the epoch, else None."""
    try:
        return _int(v, 0, 2 ** 40)
    except ValueError:
        return None


def pull_ack_of(path, name):
    """The ack to send an agent first: the one kept in meta (a restart does not ask for its rounds again). A value
    above now + STEP is a bad clock's leftover, dropped."""
    if name not in PULL_ACK:
        with db_open(path) as c:
            row = c.execute("SELECT v FROM meta WHERE k=?", (f"pull_ack:{name}",)).fetchone()
        ack = sane_ts(int(row[0])) if row and row[0] and row[0].isdigit() else None
        PULL_ACK[name] = ack if ack is not None and ack <= int(time.time()) + STEP else 0
    return PULL_ACK[name]


def remember_ack(path, name, ack):
    if PULL_ACK.get(name) != ack:
        with db_open(path) as c:
            c.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (f"pull_ack:{name}", str(ack)))
        PULL_ACK[name] = ack


def pull_rounds(path, name, agent):
    ack = pull_ack_of(path, name)
    for _ in range(AGENT_BACKLOG // PULL_BATCH + 1):
        mine = targets_for(name)
        body = {**steps(), "ack": ack, "targets": [agent_view(t) for t in mine]}
        req = urllib.request.Request(agent["url"].rstrip("/") + "/api/agent/pull", data=json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {agent['token']}",
                                              "Content-Type": "application/json", "User-Agent": "smoketrace"})
        try:
            with OPENER.open(req, timeout=30) as r:
                now = int(time.time())
                got = read_json(r, 64 << 20)
            rounds = got["rounds"]
            if not isinstance(rounds, list):
                raise ValueError(f"rounds is {type(rounds).__name__}, not a list")
        except urllib.error.HTTPError as e:
            redirected(e, agent["url"])
            log(f"cannot pull from {name} ({agent['url']}): {e}")
            return
        except Exception as e:
            log(f"cannot pull from {name} ({agent['url']}): {e}")
            return
        note_site(path, name, site_ip(got.get("ip")))
        AGENT_VERSIONS[name] = got.get("version") if VERSION_RE.fullmatch(str(got.get("version"))) else None
        ids, batch, stored = {t["id"] for t in mine}, 0, True
        sent = sane_ts(got.get("sent"))              # the agent's clock when it answered: new agents only
        for r in rounds if isinstance(rounds, list) else []:
            # a round the server refuses is acknowledged too: it would be refused again. The ack goes beyond now + STEP
            # only once (below), so a round from the future is never kept waiting in the agent's backlog
            raw = sane_ts(r.get("ts")) if isinstance(r, dict) else None
            try:
                ts, pings, traces, dropped = clean_round({**r, "sent": sent} if sent is not None else r, ids, now, name)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                log(f"rejected a round from {name}: {e}")
            else:
                try:
                    store(path, *round_rows(name, ts, pings, traces), now)
                except Exception as e:      # a database error: the rounds from here are pulled again next time
                    log(f"cannot store a round from {name}, it is pulled again next time: {e!r}")
                    stored = False
                    break
                ALERTS.check(path, name)    # after each round, so a batch counts as the rounds it holds
                if dropped:
                    log(f"from {name}'s round {ts}, left out: {'; '.join(dropped[:5])}")
            if raw is not None:
                batch = max(batch, raw)
        # the ack is this answer's own rounds only; one ahead of the cap is sent once more, never kept
        cap = (now if sent is None else sent) + STEP      # the ack is in the agent's own time
        ack = batch
        remember_ack(path, name, batch if batch <= cap else 0)
        if not stored or (len(rounds) < PULL_BATCH and batch <= cap):
            return


# ---------- queries ----------

def load_paths(db, src, tid, since=0):
    """[(ts, path key)] of one target's traces, oldest first, led by the last one before since: the route the window
    starts on, so a change right after the window's start is seen (a window without it counted none)."""
    rows = db.execute("SELECT ts, path FROM path WHERE source=? AND target=? AND ts>=? ORDER BY ts", (src, tid, since)).fetchall()
    if since:
        seed = db.execute("SELECT ts, path FROM path WHERE source=? AND target=? AND ts<? ORDER BY ts DESC LIMIT 1",
                          (src, tid, since)).fetchone()
        if seed:
            rows.insert(0, tuple(seed))
    return rows


def hops_at(db, src, tid, ts):
    row = db.execute("SELECT hops FROM trace WHERE source=? AND target=? AND ts=?", (src, tid, ts)).fetchone()
    return json.loads(row[0]) if row else []


def last_rounds(db):
    """{source: ts of its last stored round}"""
    return dict(db.execute("SELECT source, MAX(ts) FROM rounds GROUP BY source"))


def last_trace(db, src, tid):
    row = db.execute("SELECT hops FROM trace WHERE source=? AND target=? ORDER BY ts DESC LIMIT 1", (src, tid)).fetchone()
    return json.loads(row[0]) if row else []


BULK_CHUNK = 100            # targets per "target IN (...)" read: one statement per chunk, not per target
PING_SQL = "SELECT target, ts, median, loss, jitter FROM ping WHERE source=? AND target IN ({}) AND ts>=? ORDER BY target, ts"
PATH_SQL = "SELECT target, ts, path FROM path WHERE source=? AND target IN ({}) AND ts>=? ORDER BY target, ts"
# the last route before a window, one target's part: a chunk's parts go in one statement, each a seek on the key (an IN with
# a correlated MAX scanned every target's history: 2 s a chunk)
PATH_SEED_SQL = "SELECT * FROM (SELECT target, ts, path FROM path WHERE source=? AND target=? AND ts<? ORDER BY ts DESC LIMIT 1) s{}"


REST = itemgetter(slice(1, None))        # a row without its first column


def bulk_rows(db, sql, src, tids, since, seed=None):
    """{target: [row without the target]} for many targets, a statement per BULK_CHUNK targets. Targets with no
    rows are missing from the result. seed: one target's SQL for its last row before since (as load_paths reads it),
    taking (source, target, since); that row is put first."""
    out = {}
    for i in range(0, len(tids), BULK_CHUNK):
        chunk = tids[i:i + BULK_CHUNK]
        marks = ",".join("?" * len(chunk))
        if seed:
            parts = " UNION ALL ".join(seed.format(k) for k in range(len(chunk)))
            for tid, ts, path in db.execute(parts, [v for tid in chunk for v in (src, tid, since)]).fetchall():
                out[tid] = [(ts, path)]
        if len(chunk) == 1:              # nothing to group: the database leaves the target out, no copy of each row here
            one = sql.replace("SELECT target, ", "SELECT ").replace("ORDER BY target, ts", "ORDER BY ts").format("?")
            rows = db.execute(one, (src, chunk[0], since)).fetchall()
            if rows:
                out.setdefault(chunk[0], []).extend(rows)
            continue
        rows = db.execute(sql.format(marks), (src, *chunk, since)).fetchall()
        for tid, group in itertools.groupby(rows, key=itemgetter(0)):
            out.setdefault(tid, []).extend(map(REST, group))      # C, not a loop: a week of 500 targets is millions of rows
    return out


def summary(db, src, t, now, full=True, spark=True, rows=None, paths=None):
    """One target as one source sees it: status, last round, figures, and (full) its routes over 24 h.
    rows and paths are the 24 h reads when the caller has them already (see summaries)."""
    if rows is None:
        rows = db.execute("SELECT ts, median, loss, jitter FROM ping WHERE source=? AND target=? AND ts>=? ORDER BY ts",
                          (src, t["id"], now - 86400)).fetchall()
    last_ts, med, loss, jit = rows[-1] if rows else (None, None, None, None)
    meds = [r[1] for r in rows if r[1] is not None]
    base = statistics.median(meds) if meds else None
    out = {**t, "status": status_of(now, last_ts, med, loss, base, t), "last_ts": last_ts,
           "median": med, "loss": loss, "jitter": jit, "baseline": base}
    if full:
        segs, _ = route_segments(load_paths(db, src, t["id"], now - 86400) if paths is None else paths)
        out.update(route_changes=max(0, len(segs) - 1), last_change=segs[-1]["from"] if len(segs) > 1 else None)
    if full and spark:      # the sparkline goes with the routes: /api/target asks for neither
        out["spark"] = [[ts, None if m is None else round(m, 2), l] for ts, m, l, _ in rows]
    return out


def summaries(db, src, targets, now, full=True, spark=True):
    """summary() of each target, read a chunk at a time: {target id: summary}."""
    out = {}
    for i in range(0, len(targets), BULK_CHUNK):
        chunk = targets[i:i + BULK_CHUNK]
        tids = [t["id"] for t in chunk]
        rows = bulk_rows(db, PING_SQL, src, tids, now - 86400)
        paths = bulk_rows(db, PATH_SQL, src, tids, now - 86400, PATH_SEED_SQL) if full else {}
        out.update({t["id"]: summary(db, src, t, now, full, spark, rows.get(t["id"], []), paths.get(t["id"], []))
                    for t in chunk})
    return out


def probers(t, sources):
    """The sources that probe a target: the server's own (unless nomasterpoll), then the agents it lists."""
    return ([sources[0]] if t.get("master", True) else []) + [
        s for s in sources[1:] if t.get("slaves") is None or s in t["slaves"]]


def targets_for(name):
    return [t for t in Handler.targets if name in probers(t, Handler.sources)]


def overview(db, sources, src, targets, now):
    last = last_rounds(db)
    mine = [t for t in targets if src in probers(t, sources)]
    rows = summaries(db, src, mine, now)
    if len(sources) > 1:      # each other site's status per target, one chunked read per site
        theirs = {x: {tid: s["status"] for tid, s in summaries(
            db, x, [t for t in mine if x in probers(t, sources)], now, full=False, spark=False).items()}
            for x in sources if x != src}
    for t in mine:
        row = rows[t["id"]]
        if len(sources) > 1:
            row["by_source"] = {s: row["status"] if s == src else theirs[s][t["id"]] for s in probers(t, sources)}
    return {"now": now, "step": STEP, "source": src, "targets": [rows[t["id"]] for t in mine], "auth": bool(PASSWORD),
            "sources": [{"name": s, "last_ts": last.get(s)} for s in sources]}


def editable_why():
    """Why the page cannot edit the targets, or None when it can."""
    if CONFIG["source"] == "demo":
        return "demo"
    return None if PASSWORD else "password"     # anyone who can open the page could change what the server probes


def target_detail(db, src, t, rng, now):
    since = now - rng
    bucket = STEP * max(1, math.ceil(rng / MAX_POINTS / STEP))
    rows = db.execute("SELECT ts, median, loss, jitter, rtts FROM ping WHERE source=? AND target=? AND ts>=? ORDER BY ts",
                      (src, t["id"], since)).fetchall()
    segs, known = route_segments(load_paths(db, src, t["id"]))    # whole history: route letters stay stable
    vis = [{**s, "label": label(s["route"]), "hops": len(known[s["route"]]), "change": k > 0 and s["from"] >= since}
           for k, s in enumerate(segs) if s["end"] > since]
    events = target_events(db, src, t, since, now, rows=rows, segs=segs)[:100]      # the same window, the same route letters
    return {"target": summary(db, src, t, now, full=False), "source": src, "from": since, "to": now, "events": events,
            "bucket": bucket, "points": bucketize(rows, bucket), "segments": vis, "step": STEP,
            "loss_warn": threshold(t, "loss_warn", LOSS_WARN), "loss_crit": threshold(t, "loss_crit", LOSS_CRIT),
            "pings": PINGS}


def trace_detail(db, src, tid, ts, vs):
    """Trace at/just before ts (latest if None) vs the last trace of the previous route, or the previous round."""
    paths = load_paths(db, src, tid)
    if not paths:
        return {"cur": None}
    segs, _ = route_segments(paths)
    tss = [x for x, _ in paths]
    i = len(tss) - 1 if ts is None else max(0, bisect.bisect_right(tss, ts) - 1)
    seg_at = lambda when: max((k for k, s in enumerate(segs) if s["from"] <= when), default=0)
    k = seg_at(tss[i])
    j, fallback = i - 1, False
    if vs == "route":
        if k > 0:
            j = bisect.bisect_left(tss, segs[k - 1]["to"])
        else:
            fallback = True

    def side(n):
        if n < 0:
            return None
        when, hops = tss[n], hops_at(db, src, tid, tss[n])
        r = segs[seg_at(when)]["route"]
        row = db.execute("SELECT loss FROM ping WHERE source=? AND target=? AND ts=?", (src, tid, when)).fetchone()
        origin = None if row and row[0] == 0 else loss_origin(hops)     # no ping loss that round: nothing to blame
        return {"ts": when, "hops": hops, "route": r, "label": label(r), "origin": origin}

    cur, prev = side(i), side(j)
    asns = sorted({h.get("asn") for s in (cur, prev) if s for h in s["hops"] if h.get("asn")})
    names = dict(db.execute(f"SELECT asn, name FROM asn WHERE asn IN ({','.join('?' * len(asns))})", asns)) if asns else {}
    ptr = ptr_of(db, [h["ip"] for s in (cur, prev) if s for h in s["hops"]])
    return {"cur": cur, "prev": prev, "vs": vs, "fallback": fallback, "asn_names": names, "ptr_names": ptr,
            "rows": diff_hops(prev and prev["hops"], cur["hops"])}


# ---------- the dashboard ----------

SEVERITY = {"ok": 0, "warn": 1, "crit": 2, "down": 3}
STATUS = {v: k for k, v in SEVERITY.items()}
BOARD_BUCKET = {6 * 3600: 300, 86400: 900, 7 * 86400: 7200}      # heatmap cell per range: 72, 96, 84 cells
BOARD_CACHE = {}            # (source or "all", range) -> (computed at, data version, board, its JSON, the JSON gzipped)
CACHE_LOCK = threading.Lock()   # the config generation and what is cached move together: see fresh_board
METRICS_LOCK = threading.Lock()  # /metrics: one computation while several scrapers ask at once
EDIT_LOCK = threading.Lock()
BOARD_LOCKS = {}


def data_version(db):
    """What a cached answer was made from: the config's generation and each site's last round. The generation is
    read first, so a config applied while an answer is made leaves that answer stale, never wrongly fresh."""
    gen = CONFIG["gen"]
    return gen, last_rounds(db)


def status_events(points):
    """Status changes in [(ts, status)], held ALERT_ROUNDS rounds like the alerts: [(ts, from, to)]."""
    out, cur, pend, n, first = [], None, None, 0, None
    for ts, st in points:
        if cur is None:
            cur = st
        elif st == cur:
            pend, n = None, 0
        else:
            if st == pend:
                n += 1
            else:
                pend, n, first = st, 1, ts
            if n >= ALERT_ROUNDS:
                out.append((first, cur, st))
                cur, pend, n = st, None, 0
    return out


def hop_info(db, hops, loss=None):
    """The hop to blame: where real loss starts, else the last that answers when the trace ends in silence. `loss`:
    the round's ping loss; with none measured, a trace's own loss (a router that rate-limits ICMP) blames nobody."""
    origin = loss_origin(hops) if loss != 0 else None
    answered = [h for h in hops if h["ip"]]
    if origin is not None:
        h, why = next(h for h in hops if h["ttl"] == origin), "loss"
    elif hops and not hops[-1]["ip"] and answered:
        h, why = answered[-1], "stops"
    else:
        return None
    name = h.get("asn") and (db.execute("SELECT name FROM asn WHERE asn=?", (h["asn"],)).fetchone() or [None])[0]
    return {"why": why, "ttl": h["ttl"], "ip": h["ip"], "asn": h.get("asn"), "as_name": name,
            "ptr": ptr_of(db, [h["ip"]]).get(h["ip"])}


def target_events(db, src, t, since, now, rows=None, segs=None, baseline=None, stats=None, letters=True):
    """Status and route changes of one target as one source saw them, newest first. Route letters come from segs, so
    they match the chart only when segs is the whole history (target_detail); letters=False gives none (the board)."""
    if rows is None:
        rows = db.execute("SELECT ts, median, loss, jitter, rtts FROM ping WHERE source=? AND target=? AND ts>=? "
                          "ORDER BY ts", (src, t["id"], since)).fetchall()
    if segs is None:
        segs, _ = route_segments(load_paths(db, src, t["id"], since))
    if stats is None:
        if baseline is None:
            meds = [r[1] for r in rows if r[1] is not None]
            baseline = statistics.median(meds) if meds else None
        status = status_fn(t, baseline)
        stats = [status(r[1], r[2]) for r in rows]
    ev = [{"ts": ts, "kind": "status", "target": t["id"], "source": src, "from": a, "to": b}
          for ts, a, b in status_events(zip((r[0] for r in rows), stats))]
    ev += [{"ts": s["from"], "kind": "route", "target": t["id"], "source": src,
            "from": label(segs[k - 1]["route"]) if letters else None, "to": label(s["route"]) if letters else None}
           for k, s in enumerate(segs) if k > 0 and s["from"] >= since]
    return sorted(ev, key=lambda e: -e["ts"])


def status_now(rows, now, t):
    """(status, last_ts, median, loss, jitter, baseline) from rows (ts, median, loss, jitter, ...) covering 24 h."""
    day = [r for r in rows if r[0] >= now - 86400]
    meds = [r[1] for r in day if r[1] is not None]
    base = statistics.median(meds) if meds else None
    last_ts, med, loss, jit = day[-1][:4] if day else (None, None, None, None)
    return status_of(now, last_ts, med, loss, base, t), last_ts, med, loss, jit, base


def board(db, sources, src, targets, rng, now, seen=None):
    """Everything the dashboard shows in one compact answer: per target its state now and one heatmap row
    (severity per cell as a string, medians, worst loss, cells where the route changed), the problems and
    the hop they share, and the timeline. seen: (source, target) -> status now, shared by the boards of one "all"."""
    seen = {} if seen is None else seen
    width = BOARD_BUCKET.get(rng, 900)
    start = (now - rng) // width * width
    nb = math.ceil((now - start) / width)
    out, events, problems, fleet = [], [], [], [[] for _ in range(nb)]
    mine = [t for t in targets if src in probers(t, sources)]

    def per_chunk():          # the reads of BULK_CHUNK targets at a time: one chunk in memory, not the whole site
        size = max(5, BULK_CHUNK * 86400 // max(rng, 86400) // 4)   # rows per read, not targets: 25 at 24 h, 5 at 7 d (peak 50 -> 31 MB)
        if rng > 86400 and isinstance(db, sqlite3.Connection):
            size = 1              # no network to save on: a target at a time costs less than sorting the rows out here
        for i in range(0, len(mine), size):
            chunk = mine[i:i + size]
            tids = [t["id"] for t in chunk]
            rows_of = bulk_rows(db, PING_SQL, src, tids, min(start, now - 86400))
            paths_of = bulk_rows(db, PATH_SQL, src, tids, start, PATH_SEED_SQL)
            for x in sources:    # the other sites' state over 24 h, one read each (none again if the memo has it)
                if x != src and len(sources) > 1:
                    need = [t for t in chunk if x in probers(t, sources) and (x, t["id"]) not in seen]
                    got = bulk_rows(db, PING_SQL, x, [t["id"] for t in need], now - 86400)
                    for t in need:
                        seen[x, t["id"]] = status_now(got.get(t["id"], []), now, t)[0]
            for t in chunk:
                yield t, rows_of.get(t["id"], []), paths_of.get(t["id"], [])
    for t, rows, paths in per_chunk():
        st, last_ts, med, loss, jit, base = status_now(rows, now, t)
        seen[src, t["id"]] = st
        rows = [r for r in rows if r[0] >= start]
        status = status_fn(t, base)
        stats = [status(m, l) for _, m, l, _ in rows]
        sev, cmed, closs = [-1] * nb, [[] for _ in range(nb)], [0.0] * nb
        for (ts, m, l, _), s in zip(rows, stats):
            i = min(nb - 1, (ts - start) // width)
            v = SEVERITY[s]
            if v > sev[i]:
                sev[i] = v
            if l > closs[i]:
                closs[i] = l
            if m is not None:
                cmed[i].append(m)
        segs, _ = route_segments(paths)
        changes = [sg["from"] for k, sg in enumerate(segs) if k > 0 and sg["from"] >= now - rng]   # this board's own window, as the chart and the events use
        meds = []
        for i, c in enumerate(cmed):
            v = round(statistics.median(c), 1) if c else None
            meds.append(v)
            if v is not None:
                fleet[i].append(v)
        evs = target_events(db, src, t, now - rng, now, rows, segs, base, stats, letters=False)
        events += evs
        by = {x: seen[x, t["id"]] for x in probers(t, sources)} if len(sources) > 1 else None
        out.append({"id": t["id"], "name": t["name"], "group": t["group"], "host": t["host"], "probe": t["probe"],
                    "port": t["port"], "lookup": t["lookup"], "status": st, "last_ts": last_ts, "median": med,
                    "loss": loss, "jitter": jit, "baseline": base, "route_changes": len(changes),
                    "last_change": changes[-1] if changes else None, "by_source": by,
                    "sev": "".join("." if v < 0 else str(v) for v in sev), "med": meds,
                    "cl": [round(v) for v in closs],
                    "rc": sorted({min(nb - 1, (ts - start) // width) for ts in changes})})
        if st != "ok":
            since = next((e["ts"] for e in evs if e["kind"] == "status" and e["to"] == st), None)
            problems.append({"id": t["id"], "status": st, "since": since,
                             "hop": hop_info(db, last_trace(db, src, t["id"]), loss) if segs and st != "stale" else None,
                             "elsewhere": {k: v for k, v in (by or {}).items() if k != src}})
    clusters = clusters_of(problems)
    local = None
    hurt = [pr for pr in problems if pr["status"] != "stale"]
    if len(sources) > 1 and out and len(hurt) >= 2 and len(hurt) / len(out) >= 0.5:
        if all(pr["elsewhere"] and all(v == "ok" for v in pr["elsewhere"].values()) for pr in hurt):
            local = src               # broken from here only: the problem is near this vantage point
    agent_ev = []
    for name in sources:
        tss = [r[0] for r in db.execute("SELECT ts FROM rounds WHERE source=? AND ts>=? ORDER BY ts", (name, start))]
        for a, b in zip(tss, tss[1:]):
            if b - a > 3 * STEP:
                agent_ev += [{"ts": a + STEP, "kind": "quiet", "source": name}, {"ts": b, "kind": "back", "source": name}]
    last = last_rounds(db)
    events = sorted(events + agent_ev, key=lambda e: -e["ts"])[:500]
    info = site_info(db, sources)
    return {"now": now, "step": STEP, "trace_step": trace_rounds() * STEP, "editable": editable_why() is None,
            "source": src, "range": rng, "start": start, "width": width, "cells": nb,
            "auth": bool(PASSWORD), "version": VERSION, "targets": out, **update_info(),
            "sources": [{"name": x, "last_ts": last.get(x), **{k: info[x][k] for k in ("ip", "asn", "cc", "network", "place")}}
                        for x in sources],
            "fleet": [round(statistics.median(f), 1) if f else None for f in fleet],
            "problems": problems, "clusters": clusters, "local": local, "events": events,
            "loss_warn": LOSS_WARN, "loss_crit": LOSS_CRIT}


def update_info():
    """What the page says about updates: a newer release, if any, and whether its Update button can ask for it."""
    up = newer(LATEST["version"])
    return {"latest": LATEST["version"] if up else None, "latest_url": LATEST["url"] if up else None,
            "can_update": bool(UPDATE_URL) and editable_why() is None}


def clusters_of(problems):
    """Problems whose traceroutes point at the same hop, most targets first."""
    points = {}
    for pr in problems:
        if pr["hop"] and pr["hop"]["ip"]:
            points.setdefault(pr["hop"]["ip"], []).append(pr)
    return sorted(({"hop": prs[0]["hop"], "targets": [x["id"] for x in prs]}
                   for prs in points.values() if len(prs) > 1), key=lambda c: -len(c["targets"]))


ALL = "all"     # the board of every site at once
REFRESHING = set()
WATCHED = {}            # (source or "all", range) -> when a viewer last asked for it
WATCH_FOR = 600         # boards asked for in the last 10 minutes are kept warm; the rest wait for a viewer


def refresh_board(src, rng):
    """Recompute one board in the background, once at a time; the old one is served meanwhile."""
    key = (src, rng)
    if key in REFRESHING:
        return
    REFRESHING.add(key)

    def run():
        try:
            with db_open(Handler.db) as db:
                Handler.fresh_board(db, src, rng, int(time.time()))
        except Exception as e:
            log(f"board {src} {rng}: {e}")
        finally:
            REFRESHING.discard(key)
    try:
        threading.Thread(target=run, daemon=True).start()
    except RuntimeError:          # no thread to be had: the key must not stay in REFRESHING, or it is never made again
        REFRESHING.discard(key)


def warm_boards(now=None):
    """After a round: bring the boards someone is watching up to date before they ask again. Only those: a week of
    every site costs seconds of CPU, and nobody should pay that every round for a view opened once yesterday.
    An idle board is kept as it was: whoever opens it next sees it at once, and a fresh one follows."""
    now = now or time.time()
    for key, at in list(WATCHED.items()):
        if now - at <= WATCH_FOR:
            refresh_board(*key)
        else:
            WATCHED.pop(key, None)


def merge_boards(boards):
    """The board of every site at once. Per target: the worst status among the sites that probe it, with that
    site's figures (so the numbers explain the colour) in `src`; per heatmap cell the worst severity and loss of
    any site; route changes from all of them. Problems and events say which site saw them."""
    order = {b["source"]: i for i, b in enumerate(boards)}
    seen = {}
    for b in boards:
        for x in b["targets"]:
            seen.setdefault(x["id"], []).append((b["source"], x))
    worst = lambda sx: (sx[1]["status"] != "stale", SEVERITY.get(sx[1]["status"], 0), -order[sx[0]])
    cellmax = lambda strs: "".join(max(cs) for cs in zip(*strs))     # "." (no data) < "0" < "3": the worst wins
    targets, rep = [], {}
    for tid, xs in seen.items():
        src, x = max(xs, key=worst)
        rep[tid] = src
        changes = [y["last_change"] for _, y in xs if y["last_change"]]
        targets.append({**x, "src": src, "sev": cellmax([y["sev"] for _, y in xs]),
                        "cl": [max(c) for c in zip(*(y["cl"] for _, y in xs))],
                        "rc": sorted({i for _, y in xs for i in y["rc"]}),
                        "route_changes": sum(y["route_changes"] for _, y in xs),
                        "last_change": max(changes) if changes else None})
    problems = [{**pr, "source": b["source"]} for b in boards for pr in b["problems"] if rep.get(pr["id"]) == b["source"]]
    events = [e if e.get("source") else {**e, "source": b["source"]}
              for k, b in enumerate(boards) for e in b["events"] if k == 0 or e["kind"] not in ("quiet", "back")]
    nb = boards[0]["cells"]
    fleet = [[x["med"][i] for x in targets if x["med"][i] is not None] for i in range(nb)]
    local = [b["local"] for b in boards if b["local"]]
    return {**boards[0], "source": ALL, "targets": targets, "problems": problems, "clusters": clusters_of(problems),
            "local": ", ".join(local) or None, "events": sorted(events, key=lambda e: -e["ts"])[:500],
            "fleet": [round(statistics.median(f), 1) if f else None for f in fleet]}


def minis(db, src, ids, targets, rng, now):
    """Small charts for the cards on screen: ~72 points of [ts, median, p10, p90, loss] per target."""
    width = STEP * max(1, math.ceil(rng / 72 / STEP))
    out = {}
    for t in targets:
        if t["id"] in ids:
            rows = db.execute("SELECT ts, median, loss, jitter, rtts FROM ping WHERE source=? AND target=? AND ts>=? "
                              "ORDER BY ts", (src, t["id"], now - rng)).fetchall()
            out[t["id"]] = [[p[0], p[1], p[4][len(p[4]) // 10] if p[4] else None,
                             p[4][-1 - len(p[4]) // 10] if p[4] else None, p[2]] for p in bucketize(rows, width)]
    return out


def compare(db, sources, t, rng, now):
    """The target's median and loss as every source that probes it saw them, on one time axis."""
    since = now - rng
    bucket = STEP * max(1, math.ceil(rng / MAX_POINTS / STEP))
    out = []
    for src in probers(t, sources):
        # rounds are bucketed by their pooled replies only above one step: below it the stored median is used as it is
        rtts = "rtts" if bucket > STEP else "'[]'"
        rows = db.execute(f"SELECT ts, median, loss, jitter, {rtts} FROM ping WHERE source=? AND target=? AND ts>=? "
                          "ORDER BY ts", (src, t["id"], since)).fetchall()
        out.append({"name": src, "points": [[p[0], p[1], p[2]] for p in bucketize(rows, bucket)]})
    return {"from": since, "to": now, "bucket": bucket, "sources": out}



def metrics(db, sources, targets, now):
    """Prometheus text format: one series per target and source."""
    def lab(**kv):
        return ",".join(f'{k}="{str(v).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34)).replace(chr(10), " ")}"'
                        for k, v in kv.items())
    series = {
        "median_seconds": ("gauge", "Median round-trip time of the last round"),
        "loss_ratio": ("gauge", "Share of pings lost in the last round, 0 to 1"),
        "jitter_seconds": ("gauge", "Mean difference between consecutive replies in the last round"),
        "status": ("gauge", "0 ok, 1 warning, 2 critical, 3 down, 4 no data"),
        "route_changes_24h": ("gauge", "Route changes over the last 24 hours"),
        "last_round_timestamp_seconds": ("gauge", "When the last round was taken"),
    }
    values = {k: [] for k in series}
    sums = {src: summaries(db, src, [t for t in targets if src in probers(t, sources)], now, spark=False)
            for src in sources}
    for t in targets:
        for src in probers(t, sources):
            s = sums[src][t["id"]]
            l = lab(target=t["id"], name=t["name"], group=t["group"], host=t["host"], probe=t["probe"], source=src)
            # a site that has stopped (status stale) keeps its status and last round, not its frozen figures
            figures = () if s["status"] == "stale" else (
                ("median_seconds", s["median"] and s["median"] / 1000),
                ("loss_ratio", s["loss"] is not None and s["loss"] / 100),
                ("jitter_seconds", s["jitter"] and s["jitter"] / 1000), ("route_changes_24h", s["route_changes"]))
            for key, v in (("status", STATUS_CODE[s["status"]]), *figures, ("last_round_timestamp_seconds", s["last_ts"])):
                if v is not None and v is not False:
                    values[key].append(f"smoketrace_{key}{{{l}}} {float(v):g}")
    out = []
    for key, (kind, help_) in series.items():
        out += [f"# HELP smoketrace_{key} {help_}", f"# TYPE smoketrace_{key} {kind}", *values[key]]
    return "\n".join(out) + "\n"


# ---------- alerts ----------

LEVEL = {"down": (0xD03B3B, 5, "rotating_light"), "crit": (0xEC835A, 4, "warning"), "warn": (0xFAB219, 3, "warning"),
         "ok": (0x0CA30C, 3, "white_check_mark"), "route": (0x2A78D6, 3, "twisted_rightwards_arrows"),
         "silent": (0x898781, 4, "zzz"), "release": (0x7A5CC7, 3, "arrow_up")}
WORDS = {"ok": "OK", "warn": "warning", "crit": "critical", "down": "down", "stale": "no data"}


class Alerter:
    """Status and route changes, held for ALERT_ROUNDS rounds before they are sent: Discord, ntfy, any webhook."""

    def __init__(self, discord=None, ntfy=None, webhook=None, routes=True, cooldown=900):
        self.discord, self.ntfy, self.webhook, self.routes, self.cooldown = discord, ntfy, webhook, routes, cooldown
        self.state, self.lock = {}, threading.Lock()
        self.queue, self.cond, self.worker = deque(), threading.Condition(), None   # one worker sends them, in order
        self.busy = False           # the worker is sending the alert it took from the queue (a stop waits for it)
        self.hold = None            # check() collects its alerts here until its transaction has committed

    def enabled(self):
        return bool(self.discord or self.ntfy or self.webhook)

    def emit(self, ev):
        if self.hold is None:
            self.send(ev)
        else:
            self.hold.append(ev)

    def check(self, path, src):
        """After a round from `src` is stored: every target it probes. An alert is sent only once its state is
        committed: a rollback sends nothing, and the next check decides again from the database."""
        if not self.enabled():
            return
        now = int(time.time())
        with self.lock:
            self.hold = held = []
            try:
                with db_open(path) as db:
                    for t in Handler.targets:
                        if src in probers(t, Handler.sources):
                            self.one(db, src, t, now)
            except BaseException:
                self.state = {k: v for k, v in self.state.items() if k[0] != src}   # memory must not outrun the database
                raise
            finally:
                self.hold = None
            for ev in held:
                self.send(ev)

    def one(self, db, src, t, now):
        s = summary(db, src, t, now, full=False)
        row = db.execute("SELECT ts, hops FROM trace WHERE source=? AND target=? ORDER BY ts DESC LIMIT 1",
                         (src, t["id"])).fetchone()
        tts, hops = (row[0], json.loads(row[1])) if row else (None, [])
        key = (src, t["id"])
        k = self.state.get(key) or self.load(db, src, t["id"])
        # the last ALERT_ROUNDS stored rounds decide: checking the same round twice changes nothing
        sev = [SEVERITY[status_fn(t, s["baseline"])(m, loss)] for m, loss in db.execute(
            "SELECT median, loss FROM ping WHERE source=? AND target=? ORDER BY ts DESC LIMIT ?",
            (src, t["id"], ALERT_ROUNDS)).fetchall()]
        if s["status"] != "stale" and len(sev) == ALERT_ROUNDS:   # a silent source is one alert for the source, not per target
            if k is None:       # first look after a start, or after an upgrade: remember, do not alert
                k = {"status": STATUS[sev[0]], "at": now, "hops": hops, "tts": None, "phops": None, "pn": 0, "rat": 0}
            else:
                known = SEVERITY[k["status"]]
                new = min(sev) if min(sev) > known else max(sev) if max(sev) < known else known
                # a change held by the cooldown is sent later if it still differs; down and its recovery never wait
                if new != known and ("down" in (k["status"], STATUS[new]) or now - k["at"] >= self.cooldown):
                    self.emit(self.status_event(db, src, t, {**s, "status": STATUS[new]}, k["status"], hops, now))
                    k["status"], k["at"] = STATUS[new], now
        if k is None:
            return
        self.state[key] = k
        if tts != k["tts"]:                 # not traced this round (many targets take turns): nothing new
            k["tts"] = tts
            p, ref = path_of(hops), path_of(k["hops"])
            if not ref:                     # no route known yet: this one is the reference
                k["hops"] = hops
            elif self.routes and p:
                if same_route(ref, p):
                    k["phops"], k["pn"] = None, 0
                    if fuller(ref, p):
                        k["hops"] = hops
                else:
                    same_new = k["phops"] is not None and same_route(path_of(k["phops"]), p)
                    k["pn"] = k["pn"] + 1 if same_new else 1
                    if not same_new or fuller(path_of(k["phops"]), p):
                        k["phops"] = hops
                    if k["pn"] >= ALERT_ROUNDS and now - k["rat"] >= self.cooldown:
                        self.emit(self.route_event(db, src, t, k["hops"], k["phops"]))
                        k["hops"], k["phops"], k["pn"], k["rat"] = k["phops"], None, 0, now
        self.save(db, src, t["id"], k)

    @staticmethod
    def load(db, src, tid):
        """The state a previous run saved for a target, or None when there is none yet."""
        row = db.execute("SELECT status, at, hops FROM alert_state WHERE source=? AND target=?", (src, tid)).fetchone()
        if row is None:
            return None
        return {"status": row[0], "at": row[1], "hops": json.loads(row[2]), "tts": None, "phops": None, "pn": 0, "rat": 0,
                "saved": tuple(row)}

    @staticmethod
    def save(db, src, tid, k):
        """Written only when it changed: most targets say the same thing every round."""
        now = (k["status"], k["at"], json.dumps(k["hops"]))
        if k.get("saved") == now:
            return
        k["saved"] = now
        db.execute("INSERT OR REPLACE INTO alert_state (source, target, status, at, hops) VALUES (?,?,?,?,?)",
                   (src, tid, *now))

    def sources(self, path, now):
        """Agents that stopped (or started again) sending rounds."""
        if not self.enabled():
            return
        held = []
        with db_open(path) as db:          # sent only after the commit: a rollback sends nothing
            last = last_rounds(db)
            for name in Handler.sources[1:]:
                quiet = last.get(name) is None or now - last[name] > 3 * STEP
                level = "silent" if quiet else "ok"
                row = db.execute("SELECT status FROM alert_state WHERE source=? AND target=''", (name,)).fetchone()
                if row and row[0] != level:
                    held.append({"kind": "source", "level": level, "source": name, "target": None,
                                 "title": f"Agent {name} stopped sending rounds" if quiet else f"Agent {name} is back",
                                 "lines": [f"Last round {datetime.fromtimestamp(last[name]).strftime('%d/%m %H:%M')}"]
                                          if last.get(name) else [], "url": PUBLIC_URL})
                if not row or row[0] != level:      # the first look is remembered, not alerted
                    db.execute("INSERT OR REPLACE INTO alert_state (source, target, status, at, hops) VALUES (?,'',?,?,'[]')",
                               (name, level, now))
        for ev in held:
            self.send(ev)

    def hop_text(self, db, h):
        name = h.get("asn") and (db.execute("SELECT name FROM asn WHERE asn=?", (h["asn"],)).fetchone() or [None])[0]
        asn = f", {h['asn']}{' ' + name.split(' - ')[-1] if name else ''}" if h.get("asn") else ""
        host = ptr_of(db, [h["ip"]]).get(h["ip"])
        return f"hop {h['ttl']} ({f'{host}, ' if host else ''}{h['ip'] or '???'}{asn})"

    def status_event(self, db, src, t, s, old, hops, now):
        title = f"{t['name']} is {WORDS[s['status']]}" if s["status"] != "ok" else f"{t['name']} is OK again"
        lines = [f"Median {s['median']:.1f} ms · loss {s['loss']:.0f} %" if s["median"] is not None
                 else f"Loss {s['loss']:.0f} %", f"Was {WORDS[old]}"]
        origin = loss_origin(hops) if (s["loss"] or 0) > 0 else None     # no ping loss: a silent hop is rate-limiting
        if origin is not None and s["status"] != "ok":
            lines.append("Real loss starts at " + self.hop_text(db, next(h for h in hops if h["ttl"] == origin)))
        answered = [h for h in hops if h["ip"]]
        if hops and not hops[-1]["ip"] and answered:
            lines.append("The traceroute stops after " + self.hop_text(db, answered[-1]))
        for other in probers(t, Handler.sources):
            if other != src:
                lines.append(f"Seen from {other}: {WORDS[summary(db, other, t, now, full=False)['status']]}")
        return {"kind": "status", "level": s["status"], "previous": old, "source": src, "target": t["id"],
                "title": title, "lines": lines, "url": PUBLIC_URL and f"{PUBLIC_URL}/#/t/{t['id']}"}

    def route_event(self, db, src, t, old, hops):
        lines = []
        for r in diff_hops(old, hops):
            if r["state"] in ("changed", "added", "removed"):
                a, b = r["prev"], r["cur"]
                lines.append(f"{self.hop_text(db, b or a)}: {(a or {}).get('ip') or '—'} → {(b or {}).get('ip') or '—'}")
        old_as = [h["asn"] for h in old if h.get("asn")]
        new_as = [h["asn"] for h in hops if h.get("asn")]
        if old_as and new_as and list(dict.fromkeys(old_as)) != list(dict.fromkeys(new_as)):
            lines.append(f"AS path: {' › '.join(dict.fromkeys(old_as))}  →  {' › '.join(dict.fromkeys(new_as))}")
        return {"kind": "route", "level": "route", "source": src, "target": t["id"],
                "title": f"Route to {t['name']} changed", "lines": lines[:8],
                "url": PUBLIC_URL and f"{PUBLIC_URL}/#/t/{t['id']}"}

    def send(self, ev):
        ev = {**ev, "ts": int(time.time())}
        log(f"alert: {ev['title']} (from {ev['source']})")
        with self.cond:
            if len(self.queue) >= ALERT_QUEUE:      # a channel that is down must not grow memory: the oldest non-down goes
                i = next((i for i, e in enumerate(self.queue) if e["level"] != "down"), None)
                if i is None and ev["level"] != "down":
                    log(f"alert queue full: {ev['title']} dropped")
                    return
                i = 0 if i is None else i
                log(f"alert queue full: {self.queue[i]['title']} dropped")
                del self.queue[i]
            self.queue.append(ev)
            if self.worker is None:
                self.worker = threading.Thread(target=self.run, daemon=True)
                self.worker.start()
            self.cond.notify()

    def run(self):
        while True:
            with self.cond:
                while not self.queue:
                    self.cond.wait()
                ev = self.queue.popleft()
                self.busy = True
            try:
                self.deliver(ev)
            finally:
                self.busy = False

    def deliver(self, ev):
        for name in ("discord", "ntfy", "webhook"):
            if getattr(self, name):
                try:
                    getattr(self, "to_" + name)(ev)
                except Exception as e:
                    log(f"alert to {name} failed: {e}")

    @staticmethod
    def post(url, data, headers):
        """One POST; a 429 or a 5xx is tried again up to 3 times, after Retry-After (at most 60 s, 5 s if none)."""
        for attempt in range(3):
            req = urllib.request.Request(url, data=data, headers={"User-Agent": "smoketrace", **headers})
            try:
                OPENER.open(req, timeout=10).close()
                return
            except urllib.error.HTTPError as e:
                if (e.code != 429 and e.code < 500) or attempt == 2:
                    raise
                try:
                    wait = float(e.headers.get("Retry-After") or 5)
                    if wait != wait:        # nan: float() takes it, sleep() does not
                        raise ValueError
                except ValueError:          # an HTTP date, or nan: not worth parsing here
                    wait = 5.0
                time.sleep(min(max(wait, 0), 60))

    def to_discord(self, ev):
        color = LEVEL[ev["level"]][0]
        title, footer = ev["title"][:256], f"smoketrace · seen from {ev['source']}"[:2048]
        # Discord allows 6000 characters across title, description and footer together
        description = "\n".join(ev["lines"])[:min(4096, 6000 - len(title) - len(footer))]
        embed = {"title": title, "description": description, "color": color, "footer": {"text": footer},
                 "timestamp": datetime.fromtimestamp(ev["ts"], timezone.utc).isoformat()}
        if ev.get("url"):
            embed["url"] = ev["url"]
        self.post(self.discord, json.dumps({"username": "smoketrace", "embeds": [embed]}).encode(),
                  {"Content-Type": "application/json"})

    def to_ntfy(self, ev):
        _, prio, tag = LEVEL[ev["level"]]
        title = f"{ev['title']} (from {ev['source']})"
        headers = {"Title": "=?UTF-8?B?" + base64.b64encode(title.encode()).decode() + "?=",
                   "Priority": str(prio), "Tags": tag}
        if ev.get("url"):
            headers["Click"] = ev["url"]
        self.post(self.ntfy, "\n".join(ev["lines"]).encode()[:4000].decode("utf-8", "ignore").encode(), headers)

    def to_webhook(self, ev):
        self.post(self.webhook, json.dumps(ev).encode(), {"Content-Type": "application/json"})


ALERTS = Alerter()


FONTS = {"/fonts/archivo.woff2": "archivo.woff2", "/fonts/plex-mono-400.woff2": "plex-mono-400.woff2",
         "/fonts/plex-mono-500.woff2": "plex-mono-500.woff2"}


# ---------- sign-in ----------

LOGIN_FAIL = OrderedDict()  # address -> (wrong passwords, blocked until): the last LOGIN_ADDRESSES addresses only
LOGIN_ADDRESSES = 4096
LOGIN_LOCK = threading.Lock()
TRUSTED_NETS = tuple(ipaddress.ip_network(x) for x in ("127.0.0.1/32", "::1/128"))   # TRUSTED_PROXIES, set by main()
PROXY_HINT = [False]        # logged once: a proxy that is not trusted sends X-Forwarded-For
SESSION_SALT = os.urandom(32)   # main() replaces it with the key kept in the database (load_sessions)
REVOKED = {}                    # jti -> expiry, for sessions signed out: they are refused until they would expire
SESSION_RE = re.compile(r"([0-9]{1,12})\.([0-9a-f]{32})\.[0-9a-f]{64}")


@functools.lru_cache(maxsize=4)
def session_key(password, salt):
    """The signing key: scrypt of PASSWORD with the random key from the database, so a copied cookie cannot be
    checked for the password offline. Without scrypt in this Python, an HMAC of the same inputs."""
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return hmac.new(salt, password.encode(), hashlib.sha256).digest()


def session_value(expiry, jti=None):
    head = f"{expiry}.{jti or os.urandom(16).hex()}"
    return head + "." + hmac.new(session_key(PASSWORD, SESSION_SALT), head.encode(), hashlib.sha256).hexdigest()


def session_claims(cookie_header):
    """(expiry, jti) of a session cookie whose signature checks out, else None."""
    if not PASSWORD:
        return None
    try:
        morsel = SimpleCookie(cookie_header or "").get("smoketrace")
    except Exception:       # http.cookies.CookieError on a malformed header
        return None
    m = morsel and SESSION_RE.fullmatch(morsel.value)
    if m and hmac.compare_digest(session_value(int(m[1]), m[2]), morsel.value):
        return int(m[1]), m[2]
    return None


def login_key(ip):
    """What a guesser is counted as: one address, or an IPv6 /64, which is one customer's network."""
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else str(a)


def login_block(n, flat=False):
    """Seconds a sign-in is refused after the n-th wrong password: one for the first five, then doubling to 30.
    flat: a private-network peer that is no trusted proxy (a Docker-bridge proxy puts every user behind one such
    address): one second, so one household is not locked out by the others' typos."""
    return 1 if flat else min(30, 2 ** max(0, n - 5))


def trusted(ip, nets=None):
    a = ipaddress.ip_address(ip)
    return any(a in n for n in (TRUSTED_NETS if nets is None else nets))


def signed_in(cookie_header):
    if not PASSWORD:
        return True
    claims = session_claims(cookie_header)
    return bool(claims and claims[0] > time.time() and claims[1] not in REVOKED)


def load_sessions(path):
    """The session key (made once, kept in the database) and the sessions signed out until they expire."""
    global SESSION_SALT
    with db_open(path) as db:
        db.execute("INSERT OR IGNORE INTO meta VALUES ('session_key', ?)", (os.urandom(32).hex(),))
        SESSION_SALT = bytes.fromhex(db.execute("SELECT v FROM meta WHERE k='session_key'").fetchone()[0])
        REVOKED.clear()
        now = time.time()
        for k, v in db.execute("SELECT k, v FROM meta WHERE k LIKE 'out:%'").fetchall():
            if int(v) > now:
                REVOKED[k[4:]] = int(v)
            else:
                db.execute("DELETE FROM meta WHERE k=?", (k,))


def sign_out(path, cookie_header):
    """Revoke the session of a cookie whose signature checks out (only then: nobody can fill the table)."""
    claims = session_claims(cookie_header)
    if claims:
        expiry, jti = claims
        REVOKED[jti] = expiry
        with db_open(path) as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (f"out:{jti}", str(expiry)))


LOGIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>smoketrace · sign in</title>
<style>
@font-face{font-family:"Archivo";src:url(/fonts/archivo.woff2) format("woff2");font-weight:100 900;font-stretch:62% 125%}
@font-face{font-family:"Plex Mono";src:url(/fonts/plex-mono-400.woff2) format("woff2");font-weight:400}
:root{color-scheme:dark;--bg:#111110;--panel:#171716;--ink:#ebe9e4;--ink-2:#aaa79f;--ink-3:#8f8c84;--line-2:#3a3834;--brand:#ff6a33;--bad:#f0524a}
:root[data-theme=light]{color-scheme:light;--bg:#f2f0eb;--panel:#faf9f6;--ink:#171717;--ink-2:#4f4d48;--ink-3:#625f58;--line-2:#c7c2b6;--brand:#c2410c;--bad:#c0301c}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:40px 16px;background:var(--bg);color:var(--ink);
font:14px/1.45 "Archivo","Helvetica Neue",Helvetica,sans-serif;-webkit-font-smoothing:antialiased}
form{width:100%;max-width:360px}
.mark{display:flex;align-items:center;gap:10px;margin-bottom:40px;font-weight:650;font-size:15px}.mark svg{color:var(--brand)}
h1{margin:0 0 6px;font-size:34px;line-height:1.05;font-weight:450;font-stretch:78%;letter-spacing:-.01em}
p{margin:0 0 28px;color:var(--ink-3)}
label{display:block;margin-bottom:6px;font-size:13px;color:var(--ink-2)}
input{width:100%;padding:11px 12px;border:1px solid var(--line-2);border-radius:7px;background:var(--panel);color:var(--ink);font:15px "Plex Mono",ui-monospace,monospace}
input:focus{border-color:var(--ink);outline:none}
button{width:100%;margin-top:22px;padding:11px;border:1px solid var(--ink);border-radius:7px;background:var(--ink);color:var(--bg);font:600 14px "Archivo",sans-serif;cursor:pointer}
:focus-visible{outline:2px solid var(--brand);outline-offset:2px}
.err{min-height:20px;margin:12px 0 0;font-size:13px;color:var(--bad)}
</style><script>try{document.documentElement.dataset.theme=localStorage.getItem("theme")||(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark")}catch{}</script>
</head><body><form method="post" action="/login">
<div class="mark"><svg width="22" height="22" viewBox="0 0 18 18" aria-hidden="true"><path d="M1 12c2.5 0 2.5-6 5-6s2.5 8 5 8 2.5-10 5-10" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>smoketrace</div>
<h1 id="h">Sign in</h1><p id="s">Use the password set in PASSWORD.</p>
<label for="p" id="l">Password</label><input id="p" name="password" type="password" autocomplete="current-password" autofocus required>
<button id="b">Sign in</button>%ERROR%</form>
<script>if((localStorage.getItem("lang")||navigator.language||"").slice(0,2)==="pt"){const T={h:"Entrar",s:"Use a palavra-passe definida em PASSWORD.",l:"Palavra-passe",b:"Entrar"};
for(const k in T)document.getElementById(k).textContent=T[k];const e=document.querySelector(".err");if(e)e.textContent=e.dataset.k==="busy"?"Demasiadas tentativas: espere um segundo e tente de novo.":"Palavra-passe errada."}</script>
</body></html>"""


# ---------- HTTP ----------

# The page is one file with its inline scripts and styles. Scripts are allowed by hash, so a script injected into the
# page is refused; styles keep 'unsafe-inline' because the page sets some with style="" attributes. Everything else is
# this server only: nothing could load more code, nor send what it reads anywhere else.
CSP = ("default-src 'self'; script-src %SCRIPTS%; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


VIEWER_SLOTS = threading.BoundedSemaphore(96)   # what viewers (and anything that is not an agent) may use
PER_PEER = 32                                   # connections one address may hold, except a trusted proxy's
PEER_COUNT, PEER_LOCK = Counter(), threading.Lock()


class Server(ThreadingHTTPServer):
    """A thread per request, but a bounded number: a request past the limit is closed at once, not queued for ever."""
    request_queue_size = 64
    slots = threading.BoundedSemaphore(128)

    def handle_error(self, request, client_address):
        """A client that went away in the middle of an answer is no error of ours: no traceback in the log."""
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)

    def process_request(self, request, address):
        ip = address[0]
        with PEER_LOCK:
            if not trusted(ip) and PEER_COUNT[ip] >= PER_PEER:
                return self.shutdown_request(request)
            if not self.slots.acquire(blocking=False):
                return self.shutdown_request(request)
            PEER_COUNT[ip] += 1
        try:
            super().process_request(request, address)
        except BaseException:
            self.release(ip)
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.release(address[0])

    def release(self, ip):
        with PEER_LOCK:
            self.slots.release()
            PEER_COUNT[ip] -= 1
            if not PEER_COUNT[ip]:
                del PEER_COUNT[ip]


BODY_LIMIT = {"/login": 4096, "/api/targets": 65536, "/api/sites": 65536, "/api/update": 4096}   # bytes; a push: MAX_PUSH
BODY_TOTAL = 5      # seconds a viewer's request body may take to arrive: a trickle holds one of VIEWER_SLOTS for this long
SIGNED_IN_POSTS = ("/api/targets", "/api/sites", "/api/update")


@functools.lru_cache(maxsize=8)
def csp(page):
    """The header for these exact bytes: the hash of each inline script. Browsers hash after newlines are made LF."""
    page = page.replace(b"\r\n", b"\n")
    hashes = [f"'sha256-{base64.b64encode(hashlib.sha256(s).digest()).decode()}'"
              for s in re.findall(rb"<script>(.*?)</script>", page, re.S)]
    return CSP.replace("%SCRIPTS%", " ".join(hashes) or "'none'")


PAGE = (None, b"", b"")     # index.html: (file's mtime, its bytes, the bytes gzipped); read again only when the file changes


def page():
    """The dashboard's page and its gzipped form, kept between requests."""
    global PAGE
    path = HERE / "index.html"
    mtime = path.stat().st_mtime_ns
    cur = PAGE                       # one snapshot: the bytes and their gzip are from the same read
    if cur[0] != mtime:
        body = path.read_bytes()
        cur = PAGE = (mtime, body, gzip.compress(body, 5))
    return cur[1], cur[2]


class Handler(BaseHTTPRequestHandler):
    timeout = 30            # seconds a socket may stay silent: one that sends nothing is closed
    db = None
    targets = []
    sources = ["local"]     # this probe first, then the agents
    agents = {}             # name -> {token, url}
    metrics_cache = (0, None, "")

    def client_ip(self):
        """The address of whoever is asking: the peer, or the client it passes along when the peer is trusted.
        The leftmost X-Forwarded-For value is the one a client can forge, so the list is read from the right."""
        ip = self.client_address[0]
        hops = ",".join(self.headers.get_all("X-Forwarded-For") or []).split(",")
        if hops[0].strip() and not trusted(ip) and PASSWORD and not PROXY_HINT[0]:
            PROXY_HINT[0] = True
            log(f"X-Forwarded-For from {ip}, which is not in TRUSTED_PROXIES: its clients count as one address; "
                "add the proxy's address to TRUSTED_PROXIES")
        for hop in reversed(hops):
            if not trusted(ip):
                break
            try:
                ip = str(ipaddress.ip_address(hop.strip()))
            except ValueError:
                break
        return ip

    def secure_proxy(self):
        """X-Forwarded-Proto counts from a proxy only: loopback, a private network (a Docker bridge) or TRUSTED_PROXIES."""
        ip = self.client_address[0]
        a = ipaddress.ip_address(ip)
        return (a.is_loopback or a.is_private or trusted(ip)) and self.headers.get("X-Forwarded-Proto") == "https"

    def do_GET(self):
        self.admitted(self.answer_get)

    def admitted(self, fn):
        """Viewers share VIEWER_SLOTS; /livez and any request with an agent's token always get a thread."""
        path = urlparse(self.path).path
        if path == "/livez" or (path.startswith("/api/agent/") and self.agent()):
            return fn()
        if not VIEWER_SLOTS.acquire(blocking=False):
            return self.refuse(503, b'{"error":"busy, try again"}', self.content_length())
        try:
            fn()
        finally:
            VIEWER_SLOTS.release()

    def content_length(self):
        length = self.headers.get("Content-Length") or ""
        return int(length) if length.isdigit() else 0

    def answer_get(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        now = int(time.time())
        try:
            if u.path == "/livez":
                return self.send(200, b"ok", "text/plain")
            if u.path in FONTS:     # served before sign-in: the sign-in page uses them too
                return self.send(200, (HERE / "fonts" / FONTS[u.path]).read_bytes(), "font/woff2", cache=True)
            if u.path == "/login":
                return self.send(200, LOGIN_PAGE.replace("%ERROR%", "").encode(), "text/html; charset=utf-8")
            if u.path == "/logout":         # a link does not sign out (a crawler or a preview would): POST does
                return self.redirect("/")
            if u.path == "/metrics":
                return self.metrics(now)
            if u.path == "/api/agent/targets":
                name = self.agent()
                if not name:
                    return self.send(401, b'{"error":"bad token"}', "application/json")
                return self.json({**steps(), "latest": LATEST["version"],
                                  "targets": [agent_view(t) for t in targets_for(name)]})
            if not signed_in(self.headers.get("Cookie")):
                if u.path.startswith("/api/"):
                    return self.send(401, b'{"error":"sign in"}', "application/json")
                return self.redirect("/login")
            if u.path in ("/", "/index.html"):
                body, gz = page()
                return self.send(200, body, "text/html; charset=utf-8", gz=gz)
            src = q.get("src") or (ALL if u.path == "/api/board" and len(self.sources) > 1 else self.sources[0])
            if src == ALL and u.path != "/api/board":
                src = self.sources[0]           # one site's figures; the page asks for the right one
            if src not in self.sources and src != ALL:
                raise ValueError(src)
            t = next((x for x in self.targets if x["id"] == q.get("id")), None)
            with db_open(self.db) as db:
                if u.path == "/api/targets":
                    return self.json(self.target_list())
                if u.path == "/api/sites":
                    return self.json(self.site_list(db))
                if u.path == "/api/version":            # the page asks while an update is under way
                    return self.json({"version": VERSION, **update_info()})
                if u.path == "/api/overview":
                    return self.json(overview(db, self.sources, src, self.targets, now))
                if u.path == "/api/board":
                    rng = int(q.get("range", 86400))
                    rng = rng if rng in BOARD_BUCKET else 86400
                    _, body, gz = self.board(db, src, rng, now)
                    return self.send(200, body, "application/json", gz=gz)
                if u.path == "/api/minis":
                    rng = int(q.get("range", 86400))
                    ids = set(q.get("ids", "").split(",")[:150])
                    return self.json(minis(db, src, ids, self.targets, min(max(rng, 3600), RANGES[-1]), now))
                if u.path == "/api/compare" and t:
                    rng = int(q.get("range", 86400))
                    return self.json(compare(db, self.sources, t, min(max(rng, 3600), RANGES[-1]), now))
                if u.path == "/api/target" and t:
                    rng = int(q.get("range", 86400))
                    return self.json(target_detail(db, src, t, min(max(rng, 3600), RANGES[-1]), now))
                if u.path == "/api/trace" and t:
                    ts = int(q["ts"]) if q.get("ts") else None
                    return self.json(trace_detail(db, src, t["id"], ts, "round" if q.get("vs") == "round" else "route"))
            self.send(404, b'{"error":"not found"}', "application/json")
        except ValueError:
            self.send(400, b'{"error":"bad request"}', "application/json")
        except OSError:
            raise                       # the viewer went away: nothing to answer
        except Exception as e:          # the database locked or gone, a bug: say so instead of hanging up
            log(f"GET {u.path}: {e!r}")
            self.send(500, b'{"error":"server error"}', "application/json")

    def do_POST(self):
        self.admitted(self.answer_post)

    def answer_post(self):
        try:
            self.post()
        except OSError:
            raise
        except Exception as e:          # an agent keeps a round answered 503 and sends it again
            log(f"POST {urlparse(self.path).path}: {e!r}")
            self.send(503, b'{"error":"server error, try again"}', "application/json")

    def post(self):
        path = urlparse(self.path).path
        if path == "/logout":
            sign_out(self.db, self.headers.get("Cookie"))
            return self.redirect("/login", "smoketrace=; Max-Age=0; Path=/")
        if path == "/login" and self.headers.get("Sec-Fetch-Site") == "cross-site":   # a page on another site
            return self.send(403, b'{"error":"cross-site sign-in is refused"}', "application/json")
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.send(400, b'{"error":"bad length"}', "application/json")
        limit = MAX_PUSH if path == "/api/agent/push" else BODY_LIMIT.get(path)
        if limit is None:
            return self.refuse(404, b'{"error":"not found"}', size)
        # who is asking and how big the body is are settled before a byte of it is read
        if path == "/api/agent/push" and not self.agent():
            return self.refuse(401, b'{"error":"bad token"}', size)
        if path in SIGNED_IN_POSTS and not signed_in(self.headers.get("Cookie")):
            return self.refuse(401, b'{"error":"sign in"}', size)
        if not 0 <= size <= limit or (size == 0 and path != "/api/update"):
            return self.refuse(413, b'{"error":"too large"}', size)
        body = read_body(self.rfile, size, total=HTTP_TOTAL if path == "/api/agent/push" else BODY_TOTAL)
        if path == "/login" and PASSWORD:
            given = parse_qs(body.decode("utf-8", "replace")).get("password", [""])[0]
            key = login_key(self.client_ip())
            with LOGIN_LOCK:    # check and mark at once: a burst of guesses all at the same moment is one guess
                fails, until = LOGIN_FAIL.get(key, (0, 0.0))
                busy = time.time() < until                     # this address is still blocked: no check
                right = not busy and hmac.compare_digest(given.encode(), PASSWORD.encode())
                if right:
                    LOGIN_FAIL.pop(key, None)
                elif not busy:
                    peer = ipaddress.ip_address(self.client_address[0])
                    flat = peer.is_private and not trusted(self.client_address[0])
                    LOGIN_FAIL[key] = (fails + 1, time.time() + login_block(fails + 1, flat))
                    LOGIN_FAIL.move_to_end(key)
                    while len(LOGIN_FAIL) > LOGIN_ADDRESSES:
                        LOGIN_FAIL.popitem(last=False)
            if busy:
                page = LOGIN_PAGE.replace("%ERROR%", '<p class="err" role="alert" data-k="busy">Too many tries: '
                                                     'wait a second and try again.</p>')
                return self.send(429, page.encode(), "text/html; charset=utf-8")
            if right:
                expiry = int(time.time()) + SESSION_DAYS * 86400
                secure = "; Secure" if self.secure_proxy() else ""
                return self.redirect("/", f"smoketrace={session_value(expiry)}; Max-Age={SESSION_DAYS * 86400};"
                                          f" Path=/; HttpOnly; SameSite=Strict{secure}")
            time.sleep(1)       # slows down guessing (outside the lock); meanwhile others are answered 429 at once
            page = LOGIN_PAGE.replace("%ERROR%", '<p class="err" role="alert">Wrong password.</p>')
            return self.send(401, page.encode(), "text/html; charset=utf-8")
        if path == "/api/targets":
            return self.edit_targets(body)
        if path == "/api/sites":
            return self.edit_site(body)
        if path == "/api/update":
            return self.update()
        if path != "/api/agent/push":
            return self.send(404, b'{"error":"not found"}', "application/json")
        name = self.agent()
        if not name:
            return self.send(401, b'{"error":"bad token"}', "application/json")
        now = int(time.time())
        try:
            ts, pings, traces, dropped = clean_round(json.loads(body), {t["id"] for t in targets_for(name)}, now, name)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            log(f"rejected a round from {name}: {e}")
            return self.send(400, json.dumps({"error": f"bad round: {e}"}).encode(), "application/json")
        store(self.db, *round_rows(name, ts, pings, traces), now)
        AGENT_VERSIONS[name] = agent_version(self.headers.get("User-Agent"))
        if dropped:
            log(f"from {name}'s round {ts}, left out: {'; '.join(dropped[:5])}")
        # where it is: what it says (0.13 agents), else the address its push came from, when that is a public one
        fwd = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        note_site(self.db, name, site_ip(json.loads(body).get("ip")) or site_ip(fwd or self.client_address[0]))
        ALERTS.check(self.db, name)
        self.json({"ok": True})

    def refuse(self, code, body, size):
        """Answer at once, then read what the refused client sent (5 s and 4 MB at most, for its sake): closing with
        the body unread resets the connection before the client has seen the answer."""
        self.send(code, body, "application/json")
        self.wfile.flush()
        try:
            self.connection.settimeout(5)
            read_body(self.rfile, min(max(size, 0), 4 << 20), total=5)
        except OSError:
            pass

    @classmethod
    def fresh_board(cls, db, src, rng, now, seen=None):
        """-> (board, its JSON, the JSON gzipped) as of now, computed once per round however many ask; "all" merges
        every site's. seen is the 24 h status memo one "all" shares across its sites' boards (see board)."""
        key = (src, rng)
        seen = {} if seen is None else seen
        with BOARD_LOCKS.setdefault(key, threading.Lock()):     # many viewers, one computation
            at, ver, data, body, gz = BOARD_CACHE.get(key, (0, None, None, None, None))
            version = data_version(db)
            width = BOARD_BUCKET.get(rng, 900)
            moved = data is not None and data.get("start") != (now - rng) // width * width   # sites' cells must line up
            if data is None or ver != version or now - at >= STEP or moved:     # none yet, a new round, time moved
                data = (merge_boards([cls.fresh_board(db, s, rng, now, seen)[0] for s in cls.sources]) if src == ALL
                        else board(db, cls.sources, src, cls.targets, rng, now, seen))
                body = json.dumps(data, separators=(",", ":")).encode()
                gz = gzip.compress(body, 5)
                with CACHE_LOCK:       # not kept if a config was applied while this was made: its clear came first
                    if version[0] == CONFIG["gen"]:
                        BOARD_CACHE[key] = (now, version, data, body, gz)
        return data, body, gz

    def board(self, db, src, rng, now):
        """What a viewer gets: the last board at once, and a newer one computed behind it when a round has landed.
        Only the very first board of a range makes anyone wait (a week of every site took 15 s on 555 targets)."""
        WATCHED[(src, rng)] = time.time()
        at, ver, data, body, gz = BOARD_CACHE.get((src, rng), (0, None, None, None, None))
        if data is None:
            return self.fresh_board(db, src, rng, now)
        if ver != data_version(db) or now - at >= STEP:
            refresh_board(src, rng)
            return data, b'{"refreshing":true,' + body[1:], None     # the page asks again in a few seconds
        return data, body, gz

    def target_list(self):
        why = editable_why()
        return {"source": CONFIG["source"], "file": str(CONFIG["edited"] or ""), "editable": why is None, "why": why,
                "sources": self.sources, "targets": [{"id": t["id"], **{k: (address(t) if k == "address" else t[k])
                                                                      for k in EDITABLE}, "probe": t["probe"]}
                                                     for t in self.targets]}

    def site_list(self, db):
        why, info, last = editable_why(), site_info(db, self.sources), last_rounds(db)
        kind = lambda s: "local" if s == self.sources[0] else "pull" if self.agents.get(s, {}).get("url") else "push"
        return {"editable": why is None, "why": why, "asn": ASN_LOOKUP, "now": int(time.time()), "step": STEP,
                "version": VERSION, "public_url": PUBLIC_URL, "sites": [{"name": s, "kind": kind(s), "url": self.agents.get(s, {}).get("url"),
                           "last_ts": last.get(s), "runs": VERSION if s == self.sources[0] else AGENT_VERSIONS.get(s),
                           "targets": sum(s in probers(t, self.sources) for t in self.targets), **info[s]}
                          for s in self.sources]}

    def edit_site(self, body):
        """Where a site is, as typed in on the page: same guard as the targets (signed in, JSON only)."""
        if not signed_in(self.headers.get("Cookie")):
            return self.send(401, b'{"error":"sign in"}', "application/json")
        if editable_why() or "application/json" not in self.headers.get("Content-Type", ""):
            return self.send(403, b'{"error":"editing is off"}', "application/json")
        try:
            d = json.loads(body)
            edit_site(self.db, self.sources, d)
        except (ValueError, AttributeError, TypeError) as e:
            field, _, msg = str(e).partition(": ")
            return self.send(400, json.dumps({"error": msg or str(e), "field": field if msg else None}).encode(),
                             "application/json")
        with CACHE_LOCK:                        # the boards carry the sites too: rebuilt when next asked for
            CONFIG["gen"] += 1
        log(f"site edited on the page: {d['name']}")
        with db_open(self.db) as db:
            self.json({"ok": True, **self.site_list(db)})

    def update(self):
        """The page's Update button: same guard as the edits (a password, signed in, JSON only), then the updater."""
        if not signed_in(self.headers.get("Cookie")):
            return self.send(401, b'{"error":"sign in"}', "application/json")
        if editable_why() or "application/json" not in self.headers.get("Content-Type", ""):
            return self.send(403, b'{"error":"updating from the page is off"}', "application/json")
        if not UPDATE_URL:
            return self.send(404, b'{"error":"set UPDATE_URL to update from the page"}', "application/json")
        asked, said = request_update()
        log(f"update requested from the page: {said}")
        if not asked:
            return self.send(502, json.dumps({"error": said}).encode(), "application/json")
        self.json({"ok": True, "said": said, "version": VERSION})

    def edit_targets(self, body):
        """The page's edits: signed in, JSON only (a cross-site form cannot send it), written to targets.json."""
        if not signed_in(self.headers.get("Cookie")):
            return self.send(401, b'{"error":"sign in"}', "application/json")
        if not self.target_list()["editable"] or "application/json" not in self.headers.get("Content-Type", ""):
            return self.send(403, b'{"error":"editing is off"}', "application/json")
        try:
            d = json.loads(body)
            with EDIT_LOCK:
                new = edit_targets(self.targets, d.get("op"), d)
                for t in new:       # the whole list must load again before anything is written: no 500 after the write
                    target_from({k: address(t) if k == "address" else t[k] for k in EDITABLE}, t["id"], strict=False)
                save_json_targets(CONFIG["edited"], new, self.agents)
                apply_config(CONFIG["args"], load_config(CONFIG["args"]))
        except (ValueError, AttributeError, TypeError) as e:
            field, _, msg = str(e).partition(": ")
            if field not in (*EDITABLE, "id", "op"):
                field, msg = None, str(e)
            return self.send(400, json.dumps({"error": msg or field, "field": field if msg else None}).encode(),
                             "application/json")
        except (SystemExit, OSError) as e:     # a list that no longer loads, or a folder it cannot write to
            return self.send(500, json.dumps({"error": str(e)}).encode(), "application/json")
        log(f"targets edited on the page: {d.get('op')} {d.get('id') or d.get('name')}")
        self.json({"ok": True, **self.target_list()})

    def metrics(self, now):
        if METRICS_TOKEN or PASSWORD:
            given = self.headers.get("Authorization", "").removeprefix("Bearer ").encode()
            if not METRICS_TOKEN or not hmac.compare_digest(given, METRICS_TOKEN.encode()):
                return self.send(401, b"set METRICS_TOKEN and send it as a bearer token\n", "text/plain")
        with METRICS_LOCK, db_open(self.db) as db:     # one computation however many scrape at once
            at, ver, text = Handler.metrics_cache
            if ver != (version := data_version(db)) or now - at >= STEP:     # once per round, however often scraped
                text = metrics(db, self.sources, self.targets, now)
                Handler.metrics_cache = (now, version, text)
        self.send(200, text.encode(), "text/plain; version=0.0.4")

    def agent(self):
        """The agent whose token this request carries, or None."""
        given = self.headers.get("Authorization", "").removeprefix("Bearer ").encode()
        return next((n for n, a in self.agents.items() if given and hmac.compare_digest(given, a["token"].encode())), None)

    def redirect(self, where, cookie=None):
        self.send_response(303)
        self.send_header("Location", where)
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def json(self, obj):
        self.send(200, json.dumps(obj, separators=(",", ":")).encode(), "application/json")

    def send(self, code, body, ctype, cache=False, gz=None):
        """gz: the body already gzipped, when the caller kept it (a board, the page); else it is compressed here."""
        policy = csp(body) if ctype.startswith("text/html") else None    # the bytes sent, before any compression
        zipped = len(body) > 1400 and "gzip" in self.headers.get("Accept-Encoding", "") and not ctype.startswith("font/")
        if zipped:
            body = gzip.compress(body, 5) if gz is None else gz
        self.send_response(code)
        if zipped:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "public, max-age=604800, immutable" if cache else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if policy:                              # the page loads and talks to this server only; nothing may frame it
            self.send_header("Content-Security-Policy", policy)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


# ---------- importing SmokePing's RRD history ----------

def parse_rrd_fetch(text):
    """`rrdtool fetch` output -> (data source names, [(ts, {name: value or None})])."""
    names, rows = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        if not names:
            names = line.split()
            continue
        ts, sep, vals = line.partition(":")
        if not sep:
            continue
        vs = []
        for v in vals.split():
            try:
                f = float(v)
                vs.append(None if math.isnan(f) else f)
            except ValueError:
                vs.append(None)
        rows.append((int(ts), dict(zip(names, vs))))
    return names, rows


def rrd_rows(source, tid, names, data, res):
    """SmokePing's RRD rows (seconds; `loss` in lost pings; ping1..pingN sorted) -> our ping rows."""
    pings = sorted((n for n in names if re.fullmatch(r"ping\d+", n)), key=lambda n: int(n[4:]))
    out = []
    for ts, v in data:
        if v.get("loss") is None and v.get("median") is None:
            continue
        rtts = sorted(round(v[n] * 1000, 3) for n in pings if v.get(n) is not None)
        loss = 100.0 * v["loss"] / len(pings) if v.get("loss") is not None and pings else (0.0 if rtts else 100.0)
        med = round(v["median"] * 1000, 3) if v.get("median") is not None else None
        start = (ts - res) // STEP * STEP           # rrdtool stamps the end of each interval
        out.append((source, tid, start, med, round(min(loss, 100.0), 1), None, json.dumps(rtts)))
    return out


def import_rrd(a):
    """One-off: every <datadir>/<path>/<Target>[~slave].rrd into the database, up to RETENTION_DAYS back."""
    global STEP
    if not shutil.which("rrdtool"):
        raise SystemExit("rrdtool not found: run this on the SmokePing machine (it has rrdtool), or install it")
    root = Path(a.import_rrd)
    cfg = load_config(a) if a.smokeping else None
    STEP = cfg["step"] if cfg else STEP_ENV or STEP      # the rows are STEP apart: set before any row is read
    known = {t["id"] for t in cfg["targets"]} if cfg else None
    db = a.db or HERE / "smoketrace.db"
    init_db(db, a.name)
    now = int(time.time())
    done = skipped = 0
    for f in sorted(root.rglob("*.rrd")):
        parts = list(f.relative_to(root).with_suffix("").parts)
        name, _, slave = parts[-1].partition("~")
        tid, src = slug("-".join([*parts[:-1], name])), slave or a.name
        if known is not None and tid not in known:
            skipped += 1
            continue
        rows, rounds = [], []
        split = (now - 3 * 86400) // 3600 * 3600        # on an hour: the hourly rows and the STEP rows meet there
        for start, end, res in ((now - RETENTION_DAYS * 86400, split, 3600), (split, now, STEP)):
            r = subprocess.run(["rrdtool", "fetch", str(f), "AVERAGE", "-s", str(start), "-e", str(end), "-r", str(res)],
                               capture_output=True, text=True)
            if r.returncode != 0:
                log(f"{f}: {r.stderr.strip()}")
                continue
            names, data = parse_rrd_fetch(r.stdout)
            step = data[1][0] - data[0][0] if len(data) > 1 else res
            part = rrd_rows(src, tid, names, data, step)
            rows += part
            # an hourly row stands for an hour of rounds: the board reads a gap of over 3 steps as "quiet", so every
            # step inside it is a round in `rounds` too
            rounds += [(src, row[2] + k * STEP) for row in part for k in range(max(1, step // STEP))]
        with db_open(db) as c:
            c.executemany("INSERT OR IGNORE INTO ping VALUES (?,?,?,?,?,?,?)", rows)   # smoketrace's own rounds win
            c.executemany("INSERT OR IGNORE INTO rounds VALUES (?, ?)", rounds)
        done += 1
        log(f"{f.relative_to(root)}: {len(rows)} rounds as {tid} from {src}")
    log(f"imported {done} RRD files" + (f", skipped {skipped} with no target in the config" if skipped else ""))


# ---------- demo ----------

DEMO_TARGETS = [   # (group, name, host, scenario)
    ("LAN", "Router", "192.168.1.1", "lan"),
    ("Internet", "Cloudflare DNS", "1.1.1.1", "reroute"),   # path change + latency step + loss starting on the new path
    ("Internet", "Google DNS", "8.8.8.8", "flap"),          # path alternating in the last 3 h
    ("Internet", "Quad9", "9.9.9.9", "ratelimit"),          # loss on a mid hop only, plus one real-loss hour
    ("Internet", "Wikipedia", "185.15.59.224", "ok"),
    ("Services", "Shop (HTTPS)", "tcp://203.0.113.20:443", "ok"),
    ("Services", "VPS Frankfurt", "203.0.113.10", "down"),  # dead for the last 40 min, seen from everywhere
]
# ...and a fleet of sites in nested groups, so the dashboard has something to organise: a regional backbone
# hop losing packets for every Braga site (one cause, many targets), a slow site, a dead one, a flapping one
DEMO_SITES = [("Sites / Lisbon", 14), ("Sites / Porto", 12), ("Sites / Braga", 9), ("Cloud / AWS eu-west-1", 8),
              ("Cloud / Azure westeurope", 5)]
DEMO_SPECIAL = {("Sites / Lisbon", 7): "down", ("Sites / Porto", 3): "slow", ("Cloud / AWS eu-west-1", 2): "flap"}
for gi, (group, n) in enumerate(DEMO_SITES):
    for j in range(1, n + 1):
        scenario = "cluster" if group == "Sites / Braga" else DEMO_SPECIAL.get((group, j), "site")
        DEMO_TARGETS.append((group, f"{group.split(' / ')[-1].split()[0]} {j:02d}", f"10.{40 + gi}.{j}.1", scenario))
DEMO_AGENT = "porto"   # a second vantage point: same targets, its own ISP, none of the local route trouble
DEMO_AS = {"AS64496": "HOMENET - Home ISP, PT", "AS64497": "TRANSIT-ONE - Transit One, EU",
           "AS64498": "TRANSIT-TWO - Transit Two, EU", "AS64499": "DESTNET - Destination Networks, EU",
           "AS64500": "PORTONET - Porto ISP, PT", "AS64501": "BACKBONE - Regional Backbone, PT",
           "AS64502": "SITES - Branch Network, PT"}


DEMO_PTR = {"198.51.100.1": "core1.home-isp.example",   # public stand-ins only: a LAN or CGNAT hop is never named
            "203.0.113.70": "br-braga.backbone.example", "198.51.100.21": "ae1.lis.transit-one.example",
            "198.51.100.121": "xe-0-0-5.lon.transit-two.example", "1.1.1.1": "one.one.one.one"}


def demo_probes(t0, remote=False):
    """Synthetic rounds, deterministic per (host, ts) so seeded history and live rounds agree."""
    scen = {parse_host(h)["host"]: (i, s) for i, (_, _, h, s) in enumerate(DEMO_TARGETS)}

    def state(host, ts):
        i, s = scen[host]
        if remote:
            s = {"reroute": "ok", "flap": "ok", "lan": "ok", "slow": "site"}.get(s, s)
        age, rnd = t0 - ts, random.Random(f"{host}/{ts}/{remote}")
        hour = time.localtime(ts).tm_hour + time.localtime(ts).tm_min / 60
        base = 0.4 if s == "lan" else 6.0 + 7 * (i % 9) + (4 if remote else 0)
        extra = 0.0 if s == "lan" else 3 * max(0.0, math.sin((hour - 13) / 12 * math.pi))   # evening congestion
        route, loss, sd, down = 0, 0.0003, base * 0.05 + 0.15, False
        if s == "reroute" and (4 * 3600 <= age < 6 * 3600 or 72 * 3600 <= age < 74 * 3600):
            route, extra, loss, sd = 1, extra + 18, 0.10, sd * 3
        if s == "flap" and age < 3 * 3600:
            route = ts // (STEP * 4) % 2
            extra += 3 * route
        if s == "ratelimit" and 9 * 3600 <= age < 10 * 3600:
            loss = 0.15
        if s == "down" and age < 40 * 60:
            down = True
        if s == "cluster" and age < 50 * 60 and not remote:    # the Braga backbone hop drops a quarter; porto goes round it
            loss, sd = 0.25, sd * 2
        if s == "slow" and age < 2 * 3600:                     # a congested site link: +30 ms, still answering
            extra, sd = extra + 30, sd * 4
        if rnd.random() < 0.03:
            sd *= 6
        return rnd, i, s, base + extra, loss, sd, route, down

    def path(host, i, s, route):
        if s == "lan":
            return [(host, None)]
        isp = ([("10.20.0.1", None), ("100.72.0.1", "AS64500"), ("198.51.100.200", "AS64500")] if remote else
               [("192.168.1.1", None), ("100.64.0.1", "AS64496"), (None, None), ("198.51.100.1", "AS64496")])
        if s in ("site", "cluster", "slow") or host.startswith("10.4"):
            region = host.split(".")[1]
            alt = route and s == "flap"
            backbone = f"203.0.113.{70 + 2 * (int(region) - 42) + (1 if alt else 0)}"   # public documentation range, never CGNAT
            return isp + [(backbone, "AS64501"), (host, "AS64502")]
        mid = ([(f"198.51.100.{20 + i}", "AS64497"), (f"203.0.113.{100 + i}", "AS64497")] if route == 0 else
               [(f"198.51.100.{120 + i}", "AS64498"), (f"198.51.100.{140 + i}", "AS64498"),
                (f"203.0.113.{160 + i}", "AS64498")])
        return isp + mid + [(host, "AS64499")]

    def ping(targets, ts):
        out = {}
        for t in targets:
            rnd, _, s, lat, loss, sd, _, down = state(t["host"], ts)
            if s == "cluster" and loss > 0.2:   # 3 to 8 of 20 lost every round, so all nine show, not most of them
                lost = set(rnd.sample(range(PINGS), min(PINGS, rnd.choice([3, 4, 5, 6, 7, 8]))))
                out[t["id"]] = [None if k in lost else round(lat + abs(rnd.gauss(0, sd)), 3) for k in range(PINGS)]
                continue
            out[t["id"]] = [None if down or rnd.random() < loss else round(lat + abs(rnd.gauss(0, sd)), 3)
                            for _ in range(PINGS)]
        return out

    def trace(t, ts):
        rnd, i, s, lat, loss, sd, route, down = state(t["host"], ts)
        p = path(t["host"], i, s, route)
        hops = []
        for k, (ip, asn) in enumerate(p, 1):
            hl = 0.0
            if s == "ratelimit" and k == 2:
                hl = rnd.choice([20.0, 30.0, 40.0, 50.0])
            elif s == "ratelimit" and loss > 0.1 and k >= 5:
                hl = rnd.choice([10.0, 20.0])
            elif s == "reroute" and route == 1 and k >= 5:
                hl = rnd.choice([0.0, 10.0, 10.0, 20.0])
            elif s == "cluster" and loss > 0.2 and k >= len(p) - 1:
                hl = rnd.choice([20.0, 30.0])
            if down and k >= 5:
                ip, asn = None, None
            if ip is None:
                hl = 100.0
            avg = 0.4 if k == 1 else lat * (0.2 + 0.8 * k / len(p)) + abs(rnd.gauss(0, sd))
            live = ip is not None
            hops.append({"ttl": k, "ip": ip, "asn": asn, "loss": hl,
                         "avg": round(avg, 3) if live else None,
                         "best": round(max(0.1, avg - abs(rnd.gauss(0, sd))), 3) if live else None,
                         "wrst": round(avg + abs(rnd.gauss(0, sd)) * 3, 3) if live else None,
                         "sd": round(sd * 0.8, 3) if live else None})
        return hops

    return ping, trace


def seed_demo(path, source, targets, ping, trace, t0, days=7):
    rp, rt = [], []
    end = t0 // STEP * STEP
    for ts in range(end - days * 86400, end, STEP):
        a, b = round_rows(source, ts, ping(targets, ts), {t["id"]: trace(t, ts) for t in targets})
        rp += a
        rt += b
    store(path, rp, rt, end)
    with db_open(path) as db:
        db.executemany("INSERT OR REPLACE INTO asn VALUES (?, ?, 0)", DEMO_AS.items())
        db.executemany("INSERT OR REPLACE INTO ptr VALUES (?, ?, 0)", DEMO_PTR.items())


def demo_db(configured):
    """The demo's own SQLite file. The demo starts by deleting its database, so it is never the one DB names
    (in the image DB is /data/smoketrace.db, the real history): a demo.db beside it instead, and none in MariaDB."""
    if not configured:
        return HERE / "demo.db"
    if db_kind(configured) == "mariadb":
        raise SystemExit("DEMO=1 with DB=mariadb://...: the demo deletes its database first, so it only runs on its "
                         "own SQLite file; leave DB unset for the demo")
    out = Path(configured).with_name("demo.db")
    if out.resolve() == Path(configured).resolve():
        raise SystemExit(f"DEMO=1: {configured} would be deleted; give the demo a database of its own")
    return out


# ---------- main ----------

CONFIG = {"stamp": None, "files": [], "source": "demo", "edited": None, "args": None, "gen": 0}


def apply_config(a, cfg, seen=None):
    """`seen`: the stamp taken before the config was read, when the files are the same ones (see maybe_reload)."""
    global STEP, PINGS
    STEP, PINGS = cfg["step"], cfg["pings"]
    Handler.targets, Handler.agents, Handler.sources = cfg["targets"], cfg["agents"], [a.name, *cfg["agents"]]
    CONFIG.update(files=cfg["files"], stamp=seen or stamp(cfg["files"]), source=cfg["source"], edited=cfg["edited"],
                  args=a)
    with CACHE_LOCK:                 # the generation moves before the clear: no board made under the old list survives
        CONFIG["gen"] += 1
        BOARD_CACHE.clear()


def maybe_reload(a):
    """Re-read the config when any file it came from changed; a broken edit keeps the last good config. Under
    EDIT_LOCK, so a page edit cannot land between the read and the stamp; the stamp is taken before the read,
    so a change made while reading is seen by the next round."""
    with EDIT_LOCK:
        before = stamp(CONFIG["files"])
        if before == CONFIG["stamp"]:
            return
        try:
            cfg = load_config(a)
        except (SystemExit, Exception) as e:       # any failure keeps the last good config running
            CONFIG["stamp"] = before                 # do not retry the same broken edit every round
            log(f"config not reloaded, keeping the last one: {e}")
            return
        apply_config(a, cfg, before if cfg["files"] == CONFIG["files"] else None)
    log(f"config reloaded: {len(cfg['targets'])} targets, agents {', '.join(cfg['agents']) or 'none'}")


def after_round(db, a):
    """The server's own round is stored: alerts, then the agents the server pulls from."""
    def run(ts):
        warm_boards()
        note_site(db, a.name, my_ip())
        ALERTS.check(db, a.name)
        ALERTS.sources(db, int(time.time()))
        for name, agent in Handler.agents.items():
            if agent.get("url"):
                threading.Thread(target=pull_agent, args=(db, name, agent), daemon=True).start()
    return run


def main():
    global PASSWORD, METRICS_TOKEN, PUBLIC_URL, ASN_LOOKUP, LOSS_WARN, LOSS_CRIT, ALERTS, TRACE_PARALLEL, STEP_ENV, TRACE_STEP, STEP
    global UPDATE_CHECK, UPDATE_URL, UPDATE_TOKEN, RDNS, TRUSTED_NETS
    env = os.environ.get
    ap = argparse.ArgumentParser(description="SmokePing-style latency + mtr traceroutes")
    ap.add_argument("--targets", type=Path, default=Path(env("TARGETS", HERE / "targets.ini")))
    ap.add_argument("--smokeping", type=Path, default=env("SMOKEPING_CONFIG"),
                    help="read targets, slaves (as agents), step and pings from SmokePing's config instead")
    ap.add_argument("--db", default=env("DB"),
                    help="a SQLite file (the default), or MariaDB: mariadb://user:password@host:3306/database")
    ap.add_argument("--copy-from", metavar="DB", default=env("COPY_FROM"),
                    help="one-off: copy another database's history into --db (SQLite to MariaDB, or back)")
    ap.add_argument("--bind", default=env("BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(env("PORT", "8099")))
    ap.add_argument("--name", default=env("NAME", "local"), help="what the dashboard calls this probe")
    ap.add_argument("--agents", default=env("AGENTS", ""),
                    help="agents: name=token (they push) or name=token@http://agent:8100 (the server pulls)")
    ap.add_argument("--agent", metavar="SERVER_URL", default=env("SERVER"), help="run as an agent pushing to SERVER_URL")
    ap.add_argument("--listen", metavar="HOST:PORT", default=env("LISTEN"), help="run as an agent the server pulls from")
    ap.add_argument("--token", default=env("TOKEN"), help="this agent's token (as the server knows it)")
    ap.add_argument("--import-rrd", metavar="DATADIR", default=env("IMPORT_RRD"), help="import SmokePing's RRD files")
    ap.add_argument("--demo", action="store_true", default=env("DEMO") == "1", help="synthetic data, no probes")
    ap.add_argument("--allow-default-password", action="store_true", default=env("ALLOW_DEFAULT_PASSWORD") == "1",
                    help="serve with PASSWORD=change-me (the sample value); anyone can sign in with it")
    a = ap.parse_args()

    PASSWORD, METRICS_TOKEN = env("PASSWORD") or None, env("METRICS_TOKEN") or None
    TRUSTED_NETS = tuple(ipaddress.ip_network(x.strip(), strict=False)
                         for x in (env("TRUSTED_PROXIES") or "127.0.0.1/32,::1/128").split(",") if x.strip())
    PUBLIC_URL = (env("PUBLIC_URL") or "").rstrip("/") or None
    ASN_LOOKUP = env("ASN", "1") != "0"
    RDNS = env("RDNS", "1" if ASN_LOOKUP else "0") != "0"
    UPDATE_CHECK = env("UPDATE_CHECK", "1") != "0"
    UPDATE_URL, UPDATE_TOKEN = env("UPDATE_URL") or None, env("UPDATE_TOKEN") or None
    if UPDATE_URL and not UPDATE_URL.startswith(("http://", "https://")):
        raise SystemExit("UPDATE_URL: an http:// or https:// address (the updater's webhook)")
    LOSS_WARN, LOSS_CRIT = float(env("LOSS_WARN", LOSS_WARN)), float(env("LOSS_CRIT", LOSS_CRIT))
    TRACE_PARALLEL = _int(int(env("TRACE_PARALLEL", TRACE_PARALLEL)), 1, 64)
    if env("STEP"):
        STEP_ENV = duration(env("STEP"), "STEP")
        if not 60 <= STEP_ENV <= 3600:
            raise SystemExit(f"STEP={env('STEP')}: from 60 s to 1 h")
    if env("TRACE_STEP"):
        TRACE_STEP = duration(env("TRACE_STEP"), "TRACE_STEP")
        if not 60 <= TRACE_STEP <= 86400:
            raise SystemExit(f"TRACE_STEP={env('TRACE_STEP')}: from 60 s to 24 h")
    ALERTS = Alerter(env("DISCORD_WEBHOOK"), env("NTFY_URL"), env("WEBHOOK_URL"), routes=env("ALERT_ROUTES", "1") != "0",
                     cooldown=duration(env("ALERT_COOLDOWN", "15m"), "ALERT_COOLDOWN"))
    if a.import_rrd:
        return import_rrd(a)
    if a.copy_from:
        db = a.db or HERE / "smoketrace.db"
        if str(a.copy_from) == str(db):
            raise SystemExit("--copy-from: that is the database itself")
        init_db(db, a.name)
        return copy_db(a.copy_from, db)
    if not a.demo:
        missing = [b for b in ("fping", "mtr") if not shutil.which(b)]
        if missing:
            raise SystemExit(f"{', '.join(missing)} not found (Debian: apt install fping mtr-tiny)")
    if a.agent or a.listen:
        if not a.token and a.agents:     # the server's AGENTS line pasted on the agent: its token is in there
            mine = parse_agents(a.agents, "")
            pick = mine.get(a.name) or (next(iter(mine.values())) if len(mine) == 1 else None)
            if pick:
                a.token = pick["token"]
                log("using the token from AGENTS; on an agent it goes in TOKEN (AGENTS is the server's list)")
        if not a.token:
            raise SystemExit("an agent needs its token in TOKEN: the same token the server lists for it in AGENTS "
                             "(name=token); AGENTS itself belongs on the server")
        if a.token.startswith("paste-"):
            raise SystemExit("TOKEN is the sample from the example files: use the token the server lists for this agent")
        if a.listen:
            return run_listener(a.listen, a.token, real_ping, mtr)
        return run_agent(a.agent.rstrip("/"), a.token, real_ping, mtr)

    if not NAME_RE.fullmatch(a.name):
        raise SystemExit(f"--name {a.name!r}: letters, digits, _ and -")
    if PASSWORD == "change-me" and not a.demo:
        if not a.allow_default_password:
            raise SystemExit("PASSWORD is still change-me, the sample value: set your own in docker-compose.yml "
                             "(or --allow-default-password to serve it anyway)")
        log("WARNING: PASSWORD is still change-me; anyone can sign in")
    if a.demo:
        STEP = STEP_ENV or STEP
        targets = [make_target(slug(f"{g}-{n}"), g, n, **parse_host(h)) for g, n, h, _ in DEMO_TARGETS]
        db = demo_db(a.db)
        reset_db(db)
        t0 = int(time.time())
        init_db(db, a.name)
        probes = {a.name: demo_probes(t0), DEMO_AGENT: demo_probes(t0, remote=True)}
        Handler.db, Handler.targets, Handler.sources, Handler.agents = db, targets, list(probes), {}
        with db_open(db) as c:      # where the two demo sites are (documentation addresses)
            c.executemany("INSERT OR REPLACE INTO site (name, ip, asn, prefix, cc, place) VALUES (?,?,?,?,?,?)",
                          [(a.name, "192.0.2.10", "AS64496", "192.0.2.0/24", "PT", "Lisbon, office"),
                           (DEMO_AGENT, "198.51.100.20", "AS64500", "198.51.100.0/24", "PT", None)])
        core = [t for t in targets if not t["group"].startswith(("Sites", "Cloud"))]
        fleet = [t for t in targets if t not in core]
        for name, (ping_fn, trace_fn) in probes.items():
            seed_demo(db, name, core, ping_fn, trace_fn, t0)
            seed_demo(db, name, fleet, ping_fn, trace_fn, t0, days=2)     # a faster start; the week is for the core
            after = lambda ts, name=name: (warm_boards(), ALERTS.check(db, name))
            threading.Thread(target=collector, args=(db, name, lambda: targets, ping_fn, trace_fn),
                             kwargs={"after": after}, daemon=True).start()
        threading.Thread(target=prune_daily, args=(db,), daemon=True).start()
    else:
        db = a.db or HERE / "smoketrace.db"
        init_db(db, a.name)
        apply_config(a, load_config(a))
        master = lambda: [t for t in Handler.targets if t["master"]]
        threading.Thread(target=collector, args=(db, a.name, master, real_ping, mtr, lambda: maybe_reload(a),
                                                 after_round(db, a)), daemon=True).start()
        if ASN_LOOKUP:
            threading.Thread(target=asn_namer, args=(db,), daemon=True).start()
        if RDNS:
            threading.Thread(target=ptr_namer, args=(db,), daemon=True).start()
        if UPDATE_CHECK:
            threading.Thread(target=release_checker, args=(db,), daemon=True).start()
        threading.Thread(target=fill_paths, args=(db,), daemon=True).start()
        threading.Thread(target=prune_daily, args=(db,), daemon=True).start()
        Handler.db = db
    load_sessions(Handler.db)
    refresh_board(ALL if len(Handler.sources) > 1 else Handler.sources[0], 86400)     # what the page opens on

    extras = [x for x, on in (("sign-in", PASSWORD), ("alerts", ALERTS.enabled()), ("metrics token", METRICS_TOKEN),
                              ("updates from the page", UPDATE_URL)) if on]
    timing = f"pings every {STEP} s" + (f", traces every {trace_rounds() * STEP} s" if trace_rounds() > 1 else "")
    log(f"smoketrace {VERSION}: {len(Handler.targets)} targets, sources {', '.join(Handler.sources)}, {timing}"
        f"{', ' + ', '.join(extras) if extras else ''}, http://{a.bind}:{a.port}")
    server = Server((a.bind, a.port), Handler)
    run_main(server.serve_forever, server, db)


if __name__ == "__main__":
    main()
