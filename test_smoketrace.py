"""Self-checks for smoketrace (loopback only, no internet). Run: python test_smoketrace.py  (or pytest)."""
import argparse
import contextlib
import io
import json
import math
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import smoketrace as st

st.MY_IP.update(at=float("inf"))     # no public address lookups: these checks stay on loopback

TOKEN = "0123456789abcdef"


def new_db(d, name):
    """A database for one test: a SQLite file in d, or, with TEST_DB=mariadb://..., that MariaDB emptied."""
    url = os.environ.get("TEST_DB")
    if not url:
        return Path(d, name)
    st.reset_db(url)
    return url


def hop(ttl, ip, loss=0.0, asn=None):
    return {"ttl": ttl, "ip": ip, "asn": asn, "loss": loss, "avg": 10.0 if ip else None, "best": None, "wrst": None,
            "sd": None}


def target(tid, host="10.0.0.9", **kw):
    return st.make_target(tid, "g", tid.upper(), host, **kw)


def args(**kw):
    base = dict(smokeping=None, targets=Path("nowhere.ini"), agents="", name="home")
    return argparse.Namespace(**{**base, **kw})


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def call(url, body=None, token=TOKEN, cookie=None, form=None):
    headers = {"Authorization": f"Bearer {token}"}
    if cookie:
        headers["Cookie"] = cookie
    data = form.encode() if form else body and json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=5) as r:
        raw = r.read()
        return json.loads(raw) if r.headers.get("Content-Type", "").startswith("application/json") else raw.decode()


def expect_http(code, fn):
    try:
        fn()
    except urllib.error.HTTPError as e:
        assert e.code == code, (e.code, code)
        return e
    raise AssertionError(f"expected HTTP {code}")


# ---------- parsing ----------

def test_fping_timeout():
    assert st.fping_timeout(5) == st.PINGS * 3 + 30                  # few hosts: the old floor
    assert st.fping_timeout(640) > 640 * st.PINGS * 0.010             # many hosts: room for every packet at -i10
    assert st.fping_timeout(100000) <= st.STEP - 10                   # never past the next round


def test_trace_plan():
    ts = 1_000_200
    few = [target(f"t{i}", f"10.0.0.{i}") for i in range(10)]
    assert st.trace_plan(few, ts) == few and st.trace_workers(10) == 4         # few targets: all, every round
    many = [target(f"t{i:03d}", f"10.0.{i // 250}.{i % 250}") for i in range(555)]
    room, w = st.trace_capacity(), st.trace_workers(st.trace_capacity())
    assert w == st.TRACE_PARALLEL and math.ceil(room / w) * (st.MTR_CYCLES + 5) <= st.STEP   # a round's traces fit
    plans = [st.trace_plan(many, ts + r * st.STEP, lossy={"t554"}) for r in range(8)]
    assert all(len(p) <= room and "t554" in {t["id"] for t in p} for p in plans)   # lossy ones every round
    k = math.ceil(555 / (room * 3 // 4))
    assert len({t["id"] for p in plans[:k] for t in p}) == 555                       # everyone within k rounds
    assert st.lost({"a": [1.0, None], "b": [1.0, 2.0]}) == {"a"}


def test_a_bad_name_blanks_only_its_own_target():
    st.PINGS = 2
    try:
        bad = target("bad", "a..b", probe="tcp", port=9)      # a label of length 0: getaddrinfo raises UnicodeError
        longlabel = target("long", "a" * 64 + ".example", probe="tcp", port=9)
        good = target("good", "127.0.0.1", probe="tcp", port=9)
        got = st.real_ping([bad, longlabel, good], 0)
        assert got["bad"] == [None, None] and got["long"] == [None, None], got   # no address: all lost, no crash
        assert got["good"] == [None, None], got            # refused on loopback: the gap is the good target's own
    finally:
        st.PINGS = st.DEFAULT_PINGS


def test_a_typo_in_the_targets_file_keeps_the_last_good_config():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "targets.ini")
        f.write_text("[Lan]\nRouter = 192.168.1.1\n", encoding="utf-8")
        a = args(targets=f)
        st.apply_config(a, st.load_config(a))
        assert [t["id"] for t in st.Handler.targets] == ["lan-router"]
        for n, bad in enumerate([b"[Lan]\nRouter = 192.168.1.1\nfoo\n",          # a line without =
                                 b"[Lan]\nRouter = 1.1.1.1\nRouter = 2.2.2.2\n",  # a duplicate name
                                 b"[Lan]\nRouter = \xff\xfe\n"]):                 # not UTF-8
            f.write_bytes(bad)
            os.utime(f, (5000 + n, 5000 + n))
            st.maybe_reload(a)                  # logged, not raised: the round goes on
            assert [t["id"] for t in st.Handler.targets] == ["lan-router"], bad


def test_imports_and_saves_load_again():
    # SmokePing labels with [ ] = and a 130-character menu, a nan and an out-of-range limit, a slave with a dot
    text = ("*** Targets ***\nprobe = FPing\nslaves = office.lan porto\n+ Lan\nmenu = a=b [x] " + "y" * 130 +
            "\n++ Router\nhost = 1.1.1.1\nloss_warn = -5\nloss_crit = nan\n")
    (t,) = st.smokeping_targets(st.parse_smokeping(text.splitlines()))
    assert not set("[]=") & set(t["group"] + t["name"]) and len(t["group"]) <= 120, t
    assert t["loss_warn"] is None and t["loss_crit"] is None and t["slaves"] == ["porto"], t
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "targets.json")
        st.save_json_targets(f, [t], ["porto"])
        (back, known) = st.load_json_targets(f)
        assert [x["id"] for x in back] == [t["id"]] and known == ["porto"]
    try:
        st.target_from({"group": "a[b", "name": "x", "address": "1.1.1.1"}, "a-b-x")
    except ValueError:
        pass
    else:
        raise AssertionError("a bracket in a new group name must be refused")
    assert st.target_from({"group": "a[b", "name": "x", "address": "1.1.1.1"}, "a-b-x", strict=False)["group"] == "a[b"


def test_an_edit_is_checked_before_it_is_kept():
    base = [target("a", loss_warn=1.0, loss_crit=5.0)]
    d = {"op": "save", "id": "a", "group": "g", "name": "A", "address": "10.0.0.9", "loss_warn": 9.0, "loss_crit": 5.0}
    try:
        st.edit_targets(base, "save", d)
    except ValueError as e:
        assert str(e).startswith("loss_warn"), e
    else:
        raise AssertionError("a warning above the critical level was saved")
    d.update(loss_warn=1.0)
    assert st.edit_targets(base, "save", d)[0]["loss_warn"] == 1.0


def test_names_that_slug_to_nothing_get_stable_ids():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "targets.ini")
        f.write_text("[東京]\nサーバ1 = 1.1.1.1\nサーバ = 3.3.3.3\n[大阪]\nサーバ1 = 2.2.2.2\n"
                     f"[{'g' * 120}]\n{'n' * 120} = 5.5.5.5\n", encoding="utf-8")
        ids = [t["id"] for t in st.load_targets(f)]
        assert len(set(ids)) == len(ids) and all(len(i) <= 200 for i in ids), ids
        assert [t["id"] for t in st.load_targets(f)] == ids                  # the same every time
        assert ids[0] == "1" and ids[2].startswith("1-") and ids[2] != ids[0], ids   # slugs alike: the first keeps it
        assert ids[1].startswith("t-"), ids                                    # no ASCII at all: a hash


def test_a_bool_or_a_digit_is_not_a_port():
    for bad in (True, "443", 2.0):
        try:
            st.make_target("x", "g", "x", "1.1.1.1", probe="tcp", port=bad)
        except ValueError:
            continue
        raise AssertionError(f"port {bad!r} accepted")
    assert st.parse_host("tcp://1.1.1.1:²")["port"] is None


def test_a_reload_waits_for_a_page_edit():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "targets.ini")
        f.write_text("[Lan]\nRouter = 192.168.1.1\n", encoding="utf-8")
        a = args(targets=f)
        st.apply_config(a, st.load_config(a))
        f.write_text("[Lan]\nRouter = 192.168.1.1\nNAS = 192.168.1.2\n", encoding="utf-8")
        os.utime(f, (7000, 7000))
        done = threading.Event()
        with st.EDIT_LOCK:                                   # an edit in progress holds the lock
            threading.Thread(target=lambda: (st.maybe_reload(a), done.set()), daemon=True).start()
            assert not done.wait(0.3), "maybe_reload ran while the page edit held the lock"
        assert done.wait(5)
        assert [t["id"] for t in st.Handler.targets] == ["lan-router", "lan-nas"]


def smokeping_from(d, files):
    """The targets, agents and lines of a SmokePing config written as {relative path: text or bytes} under d."""
    for name, text in files.items():
        p = Path(d, name)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    fs = []
    lines, base = st.read_smokeping_config(Path(d, "config"), fs)
    secs = st.parse_smokeping(lines)
    return st.smokeping_targets(secs), st.smokeping_agents(secs, base, fs)


def test_smokeping_comments_continuations_and_includes():
    with tempfile.TemporaryDirectory() as d:
        t, _ = smokeping_from(d, {
            "config": "*** Targets ***\nprobe = FPing\n@include \"sub/part.conf\"\n",
            "sub/part.conf": "+ A # a note\nhost = 1.1.1.1 # the router\n"
                             "+ Long\n++ Deep\nhost = \\\n2.2.2.2\n"          # a line ending in \\ continues
                             "@include more.conf\n",          # relative to sub/, not to the config's folder
            "sub/more.conf": "+ B\nhost = 3.3.3.3\n"})
        assert [(x["id"], x["host"]) for x in t] == [("a", "1.1.1.1"), ("long-deep", "2.2.2.2"), ("b", "3.3.3.3")], t


def test_smokeping_includes_are_confined_and_can_not_loop():
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
        secret = Path(outside, "secret.conf")
        secret.write_text("+ Leak\nhost = 9.9.9.9\n", encoding="utf-8")       # not under the config, not a SmokePing folder
        big = Path(d, "big.conf")
        big.write_bytes(b"# " + b"x" * (5 << 20))
        t, _ = smokeping_from(d, {
            "config": f"*** Targets ***\nprobe = FPing\n@include {secret}\n@include big.conf\n+ Ok\nhost = 1.1.1.1\n"
                      "@include loop.conf\n",
            "loop.conf": "@include loop.conf\n+ Loop\nhost = 4.4.4.4\n"})
        assert [x["id"] for x in t] == ["ok", "loop"], t                     # the leak and the big file are skipped
        assert st.read_file(Path(d, "config"), Path(d), 0)                   # the main config is read wherever it is


def test_smokeping_slave_urls_and_secrets_in_any_encoding():
    with tempfile.TemporaryDirectory() as d:
        _, agents = smokeping_from(d, {
            "config": "*** Targets ***\nprobe = FPing\n+ A\nhost = 1.1.1.1\n*** Slaves ***\nsecrets = secrets\n"
                      "+ porto\n+ office\nurl = office/api\n+ lisboa\nurl = https://lisboa.lan:8100\n",
            "secrets": b"# caf\xe9 is not UTF-8\nporto:0123456789abcdef\noffice:fedcba9876543210\nlisboa:aaaaaaaaaaaaaaaa\n"})
        assert set(agents) == {"porto", "lisboa"}, agents                  # office's url is not http(s): skipped
        assert agents["lisboa"]["url"] == "https://lisboa.lan:8100" and agents["porto"]["url"] is None


def test_a_smokeping_slave_no_target_names_probes_nothing():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "config").write_text("*** Targets ***\nprobe = FPing\n+ A\nhost = 1.1.1.1\n*** Slaves ***\n"
                                     "secrets = secrets\n+ porto\n", encoding="utf-8")
        Path(d, "secrets").write_text("porto:0123456789abcdef\n", encoding="utf-8")
        a = args(smokeping=Path(d, "config"))
        cfg = st.load_config(a)
        assert cfg["agents"].keys() == {"porto"} and cfg["targets"][0]["slaves"] == [], cfg["targets"]


def test_the_site_name_all_is_refused():
    for spec in ("all=0123456789abcdef", "all=0123456789abcdef@http://x:8100"):
        try:
            st.parse_agents(spec, "local")
        except SystemExit:
            continue
        raise AssertionError(f"{spec} accepted")
    assert st.NAME_RE.fullmatch("all_lisboa") and not st.NAME_RE.fullmatch("all")


def test_fping_that_cannot_run_is_a_gap_not_down():
    real_run = st.run
    st.PINGS = 2
    try:
        icmp, tcp = target("ping", "10.0.0.9"), target("tcp", "127.0.0.1", probe="tcp", port=9)
        cannot = subprocess.CompletedProcess(["fping"], 4, "", "can't create socket (Operation not permitted)")
        st.run = lambda cmd, timeout: cannot
        got = st.real_ping([icmp, tcp], 0)
        assert "ping" not in got and got["tcp"] == [None, None], got    # no ICMP numbers, the TCP ones survive
        try:
            st.real_ping([icmp], 0)
        except RuntimeError:
            pass
        else:
            raise AssertionError("an ICMP-only round that could not run gave numbers")
        st.run = lambda cmd, timeout: subprocess.CompletedProcess(cmd, 2, "", "10.0.0.9 : - -\n")   # a name not resolved
        assert st.real_ping([icmp], 0) == {"ping": [None, None]}                  # a real answer: down, not a gap
    finally:
        st.run = real_run
        st.PINGS = st.DEFAULT_PINGS


def test_ipv6_hosts_fping6_and_round_trips():
    assert st.HOST_RE.fullmatch("::1") and st.HOST_RE.fullmatch("::ffff:1.2.3.4") and st.HOST_RE.fullmatch("a" * 253)
    assert not st.HOST_RE.fullmatch("a" * 254) and not st.HOST_RE.fullmatch("-x")
    assert st.parse_host("[::1]") == {"host": "::1", "probe": "icmp"}
    assert st.parse_host("dns://[2001:db8::1]/x.org") == {"host": "2001:db8::1", "probe": "dns", "lookup": "x.org"}
    assert st.parse_host("icmp6://dual.example") == {"host": "dual.example", "probe": "icmp", "family": 6}
    for t in (target("a", "::1"), target("b", "2606:4700::1111", probe="tcp", port=443),
              target("c", "dual.example", family=6), target("d", "2001:db8::1", probe="dns", lookup="x.org")):
        back = st.parse_host(st.address(t))
        assert (back["host"], back.get("family")) == (t["host"], t.get("family")), (t, back)
    try:
        st.target_from({"group": "g", "name": "n", "address": "tcp://2001:db8::1"}, "g-n")
    except ValueError as e:
        assert str(e).startswith("address:"), e
    else:
        raise AssertionError("an unbracketed IPv6 address in tcp:// was saved")
    assert st.target_from({"group": "g", "name": "n", "address": "tcp://2001:db8::1"}, "g-n", strict=False)["port"] == 1
    lines = "*** Targets ***\nprobe = FPing\n+ Dual\nhost = dual.example\n++ Six\nprobe = FPing6\nhost = six.example\n" \
            "+ V4\nhost = 10.0.0.1\n"
    fam = {t["id"]: t["family"] for t in st.smokeping_targets(st.parse_smokeping(lines.splitlines()))}
    assert fam == {"dual-six": 6, "dual": None, "v4": None}, fam     # FPing6 is IPv6 only; the rest say nothing
    real_fping, real_run, real_ping_all = st.fping, st.run, st.PINGS
    calls, cmds = [], []
    try:
        st.fping = lambda hosts, family=None: calls.append((family, hosts)) or {}
        st.real_ping([target("v4", "10.0.0.9"), target("v6", "2001:db8::1", family=6)], 0)
        assert sorted(calls, key=lambda c: c[0] or 0) == [(None, ["10.0.0.9"]), (6, ["2001:db8::1"])], calls
        st.fping = real_fping
        st.run = lambda cmd, timeout: cmds.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")
        st.fping(["::1"], 6)
        assert cmds[-1][1] == "-6" and cmds[-1][-2:] == ["--", "::1"], cmds[-1]
        st.fping(["10.0.0.1"])
        assert "-6" not in cmds[-1]
    finally:
        st.fping, st.run, st.PINGS = real_fping, real_run, real_ping_all
    m6 = st.mtr_command(target("m", "dual.example", family=6))
    assert "-6" in m6 and m6[-2:] == ["--", "dual.example"], m6
    assert "-6" not in st.mtr_command(target("n", "10.0.0.9"))
    assert st.agent_view(target("v", "::1")) == {"id": "v", "host": "::1", "probe": "icmp", "port": None, "lookup": None}
    assert st.agent_view(target("w", "dual.example", family=6))["family"] == 6
    assert st.agent_targets([st.agent_view(target("w", "dual.example", family=6))])[0]["family"] == 6


def test_dns_queries_keep_their_deadline_and_check_names():
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.bind(("127.0.0.1", 0))
    port = dns.getsockname()[1]

    def drip():                            # answers every query with a wrong id, a little at a time, for 3 s
        q, peer = dns.recvfrom(512)
        end = time.time() + 3
        while time.time() < end:
            dns.sendto(bytes([q[0] ^ 0xFF, q[1] ^ 0xFF]) + b"\x81\x80" + bytes(8), peer)
            time.sleep(0.1)
    threading.Thread(target=drip, daemon=True).start()
    orig = socket.getaddrinfo
    socket.getaddrinfo = lambda h, p, **kw: orig(h, port if p == 53 else p, **kw)
    try:
        start = time.monotonic()
        try:
            st.dns_query("127.0.0.1", "example.org", timeout=1.0)
        except OSError:
            pass
        else:
            raise AssertionError("a wrong-id answer counted as the reply")
        assert time.monotonic() - start < 2.5, "stray replies pushed the deadline back"
        for bad in ("a" * 64 + ".example", "a..b", ""):
            try:
                st.dns_query("127.0.0.1", bad, timeout=0.1)
            except OSError:
                continue
            raise AssertionError(f"{bad!r} sent as a query")
    finally:
        socket.getaddrinfo = orig
        dns.close()


def test_run_survives_bad_bytes_and_escaped_helpers():
    r = st.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok \\x81')"], 20)
    assert r.returncode == 0 and r.stdout.startswith("ok"), r             # one bad byte is not a lost round
    if os.name != "posix":
        return
    start = time.monotonic()
    try:                                                                    # a helper keeps the pipe open after the kill
        st.run(["sh", "-c", "setsid sleep 30 & echo started"], 1)
    except subprocess.TimeoutExpired:
        pass
    else:
        raise AssertionError("a run that outlived its timeout returned normally")
    assert time.monotonic() - start < 15, "run waited on the pipe of an escaped helper"


def test_lossy_keeps_its_state_through_a_failed_round():
    lossy = st.Lossy()
    lossy.update({"a": [None, 1.0]})
    assert lossy.fresh == {"a"}
    lossy.update(None)                                                       # fping failed: no numbers, no change
    assert lossy.fresh == set() and lossy.before == {"a"}
    lossy.update({"a": [None]})
    assert lossy.fresh == set()                                              # still lossy: not newly lossy
    lossy.update({"a": [1.0]})
    lossy.update({"a": [None]})
    assert lossy.fresh == {"a"}                                              # back and lossy again: fresh


def test_trace_turns_cover_every_target_when_rounds_skip_steps():
    many = [target(f"t{i:03d}", f"10.0.{i // 250}.{i % 250}") for i in range(555)]
    room = st.trace_capacity()
    k = math.ceil(555 / (room * 3 // 4))
    seen = {t["id"] for r in range(k) for t in st.trace_plan(many, 1_000_200 + r * 2 * st.STEP, turn=r)}
    assert len(seen) == 555, len(seen)                  # every turn in turn: the step number is not used
    ts = 1_000_200
    assert len({t["id"] for t in st.trace_plan(many, ts, turn=0)}) < 555


def test_an_outage_or_a_partial_trace_is_not_a_route_change():
    full, cut = [hop(1, "a"), hop(2, "b"), hop(3, "c")], [hop(1, "a"), hop(2, "b")]
    segs, known = st.route_segments([(ts, st.path_key(h)) for ts, h in ((0, full), (300, cut), (600, full))])
    assert len(segs) == 1 and known == [["a", "b", "c"]], (segs, known)       # the silence did not start a route
    segs, known = st.route_segments([(ts, st.path_key(h)) for ts, h in ((0, [hop(1, "a"), hop(2, "b"), hop(3, None, 100),
                                                                          hop(4, "d")]), (300, [hop(1, "a"),
                                                                          hop(2, None, 100), hop(3, "c"), hop(4, "d")]))])
    assert known == [["a", "b", None, "d"]], known      # two partial traces never mix into a route no trace showed
    segs, known = st.route_segments([(0, "a,x,,d"), (300, "a,x,y,d"), (600, "a,x,,d")])
    assert len(segs) == 1 and known == [["a", "x", "y", "d"]], (segs, known)   # the fuller one is kept as the route


def test_rate_limited_hops_only_blame_with_ping_loss():
    assert st.hop_info(None, [hop(1, "a"), hop(2, "b", 80)], loss=0) is None   # 0 % ping loss: nobody to blame
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "t.db")
        st.init_db(db, "local")
        r = [hop(1, "a"), hop(2, "b", 80)]          # the destination answers 20 % of its mtr replies
        st.store(db, [], [("local", "t", ts, json.dumps(r), st.path_key(r)) for ts in (0, 300)], 300)
        with st.db_open(db) as c:
            c.execute("INSERT INTO ping (source, target, ts, median, loss, jitter, rtts) VALUES ('local','t',300,10.0,0.0,0.0,'[]')")
            detail = st.trace_detail(c, "local", "t", None, "round")
            assert detail["cur"]["origin"] is None and detail["prev"]["origin"] == 2   # no row: as before


def test_clean_hops_refuses_fake_addresses_and_repeated_ttls():
    def h(ttl, ip):
        return {"ttl": ttl, "ip": ip, "asn": None, "loss": 0}
    assert st.clean_hops([h(1, "1.1.1.1"), h(2, None)])[1]["ip"] is None
    for bad in ([h(1, "...."), ], [h(1, "deadbeef")], [h(1, "1.1.1.1.1")], [h(1, "1.1.1.1"), h(1, "2.2.2.2")]):
        try:
            st.clean_hops(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad}")


def test_run_kills_the_whole_group():
    """A probe that times out takes its children with it (mtr's mtr-packet and AS lookup child)."""
    if os.name != "posix":          # process groups and sh: Linux and macOS (CI runs it)
        return
    with tempfile.TemporaryDirectory() as d:
        pid = Path(d, "pid")
        try:
            st.run(["sh", "-c", f"sleep 30 & echo $! > {pid}; wait"], 1)
            raise AssertionError("no timeout")
        except subprocess.TimeoutExpired:
            pass
        child = int(pid.read_text())
        for _ in range(50):
            try:
                os.kill(child, 0)
                if Path(f"/proc/{child}/stat").read_text().split(")")[1].split()[0] == "Z":
                    break        # killed, only waiting for its reaper (tini in the image)
            except (ProcessLookupError, FileNotFoundError):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("the child outlived the timeout")
    r = st.run(["sh", "-c", "echo out; echo err >&2; exit 3"], 5)
    assert (r.returncode, r.stdout, r.stderr) == (3, "out\n", "err\n")


def test_trace_step():
    ts, few = 1_000_200, [target(f"t{i}", f"10.0.0.{i}") for i in range(10)]
    old = st.TRACE_STEP
    try:
        st.TRACE_STEP = st.STEP * 5            # pings every round, each target traced every fifth
        plans = [st.trace_plan(few, ts + r * st.STEP) for r in range(5)]
        assert all(len(p) == 2 for p in plans) and len({t["id"] for p in plans for t in p}) == 10
        assert {t["id"] for t in st.trace_plan(few, ts, lossy={"t9"})} >= {"t9"}          # loss starting: out of turn
        assert st.steps()["trace_step"] == st.STEP * 5
        st.take_steps({"step": 180, "pings": 20})                                         # an older server: no TRACE_STEP
        assert st.TRACE_STEP is None and st.trace_plan(few, ts) == few
    finally:
        st.TRACE_STEP, st.STEP = old, st.DEFAULT_STEP
    assert [st.duration(v, "X") for v in ("180", "3m", "15m", "90s", "1h")] == [180, 180, 900, 90, 3600]
    try:
        st.duration("soon", "TRACE_STEP")
        raise AssertionError("accepted a bad duration")
    except SystemExit as e:
        assert "TRACE_STEP" in str(e)
    lossy = st.Lossy()
    lossy.update({"a": [None], "b": [1.0]})
    assert lossy.fresh == {"a"}
    lossy.update({"a": [None], "b": [None]})
    assert lossy.fresh == {"b"}                # "a" kept losing: traced in its turn, not every round


def test_merge_boards():
    def row(tid, status, sev, med, rc=(), changes=0):
        return {"id": tid, "status": status, "sev": sev, "med": med, "cl": [0, 50 if "2" in sev else 0], "rc": list(rc),
                "route_changes": changes, "last_change": 100 if changes else None, "median": med[-1], "by_source": None}

    def brd(src, rows, problems=(), events=(), local=None):
        return {"source": src, "cells": 2, "targets": rows, "problems": list(problems), "events": list(events),
                "local": local, "clusters": [], "fleet": [None, None], "step": 300}

    hop = {"ip": "10.9.9.9", "ttl": 3}
    home = brd("home", [row("a", "ok", "00", [5, 5]), row("b", "stale", "..", [None, None])],
               events=[{"ts": 5, "kind": "quiet", "source": "porto"}])
    porto = brd("porto", [row("a", "crit", "02", [9, 30], rc=[1], changes=1), row("b", "ok", ".0", [None, 7])],
                problems=[{"id": "a", "status": "crit", "hop": hop}],
                events=[{"ts": 9, "kind": "status", "target": "a", "from": "ok", "to": "crit"},
                        {"ts": 5, "kind": "quiet", "source": "porto"}])
    m = st.merge_boards([home, porto])
    a, b = (next(x for x in m["targets"] if x["id"] == i) for i in "ab")
    assert m["source"] == "all" and a["status"] == "crit" and a["src"] == "porto" and a["median"] == 30   # the worst site
    assert a["sev"] == "02" and a["cl"] == [0, 50] and a["rc"] == [1] and a["route_changes"] == 1
    assert b["status"] == "ok" and b["src"] == "porto" and b["sev"] == ".0"      # no data from home: porto's answer
    assert m["problems"] == [{"id": "a", "status": "crit", "hop": hop, "source": "porto"}]
    assert [e["kind"] for e in m["events"]] == ["status", "quiet"] and m["events"][0]["source"] == "porto"   # quiet once


def test_new_agents_probe_every_target():
    ts = [target("a", slaves=["porto"]), target("b", slaves=[]), target("c")]
    assert st.add_new_agents(ts, ["porto", "lisboa"], None) == ["lisboa"]       # porto is named, lisboa is new
    assert [t["slaves"] for t in ts] == [["porto", "lisboa"], ["lisboa"], None]
    ts = [target("a", slaves=["porto"]), target("b", slaves=[])]
    assert st.add_new_agents(ts, ["porto", "lisboa"], {"porto", "lisboa"}) == []  # lisboa taken off on purpose
    assert ts[1]["slaves"] == []
    assert st.add_new_agents([target("c")], ["porto"], None) == []                # every agent probes it already
    with tempfile.TemporaryDirectory() as d:
        ini, js = Path(d, "targets.ini"), Path(d, "targets.json")
        ini.write_text("[g]\n", encoding="utf-8")
        st.save_json_targets(js, [target("a", slaves=["porto"]), target("b", slaves=[])])
        body = json.loads(js.read_text(encoding="utf-8"))
        del body["agents"]                     # a targets.json from before the agents list
        js.write_text(json.dumps(body), encoding="utf-8")
        cfg = st.load_config(args(targets=ini, agents="porto=" + "p" * 24 + ",faro=" + "f" * 24))
        assert [t["slaves"] for t in cfg["targets"]] == [["porto", "faro"], ["faro"]]
        assert json.loads(js.read_text(encoding="utf-8"))["agents"] == ["faro", "porto"]   # remembered
        cfg["targets"][1]["slaves"] = []       # faro taken off b on the page
        st.save_json_targets(js, cfg["targets"], ["porto", "faro"])
        cfg = st.load_config(args(targets=ini, agents="porto=" + "p" * 24 + ",faro=" + "f" * 24))
        assert cfg["targets"][1]["slaves"] == []                                            # and it stays off


def test_parse_fping():
    out = st.parse_fping("1.1.1.1 : 12.10 - 11.90\n"
                         "ICMP Host Unreachable from 10.0.0.1 for ICMP Echo sent to 10.0.0.9\n"
                         "nope.invalid: Name or service not known\n"
                         "10.0.0.9 : - - -\n")
    assert out == {"1.1.1.1": [12.1, None, 11.9], "10.0.0.9": [None, None, None]}


def test_summarize():
    med, loss, jit, ok = st.summarize([10.0, None, 12.0, 11.0])
    assert (med, loss, ok) == (11.0, 25.0, [10.0, 11.0, 12.0])
    assert jit == 1.5                      # |12-10| and |11-12| -> mean 1.5
    assert st.summarize([None, None]) == (None, 100.0, None, [])


def test_parse_mtr_with_asn():
    raw = {"report": {"hubs": [
        {"count": "1", "host": "192.168.1.1", "ASN": "AS???", "Loss%": 0.0, "Avg": 0.5, "Best": 0.3, "Wrst": 0.9,
         "StDev": 0.1},
        {"count": 2, "host": "1.1.1.1", "ASN": "AS13335", "Loss%": 0.0, "Avg": 9.5, "Best": 9.1, "Wrst": 10.2,
         "StDev": 0.2},
        {"count": 3, "host": "???", "Loss%": 100.0, "Avg": 0.0, "Best": 0.0, "Wrst": 0.0, "StDev": 0.0}]}}
    a, b, c = st.parse_mtr(json.dumps(raw))
    assert a == {"ttl": 1, "ip": "192.168.1.1", "asn": None, "loss": 0.0, "avg": 0.5, "best": 0.3, "wrst": 0.9, "sd": 0.1}
    assert b["asn"] == "AS13335" and c["ip"] is None and c["avg"] is None


def test_hosts_and_mtr_commands():
    assert st.parse_host("1.1.1.1") == {"host": "1.1.1.1", "probe": "icmp"}
    assert st.parse_host("tcp://example.com:443") == {"host": "example.com", "probe": "tcp", "port": 443}
    assert st.parse_host("tcp://[2606:4700::1111]:53")["host"] == "2606:4700::1111"
    assert st.parse_host("dns://9.9.9.9/example.org") == {"host": "9.9.9.9", "probe": "dns", "lookup": "example.org"}
    for bad in (dict(host="-oops"), dict(host="h", probe="tcp", port=None), dict(host="h", probe="tcp", port=70000),
                dict(host="h", probe="dns", lookup="a b"), dict(host="h", probe="curl")):
        try:
            target("x", **bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    st.ASN_LOOKUP = True
    assert st.mtr_command(target("a", "1.1.1.1")) == ["mtr", "--json", "-n", "-c", "10", "-z", "--", "1.1.1.1"]
    assert st.mtr_command(target("b", "h", probe="tcp", port=443))[-5:] == ["-T", "-P", "443", "--", "h"]
    cmd = st.mtr_command(target("c", "9.9.9.9", probe="dns", lookup="example.org"))
    assert cmd[-5:] == ["-T", "-P", "53", "--", "9.9.9.9"]


def test_route_segments():
    A = [hop(1, "a"), hop(2, "b"), hop(3, "c")]
    A_silent = [hop(1, "a"), hop(2, None, 100), hop(3, "c"), hop(4, None, 100)]   # silent mid + trailing hop
    B = [hop(1, "a"), hop(2, "x"), hop(3, "c")]
    segs, known = st.route_segments([(ts, st.path_key(h)) for ts, h in ((0, A), (300, A_silent), (600, B), (900, A))])
    assert [s["route"] for s in segs] == [0, 1, 0]           # silent hops are not a change; A comes back as A
    assert [(s["from"], s["to"], s["end"]) for s in segs] == [(0, 300, 600), (600, 600, 900), (900, 900, 1200)]
    assert known == [["a", "b", "c"], ["a", "x", "c"]]
    assert not st.same_path(["a", "b"], ["a", "b", "c"])     # different hop count = different route
    assert st.split_path(st.path_key(A_silent)) == st.path_of(A_silent) == ["a", None, "c"]
    assert st.split_path(st.path_key([hop(1, None, 100)])) == []


def test_loss_origin():
    assert st.loss_origin([hop(1, "a"), hop(2, "b", 50), hop(3, "c")]) is None    # rate-limiting
    real = [hop(1, "a"), hop(2, "b", 40), hop(3, "c"), hop(4, "d", 10), hop(5, None, 100), hop(6, "e", 10)]
    assert st.loss_origin(real) == 4                         # persists to the end, silent hop skipped


def test_diff_hops():
    prev = [hop(1, "a"), hop(2, "b"), hop(3, "c")]
    cur = [hop(1, "a"), hop(2, "x"), hop(3, None, 100), hop(4, "d")]
    assert [r["state"] for r in st.diff_hops(prev, cur)] == ["same", "changed", "unknown", "added"]
    assert [r["state"] for r in st.diff_hops(cur, prev)][-1] == "removed"
    assert {r["state"] for r in st.diff_hops(None, cur)} == {None}


def test_status_thresholds_and_bucketize():
    now = 10_000
    assert st.status_of(now, None, None, None, None) == "stale"
    assert st.status_of(now, now, None, 100.0, 20) == "down"
    assert st.status_of(now, now, 20, 25.0, 20) == "crit"
    assert st.status_of(now, now, 41, 0.0, 20) == "warn"     # 41 > 20 * 1.5 + 10
    assert st.status_of(now, now, 39, 0.0, 20) == "ok"
    strict = {"loss_warn": 1.0, "loss_crit": 5.0, "latency_warn": 30.0}
    assert st.status_of(now, now, 20, 5.0, 20, strict) == "crit"
    assert st.status_of(now, now, 31, 0.0, 30, strict) == "warn"   # above its own latency limit
    assert st.status_of(now, now, 20, 10.0, 20, {"loss_warn": 15.0}) == "ok"
    rows = [(0, 10.0, 0.0, 1.0, json.dumps([9.0, 10.0, 11.0])), (300, 20.0, 50.0, None, json.dumps([20.0]))]
    (pt,) = st.bucketize(rows, 600)
    assert pt[0] == 0 and pt[1] == 10.5 and pt[2] == 25.0 and pt[3] == 1.0 and len(pt[4]) == st.PINGS


def test_load_targets():
    with tempfile.TemporaryDirectory() as d:
        ok, bad = Path(d, "ok.ini"), Path(d, "bad.ini")
        ok.write_text("[Internet]\nCloudflare DNS = 1.1.1.1  # comment\nShop = tcp://shop.example:443\n"
                      "[Serviços]\nResolver = dns://9.9.9.9/example.org\n", encoding="utf-8")
        bad.write_text("[x]\nevil = -f/etc/passwd\n", encoding="utf-8")
        t = st.load_targets(ok)
        assert [x["id"] for x in t] == ["internet-cloudflare-dns", "internet-shop", "servicos-resolver"]
        assert (t[0]["probe"], t[1]["probe"], t[1]["port"], t[2]["lookup"]) == ("icmp", "tcp", 443, "example.org")
        assert t[0]["slaves"] is None and t[0]["master"]
        try:
            st.load_targets(bad)
        except SystemExit:
            pass
        else:
            raise AssertionError("option-like host accepted")


# ---------- SmokePing ----------

SMOKEPING_MAIN = """\
*** General ***
owner = Someone
@include config.d/Probes
@include config.d/Targets

*** Slaves ***
secrets = smokeping_secrets
+porto
display_name = Porto
+Lisbon
+office
url = http://office.lan:8100

*** Database ***
step = 300
pings = 10
"""
SMOKEPING_PROBES = """\
*** Probes ***
+ FPing
binary = /usr/bin/fping
++ FPingFast
pings = 5
+ DNS
binary = /usr/bin/dig
lookup = example.org
+ TCPPing
port = 443
+ Curl
"""
SMOKEPING_TARGETS = """\
*** Targets ***
probe = FPing
menu = Top
title = Network

+ Internet
menu = Internet
title = The internet
loss_warn = 10

++ Cloudflare
menu = Cloudflare DNS
host = 1.1.1.1
latency_warn = 40

++ Fast
probe = FPingFast
host = 8.8.8.8

++ Resolver
probe = DNS
host = 9.9.9.9

++ Shop
probe = TCPPing
host = shop.example
port = 8443

++ Page
probe = Curl
host = example.org

++ Both
host = /Internet/Cloudflare /Internet/Fast

+ Remote
slaves = porto
# a comment
++ VPS
title = VPS in Frankfurt
host = 203.0.113.10
nomasterpoll = yes

+++ Deep
slaves = porto office
host = 203.0.113.11
"""


def smokeping_dir(d):
    (Path(d) / "config.d").mkdir()
    Path(d, "config").write_text(SMOKEPING_MAIN, encoding="utf-8")
    Path(d, "config.d", "Probes").write_text(SMOKEPING_PROBES, encoding="utf-8")
    Path(d, "config.d", "Targets").write_text(SMOKEPING_TARGETS, encoding="utf-8")
    Path(d, "smokeping_secrets").write_text("porto:short\noffice:a-long-enough-office-secret\n", encoding="utf-8")
    return Path(d, "config")


def test_smokeping_config():
    with tempfile.TemporaryDirectory() as d:
        cfg = st.load_config(args(smokeping=smokeping_dir(d)))
        t = {x["id"]: x for x in cfg["targets"]}
        assert list(t) == ["internet-cloudflare", "internet-fast", "internet-resolver", "internet-shop",
                           "remote-vps", "remote-vps-deep"], list(t)               # no Curl, no multi-host
        c = t["internet-cloudflare"]
        assert (c["group"], c["name"], c["probe"]) == ("Internet", "Cloudflare DNS", "icmp")
        assert (c["loss_warn"], c["latency_warn"], c["loss_crit"]) == (10.0, 40.0, None)   # inherited, own, default
        assert c["slaves"] == [] and c["master"]
        assert t["internet-fast"]["probe"] == "icmp"                             # FPingFast is an FPing
        assert (t["internet-resolver"]["probe"], t["internet-resolver"]["lookup"]) == ("dns", "example.org")
        assert (t["internet-shop"]["probe"], t["internet-shop"]["port"]) == ("tcp", 8443)   # the target's port wins
        assert t["remote-vps"]["name"] == "VPS in Frankfurt" and not t["remote-vps"]["master"]
        assert t["remote-vps"]["slaves"] == ["porto"]
        assert t["remote-vps-deep"]["group"] == "Remote / VPS in Frankfurt"
        assert t["remote-vps-deep"]["slaves"] == ["porto", "office"] and not t["remote-vps-deep"]["master"]
        assert cfg["agents"] == {"porto": {"token": "short", "url": None},
                                 "office": {"token": "a-long-enough-office-secret", "url": "http://office.lan:8100"}}
        assert (cfg["step"], cfg["pings"]) == (300, 10)
        assert len(cfg["files"]) == 4                                         # config, Probes, Targets, secrets
        cfg = st.load_config(args(smokeping=Path(d, "config"), agents="porto=0123456789abcdefXYZ"))
        assert cfg["agents"]["porto"]["token"] == "0123456789abcdefXYZ"        # AGENTS wins over the secrets file
        sources = ["home", "porto", "office"]
        assert st.probers(t["internet-cloudflare"], sources) == ["home"]
        assert st.probers(t["remote-vps-deep"], sources) == ["porto", "office"]
        assert st.probers({"id": "x"}, sources) == sources                   # targets.ini: everyone probes everything


def test_smokeping_from_another_container():
    """linuxserver/smokeping: a folder of split files, @include and secrets as absolute /config/... paths."""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "target").mkdir()
        Path(d, "Probes").write_text("*** Probes ***\n+ FPing\nbinary = /usr/sbin/fping\n", encoding="utf-8")
        Path(d, "Slaves").write_text("*** Slaves ***\nsecrets = /config/smokeping_secrets\n+porto\n", encoding="utf-8")
        Path(d, "smokeping_secrets").write_text("porto:" + TOKEN + "\n", encoding="utf-8")
        Path(d, "Targets").write_text("*** Targets ***\nprobe = FPing\nmenu = Top\ntitle = Top\n"
                                      "@include /config/target/dns.conf\n@include /config/target/gone.conf\n",
                                      encoding="utf-8")
        Path(d, "target", "dns.conf").write_text("+ DNS\nmenu = DNS\n++ Cloudflare\nhost = 1.1.1.1\n", encoding="utf-8")
        Path(d, "Alerts").write_text("*** Alerts ***\nto = root@localhost\n", encoding="utf-8")
        for path in (Path(d), Path(d, "Targets")):
            cfg = st.load_config(args(smokeping=path))
            assert [t["id"] for t in cfg["targets"]] == ["dns-cloudflare"], cfg["targets"]
        cfg = st.load_config(args(smokeping=Path(d)))      # the folder: Probes, Slaves and secrets come along
        assert cfg["agents"] == {"porto": {"token": TOKEN, "url": None}}
        Path(d, "config").write_text("@include Probes\n@include Slaves\n@include Targets\n", encoding="utf-8")
        assert st.load_config(args(smokeping=Path(d)))["agents"] == {"porto": {"token": TOKEN, "url": None}}
        try:
            st.load_config(args(smokeping=Path(d, "nothing")))
        except SystemExit as e:
            assert "cannot read" in str(e)
        else:
            raise AssertionError("a missing main file must stop the start")


def test_bare_targets_file_and_reload():
    with tempfile.TemporaryDirectory() as d:
        f = Path(d, "Targets")
        f.write_text("probe = FPing\n+ LAN\n++ Router\nhost = 192.168.1.1\n", encoding="utf-8")
        a = args(smokeping=f)
        st.apply_config(a, st.load_config(a))
        assert [t["id"] for t in st.Handler.targets] == ["lan-router"] and st.Handler.sources == ["home"]
        f.write_text("+ LAN\n++ Router\nhost = 192.168.1.1\n++ NAS\nhost = 192.168.1.20\n", encoding="utf-8")
        os.utime(f, (1000, 1000))                                             # a different mtime, whatever the clock
        st.maybe_reload(a)
        assert [t["id"] for t in st.Handler.targets] == ["lan-router", "lan-nas"]
        f.write_text("+ LAN\n++ Router\nhost = -oops\n++ Bad\nhost = /x\n", encoding="utf-8")
        os.utime(f, (2000, 2000))
        st.maybe_reload(a)                                                    # bad hosts are skipped, not fatal
        assert [t["id"] for t in st.Handler.targets] == []
        f.write_text("*** Database ***\nstep = 5\n", encoding="utf-8")
        os.utime(f, (3000, 3000))
        st.maybe_reload(a)                                                    # invalid: the last good config stays
        assert st.STEP == 300


def test_parse_agents():
    assert st.parse_agents("porto=0123456789abcdef, office=fedcba9876543210@http://office:8100", "local") == {
        "porto": {"token": "0123456789abcdef", "url": None},
        "office": {"token": "fedcba9876543210", "url": "http://office:8100"}}
    assert st.parse_agents("", "local") == {}
    assert list(st.parse_agents("FS_OPO=0123456789abcdef", "local")) == ["FS_OPO"]     # names as written
    for spec in ("porto=short", "-porto=0123456789abcdef", "local=0123456789abcdef", "porto",
                 "porto=0123456789abcdef@ftp://x"):
        try:
            st.parse_agents(spec, "local")
        except SystemExit:
            continue
        raise AssertionError(spec)


# ---------- RRD import ----------

def test_rrd_fetch_parsing():
    text = ("                          uptime               loss             median              ping1              ping2\n"
            "\n"
            "1792400100: 1.0000000000e+03 0.0000000000e+00 1.2000000000e-02 1.1000000000e-02 1.3000000000e-02\n"
            "1792400400: -nan 2.0000000000e+00 -nan -nan -nan\n"
            "1792400700: -nan -nan -nan -nan -nan\n")
    names, data = st.parse_rrd_fetch(text)
    assert names == ["uptime", "loss", "median", "ping1", "ping2"] and len(data) == 3
    rows = st.rrd_rows("home", "lan-router", names, data, 300)
    assert rows[0] == ("home", "lan-router", 1792399800, 12.0, 0.0, None, "[11.0, 13.0]")
    assert rows[1][3:5] == (None, 100.0) and len(rows) == 2                  # all lost; the unknown row is dropped


# ---------- storage ----------

def test_trace_detail_compares_previous_route():
    A = [hop(1, "a", asn="AS1"), hop(2, "b")]
    B = [hop(1, "a", asn="AS1"), hop(2, "x", asn="AS2")]
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "t.db")
        st.init_db(db, "local")
        st.store(db, [], [("local", "t", ts, json.dumps(h), st.path_key(h)) for ts, h in ((0, A), (300, A), (600, B), (900, B))], 900)
        with st.db_open(db) as c:
            assert sorted(r[0] for r in c.execute("SELECT asn FROM asn WHERE name IS NULL")) == ["AS1", "AS2"]
            c.execute("UPDATE asn SET name='ONE - First Net' WHERE asn='AS1'")
        with st.db_open(db) as c:
            r = st.trace_detail(c, "local", "t", None, "route")
            assert (r["cur"]["ts"], r["cur"]["label"], r["prev"]["ts"], r["prev"]["label"]) == (900, "B", 300, "A")
            assert [x["state"] for x in r["rows"]] == ["same", "changed"]
            assert r["asn_names"] == {"AS1": "ONE - First Net", "AS2": None}
            r = st.trace_detail(c, "local", "t", 299, "route")   # inside the first route: falls back to previous round
            assert r["fallback"] and r["cur"]["ts"] == 0 and r["prev"] is None
            assert st.trace_detail(c, "local", "t", 900, "round")["prev"]["ts"] == 600
            assert st.trace_detail(c, "porto", "t", None, "route") == {"cur": None}   # sources never mix


# verifier 4B: a window's routes start from the route it begins on, and its Events use the chart's route letters
def test_a_window_starts_on_the_route_it_was_on():
    A = [hop(1, "a"), hop(2, "b")]
    B = [hop(1, "a"), hop(2, "x")]
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "t.db")
        st.init_db(db, "local")
        st.store(db, [], [("local", "t", ts, json.dumps(h), st.path_key(h)) for ts, h in ((0, A), (300, A), (600, B), (900, B))], 900)
        with st.db_open(db) as c:
            segs, _ = st.route_segments(st.load_paths(c, "local", "t", 600))
            assert [(st.label(s["route"]), s["from"]) for s in segs] == [("A", 300), ("B", 600)]
            bulk = st.bulk_rows(c, st.PATH_SQL, "local", ["t"], 600, st.PATH_SEED_SQL)["t"]
            assert len(st.route_segments(bulk)[0]) == 2
            whole, _ = st.route_segments(st.load_paths(c, "local", "t"))
            ev = st.target_events(c, "local", {"id": "t", "probe": "icmp", "host": "x"}, 600, 1000, rows=[], segs=whole)
            assert [(e["from"], e["to"]) for e in ev if e["kind"] == "route"] == [("A", "B")]


def test_a_failing_fping_leaves_the_tcp_numbers_of_its_round():
    real_tcp, real_run = st.tcp_ping, st.run
    try:
        st.tcp_ping = lambda t: [7.0] * st.PINGS
        st.run = lambda cmd, timeout: (_ for _ in ()).throw(FileNotFoundError(2, "fping"))
        got = st.real_ping([{"id": "icmp", "host": "10.9.9.9", "probe": "icmp"},
                            {"id": "tcp", "host": "127.0.0.1", "probe": "tcp", "port": 9}], 0)
        assert got["tcp"] == [7.0] * st.PINGS and "icmp" not in got   # no row for the ICMP target: a gap, not loss
    finally:
        st.tcp_ping, st.run = real_tcp, real_run


# verifier 4B: partial traces of one route never start a route, and chart, Events, Timeline, heatmap and /metrics agree
def test_chart_events_timeline_ticks_and_metrics_agree_on_routes():
    T = 1_000_000_000
    A = [hop(1, "s0"), hop(2, "a1"), hop(3, "a2")]
    B = [hop(1, "s0"), hop(2, "b1"), hop(3, "b2")]
    seq = [(T + o, h) for o, h in ((0, A), (300, A), (600, [hop(1, "s0"), hop(2, None), hop(3, "b2")]), (900, B),
                                   (1200, A), (1500, None), (1800, A))]
    now = T + 1850
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "t.db")
        st.init_db(db, "local")
        for ts, h in seq:
            tr = [("local", "t", ts, json.dumps(h), st.path_key(h))] if h else []
            st.store(db, [("local", "t", ts, 10.0, 0.0, 0.1, "[10.0]")], tr, now)
        tgt = st.make_target("t", "g", "T", "10.0.0.9")
        with st.db_open(db) as c:
            d_ = st.target_detail(c, "local", tgt, 86400, now)
            chart = [(s["label"], s["from"]) for s in d_["segments"] if s["change"]]
            events = [(e["from"], e["to"], e["ts"]) for e in d_["events"] if e["kind"] == "route"]
            assert chart == [("B", T + 600), ("A", T + 1200)]
            assert sorted(events, key=lambda x: x[2]) == [("A", "B", T + 600), ("B", "A", T + 1200)]
            b = st.board(c, ["local"], "local", [tgt], 86400, now)
            bt = b["targets"][0]
            width = st.BOARD_BUCKET.get(86400, 900)
            start = (now - 86400) // width * width
            assert bt["route_changes"] == 2 and bt["rc"] == sorted({(ts - start) // width for ts in (T + 600, T + 1200)})
            timeline = [e for e in b["events"] if e["kind"] == "route"]
            assert len(timeline) == 2 and all(e["from"] is None and e["to"] is None for e in timeline)   # no letter the board cannot give
            m = st.metrics(c, ["local"], [tgt], now)
            assert "smoketrace_route_changes_24h{" in m and m.count("} 2\n") == 1


def test_partial_traces_of_one_route_are_no_change():
    A = [hop(1, "s0"), hop(2, "a1"), hop(3, "a2")]
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "t.db")
        st.init_db(db, "local")
        seq = [(0, [hop(1, "s0"), hop(2, None), hop(3, "a2")]), (300, [hop(1, "s0"), hop(2, "a1"), hop(3, None)]), (600, A)]
        st.store(db, [], [("local", "t", ts, json.dumps(h), st.path_key(h)) for ts, h in seq], 600)
        with st.db_open(db) as c:
            segs, known = st.route_segments(st.load_paths(c, "local", "t"))
            assert len(segs) == 1 and known[0] == ["s0", "a1", "a2"]


# verifier 4B: fping exit 4 and a missing fping leave a gap, never a loss; tcp targets need host:port
def test_fping_exit_4_and_a_missing_fping_are_gaps_and_tcp_needs_a_port():
    real_run = st.run
    try:
        st.run = lambda cmd, timeout: subprocess.CompletedProcess(cmd, 4, "", "fping: can't create socket\n")
        pings, traces = st.probe_round([st.make_target("a", "g", "A", "10.9.9.9")], 0, st.real_ping, lambda t, ts: {})
        assert pings is None and not any(traces.values())   # a gap: no latency for the round, never 100 % loss
        st.run = lambda cmd, timeout: (_ for _ in ()).throw(FileNotFoundError(2, "fping"))
        pings, _ = st.probe_round([st.make_target("a", "g", "A", "10.9.9.9")], 0, st.real_ping, lambda t, ts: {})
        assert pings is None
    finally:
        st.run = real_run
    assert st.parse_host("tcp://[2001:db8::1]:8080") == {"host": "2001:db8::1", "probe": "tcp", "port": 8080}
    for bad in ("tcp://[::1]", "tcp://host:notaport", "tcp://host:0"):   # no usable port: refused by make_target
        with contextlib.suppress(ValueError):
            st.make_target("x", "g", "x", **st.parse_host(bad))
            raise AssertionError(bad)


# verifier 4B: the first start's gateway comes from real /proc/net/route shapes; a PPP gateway 0 is no router
def test_first_start_gateway_from_real_route_shapes():
    H = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    row = "{}\t{}\t{}\t{}\t0\t0\t{}\t00000000\t0\t0\t0\n"
    lan = H + row.format("eth0", "00000000", "0101A8C0", "0003", 100)
    assert st.default_gateway("", "") is None and st.default_gateway(H, "") is None                 # none
    assert str(st.default_gateway(lan, "")) == "192.168.1.1"                                              # one LAN default
    assert str(st.default_gateway(H + row.format("wlan0", "00000000", "0201A8C0", "0003", 600) + lan, "")) == "192.168.1.1"
    assert st.default_gateway(H + row.format("eth0", "00000000", "0100AC11", "0003", 0), "") is None   # Docker bridge
    assert st.default_gateway(H + row.format("eth0", "00000000", "08080808", "0003", 0), "") is None   # public VPS router
    assert st.default_gateway(H + row.format("ppp0", "00000000", "00000000", "0001", 0), "") is None   # PPP, no gateway
    assert st.default_gateway(H + row.format("ppp0", "00000000", "00000000", "0003", 0), "") is None   # PPP, gateway 0
    assert st.example_targets("[LAN]\nRouter = 192.168.1.1\n\n[X]\nA = 1.1.1.1\n", "", "") == "[X]\nA = 1.1.1.1\n"



# verifier 4B: a hostile SmokePing config gives the same target ids on every read, and same names in two groups stay apart
def test_hostile_smokeping_config_keeps_its_target_ids():
    text = ("# comment\n*** Targets ***\nprobe = FPing\n+ Office\ntitle = \"quoted\" Zürich [a] = b\n"
            "++ Dup\nhost = 10.0.0.1\n+ Other\n++ Dup\nhost = 10.0.9.9\n+ Long\n"
            "++ Long_" + "x" * 150 + "\nhost = 192.0.2.5\n++ Cont \\\n   lined\nhost = 192.0.2.6\n")
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d, "config")
        cfg.write_text(text, encoding="utf-8")
        files = []
        first = st.smokeping_targets(st.parse_smokeping(st.read_smokeping_config(cfg, files)[0]))
        second = st.smokeping_targets(st.parse_smokeping(st.read_smokeping_config(cfg, files)[0]))
    assert [t["id"] for t in first] == [t["id"] for t in second]
    dups = [t for t in first if t["name"] == "Dup"]
    assert len({t["id"] for t in dups}) == 2
    cont = [t for t in first if t["name"].startswith("Cont")]
    assert len(cont) == 1 and cont[0]["host"] == "192.0.2.6"      # a continued node line keeps its own host
    assert all(len(t["name"]) <= 120 and "[" not in t["name"] and "=" not in t["name"] for t in first)



def test_old_database_is_upgraded():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "old.db")
        with st.db_open(db) as c:   # the 0.1 schema
            c.execute("CREATE TABLE ping (target TEXT, ts INTEGER, median REAL, loss REAL, jitter REAL, rtts TEXT,"
                      " PRIMARY KEY (target, ts)) WITHOUT ROWID")
            c.execute("CREATE TABLE trace (target TEXT, ts INTEGER, hops TEXT, PRIMARY KEY (target, ts)) WITHOUT ROWID")
            c.execute("INSERT INTO ping VALUES ('t', 300, 10.0, 0.0, 1.0, '[10.0]')")
            c.execute("INSERT INTO trace VALUES ('t', 300, '[]')")
        st.init_db(db, "home")
        st.init_db(db, "home")      # idempotent
        with st.db_open(db) as c:
            assert c.execute("SELECT * FROM ping").fetchall() == [("home", "t", 300, 10.0, 0.0, 1.0, "[10.0]")]
            assert c.execute("SELECT source, target, ts FROM trace").fetchall() == [("home", "t", 300)]


def test_upgrade_from_0_5_indexes_routes_and_rounds():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "old.db")
        with st.db_open(db) as c:   # the 0.2 to 0.5 schema: no path table, no rounds table
            c.execute("CREATE TABLE ping (source TEXT, target TEXT, ts INTEGER, median REAL, loss REAL, jitter REAL,"
                      " rtts TEXT, PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
            c.execute("CREATE TABLE trace (source TEXT, target TEXT, ts INTEGER, hops TEXT,"
                      " PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
            c.execute("INSERT INTO ping VALUES ('local', 't', 300, 10.0, 0.0, 1.0, '[10.0]')")
            c.execute("INSERT INTO trace VALUES ('local', 't', 300, ?)", (json.dumps([hop(1, "a"), hop(2, None, 100), hop(3, "c")]),))
        st.init_db(db, "local")
        st.store(db, *st.round_rows("local", 600, {"t": [10.0]}, {"t": [hop(1, "a"), hop(2, "b"), hop(3, "c")]}), 600)
        st.fill_paths(db)
        st.fill_paths(db)                            # done once: the marker says so
        with st.db_open(db) as c:
            assert c.execute("SELECT v FROM meta WHERE k='path_backfill_v1'").fetchone()[0] == "1"
        with st.db_open(db) as c:
            assert st.load_paths(c, "local", "t") == [(300, "a,,c"), (600, "a,b,c")]
            assert st.last_rounds(c) == {"local": 600}
            assert [s["route"] for s in st.route_segments(st.load_paths(c, "local", "t"))[0]] == [0]   # silent hop
        st.store(db, *st.round_rows("local", 600 + 31 * 86400, {"t": [10.0]}, {}), 600 + 31 * 86400)
        st.prune(db, 600 + 31 * 86400)                # the background prune does this, here run by hand
        with st.db_open(db) as c:                    # a month later: the old rows are gone, target by target
            assert c.execute("SELECT COUNT(*) FROM trace").fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM path").fetchone()[0] == 0


def test_clean_round():
    now = 1_000_000
    good = {"ts": now - 7, "pings": {"t": [1.5, None]},
            "traces": {"t": [{"ttl": 1, "ip": "10.0.0.1", "asn": "AS64496", "loss": 0, "avg": 1.2, "extra": "dropped"},
                             {"ttl": 2, "ip": None, "loss": 100}]}}
    ts, pings, traces, dropped = st.clean_round(good, {"t"}, now)
    assert dropped == []
    assert ts == (now - 7) // st.STEP * st.STEP and pings == {"t": [1.5, None]}
    assert traces["t"][0] == {"ttl": 1, "ip": "10.0.0.1", "asn": "AS64496", "loss": 0.0, "avg": 1.2, "best": None,
                              "wrst": None, "sd": None}
    assert st.clean_round({"ts": now, "pings": None, "traces": {}}, {"t"}, now)[1] is None   # fping failed there
    # one target's bad part is left out, the rest of the round is kept (a refused round used to block the agent)
    part = [
        {"pings": {"unknown": [1.0]}},                                  # target the server does not give that agent
        {"pings": {"t": [float("nan")]}},
        {"pings": {"t": ["1"]}},
        {"pings": {"t": []}},
        {"traces": {"t": [{"ttl": 1, "ip": "1.1.1.1; rm -rf /", "loss": 0}]}},
        {"traces": {"t": [{"ttl": 1, "ip": "1.1.1.1", "asn": "<script>", "loss": 0}]}},
        {"traces": {"t": [{"ttl": 99, "ip": None, "loss": 0}]}},
        {"traces": {"t": ["x"]}},
        {"traces": {"unknown": []}},
    ]
    for b in part:
        r = {"ts": now, "pings": {"ok": [2.0], **b.get("pings", {})}, "traces": b.get("traces", {})}
        ts, pings, traces, dropped = st.clean_round(r, {"t", "ok"}, now)
        assert pings == {"ok": [2.0]} and traces == {} and len(dropped) == 1, (b, pings, traces, dropped)
        assert "rm -rf" not in json.dumps([pings, traces]) and "<script>" not in json.dumps([pings, traces])
    bad = [
        {"ts": True, "pings": {}},
        {"ts": now - 40 * 86400},                                       # older than the retention
        {"ts": now + 2 * st.STEP},                                      # from the future
        {"ts": now, "pings": []},
        {"ts": now, "traces": "x"},
        [],
    ]
    for b in bad:
        try:
            st.clean_round(b, {"t"}, now)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        raise AssertionError(f"accepted {b!r}")
    assert st.agent_targets([{"id": "ok", "host": "1.1.1.1", "probe": "icmp", "port": None, "lookup": None},
                             {"id": "bad", "host": "-x", "probe": "icmp"}, "junk"]) == [
        {"id": "ok", "host": "1.1.1.1", "probe": "icmp", "port": None, "lookup": None}]


# ---------- probes over loopback ----------

def test_tcp_and_dns_probes():
    st.PINGS = 2
    try:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        threading.Thread(target=lambda: [listener.accept()[0].close() for _ in range(2)], daemon=True).start()
        got = st.tcp_ping(target("w", "127.0.0.1", probe="tcp", port=port))
        assert len(got) == 2 and all(v is not None and v < 1000 for v in got), got
        listener.close()

        dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # a resolver that answers one TXT record
        dns.bind(("127.0.0.1", 0))

        def answer():
            for _ in range(3):
                q, peer = dns.recvfrom(512)
                qend = 12 + q[12:].index(b"\0") + 5
                txt = b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
                ans = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(txt) + 1) + bytes([len(txt)]) + txt
                dns.sendto(q[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0) + q[12:qend] + ans, peer)
        threading.Thread(target=answer, daemon=True).start()
        server = dns.getsockname()

        orig = socket.getaddrinfo
        socket.getaddrinfo = lambda h, p, **kw: orig(h, server[1] if p == 53 else p, **kw)   # port 53 -> our port
        try:
            got = st.dns_ping(target("r", "127.0.0.1", probe="dns", lookup="example.org"))
            assert len(got) == 2 and all(v is not None for v in got), got
            assert st.dns_txt("AS13335.asn.cymru.com", "127.0.0.1")[0].endswith("Cloudflare, Inc., US")
        finally:
            socket.getaddrinfo = orig
            dns.close()
    finally:
        st.PINGS = st.DEFAULT_PINGS


# ---------- the server over HTTP ----------

def server_with(d, **handler):
    db = new_db(d, "s.db")
    st.init_db(db, "local")
    st.Handler.db = db
    st.Handler.sources = ["local", "porto", "office"]
    st.Handler.targets = [target("t"), target("u", "10.0.0.8", slaves=["office"])]
    st.Handler.agents = {"porto": {"token": TOKEN, "url": None}, "office": {"token": "office-" + TOKEN, "url": None}}
    for k, v in handler.items():
        setattr(st.Handler, k, v)
    return (db, *serve(st.Handler))


def test_agent_push_end_to_end():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            got = call(url + "/api/agent/targets")
            assert [t["id"] for t in got["targets"]] == ["t"] and got["pings"] == st.PINGS   # not office's "u"
            assert got["targets"][0] == {"id": "t", "host": "10.0.0.9", "probe": "icmp", "port": None, "lookup": None}
            now = int(time.time()) // st.STEP * st.STEP     # aligned: a round at a step's start
            call(url + "/api/agent/push", {"ts": now, "pings": {"t": [5.0] * 20},
                                           "traces": {"t": [{"ttl": 1, "ip": "10.0.0.9", "loss": 0, "avg": 5.0}]}})
            ov = call(url + "/api/overview?src=porto")
            assert [t["id"] for t in ov["targets"]] == ["t"]                  # porto does not probe "u"
            assert ov["targets"][0]["status"] == "ok" and ov["targets"][0]["by_source"] == {"local": "stale", "porto": "ok", "office": "stale"}
            assert [s["name"] for s in ov["sources"]] == ["local", "porto", "office"] and ov["auth"] is False
            expect_http(401, lambda: call(url + "/api/agent/targets", token="wrong-token-xxxxxx"))
            assert call(url + "/api/agent/push", {"ts": now + 1, "pings": {"u": [1.0], "t": [4.0] * 20}}) == {"ok": True}
            with st.db_open(db) as c:                                   # porto's "u" is left out, its "t" kept
                assert c.execute("SELECT target FROM ping WHERE source='porto'").fetchall() == [("t",)]
            e = expect_http(400, lambda: call(url + "/api/agent/push", {"ts": True, "pings": {}}))
            assert json.loads(e.read())["error"].startswith("bad round: ")      # the agent logs why
            expect_http(400, lambda: call(url + "/api/overview?src=nowhere"))
        finally:
            srv.shutdown()
            srv.server_close()


def test_sign_in_and_metrics():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        st.PASSWORD, st.METRICS_TOKEN = "correct horse", "metrics-" + TOKEN
        st.Handler.metrics_cache = (0, None, "")
        try:
            now = int(time.time())
            st.store(db, *st.round_rows("local", now // 300 * 300, {"t": [10.0, 12.0, None, 11.0]}, {}), now)
            expect_http(401, lambda: call(url + "/api/overview"))
            page = urllib.request.urlopen(url + "/", timeout=5)                 # redirected to the sign-in page
            assert page.url.endswith("/login") and "Password" in page.read().decode()
            csp = page.headers["Content-Security-Policy"]                        # the page talks to this server only
            assert "connect-src 'self'" in csp and "frame-ancestors 'none'" in csp and page.headers["Referrer-Policy"] == "no-referrer"
            e = expect_http(401, lambda: call(url + "/login", form="password=wrong"))
            assert "Wrong password" in e.read().decode()

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **kw):
                    return None
            try:
                urllib.request.build_opener(NoRedirect).open(url + "/login", data=b"password=correct+horse", timeout=5)
            except urllib.error.HTTPError as e:
                assert e.code == 303
                cookie = e.headers["Set-Cookie"].split(";")[0]
                assert "HttpOnly" in e.headers["Set-Cookie"] and "SameSite=Strict" in e.headers["Set-Cookie"]
            ov = call(url + "/api/overview", cookie=cookie)
            assert ov["auth"] is True and ov["targets"][0]["median"] == 11.0
            forged = "smoketrace=" + str(int(time.time()) + 999) + ".00"
            expect_http(401, lambda: call(url + "/api/overview", cookie=forged))

            expect_http(401, lambda: call(url + "/metrics", token="wrong"))
            text = call(url + "/metrics", token=st.METRICS_TOKEN)
            assert 'smoketrace_median_seconds{target="t",name="T",group="g",host="10.0.0.9",probe="icmp",source="local"} 0.011' in text
            assert 'smoketrace_loss_ratio{target="t",name="T",group="g",host="10.0.0.9",probe="icmp",source="local"} 0.25' in text
            assert 'smoketrace_status{target="t",name="T",group="g",host="10.0.0.9",probe="icmp",source="porto"} 4' in text
            assert "# TYPE smoketrace_route_changes_24h gauge" in text
        finally:
            st.PASSWORD = st.METRICS_TOKEN = None
            srv.shutdown()
            srv.server_close()


def fake_pull_agent(rounds, asks, go=None, ahead=None):
    """A pull-mode agent that keeps `rounds` and answers the ones the server has not acknowledged, 24 at most. It
    records the ack each request carried; `go` holds its first answer until set; `ahead` (seconds) makes its clock run
    that far fast and says so in its answer, as new agents do."""
    class Agent(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            asks.append(body["ack"])
            if go is not None and len(asks) == 1:
                go.wait(5)
            rounds[:] = [r for r in rounds if r["ts"] > body["ack"]]
            answer = {"rounds": rounds[:24], "ip": None, "version": "0.17.0"}
            if ahead is not None:
                answer["sent"] = int(time.time()) + ahead
            out = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *_):
            pass
    return Agent


def test_a_pull_agent_is_asked_one_round_at_a_time():
    """A pull still running for an agent is not joined by the next one: that one returns at once and the agent is
    asked once."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        asks, go = [], threading.Event()
        agent_srv, agent_url = serve(fake_pull_agent([], asks, go))
        agent = {"token": TOKEN, "url": agent_url}
        try:
            first = threading.Thread(target=st.pull_agent, args=(db, "office", agent))
            first.start()
            for _ in range(500):
                if asks:
                    break
                time.sleep(0.01)
            st.pull_agent(db, "office", agent)           # the first is still waiting for the agent
            assert len(asks) == 1, asks
            go.set()
            first.join(5)
            assert not first.is_alive() and len(asks) == 1, asks
        finally:
            st.PULL_ACK.clear()
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


def test_a_database_error_leaves_the_round_for_the_next_pull():
    """A round that cannot be stored is not acknowledged: the agent sends it again on the next pull."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        ts = int(time.time()) // st.STEP * st.STEP
        asks, rounds = [], [{"ts": ts, "pings": {"t": [1.0]}, "traces": {}}]
        agent_srv, agent_url = serve(fake_pull_agent(rounds, asks))
        agent = {"token": TOKEN, "url": agent_url}
        real_store, locked = st.store, [True]

        def flaky_store(*a):
            if locked:
                locked.pop()
                raise st.sqlite3.OperationalError("database is locked")
            return real_store(*a)
        try:
            st.store = flaky_store
            st.pull_agent(db, "office", agent)           # logged, not raised
            st.store = real_store
            st.pull_agent(db, "office", agent)
            assert asks == [0, 0], asks                  # not acknowledged: asked again with the same ack
            with st.db_open(db) as c:
                assert c.execute("SELECT COUNT(*) FROM ping WHERE source='office'").fetchone()[0] == 1
        finally:
            st.store = real_store
            st.PULL_ACK.clear()
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


def test_an_ack_from_the_future_is_sent_once_and_never_kept():
    """A pulled agent whose clock ran a day ahead sends rounds a day ahead, then normal ones. The server sends that
    ack once and keeps nothing from the future; a restart reads the kept ack from meta and does not ask again."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        now = int(time.time()) // st.STEP * st.STEP
        ahead, n = now + 86400, lambda ts, v: {"ts": ts, "pings": {"t": [v]}, "traces": {}}
        rounds, asks = [n(now - 600, 1.0)], []
        agent_srv, agent_url = serve(fake_pull_agent(rounds, asks))
        agent = {"token": TOKEN, "url": agent_url}
        try:
            st.pull_agent(db, "office", agent)
            assert asks == [0] and st.PULL_ACK["office"] == now - 600, asks
            st.PULL_ACK.clear()                          # as after a restart: the ack comes back from meta
            rounds[:] = [n(now - 300, 2.0)]
            st.pull_agent(db, "office", agent)
            assert asks == [0, now - 600] and st.PULL_ACK["office"] == now - 300, asks
            rounds[:] = [n(ahead, 9.0), n(now, 3.0)]
            st.pull_agent(db, "office", agent)
            assert asks == [0, now - 600, now - 300, ahead], asks      # ahead is sent once, in the next request
            assert st.PULL_ACK["office"] == 0
            rounds[:] = [n(now + 300, 4.0)]
            st.pull_agent(db, "office", agent)
            assert asks[-1] == 0 and st.PULL_ACK["office"] == now + 300, asks   # the third pull after it: not ahead
            with st.db_open(db) as c:
                rows = c.execute("SELECT ts FROM ping WHERE source='office' AND target='t' ORDER BY ts").fetchall()
                assert [r[0] for r in rows] == [now - 600, now - 300, now, now + 300], rows   # the future one is not
        finally:
            st.PULL_ACK.clear()
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


def test_a_clock_that_ran_ahead_and_was_corrected_loses_no_rounds():
    """The agent's clock ran a day ahead, stamped a round a day ahead, then was corrected. That round is dropped
    by the agent; the rounds behind it reach the server and no ack from the future is ever kept."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        srv.shutdown()
        srv.server_close()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        ticks, orig = [], st.every_round
        st.every_round = lambda fn: ticks.append(fn)
        try:
            threading.Thread(target=st.run_listener,
                             args=(f"127.0.0.1:{port}", "pull-" + TOKEN,
                                   lambda targets, ts: {t["id"]: [7.0] * 20 for t in targets},
                                   lambda t, ts: [hop(1, "10.0.0.9")]), daemon=True).start()
            for _ in range(50):
                if ticks:
                    break
                time.sleep(0.05)
            time.sleep(0.3)
            agent = {"token": "pull-" + TOKEN, "url": f"http://127.0.0.1:{port}"}
            st.Handler.agents["office"] = agent
            st.pull_agent(db, "office", agent)                    # the agent learns its targets
            now = int(time.time()) // 300 * 300
            ticks[0](now + 86400)                                  # stamped while the clock ran a day ahead
            ticks[0](now - 600)
            ticks[0](now - 300)
            st.pull_agent(db, "office", agent)
            ticks[0](now)
            st.pull_agent(db, "office", agent)
            with st.db_open(db) as c:
                rows = c.execute("SELECT ts FROM ping WHERE source='office' AND target='t' ORDER BY ts").fetchall()
            assert [r[0] for r in rows] == [now - 600, now - 300, now], rows
            assert st.PULL_ACK["office"] == now <= int(time.time()) + 300, st.PULL_ACK
        finally:
            st.every_round = orig
            st.Handler.agents.pop("office", None)
            st.PULL_ACK.clear()


def test_a_pushing_agent_with_its_clock_ahead_has_its_rounds_moved_back_and_is_said_so_once():
    """A new agent sends "sent" (its own time) with each push. A clock an hour fast moves its rounds back by whole
    steps, to their true times, and the log says so once for that agent."""
    import contextlib
    import io
    import re
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            now, fast, buf = int(time.time()) // st.STEP * st.STEP, 3600, io.StringIO()
            with contextlib.redirect_stderr(buf):
                for k in (0, 1):
                    call(url + "/api/agent/push", {"ts": now + fast + k * 300, "pings": {"t": [5.0]}, "traces": {},
                                                   "sent": int(time.time()) + fast})
            with st.db_open(db) as c:
                rows = c.execute("SELECT ts FROM ping WHERE source='porto' AND target='t' ORDER BY ts").fetchall()
            assert [r[0] for r in rows] == [now, now + 300], rows
            said = re.findall(r"porto's clock is ([-+]\d+) s", buf.getvalue())
            assert len(said) == 1 and 3599 <= abs(int(said[0])) <= 3601, buf.getvalue()
        finally:
            st.CLOCK_TOLD.clear()
            srv.shutdown()
            srv.server_close()


def test_a_pulled_agent_with_its_clock_ahead_is_acknowledged_by_its_own_time():
    """A pulled agent's answer says its clock too: its rounds are moved back by the same whole steps, and the ack is
    the round's own time, which is the one the agent still holds."""
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        now = int(time.time()) // st.STEP * st.STEP
        asks, agent_srv, rounds = [], None, [{"ts": now + 3600, "pings": {"t": [4.0]}, "traces": {}}]
        agent_srv, agent_url = serve(fake_pull_agent(rounds, asks, ahead=3600))
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                st.pull_agent(db, "office", {"token": TOKEN, "url": agent_url})
            with st.db_open(db) as c:
                rows = c.execute("SELECT ts FROM ping WHERE source='office' AND target='t'").fetchall()
            assert rows == [(now,)], rows
            assert asks == [0] and st.PULL_ACK["office"] == now + 3600, (asks, st.PULL_ACK)
        finally:
            st.PULL_ACK.clear()
            st.CLOCK_TOLD.clear()
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


def test_an_older_agent_refused_for_its_time_is_told_how_far_its_clock_is():
    """An agent that sends no "sent" is refused as before, and the 400 answer and the log say how many seconds its
    round is ahead of, or behind, this server's clock."""
    import contextlib
    import io
    import re
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        now, buf = int(time.time()), io.StringIO()
        try:
            for ts, word in ((now + 3600, "ahead"), (now - 40 * 86400, "behind")):
                with contextlib.redirect_stderr(buf):
                    try:
                        call(url + "/api/agent/push", {"ts": ts, "pings": {"t": [5.0]}, "traces": {}})
                        raise AssertionError("accepted")
                    except urllib.error.HTTPError as e:
                        answer = e.read().decode()
                        assert e.code == 400, e.code
                m = re.search(r"round time is (\d+) s (ahead|behind)", answer)
                assert m and m.group(2) == word, answer
                assert abs(int(m.group(1)) - abs(ts - now)) <= 1, answer
            assert "rejected a round from porto: round time is" in buf.getvalue(), buf.getvalue()
        finally:
            srv.shutdown()
            srv.server_close()


def test_a_pulled_batch_checks_alerts_after_each_round():
    """ALERT_ROUNDS counts rounds, so a pulled batch of three is checked three times, not once."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        now = int(time.time()) // st.STEP * st.STEP
        rounds = [{"ts": now - 900 + k * 300, "pings": {"t": [1.0]}, "traces": {}} for k in range(3)]
        asks, checked = [], []
        agent_srv, agent_url = serve(fake_pull_agent(rounds, asks))
        st.ALERTS.check = lambda path, name: checked.append(name)      # an instance attribute: removed below
        try:
            st.pull_agent(db, "office", {"token": TOKEN, "url": agent_url})
            assert checked == ["office"] * 3, checked
        finally:
            del st.ALERTS.check
            st.PULL_ACK.clear()
            srv.shutdown()
            srv.server_close()
            agent_srv.shutdown()
            agent_srv.server_close()


def test_a_trace_that_fits_two_other_routes_does_not_rewrite_the_current_one():
    keys = [",".join(p) for p in (("1.1.1.1", "2.2.2.2", "3.3.3.3"), ("1.1.1.1", "2.2.2.2", "4.4.4.4"),
                                  ("1.1.1.1", "9.9.9.9"), ("1.1.1.1", "2.2.2.2"))]
    segs, known = st.route_segments([(300 * i, k) for i, k in enumerate(keys)])
    assert [s["route"] for s in segs] == [0, 1, 2]
    assert known[2] == st.split_path(keys[2]), known


def test_backlogs_hold_each_round_as_the_bytes_it_is_sent_as():
    """Both backlogs keep a round as compact JSON bytes. A push sends them with the clock spliced in, and a pull
    answer joins them: the wire bytes contain the round exactly as stored, never a second encoding of it."""
    seen = []

    class Server(BaseHTTPRequestHandler):
        def do_GET(self):
            self.reply(200, json.dumps({"step": 300, "pings": 20, "targets": [{"id": "t", "host": "10.0.0.9",
                                                                            "probe": "icmp"}]}).encode())

        def do_POST(self):
            seen.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.reply(200, b'{"ok":true}')

        def reply(self, code, body):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass
    srv, url = serve(Server)
    ticks, saved = [], (st.every_round, st.STEP, st.PINGS, st.TRACE_STEP)
    st.every_round = lambda fn: ticks.append(fn)
    try:
        st.run_agent(url, TOKEN, lambda targets, ts: {t["id"]: [1.0] * 20 for t in targets},
                     lambda t, ts: [hop(1, "10.0.0.9")])
        ticks[0](600)
        doc = json.loads(seen[0])
        assert doc["ts"] == 600 and isinstance(doc["sent"], int) and doc["traces"]["t"][0]["ip"] == "10.0.0.9"
        plain = json.dumps({k: v for k, v in doc.items() if k != "sent"}, separators=(",", ":")).encode()
        assert seen[0] == plain[:-1] + b',"sent":%d}' % doc["sent"], seen[0][:200]
    finally:
        st.every_round, st.STEP, st.PINGS, st.TRACE_STEP = saved
        srv.shutdown()
        srv.server_close()
    # the pull side: its answer holds the stored round byte for byte
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    ticks, orig = [], st.every_round
    st.every_round = lambda fn: ticks.append(fn)
    try:
        threading.Thread(target=st.run_listener,
                         args=(f"127.0.0.1:{port}", "pull-" + TOKEN,
                               lambda targets, ts: {t["id"]: [7.0] * 20 for t in targets},
                               lambda t, ts: [hop(1, "10.0.0.9")]), daemon=True).start()
        for _ in range(50):
            if ticks:
                break
            time.sleep(0.05)
        time.sleep(0.3)

        def ask():
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/agent/pull", headers={
                "Authorization": "Bearer pull-" + TOKEN, "Content-Type": "application/json"},
                data=json.dumps({**st.steps(), "ack": 0, "targets": [st.agent_view(target("t"))]}).encode())
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.read()
        ask()
        ticks[0](600)
        raw = ask()
        answer = json.loads(raw)
        assert set(answer) == {"rounds", "ip", "version", "sent"} and len(answer["rounds"]) == 1, answer
        assert json.dumps(answer["rounds"][0], separators=(",", ":")).encode() in raw, raw[:300]
    finally:
        st.every_round = orig


def test_a_pull_agents_first_round_waits_for_its_targets():
    """A pull agent has no targets until the server first asks. Its first round waits for them rather than giving the
    step away: it is probed as soon as they come, and the server gets it on its next pull."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    ticks, orig = [], st.every_round
    st.every_round = lambda fn: ticks.append(fn)

    keep, st.AGENT_BACKLOG = st.AGENT_BACKLOG, 3

    def ask():
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/agent/pull", headers={
            "Authorization": "Bearer pull-" + TOKEN, "Content-Type": "application/json"},
            data=json.dumps({**st.steps(), "ack": 0, "targets": [st.agent_view(target("t"))]}).encode())
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    try:
        threading.Thread(target=st.run_listener, daemon=True,
                         args=(f"127.0.0.1:{port}", "pull-" + TOKEN,
                               lambda targets, ts: {t["id"]: [7.0] * 20 for t in targets},
                               lambda t, ts: [hop(1, "10.0.0.9")])).start()
        for _ in range(50):
            if ticks:
                break
            time.sleep(0.05)
        time.sleep(0.3)
        ts = int(time.time()) // st.STEP * st.STEP + st.STEP    # a step ahead: the wait then lasts minutes, not seconds
        first = threading.Thread(target=ticks[0], args=(ts,), daemon=True)
        first.start()
        first.join(0.3)
        assert first.is_alive(), "the first round did not wait for its targets"
        ask()                                                   # the server asks: the targets come
        first.join(5)
        assert not first.is_alive()
        rounds = ask()["rounds"]
        assert [r["ts"] for r in rounds] == [ts], rounds
        for k in range(5, 0, -1):                               # the server is away: only the newest rounds are kept
            ticks[0](ts - k * st.STEP)
        assert len(ask()["rounds"]) == 3, "the backlog has no bound once the server has asked"
    finally:
        st.every_round, st.AGENT_BACKLOG = orig, keep


def test_import_rrd_keeps_every_row_at_smokepings_step_and_leaves_no_gap_in_rounds():
    """SmokePing's step, not 300 s, spaces the rows: at 60 s every row is kept, and `rounds` has every step of the
    hourly rows too, so the board finds no gap of over 3 steps (a false "quiet" and "back" every hour otherwise)."""
    def fake_fetch(cmd, **kw):          # rrdtool is not on this machine: its output is made here, one row per step
        res = int(cmd[cmd.index("-r") + 1])
        start, end = int(cmd[cmd.index("-s") + 1]), int(cmd[cmd.index("-e") + 1])
        out = ["loss median ping1 ping2"]
        out += [f"{k * res}: 0.0000000000e+00 1.2000000000e-02 1.1000000000e-02 1.3000000000e-02"
                for k in range(start // res + 1, end // res + 1)]
        return subprocess.CompletedProcess(cmd, 0, "\n".join(out) + "\n", "")
    with tempfile.TemporaryDirectory() as d:
        cfg = smokeping_dir(d)
        Path(d, "config").write_text(SMOKEPING_MAIN.replace("step = 300", "step = 60"), encoding="utf-8")
        Path(d, "rrd", "Internet").mkdir(parents=True)
        Path(d, "rrd", "Internet", "Cloudflare.rrd").write_bytes(b"")     # the file only has to exist
        db, saved = Path(d, "s.db"), (st.STEP, st.shutil.which, st.subprocess.run)
        st.shutil.which, st.subprocess.run = lambda name: "/usr/bin/rrdtool", fake_fetch
        now = int(time.time())
        try:
            st.import_rrd(args(smokeping=cfg, db=db, import_rrd=str(Path(d, "rrd"))))
            assert st.STEP == 60
        finally:
            st.STEP, st.shutil.which, st.subprocess.run = saved
        with st.db_open(db) as c:
            pings = [r[0] for r in c.execute(
                "SELECT ts FROM ping WHERE source='home' AND target='internet-cloudflare'")]
            rounds = [r[0] for r in c.execute("SELECT ts FROM rounds WHERE source='home' ORDER BY ts")]
        assert sum(1 for t in pings if t >= now - 3 * 86400) >= 4000, len(pings)     # 60 s rows, none collapsed
        gaps = [b - a for a, b in zip(rounds, rounds[1:])]
        assert gaps and max(gaps) <= 3 * 60, (len(rounds), max(gaps, default=None))


def test_outbound_never_follows_a_redirect():
    """A redirected POST or token request is an error, never a second request to the place it points at."""
    seen = []

    class Elsewhere(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(("GET", self.headers.get("Authorization")))
            self.reply()

        def do_POST(self):
            seen.append(("POST", self.headers.get("Authorization")))
            self.reply()

        def reply(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass

    class Moved(Elsewhere):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))    # read first: Windows resets an unread one
            self.send_response(302)
            self.send_header("Location", elsewhere)
            self.send_header("Content-Length", "0")
            self.end_headers()

    _, far = serve(Elsewhere)
    elsewhere = far + "/"
    srv, url = serve(Moved)
    saved = st.UPDATE_URL, st.UPDATE_WAIT
    try:
        st.UPDATE_URL, st.UPDATE_WAIT = url + "/hook", 5
        assert st.request_update() == (False, "the updater answered 302 Found")   # not "asked": nothing was posted
        assert seen == [], seen
        req = urllib.request.Request(url + "/hook", data=b"{}", headers={"Authorization": "Bearer " + TOKEN},
                                     method="POST")
        expect_http(302, lambda: st.OPENER.open(req, timeout=5))
        assert seen == []
    finally:
        st.UPDATE_URL, st.UPDATE_WAIT = saved
        srv.shutdown()
        srv.server_close()


def test_a_connect_timeout_to_the_updater_is_a_failure():
    saved = st.UPDATE_URL, st.OPENER, urllib.request.urlopen

    class Stuck:
        def open(self, *a, **kw):
            raise urllib.error.URLError(TimeoutError("timed out while connecting"))

    def stuck(*a, **kw):
        raise urllib.error.URLError(TimeoutError("timed out while connecting"))
    try:
        st.UPDATE_URL, st.OPENER, urllib.request.urlopen = "http://192.0.2.1/hook", Stuck(), stuck
        ok, said = st.request_update()
        assert not ok and "cannot reach the updater" in said, (ok, said)
    finally:
        st.UPDATE_URL, st.OPENER, urllib.request.urlopen = saved


def test_outbound_reads_are_bounded():
    import io
    assert st.read_json(io.BytesIO(b'{"a":1}'), 100) == {"a": 1}
    try:
        st.read_json(io.BytesIO(b"x" * 2000), 1000)
        raise AssertionError("an answer over the limit must not be read")
    except ValueError as e:
        assert "too large" in str(e)


def test_sessions_are_signed_out_and_survive_a_restart():
    """Sign-out is a POST that revokes the session for every copy of its cookie; a restart keeps both the key and
    the revocations; an old-format cookie and a 5000-digit expiry are refused with 401, not an error."""
    import hashlib
    import hmac
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved = st.PASSWORD, st.SESSION_SALT
        st.PASSWORD = "correct horse"
        try:
            st.load_sessions(db)

            def out(path, cookie=None):              # the redirects are answered, not followed
                req = urllib.request.Request(url + path, data=b"" if path == "/logout" else None,
                                             method="POST" if path == "/logout" else "GET",
                                             headers={"Cookie": cookie} if cookie else {})
                return expect_http(303, lambda: st.OPENER.open(req, timeout=5))

            cookie = "smoketrace=" + st.session_value(int(time.time()) + 3600)
            assert call(url + "/api/overview", cookie=cookie)["auth"] is True
            exp = int(time.time()) + 3600
            old = f"smoketrace={exp}." + hmac.new(b"correct horse", str(exp).encode(), hashlib.sha256).hexdigest()
            expect_http(401, lambda: call(url + "/api/overview", cookie=old))        # the format before this version
            expect_http(401, lambda: call(url + "/api/overview", cookie="smoketrace=" + "9" * 5000 + "." + "0" * 96))

            e = out("/logout")                                                       # no cookie: still a redirect
            assert e.headers["Location"] == "/login" and "Max-Age=0" in e.headers["Set-Cookie"]
            e = out("/logout", cookie)
            assert e.headers["Location"] == "/login"
            expect_http(401, lambda: call(url + "/api/overview", cookie=cookie))     # signed out: refused
            e = out("/logout", "smoketrace=" + "1" * 10 + ".0" * 16 + "." + "a" * 64)
            assert len(st.REVOKED) == 1                                              # a forged cookie revokes nothing

            held = "smoketrace=" + st.session_value(int(time.time()) + 3600)
            e = expect_http(303, lambda: st.OPENER.open(urllib.request.Request(url + "/logout", headers={"Cookie": held}),
                                                        timeout=5))
            assert e.headers["Location"] == "/" and "Set-Cookie" not in e.headers   # GET clears nothing
            assert call(url + "/api/overview", cookie=held)["auth"] is True

            key = st.SESSION_SALT
            st.REVOKED.clear()
            st.SESSION_SALT = os.urandom(32)                                         # a restart
            st.load_sessions(db)
            assert st.SESSION_SALT == key and len(st.REVOKED) == 1
            expect_http(401, lambda: call(url + "/api/overview", cookie=cookie))
            assert call(url + "/api/overview", cookie=held)["auth"] is True

            st.PASSWORD = "another password"                                         # a new password ends them all
            expect_http(401, lambda: call(url + "/api/overview", cookie=held))
        finally:
            st.PASSWORD, st.SESSION_SALT = saved
            st.REVOKED.clear()
            srv.shutdown()
            srv.server_close()


def test_http_bounds_and_order():
    """Silent sockets are closed, a body is not read before its route and sender are known, each route has its own
    limit, a refused body is read so the answer arrives, and redirects are never cached."""
    assert st.MAX_PUSH == 8 << 20
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        host, port = srv.server_address
        saved = st.Handler.timeout, st.PASSWORD, st.UPDATE_URL, st.CONFIG["source"]
        st.Handler.timeout, st.PASSWORD, st.CONFIG["source"] = 0.5, "correct horse", "ini"   # editing is on
        try:
            s = socket.create_connection((host, port))                  # sends nothing
            s.settimeout(3)
            assert s.recv(1) == b""                                     # closed by the server after its timeout
            s.close()

            cookie = "smoketrace=" + st.session_value(int(time.time()) + 3600)

            def answer(path, data=None, cookie=None):
                headers = {"Content-Type": "application/json"} if data is not None else {}
                req = urllib.request.Request(url + path, data=data, method="POST" if data is not None else "GET",
                                             headers={**headers, **({"Cookie": cookie} if cookie else {})})
                try:
                    with st.OPENER.open(req, timeout=5) as r:
                        return r.status, r.headers
                except urllib.error.HTTPError as e:
                    return e.code, e.headers
            assert answer("/login", b"x" * 5000)[0] == 413            # a sign-in body is 4 KB at most
            assert answer("/api/nowhere", b"x" * (2 << 20))[0] == 404  # the route is checked before the body
            assert answer("/api/update", b"", cookie)[0] == 404        # an empty update is allowed: no UPDATE_URL
            assert answer("/api/update", b"x" * 5000, cookie)[0] == 413  # but not a long one
            code, hdrs = answer("/")                                   # not signed in: sent to the sign-in page
            assert code == 303 and hdrs["Cache-Control"] == "no-store"
            code, _ = answer("/api/agent/push", b"x" * 100_000)        # a bad token: refused after the body is read
            assert code == 401
        finally:
            st.Handler.timeout, st.PASSWORD, st.UPDATE_URL, st.CONFIG["source"] = saved
            srv.shutdown()
            srv.server_close()


def test_a_refused_push_is_answered_before_its_body_arrives():
    """A bad token gets its 401 at once, from the headers alone; a client that sends the whole body still reads it."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            s = socket.create_connection(srv.server_address)
            s.settimeout(1.5)
            s.sendall(b"POST /api/agent/push HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong-token-xxxxxx\r\n"
                      b"Content-Type: application/json\r\nContent-Length: 1048576\r\n\r\n")   # no body at all
            status = s.makefile("rb").readline()                       # within 1.5 s, or the read times out
            assert status.startswith(b"HTTP/1.") and b" 401 " in status, status
            s.close()
            e = expect_http(401, lambda: urllib.request.urlopen(urllib.request.Request(
                url + "/api/agent/push", data=b"x" * (1 << 20), method="POST",
                headers={"Authorization": "Bearer wrong-token-xxxxxx"}), timeout=5))
            assert json.loads(e.read())["error"] == "bad token"                  # the whole body sent: no reset
        finally:
            srv.shutdown()
            srv.server_close()


def test_the_server_bounds_its_threads():
    """Past its slots a connection is closed at once, and the slots come back when a silent client is dropped."""
    with tempfile.TemporaryDirectory() as d:
        db, _, _ = server_with(d)
        srv = st.Server(("127.0.0.1", 0), st.Handler)
        srv.slots = threading.BoundedSemaphore(1)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        saved = st.Handler.timeout
        st.Handler.timeout = 0.5
        try:
            held = socket.create_connection(srv.server_address)         # takes the only slot, sends nothing
            time.sleep(0.2)
            try:
                urllib.request.urlopen(url + "/livez", timeout=3).read()
                raise AssertionError("a request past the slots must be closed")
            except OSError:
                pass
            held.settimeout(3)
            assert held.recv(1) == b""                                  # the slot is given back at the timeout
            held.close()
            assert call(url + "/livez") == "ok"
        finally:
            st.Handler.timeout = saved
            srv.shutdown()
            srv.server_close()


def test_agents_are_not_starved_by_viewers():
    """With the viewers' slots full, viewers get a 503, while a push with an agent's token and /livez still get in."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved, held = st.VIEWER_SLOTS, threading.BoundedSemaphore(1)
        st.VIEWER_SLOTS = held
        held.acquire()
        try:
            expect_http(503, lambda: call(url + "/api/overview"))
            assert call(url + "/livez") == "ok"
            now = int(time.time()) // st.STEP * st.STEP
            assert call(url + "/api/agent/push", {"ts": now, "pings": {"t": [5.0] * 20}}) == {"ok": True}
        finally:
            st.VIEWER_SLOTS = saved
            srv.shutdown()
            srv.server_close()


# verifier 4A (release 0.18.0): a request body trickled in by a stranger holds a viewer's slot only for BODY_TOTAL s
def test_a_client_that_goes_away_leaves_no_traceback():
    def raised(e):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                raise e
            except Exception:
                st.Server.handle_error(object.__new__(st.Server), None, ("127.0.0.1", 1))
        return err.getvalue()
    assert raised(ConnectionAbortedError()) == "" and raised(BrokenPipeError()) == ""
    assert "ValueError" in raised(ValueError("a real one"))


def test_a_trickled_body_does_not_hold_the_viewers_slot_for_long():
    """A POST whose body arrives one byte a second takes the viewers' only slot for BODY_TOTAL seconds at most,
    so a viewer is answered again while it is still trickling."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved, one = st.VIEWER_SLOTS, threading.BoundedSemaphore(1)
        st.VIEWER_SLOTS = one
        s = socket.create_connection(srv.server_address)
        try:
            s.sendall(b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                      b"Content-Length: 200\r\n\r\n")
            t0 = time.time()
            while time.time() - t0 < 8:               # the body never completes: one byte every half second
                try:
                    s.sendall(b"a")
                except OSError:                       # the server gave up on the body and closed: that is the point
                    break
                time.sleep(0.5)
            assert "<form" in call(url + "/login")             # a viewer gets its page: a 503 would raise here
        finally:
            s.close()
            st.VIEWER_SLOTS = saved
            srv.shutdown()
            srv.server_close()


def test_a_push_nested_past_the_parser_is_a_400_not_a_503():
    """A body nested deeper than the JSON parser allows is a bad round (400), not a server error that the agent
    would send again and again."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            deep = b"[" * 100000 + b"]" * 100000
            e = expect_http(400, lambda: urllib.request.urlopen(urllib.request.Request(
                url + "/api/agent/push", data=deep, method="POST",
                headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}), timeout=10))
            assert b"bad round" in e.read()
        finally:
            srv.shutdown()
            srv.server_close()


def test_a_pulled_answer_whose_rounds_are_not_a_list_is_refused_at_once():
    """An agent answering "rounds" with a number is refused with a logged reason; it no longer raises a TypeError."""
    import http.server
    body = {"rounds": 0.5, "ip": None, "version": "0.18.0", "sent": int(time.time())}

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            raw = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    agent_srv = http.server.HTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=agent_srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "pull.db")
        st.init_db(db, "local")
        saved = st.Handler.targets, st.Handler.sources, st.Handler.agents
        st.Handler.targets = [target("t", slaves=["ag"])]
        st.Handler.sources = ["local", "ag"]
        try:
            agent = {"token": "tok-" + "x" * 20, "url": f"http://127.0.0.1:{agent_srv.server_address[1]}"}
            st.pull_rounds(db, "ag", agent)                 # returns; it must not raise out of the pull
        finally:
            st.Handler.targets, st.Handler.sources, st.Handler.agents = saved
            agent_srv.shutdown()
            agent_srv.server_close()


def test_a_listener_refuses_a_nested_body_with_a_400_and_keeps_running():
    """The pull agent's own port answers a body nested past the parser with 400, and is still up afterwards."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, BIND="127.0.0.1")
    proc = subprocess.Popen([sys.executable, str(Path(st.__file__)), "--demo", "--listen", f"127.0.0.1:{port}", "--token", TOKEN],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        deadline = time.time() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert time.time() < deadline and proc.poll() is None, "the listener did not start"
                time.sleep(0.2)
        deep = b"[" * 100000 + b"]" * 100000
        e = expect_http(400, lambda: urllib.request.urlopen(urllib.request.Request(
            f"http://127.0.0.1:{port}/api/agent/pull", data=deep, method="POST",
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}), timeout=10))
        assert proc.poll() is None
        assert e.code == 400
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_control_and_format_characters_in_names_are_refused_by_the_api_and_dropped_from_files():
    """A NUL or a bidi override in a name is a 400 from the page, and in a file it is a space; a zero-width joiner
    inside a word and an accented letter stay."""
    word = "caf\u00e9 \u0915\u093e\u200d\u092e"
    e_ok = st.target_from({"group": "G", "name": word, "address": "10.0.0.2"}, "x")
    assert e_ok["name"] == word
    for bad in ("a\u202eb", "a\x00b", "a\u2028b", "a\x9bb", "a\udc80b"):
        try:
            st.target_from({"group": "G", "name": bad, "address": "10.0.0.2"}, "x")
            raise AssertionError(f"{bad!r} must be refused")
        except ValueError as e:
            assert "control or format" in str(e), e
        try:
            st.target_from({"group": bad, "name": "n", "address": "10.0.0.2"}, "x")
            raise AssertionError(f"{bad!r} in a group must be refused")
        except ValueError as e:
            assert "control or format" in str(e), e
    loose = st.target_from({"group": "G\x00", "name": "a\u202eb", "address": "10.0.0.2"}, "x", strict=False)
    assert loose["group"] == "G " and loose["name"] == "a b", loose
    assert st.make_target("t", "G", "a\u202eb", "10.0.0.1")["name"] == "a b"
    assert st.clean("Menu\x00\u2066x\u2069") == "Menu  x"


def test_a_site_place_with_a_control_character_is_refused():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "site.db")
        st.init_db(db, "local")
        for field in ("place", "note"):
            try:
                st.edit_site(db, ["local"], {"name": "local", field: "Lis\u202eboa"})
                raise AssertionError(f"{field} with U+202E must be refused")
            except ValueError as e:
                assert e.args and str(e).startswith(field), e


def test_one_address_holds_only_so_many_connections():
    """Past PER_PEER connections from one untrusted address the next is closed at once; a trusted proxy is exempt."""
    saved = st.PER_PEER, st.TRUSTED_NETS
    srv = st.Server(("127.0.0.1", 0), st.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    st.PER_PEER, st.TRUSTED_NETS = 2, ()
    held = []
    try:
        held = [socket.create_connection(srv.server_address) for _ in range(2)]
        time.sleep(0.2)
        third = socket.create_connection(srv.server_address)
        third.settimeout(2)
        assert third.recv(1) == b""                              # closed without a thread
        third.close()
        st.TRUSTED_NETS = (st.ipaddress.ip_network("127.0.0.1/32"),)   # a trusted proxy is not counted
        more = socket.create_connection(srv.server_address)
        more.sendall(b"GET /livez HTTP/1.0\r\n\r\n")
        more.settimeout(2)
        data = b""
        while chunk := more.recv(4096):                       # HTTP/1.0: the answer ends with the close
            data += chunk
        assert data.endswith(b"\r\n\r\nok"), data[:200]
        more.close()
    finally:
        for s in held:
            s.close()
        st.PER_PEER, st.TRUSTED_NETS = saved
        srv.shutdown()
        srv.server_close()


def test_a_private_proxy_that_is_not_trusted_is_not_locked_out_for_long():
    """Every user behind a Docker-bridge proxy shares its address: a wrong password there costs one second, not 30."""
    assert st.login_block(10, flat=True) == 1 and st.login_block(10) == 30
    assert st.ipaddress.ip_address("172.17.0.1").is_private and not st.trusted("172.17.0.1")


def test_csp_allows_only_the_inline_scripts_sent():
    """Each inline script of the page actually sent is hashed in script-src: no 'unsafe-inline' for scripts."""
    import base64
    import hashlib
    import re as _re
    for page in ((st.HERE / "index.html").read_bytes(), st.LOGIN_PAGE.replace("%ERROR%", "").encode()):
        header = st.csp(page)
        script_src = _re.search(r"script-src ([^;]*)", header)[1]
        assert "'unsafe-inline'" not in script_src and "'self'" not in script_src, script_src
        assert script_src.count("'sha256-") == page.count(b"<script>") >= 1, script_src
        for body in _re.findall(rb"<script>(.*?)</script>", page.replace(b"\r\n", b"\n"), _re.S):
            assert "'sha256-" + base64.b64encode(hashlib.sha256(body).digest()).decode() + "'" in script_src
        assert st.csp(page.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")) == header          # CRLF files hash as browsers see them
        assert st.csp(page.replace(b"<script>", b"<script>;", 1)) != header   # an edited script no longer matches
    assert "style-src 'self' 'unsafe-inline'" in st.csp(b"<html></html>")


def test_a_refused_round_does_not_hold_up_the_rest():
    """The agent drops a round the server refuses (400 "bad round") and sends the next; on 5xx, or a 400 that
    is not the server's (a proxy in front), it keeps them all."""
    answers, got = [400, 200, 503, 200, 200, "proxy", 200, 200], []
    bodies = {400: b'{"error":"bad round: test"}', "proxy": b"<html>400 The plain HTTP request was sent to HTTPS port"}

    class Server(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"step": 300, "pings": 20, "targets": [{"id": "t", "host": "10.0.0.9", "probe": "icmp"}]})
            self.reply(200, body.encode())

        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["ts"])
            code = answers.pop(0)
            self.reply(400 if code == "proxy" else code, bodies.get(code, b'{"ok":true}'))

        def reply(self, code, body):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass
    srv, url = serve(Server)
    ticks, saved = [], (st.every_round, st.STEP, st.PINGS, st.TRACE_STEP)
    st.every_round = lambda fn: ticks.append(fn)
    try:
        st.run_agent(url, TOKEN, lambda targets, ts: {t["id"]: [1.0] * 20 for t in targets}, lambda t, ts: [])
        ticks[0](300)                     # refused: dropped
        ticks[0](600)                     # sent
        ticks[0](900)                     # 503: kept
        ticks[0](1200)                    # 900 then 1200
        ticks[0](1500)                    # a proxy's 400: kept, not dropped
        ticks[0](1800)                    # 1500 then 1800
        assert got == [300, 600, 900, 900, 1200, 1500, 1500, 1800], got
        assert st.refused(400, '{"error":"bad round"}') and st.refused(413, "") and not st.refused(400, "{}")
        assert not st.refused(400, "<html>") and not st.refused(401, '{"error":"bad round"}')
    finally:
        st.every_round, st.STEP, st.PINGS, st.TRACE_STEP = saved
        srv.shutdown()
        srv.server_close()


def test_agent_with_the_servers_agents_line_instead_of_token():
    seen, saved = {}, (st.run_agent, st.shutil.which, sys.argv)
    st.run_agent = lambda server, token, *_: seen.update(server=server, token=token)
    st.shutil.which = lambda b: "/usr/bin/" + b
    try:
        sys.argv = ["smoketrace.py", "--agent", "https://s.example/", "--agents", "fs-opo=" + TOKEN, "--name", "fs-opo", "--token", ""]
        st.main()
        assert seen == {"server": "https://s.example", "token": TOKEN}      # the agent's own entry in AGENTS
        sys.argv = ["smoketrace.py", "--agent", "https://s.example", "--agents", "", "--token", ""]
        try:
            st.main()
            raise AssertionError("an agent without a token must not start")
        except SystemExit as e:
            assert "TOKEN" in str(e) and "AGENTS" in str(e)
    finally:
        st.run_agent, st.shutil.which, sys.argv = saved


def test_version_matches_the_changelog():
    top = next(line for line in (Path(st.__file__).parent / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("## ["))
    assert top.startswith(f"## [{st.VERSION}]"), (top, st.VERSION)


def test_where_a_site_is():
    assert [st.site_ip(v) for v in ("9.9.9.9", "10.0.0.1", "127.0.0.1", "2a00:1450::1", "nope", None)] ==         ["9.9.9.9", None, None, "2a00:1450::1", None, None]
    saved = st.dns_txt
    try:
        asked = []
        st.dns_txt = lambda name, server: asked.append(name) or ["3243 | 85.240.0.0/13 | PT | ripencc | 2003-11-19"]
        assert st.origin("85.241.2.3") == ("AS3243", "85.240.0.0/13", "PT") and asked == ["3.2.241.85.origin.asn.cymru.com"]
        st.dns_txt = lambda name, server: []
        assert st.origin("2a00:1450::1") == ("", None, None)          # announced by nobody
        st.dns_txt = lambda name, server: asked.append(server) or ["85.241.2.3"]
        st.MY_IP.update(at=0, ip=None)
        assert st.my_ip(now=10_000) == "85.241.2.3" and asked[-1] == st.MYIP[0]
        st.dns_txt = lambda name, server: 1 / 0
        assert st.my_ip(now=10_100) == "85.241.2.3"                   # asked once an hour, not every round
        st.ASN_LOOKUP = False
        st.MY_IP.update(at=0, ip=None)
        assert st.my_ip(now=20_000) is None                           # ASN=0: nothing is asked of anyone
    finally:
        st.dns_txt, st.ASN_LOOKUP = saved, True
        st.MY_IP.update(at=float("inf"), ip=None)
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "s.db")
        st.init_db(db, "local")
        st.note_site(db, "porto", "85.241.2.3")
        with st.db_open(db) as c:
            c.execute("UPDATE site SET asn='AS3243', prefix='85.240.0.0/13', cc='PT'")
            c.execute("INSERT INTO asn VALUES ('AS3243', 'MEO-RESIDENCIAL - MEO, PT', 0)")
        st.note_site(db, "porto", "85.241.2.3")                       # the same address: what was found stays
        with st.db_open(db) as c:
            got = st.site_info(c, ["local", "porto"])
        assert got["local"]["ip"] is None and got["local"]["network"] is None
        assert (got["porto"]["network"], got["porto"]["cc"], got["porto"]["asn"]) == ("MEO", "PT", "AS3243")
        st.edit_site(db, ["local", "porto"], {"name": "porto", "place": " Porto,  Boavista ", "country": "es",
                                              "provider": "", "note": None})
        with st.db_open(db) as c:
            got = st.site_info(c, ["porto"])["porto"]
        assert (got["place"], got["cc"], got["found_cc"], got["network"]) == ("Porto, Boavista", "ES", "PT", "MEO")
        for bad, field in (({"name": "nowhere"}, "name"), ({"name": "porto", "country": "Spain"}, "country"),
                           ({"name": "porto", "place": "x" * 61}, "place"), ({"name": "porto", "note": 5}, "note")):
            try:
                st.edit_site(db, ["porto"], bad)
                raise AssertionError(bad)
            except ValueError as e:
                assert str(e).startswith(field + ":"), e
        st.note_site(db, "porto", "193.136.1.1")                      # it moved: looked up again
        with st.db_open(db) as c:
            assert c.execute("SELECT ip, asn, place FROM site WHERE name='porto'").fetchone() == ("193.136.1.1", None, "Porto, Boavista")


def test_sites_over_http():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved = st.CONFIG["source"]
        try:
            now = int(time.time())
            call(url + "/api/agent/push", {"ts": now, "pings": {"t": [5.0] * 20}, "traces": {}, "ip": "85.241.2.3"})
            call(url + "/api/agent/push", {"ts": now, "pings": {"u": [5.0] * 20}, "traces": {}}, token="office-" + TOKEN)
            got = {s["name"]: s for s in call(url + "/api/sites")["sites"]}
            assert [got[n]["kind"] for n in ("local", "porto", "office")] == ["local", "push", "push"]
            assert got["porto"]["ip"] == "85.241.2.3" and got["office"]["ip"] is None    # 127.0.0.1 is not public
            assert got["porto"]["targets"] == 1 and got["office"]["targets"] == 2 and "token" not in got["porto"]
            st.CONFIG["source"], st.PASSWORD = "ini", None
            expect_http(403, lambda: call(url + "/api/sites", {"name": "porto", "place": "Porto"}))   # no password
            st.PASSWORD = "correct horse"
            cookie = "smoketrace=" + st.session_value(int(time.time()) + 3600)

            def post(body, ctype="application/json"):
                req = urllib.request.Request(url + "/api/sites", data=json.dumps(body).encode(),
                                             headers={"Cookie": cookie, "Content-Type": ctype})
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.load(r)
            expect_http(403, lambda: post({"name": "porto", "place": "Porto"}, "text/plain"))
            out = post({"name": "porto", "place": "Porto", "country": "pt"})
            assert {s["name"]: s for s in out["sites"]}["porto"]["place"] == "Porto"
            assert json.loads(expect_http(400, lambda: post({"name": "porto", "country": "xyz"})).read())["field"] == "country"
            board = call(url + "/api/board?range=86400&src=porto", cookie=cookie)
            assert {s["name"]: s for s in board["sources"]}["porto"]["place"] == "Porto"
        finally:
            st.CONFIG["source"], st.PASSWORD = saved, None
            st.BOARD_CACHE.clear()
            srv.shutdown()
            srv.server_close()


def test_one_ping_per_round():
    """PINGS=1 (allowed from 1 to 100): a week's chart buckets rounds and once divided by PINGS - 1."""
    saved = st.PINGS
    st.PINGS = 1
    try:
        with tempfile.TemporaryDirectory() as d:
            db = Path(d, "s.db")
            st.init_db(db, "local")
            now = 10_000_000
            t = target("t")
            rows = [st.round_rows("local", ts, {"t": [5.0 + ts % 7]}, {})[0][0] for ts in range(now - 3 * 86400, now, st.STEP)]
            st.store(db, rows, [], now)
            with st.db_open(db) as c:
                det = st.target_detail(c, "local", t, 7 * 86400, now)
            assert det["bucket"] > st.STEP and all(len(p[4]) == 1 for p in det["points"]), det["points"][:2]
    finally:
        st.PINGS = saved


def test_a_trace_gone_from_under_its_route():
    """The daily prune deletes a table at a time: a route row whose trace is gone gives an empty trace."""
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "s.db")
        st.init_db(db, "local")
        st.store(db, *st.round_rows("local", 600, {}, {"t": [hop(1, "10.0.0.1"), hop(2, "10.0.0.9")]}), 600)
        with st.db_open(db) as c:
            c.execute("DELETE FROM trace")
            tr = st.trace_detail(c, "local", "t", None, "route")
        assert tr["cur"]["hops"] == [] and tr["rows"] == []


def test_the_demo_never_deletes_the_real_history():
    assert st.demo_db(None) == st.HERE / "demo.db"
    assert st.demo_db("/data/smoketrace.db") == Path("/data/demo.db")         # what the image's DB used to lose
    for bad in ("mariadb://st@db/st", "/data/demo.db"):
        try:
            st.demo_db(bad)
            raise AssertionError(bad)
        except SystemExit:
            pass


def test_errors_inside_are_answered():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved = st.overview, st.store
        try:
            st.overview = lambda *a: 1 / 0
            expect_http(500, lambda: call(url + "/api/overview"))           # not a dropped connection
            st.store = lambda *a: (_ for _ in ()).throw(st.sqlite3.OperationalError("database is locked"))
            e = expect_http(503, lambda: call(url + "/api/agent/push", {"ts": int(time.time()), "pings": {"t": [1.0]}}))
            assert not st.refused(503, e.read().decode())                    # the agent keeps that round
            req = urllib.request.Request(url + "/api/agent/push", data=b"{}", headers={"Content-Length": "x"})
            expect_http(400, lambda: urllib.request.urlopen(req, timeout=5))
        finally:
            st.overview, st.store = saved
            srv.shutdown()
            srv.server_close()


def test_wrong_passwords_one_a_second():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        st.PASSWORD = "correct horse"
        try:
            first = threading.Thread(target=lambda: expect_http(401, lambda: call(url + "/login", form="password=a")))
            first.start()
            time.sleep(0.3)                                                  # the first is still being slowed down
            e = expect_http(429, lambda: call(url + "/login", form="password=b"))
            assert "Too many tries" in e.read().decode()
            first.join()
            time.sleep(0.8)
            e = expect_http(401, lambda: call(url + "/login", form="password=c"))   # a second later: checked again
            time.sleep(1.1)
            codes, go = [], threading.Barrier(6)

            def guess():
                go.wait()
                try:
                    call(url + "/login", form="password=burst")
                except urllib.error.HTTPError as e:
                    codes.append(e.code)
            burst = [threading.Thread(target=guess) for _ in range(6)]
            [t.start() for t in burst]
            [t.join() for t in burst]
            assert sorted(codes) == [401] + [429] * 5, codes                 # six at the same moment: one guess
        finally:
            st.PASSWORD = None
            st.LOGIN_FAIL.clear()
            srv.shutdown()
            srv.server_close()


def test_sign_in_limits_each_address_on_its_own():
    """A wrong password blocks that address (behind a trusted proxy, its client), never another one."""
    import email.message
    import types
    assert st.login_key("2001:db8:1:2::5") == st.login_key("2001:db8:1:2:ffff::9")         # one /64
    assert st.login_key("2001:db8:1:3::5") != st.login_key("2001:db8:1:2::5")
    assert [st.login_block(n) for n in range(1, 13)] == [1, 1, 1, 1, 1, 2, 4, 8, 16, 30, 30, 30]

    def asked(peer, *forwarded):
        h = email.message.Message()
        for f in forwarded:
            h["X-Forwarded-For"] = f
        return st.Handler.client_ip(types.SimpleNamespace(client_address=(peer, 1), headers=h))
    assert asked("127.0.0.1") == "127.0.0.1"
    assert asked("127.0.0.1", "203.0.113.5") == "203.0.113.5"                 # the proxy's client
    assert asked("127.0.0.1", "10.9.9.9, 203.0.113.5") == "203.0.113.5"       # the leftmost one is a forgery
    assert asked("203.0.113.77", "198.51.100.1") == "203.0.113.77"            # an untrusted peer is not believed

    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        st.PASSWORD = "correct horse"

        def attempt(client, password, headers=None):
            req = urllib.request.Request(url + "/login", data=f"password={password}".encode(),
                                         headers={"X-Forwarded-For": client, **(headers or {})})
            return st.OPENER.open(req, timeout=5)
        try:
            first = threading.Thread(target=lambda: expect_http(401, lambda: attempt("203.0.113.5", "wrong")))
            first.start()                                                      # A's wrong guess, still being answered
            time.sleep(0.3)
            expect_http(429, lambda: attempt("203.0.113.5", "correct horse"))  # A: blocked for a second, even right
            expect_http(303, lambda: attempt("203.0.113.9", "correct horse"))  # B: signs in at once
            first.join()
            expect_http(403, lambda: attempt("203.0.113.9", "x", {"Sec-Fetch-Site": "cross-site"}))
            assert len(st.LOGIN_FAIL) == 1                                     # the refused one was not counted
        finally:
            st.PASSWORD = None
            st.LOGIN_FAIL.clear()
            srv.shutdown()
            srv.server_close()


def test_the_sample_values_are_refused():
    try:
        st.parse_agents("porto=paste-a-long-random-token", "local")
        raise AssertionError("a sample token must be refused")
    except SystemExit as e:
        assert "sample" in str(e)
    assert "porto" in st.parse_agents("porto=" + TOKEN, "local")


def test_the_sample_password_stops_the_server_unless_allowed():
    saved = st.shutil.which, sys.argv, os.environ.get("PASSWORD"), st.PASSWORD
    with tempfile.TemporaryDirectory() as d:
        try:
            st.shutil.which = lambda b: "/usr/bin/" + b          # fping and mtr are not needed to get this far
            os.environ["PASSWORD"] = "change-me"
            sys.argv = ["smoketrace.py", "--db", str(Path(d, "s.db")), "--targets", str(Path(d, "nowhere.ini"))]
            class Started(Exception):
                pass

            def stub(*_a, **_k):                                 # if main() gets this far, it would start serving
                raise Started()
            saved_server = st.ThreadingHTTPServer
            st.ThreadingHTTPServer = stub
            try:
                st.main()
                raise AssertionError("served with the sample password")
            except SystemExit as e:
                assert "change-me" in str(e), e
            except Started:
                raise AssertionError("served with the sample password")
            finally:
                st.ThreadingHTTPServer = saved_server
            # (the allowed start is not run here: it would open the database and the server)
        finally:
            st.shutil.which, sys.argv, st.PASSWORD = saved[0], saved[1], saved[3]
            if saved[2] is None:
                os.environ.pop("PASSWORD", None)
            else:
                os.environ["PASSWORD"] = saved[2]


def test_all_lines_up_its_sites():
    """A site's board made a cell earlier is made again, so every site's cells are the same minutes in "all"."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        srv.shutdown()
        srv.server_close()
        try:
            now = 2_000_000 // 900 * 900 + 100
            with st.db_open(db) as c:
                old = st.board(c, st.Handler.sources, "porto", st.Handler.targets, 86400, now - 300)    # a cell before
                st.BOARD_CACHE[("porto", 86400)] = (now - 300, st.data_version(c), old, b"{}", b"")
                merged = st.Handler.fresh_board(c, st.ALL, 86400, now)[0]
            assert old["start"] != merged["start"]
            assert st.BOARD_CACHE[("porto", 86400)][2]["start"] == merged["start"]
        finally:
            st.BOARD_CACHE.clear()


def test_new_releases_are_shown_and_alerted_once():
    assert st.newer("9.0.0") and not st.newer(st.VERSION) and not st.newer("0.0.1") and not st.newer("v1") and not st.newer(None)
    assert st.newer("0.10.0", "0.9.9")                                   # numbers, not text
    assert st.agent_version("smoketrace-agent/0.15.0") == "0.15.0"
    assert st.agent_version("smoketrace-agent") is None and st.agent_version("smoketrace-agent/<x>") is None
    sent, saved, saved_post = [], st.ALERTS, st.Alerter.__dict__["post"]
    st.ALERTS = st.Alerter(webhook="http://127.0.0.1:9/none")
    st.ALERTS.send = lambda ev: sent.append(ev)
    try:
        with tempfile.TemporaryDirectory() as d:
            db = new_db(d, "r.db")
            st.init_db(db, "local")
            fetch = lambda: {"version": "9.9.9", "url": "https://github.com/ST-DEVPT/smoketrace/releases/tag/v9.9.9"}
            st.check_release(db, fetch)
            st.check_release(db, fetch)                                  # the same release: no second alert
            st.check_release(db, lambda: {"version": st.VERSION, "url": None})
            assert [e["title"] for e in sent] == ["smoketrace 9.9.9 is out"] and sent[0]["level"] in st.LEVEL
            assert st.update_info()["latest"] is None                    # this version again: nothing to show
            st.check_release(db, fetch)
            assert len(sent) == 1 and st.update_info()["latest"] == "9.9.9"   # remembered across checks (and restarts)
            posted = []
            st.Alerter.post = staticmethod(lambda url, data, headers: posted.append(json.loads(data)))
            st.ALERTS.discord = "http://127.0.0.1:9/discord"
            st.ALERTS.deliver({**sent[0], "ts": 0})                      # its colour and its tag exist
            assert posted and posted[0]["embeds"][0]["title"] == "smoketrace 9.9.9 is out"
    finally:
        st.ALERTS = saved
        st.LATEST.update(version=None, url=None)
        st.Alerter.post = saved_post


def test_the_update_button():
    """POST /api/update: a password, signed in and JSON, then the updater's webhook with its token."""
    got, mode = [], {"code": 200, "wait": 0}

    class Updater(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.headers.get("Authorization"))
            time.sleep(mode["wait"])
            self.send_response(mode["code"])
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass
    up, up_url = serve(Updater)
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved = st.CONFIG["source"], st.UPDATE_WAIT
        try:
            st.CONFIG["source"], st.UPDATE_WAIT = "ini", 0.5
            st.UPDATE_URL, st.UPDATE_TOKEN = None, "up-token"
            expect_http(403, lambda: call(url + "/api/update", {"go": 1}))      # no password: nobody restarts it
            st.PASSWORD = "correct horse"
            cookie = "smoketrace=" + st.session_value(int(time.time()) + 3600)
            expect_http(401, lambda: call(url + "/api/update", {"go": 1}))

            def post(ctype="application/json"):
                req = urllib.request.Request(url + "/api/update", data=b"{}", headers={"Cookie": cookie, "Content-Type": ctype})
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.load(r)
            expect_http(403, lambda: post("text/plain"))
            expect_http(404, post)                                               # no UPDATE_URL
            st.UPDATE_URL = up_url + "/v1/update"
            assert post()["ok"] and got == ["Bearer up-token"]
            mode.update(wait=2)                                                  # restarts us before it answers
            assert post()["ok"] and len(got) == 2
            mode.update(wait=0, code=500)
            assert "500" in json.loads(expect_http(502, post).read())["error"]
            st.UPDATE_URL, st.UPDATE_WAIT = "http://127.0.0.1:9/nothing", 5      # nobody there (Windows takes ~2 s to say so)
            assert "reach" in json.loads(expect_http(502, post).read())["error"]
            assert call(url + "/api/version", cookie=cookie)["version"] == st.VERSION
        finally:
            st.CONFIG["source"], st.UPDATE_WAIT = saved
            st.PASSWORD = st.UPDATE_URL = st.UPDATE_TOKEN = None
            srv.shutdown()
            srv.server_close()
            up.shutdown()
            up.server_close()


def test_agents_say_their_version():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            st.LATEST.update(version="9.9.9")
            assert call(url + "/api/agent/targets")["latest"] == "9.9.9"      # an agent logs that it is behind
            now = int(time.time())
            req = urllib.request.Request(url + "/api/agent/push", data=json.dumps({"ts": now, "pings": {"t": [1.0]}}).encode(),
                                         headers={"Authorization": f"Bearer {TOKEN}", "User-Agent": "smoketrace-agent/0.15.0"})
            urllib.request.urlopen(req, timeout=5).close()
            call(url + "/api/agent/push", {"ts": now, "pings": {"u": [1.0]}}, token="office-" + TOKEN)   # urllib's agent
            runs = {s["name"]: s["runs"] for s in call(url + "/api/sites")["sites"]}
            assert runs == {"local": st.VERSION, "porto": "0.15.0", "office": None}, runs
        finally:
            st.LATEST.update(version=None)
            st.AGENT_VERSIONS.clear()
            srv.shutdown()
            srv.server_close()


def test_hops_have_names():
    asked = []

    def lookup(ip):
        asked.append(ip)
        if ip == "9.9.9.9":
            raise st.socket.herror()
        return {"8.8.8.8": "DNS.Google.", "1.0.0.1": "<img src=x>"}.get(ip, ip), [], [ip]
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "n.db")
        st.init_db(db, "local")
        hops = [hop(k, ip) for k, ip in enumerate(("192.168.1.1", "100.64.0.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "1.1.1.1"), 1)]
        st.store(db, *st.round_rows("local", 600, {}, {"t": hops}), 600)
        st.name_hops(db, lookup, now=1_000_000)
        assert sorted(asked) == ["1.0.0.1", "1.1.1.1", "8.8.8.8", "9.9.9.9"], asked   # never a private or CGNAT one
        with st.db_open(db) as c:
            tr = st.trace_detail(c, "local", "t", None, "route")
            assert tr["ptr_names"] == {"8.8.8.8": "dns.google"}, tr["ptr_names"]       # no name, itself, markup: none
            assert [r["cur"]["ip"] for r in tr["rows"]][2] == "8.8.8.8"
        asked.clear()
        st.name_hops(db, lookup, now=1_000_100)
        assert asked == []                                                             # "no name" is remembered
        st.name_hops(db, lookup, now=1_000_000 + 90_000)
        assert len(asked) == 4                                                         # and asked again a day later

        def down(ip):
            raise st.socket.herror()
        st.name_hops(db, down, now=1_000_000 + 200_000)                                # the resolver is away
        with st.db_open(db) as c:
            assert st.ptr_of(c, ["8.8.8.8"]) == {"8.8.8.8": "dns.google"}
        st.RDNS = False
        try:
            with st.db_open(db) as c:
                assert st.trace_detail(c, "local", "t", None, "route")["ptr_names"] == {}
        finally:
            st.RDNS = True


def test_a_stale_board_is_served_while_a_new_one_is_made():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        try:
            st.BOARD_CACHE.clear()
            st.BOARD_CACHE[("local", 86400)] = (0, None, {"old": True}, b'{"old":true}', None)    # long out of date
            t0 = time.time()
            assert call(url + "/api/board?range=86400&src=local") == {"refreshing": True, "old": True}   # no wait
            assert time.time() - t0 < 1
            for _ in range(100):                                             # made behind it
                if not st.BOARD_CACHE[("local", 86400)][2].get("old"):
                    break
                time.sleep(.05)
            assert "targets" in call(url + "/api/board?range=86400&src=local")
        finally:
            st.BOARD_CACHE.clear()
            srv.shutdown()
            srv.server_close()


def test_only_watched_boards_are_kept_warm():
    started, saved = [], st.refresh_board
    st.refresh_board = lambda src, rng: started.append((src, rng))
    try:
        st.WATCHED.clear()
        st.WATCHED.update({("all", 604800): 1000.0, ("local", 86400): 1000.0 + st.WATCH_FOR + 50})
        st.BOARD_CACHE[("all", 604800)] = (0, None, {}, b"{}", None)
        st.warm_boards(now=1000.0 + st.WATCH_FOR + 60)
        assert started == [("local", 86400)]                        # watched a minute ago: rebuilt
        assert ("all", 604800) not in st.WATCHED and ("all", 604800) in st.BOARD_CACHE   # idle: kept, not rebuilt
    finally:
        st.refresh_board = saved
        st.WATCHED.clear()
        st.BOARD_CACHE.clear()


def test_names_with_capitals_and_underscores():
    assert st.make_target("x", "g", "n", "My_Host.LAN")["host"] == "My_Host.LAN"
    for bad in ("-f/etc/passwd", "-oops", "a b", "x;y"):
        try:
            st.make_target("x", "g", "n", bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_targets_edited_on_the_page():
    with tempfile.TemporaryDirectory() as d:
        ini = Path(d, "targets.ini")
        ini.write_text("[Internet]\nCloudflare = 1.1.1.1\nShop = tcp://203.0.113.20:443\n", encoding="utf-8")
        a = args(targets=ini)
        cfg = st.load_config(a)
        assert cfg["source"] == "ini" and [t["id"] for t in cfg["targets"]] == ["internet-cloudflare", "internet-shop"]
        st.apply_config(a, cfg)
        # the list functions: a rename keeps the id (and so the history); a new target never reuses one
        new = st.edit_targets(cfg["targets"], "save", {"id": "internet-cloudflare", "group": "DNS", "name": "Cloudflare 1",
                                                      "address": "1.0.0.1", "loss_warn": 5})
        assert new[0]["id"] == "internet-cloudflare" and new[0]["group"] == "DNS" and new[0]["loss_warn"] == 5.0
        new = st.edit_targets(new, "save", {"group": "Internet", "name": "Cloudflare", "address": "dns://1.1.1.1/example.org"})
        assert new[-1]["id"] == "internet-cloudflare-2" and new[-1]["probe"] == "dns"
        for bad, field in (({"group": "", "name": "x", "address": "1.1.1.1"}, "group"),
                           ({"group": "g", "name": "x", "address": "-oops"}, "address"),
                           ({"group": "DNS", "name": "Cloudflare 1", "address": "9.9.9.9"}, "name"),
                           ({"group": "g", "name": "x", "address": "1.1.1.1", "loss_warn": 150}, "loss_warn")):
            try:
                st.edit_targets(new, "save", bad)
                raise AssertionError(bad)
            except ValueError as e:
                assert str(e).startswith(field + ":"), e
        assert [t["id"] for t in st.edit_targets(new, "delete", {"id": "internet-shop"})] == ["internet-cloudflare", "internet-cloudflare-2"]
        # over HTTP: only signed in, only JSON; the first edit moves the list to targets.json, which then wins
        db = new_db(d, "s.db")
        st.init_db(db, "home")
        st.Handler.db = db
        srv, url = serve(st.Handler)
        try:
            st.PASSWORD = None
            assert call(url + "/api/targets")["editable"] is False                      # no password: read-only
            expect_http(403, lambda: call(url + "/api/targets", {"op": "delete", "id": "internet-shop"}))
            st.PASSWORD = "correct horse"
            cookie = "smoketrace=" + st.session_value(int(time.time()) + 3600)
            expect_http(401, lambda: call(url + "/api/targets", {"op": "delete", "id": "internet-shop"}))
            req = urllib.request.Request(url + "/api/targets", data=b'{"op":"delete","id":"internet-shop"}',
                                         headers={"Cookie": cookie, "Content-Type": "text/plain"})
            expect_http(403, lambda: urllib.request.urlopen(req, timeout=5))             # a cross-site form cannot send JSON

            def post(body):
                req = urllib.request.Request(url + "/api/targets", data=json.dumps(body).encode(),
                                             headers={"Cookie": cookie, "Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.load(r)
            out = post({"op": "save", "group": "Internet", "name": "Quad9", "address": "9.9.9.9"})
            assert out["source"] == "page" and [t["name"] for t in out["targets"]] == ["Cloudflare", "Shop", "Quad9"]
            assert Path(d, "targets.json").exists() and [t["name"] for t in st.Handler.targets] == ["Cloudflare", "Shop", "Quad9"]
            e = expect_http(400, lambda: post({"op": "save", "group": "Internet", "name": "Bad", "address": "not a host!"}))
            assert json.loads(e.read())["field"] == "address"
            ini.write_text("[Other]\nX = 10.0.0.1\n", encoding="utf-8")                   # targets.ini no longer counts
            assert [t["name"] for t in st.load_config(a)["targets"]] == ["Cloudflare", "Shop", "Quad9"]
        finally:
            st.PASSWORD = None
            srv.shutdown()
            srv.server_close()


def test_pull_round_trip():
    """The pull agent's HTTP side: targets in, rounds out, acknowledged rounds dropped."""
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        srv.shutdown()
        srv.server_close()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        ticks = []
        orig = st.every_round
        st.every_round = lambda fn: ticks.append(fn)     # keep the agent's round function, do not loop
        try:
            threading.Thread(target=st.run_listener,
                             args=(f"127.0.0.1:{port}", "pull-" + TOKEN,
                                   lambda targets, ts: {t["id"]: [7.0] * 20 for t in targets},
                                   lambda t, ts: [hop(1, "10.0.0.9")]), daemon=True).start()
            for _ in range(50):
                if ticks:
                    break
                time.sleep(0.05)
            time.sleep(0.3)
            agent = {"token": "pull-" + TOKEN, "url": f"http://127.0.0.1:{port}"}
            st.Handler.agents["office"] = agent
            st.pull_agent(db, "office", agent)                 # the agent learns its targets ("t" and "u")
            now = int(time.time()) // 300 * 300
            ticks[0](now)                                      # one round on the agent
            st.MY_IP["ip"] = "9.9.9.9"                          # as if the agent had asked where it is
            ticks[0](now + 300)
            st.pull_agent(db, "office", agent)                 # the server takes it and acknowledges it
            with st.db_open(db) as c:
                rows = c.execute("SELECT source, target, ts, median FROM ping ORDER BY target, ts").fetchall()
            assert rows == [("office", "t", now, 7.0), ("office", "t", now + 300, 7.0), ("office", "u", now, 7.0),
                            ("office", "u", now + 300, 7.0)], rows
            assert st.PULL_ACK["office"] == now + 300
            with st.db_open(db) as c:
                assert st.site_info(c, ["office"])["office"]["ip"] == "9.9.9.9"
            st.pull_agent(db, "office", agent)                 # acknowledged: nothing comes twice
            with st.db_open(db) as c:
                assert c.execute("SELECT COUNT(*) FROM ping").fetchone()[0] == 4
        finally:
            st.every_round = orig
            st.PULL_ACK.clear()
            st.MY_IP["ip"] = None


# ---------- alerts ----------

def test_alerts():
    got = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    sink, base = serve(Sink)
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        st.Handler.targets = [target("t")]
        st.Handler.sources = ["local", "porto"]
        alerts = st.Alerter(base + "/discord", base + "/ntfy", base + "/hook", cooldown=0)   # rounds 0 s apart here
        st.PUBLIC_URL = "https://st.example"
        A = [hop(1, "10.0.0.1"), hop(2, "198.51.100.1", asn="AS64497"), hop(3, "10.0.0.9")]
        B = [hop(1, "10.0.0.1"), hop(2, "198.51.100.9", 20, asn="AS64498"), hop(3, "10.0.0.9", 20)]
        try:
            now = int(time.time()) // 300 * 300 - 600

            def rnd(i, rtts, hops):
                ts = now + i * 300
                st.store(db, *st.round_rows("local", ts, {"t": rtts}, {"t": hops}), ts)
                alerts.check(db, "local")

            ok, lossy = [10.0] * 20, [10.0] * 15 + [None] * 5
            rnd(0, ok, A)          # one round is no look yet
            rnd(1, ok, A)          # the first full look: remembered, nothing sent
            rnd(2, lossy, B)       # one round of crit and a new route: not yet
            assert not got
            rnd(3, lossy, B)       # second round: both confirmed
            for _ in range(50):
                if len(got) >= 6:
                    break
                time.sleep(0.05)
            assert len(got) == 6, [g[0] for g in got]          # 2 events x 3 channels
            hooks = [json.loads(g[2]) for g in got if g[0] == "/hook"]
            status = next(h for h in hooks if h["kind"] == "status")
            route = next(h for h in hooks if h["kind"] == "route")
            assert status["level"] == "crit" and status["previous"] == "ok" and status["title"] == "T is critical"
            assert any("Real loss starts at hop 2 (198.51.100.9, AS64498" in line for line in status["lines"]), status
            assert "Seen from porto: no data" in status["lines"] and status["url"] == "https://st.example/#/t/t"
            assert route["title"] == "Route to T changed" and "AS path: AS64497  →  AS64498" in route["lines"]
            discord = next(json.loads(g[2]) for g in got if g[0] == "/discord")
            assert discord["embeds"][0]["color"] in (0xEC835A, 0x2A78D6)
            ntfy = next(g for g in got if g[0] == "/ntfy")
            assert ntfy[1]["Title"].startswith("=?UTF-8?B?") and ntfy[1]["Priority"] in ("4", "3")
        finally:
            st.PUBLIC_URL = None
            for s in (sink, srv):
                s.shutdown()
                s.server_close()


def test_alert_state_is_a_table_and_copies_skip_it():
    with tempfile.TemporaryDirectory() as d:
        a, b = Path(d, "a.db"), new_db(d, "b.db")
        st.init_db(a, "local")
        st.init_db(b, "local")
        with st.db_open(a) as db:
            db.execute("INSERT INTO alert_state VALUES ('local', 't', 'crit', 1, '[]')")
        st.copy_db(a, b)
        with st.db_open(b) as db:
            assert db.execute("SELECT COUNT(*) FROM alert_state").fetchone()[0] == 0


# the alert rules, on a fake clock: a round every 300 s from T0, the alerter looks at `now`

T0 = 1_000_200
OK, WARN, CRIT, DOWN = [10.0] * 20, [10.0] * 18 + [None] * 2, [10.0] * 15 + [None] * 5, [None] * 20
A_ROUTE = [hop(1, "10.0.0.1"), hop(2, "198.51.100.1"), hop(3, "10.0.0.9")]
B_ROUTE = [hop(1, "10.0.0.1"), hop(2, "198.51.100.9"), hop(3, "10.0.0.9")]


def alert_rig(d, **kw):
    """A database with target `t` probed by `local`, and an Alerter whose sends are kept in a list."""
    db = new_db(d, "a.db")
    st.init_db(db, "local")
    st.Handler.targets, st.Handler.sources = [target("t")], ["local", "porto"]
    alerts = st.Alerter(webhook="http://127.0.0.1:9/none", **{"cooldown": 0, **kw})
    sent = []
    alerts.send = lambda ev: sent.append(ev)
    return db, alerts, sent


def put(db, i, rtts, hops=()):
    ts = T0 + i * 300
    st.store(db, *st.round_rows("local", ts, {"t": rtts}, {"t": list(hops)}), ts)


def look(alerts, db, i):
    with st.db_open(db) as c:
        alerts.one(c, "local", st.Handler.targets[0], T0 + i * 300)


def test_alert_rules_count_rounds_and_know_stale_and_first_looks():
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        put(db, 0, OK)
        look(alerts, db, 0)                      # one round is no look at all
        put(db, 1, OK)
        look(alerts, db, 1)                      # the first look: remembered, nothing sent
        look(alerts, db, 1)
        assert sent == []
        put(db, 2, CRIT)
        look(alerts, db, 2)                      # one crit round, ok before: not yet
        assert sent == []
        look(alerts, db, 2)                      # the same round checked again: still not yet
        assert sent == []
        put(db, 3, CRIT)
        look(alerts, db, 3)
        look(alerts, db, 3)                      # the same round twice: one alert
        assert [e["level"] for e in sent] == ["crit"]
        put(db, 4, DOWN)
        look(alerts, db, 4)
        put(db, 5, CRIT)
        look(alerts, db, 5)
        put(db, 6, DOWN)
        look(alerts, db, 6)
        assert len(sent) == 1                    # crit and down alternating: nothing
        put(db, 7, DOWN)
        look(alerts, db, 7)                      # down twice: sent at once
        assert [e["level"] for e in sent] == ["crit", "down"]
        # a silent target (no round for an hour) is not an OK: no alert for it
        look(alerts, db, 40)
        assert len(sent) == 2
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        put(db, 0, OK)
        put(db, 1, OK)
        look(alerts, db, 1)                      # remembered as ok
        look(alerts, db, 40)                     # stale: nothing, and no state change
        put(db, 40, OK)
        put(db, 41, OK)
        look(alerts, db, 41)                     # ok again, and ok was announced: no "OK again"
        assert sent == []
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        put(db, 0, CRIT)
        put(db, 1, CRIT)
        look(alerts, db, 1)                      # a first look that is already crit is remembered, not sent
        assert sent == []


def test_alert_state_is_written_only_when_it_changes():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "w.db")
        st.init_db(db, "local")
        k = {"status": "ok", "at": 5, "hops": [hop(1, "10.0.0.1")]}
        with st.db_open(db) as c:
            st.Alerter.save(c, "local", "t", k)
            c.execute("DELETE FROM alert_state")
            st.Alerter.save(c, "local", "t", k)                       # the same again: no write
            assert c.execute("SELECT COUNT(*) FROM alert_state").fetchone()[0] == 0
            k["status"] = "down"
            st.Alerter.save(c, "local", "t", k)
            back = st.Alerter.load(c, "local", "t")
            assert back["status"] == "down"
            c.execute("DELETE FROM alert_state")
            st.Alerter.save(c, "local", "t", back)                    # what a restart reads back is known as saved
            assert c.execute("SELECT COUNT(*) FROM alert_state").fetchone()[0] == 0


def test_alert_state_survives_a_restart():
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        put(db, 0, OK)
        put(db, 1, OK)
        look(alerts, db, 1)
        put(db, 2, DOWN)
        put(db, 3, DOWN)                         # down while the server is stopped
        restarted = st.Alerter(webhook="http://127.0.0.1:9/none")
        after = []
        restarted.send = lambda ev: after.append(ev)
        look(restarted, db, 3)
        assert [e["level"] for e in after] == ["down"] and after[0]["previous"] == "ok"
        look(restarted, db, 3)
        put(db, 4, OK)
        put(db, 5, OK)
        look(restarted, db, 5)
        assert [e["level"] for e in after] == ["down", "ok"] and after[1]["previous"] == "down"
        again = st.Alerter(webhook="http://127.0.0.1:9/none")
        later = []
        again.send = lambda ev: later.append(ev)
        look(again, db, 5)                       # a second restart repeats nothing
        assert later == []


def test_alert_cooldown_holds_a_change_and_sends_it_if_it_still_differs():
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d, cooldown=900)
        put(db, 0, OK)
        put(db, 1, OK)
        look(alerts, db, 1)                      # announced state: ok, at T0+300
        put(db, 2, WARN)
        put(db, 3, WARN)
        look(alerts, db, 3)                      # 600 s after the last announcement: held
        assert sent == []
        put(db, 4, WARN)
        look(alerts, db, 4)                      # 900 s: sent now, still warn
        assert [e["level"] for e in sent] == ["warn"]
        put(db, 5, OK)
        put(db, 6, OK)
        look(alerts, db, 6)                      # ok again within the cooldown: held
        put(db, 7, WARN)
        put(db, 8, WARN)
        look(alerts, db, 8)                      # back to warn: what was held is nothing now
        assert len(sent) == 1
        put(db, 9, OK)
        put(db, 10, OK)
        look(alerts, db, 10)                     # the held recovery is still true: sent
        assert [e["level"] for e in sent] == ["warn", "ok"]
        put(db, 11, DOWN)
        put(db, 12, DOWN)
        look(alerts, db, 12)                     # down is never held, even within the cooldown
        assert [e["level"] for e in sent] == ["warn", "ok", "down"]


def test_alert_routes_ignore_an_outage_and_need_two_rounds():
    short = [hop(1, "10.0.0.1")]                 # a trace that stopped early: an outage, not a new route
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        put(db, 0, OK, A_ROUTE)
        put(db, 1, OK, A_ROUTE)
        look(alerts, db, 1)
        put(db, 2, OK, short)
        look(alerts, db, 2)
        put(db, 3, OK, short)
        look(alerts, db, 3)                      # two rounds of a trace that stopped early: still no change
        put(db, 4, OK, A_ROUTE)
        look(alerts, db, 4)
        assert sent == []
        put(db, 5, OK, B_ROUTE)
        look(alerts, db, 5)                      # one round of a new route: not yet
        assert sent == []
        put(db, 6, OK, B_ROUTE)
        look(alerts, db, 6)
        assert [e["kind"] for e in sent] == ["route"]


def test_source_alerts_keep_their_state_in_the_table():
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        st.store(db, *st.round_rows("porto", T0, {"t": OK}, {}), T0)
        alerts.sources(db, T0)                   # porto is seen: remembered, nothing sent
        assert sent == []
        alerts.sources(db, T0 + 4 * 300)         # quiet for more than 3 steps
        assert [e["level"] for e in sent] == ["silent"]
        restarted = st.Alerter(webhook="http://127.0.0.1:9/none")
        after = []
        restarted.send = lambda ev: after.append(ev)
        restarted.sources(db, T0 + 4 * 300)      # still quiet after a restart: not again
        assert after == []
        st.store(db, *st.round_rows("porto", T0 + 5 * 300, {"t": OK}, {}), T0 + 5 * 300)
        back = st.Alerter(webhook="http://127.0.0.1:9/none")   # a restart while porto is back: that is alerted
        back.send = lambda ev: after.append(ev)
        back.sources(db, T0 + 5 * 300)
        assert [e["title"] for e in after] == ["Agent porto is back"]


# verifier 4E: an alert is sent only after its state commits, a Retry-After of nan is retried, a stop waits for a send
@contextlib.contextmanager
def saving_state_fails(*start):
    """Saving an alert_state row whose values begin with `start` raises, inside the caller's transaction."""
    real = st.db_open

    class Failing:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def execute(self, sql, params=()):
            if "INTO alert_state" in sql and tuple(params[:len(start)]) == start:
                raise RuntimeError("injected")
            return self.db.execute(sql, params)

    @contextlib.contextmanager
    def opened(*a, **k):
        with real(*a, **k) as db:
            yield Failing(db)
    st.db_open = opened
    try:
        yield
    finally:
        st.db_open = real


def test_an_alert_is_sent_only_after_its_state_commits():
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        st.Handler.targets = [target("t"), target("u")]
        base = int(time.time()) // 300 * 300 - 900

        def put2(i, rtts):
            ts = base + i * 300
            st.store(db, *st.round_rows("local", ts, {"t": rtts, "u": rtts}, {"t": [], "u": []}), ts)
        put2(0, OK)
        put2(1, OK)
        alerts.check(db, "local")                # the first look: remembered
        put2(2, CRIT)
        put2(3, CRIT)
        try:
            with saving_state_fails("local", "u", "crit"):
                alerts.check(db, "local")
        except Exception as e:
            assert "injected" in str(e), e
        else:
            raise AssertionError("the injected failure did not reach check")
        assert sent == [], sent                  # rolled back: nothing was sent
        alerts.check(db, "local")                # decided again from the database: each change once
        assert sorted((e["target"], e["level"]) for e in sent) == [("t", "crit"), ("u", "crit")], sent
        sent.clear()                             # the same for an agent that goes quiet
        st.store(db, *st.round_rows("porto", base, {"t": OK}, {}), base)
        alerts.sources(db, base + 10)            # seen: remembered
        try:
            with saving_state_fails("porto", "silent"):
                alerts.sources(db, base + 5000)
        except Exception as e:
            assert "injected" in str(e), e
        else:
            raise AssertionError("the injected failure did not reach sources")
        assert sent == [], sent
        alerts.sources(db, base + 5000)
        assert [e["source"] for e in sent] == ["porto"], sent


def test_a_webhook_that_trickles_its_headers_does_not_hold_the_next_alert():
    """One sender serves every channel: a server that sends a header byte now and then must not stop it."""
    lis = socket.create_server(("127.0.0.1", 0))
    done = threading.Event()

    def trickle():
        c, _ = lis.accept()
        with c:
            c.recv(65536)
            try:
                c.sendall(b"HTTP/1.1 200 OK\r\nX: ")
                while not done.wait(.1):
                    c.sendall(b"a")
            except OSError:
                pass
    threading.Thread(target=trickle, daemon=True).start()
    t0 = time.time()
    try:
        st.OPENER.open(f"http://127.0.0.1:{lis.getsockname()[1]}/", timeout=1)
        raise AssertionError("a trickled answer was taken")
    except TimeoutError as e:
        assert "too slow" in str(e)
    finally:
        done.set()
        lis.close()
    assert time.time() - t0 < 3, "it held the caller past its timeout"


def test_a_retry_after_that_is_not_a_number_is_retried():
    got = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            if len(got) == 1:
                self.send_response(429)
                self.send_header("Retry-After", "nan")      # float() takes it; time.sleep() does not
                self.end_headers()
                return
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass
    sink, base = serve(Sink)
    try:
        st.Alerter.post(base + "/hook", b"{}", {})
        assert len(got) == 2, got
    finally:
        sink.shutdown()
        sink.server_close()


def test_a_stop_waits_for_an_alert_being_sent():
    release = threading.Event()

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            release.wait(10)
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass
    sink, base = serve(Sink)
    try:
        alerts = st.Alerter(webhook=base + "/hook", cooldown=0)
        alerts.send({"kind": "status", "level": "down", "previous": "ok", "source": "local", "target": "t",
                     "title": "T is down", "lines": [], "url": None})
        for _ in range(400):
            if alerts.busy:
                break
            time.sleep(0.01)
        assert alerts.busy and not alerts.queue          # taken from the queue, not yet sent: run_main waits for it
        release.set()
        for _ in range(400):
            if not alerts.busy:
                break
            time.sleep(0.01)
        assert not alerts.busy
    finally:
        release.set()
        sink.shutdown()
        sink.server_close()


def test_status_event_blames_no_hop_when_the_round_lost_no_ping():
    hops = [hop(1, "10.0.0.1"), hop(2, "198.51.100.1", 80.0), hop(3, "10.0.0.9", 80.0)]   # 2 and 3 rate-limit mtr only
    with tempfile.TemporaryDirectory() as d:
        db, alerts, sent = alert_rig(d)
        with st.db_open(db) as c:
            quiet = alerts.status_event(c, "local", st.Handler.targets[0],
                                        {"status": "warn", "median": 30.0, "loss": 0.0}, "ok", hops, T0)
            assert not any(line.startswith("Real loss") for line in quiet["lines"]), quiet["lines"]
            lossy = alerts.status_event(c, "local", st.Handler.targets[0],
                                        {"status": "crit", "median": 30.0, "loss": 25.0}, "ok", hops, T0)
            assert "Real loss starts at hop 2 (198.51.100.1)" in lossy["lines"], lossy["lines"]


def test_alert_queue_keeps_the_down_and_retries_a_429_once():
    got, limit = [], {"on": False}

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
            if self.path == "/hook" and limit["on"]:
                limit["on"] = False
                self.send_response(429)          # the next hook post: rate limited, asked to wait 0 s
                self.send_header("Retry-After", "0")
                self.end_headers()
                return
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    def ev(level, n):
        return {"kind": "status", "level": level, "previous": "ok", "source": "local", "target": "t",
                "title": f"event {n}", "lines": ["x" * 5000], "url": None}

    def wait_for(n):
        for _ in range(400):
            if len(got) >= n:
                break
            time.sleep(0.05)
        time.sleep(0.1)

    sink, base = serve(Sink)
    try:
        # 300 events while the worker is held: the queue keeps 200, the down survives, the oldest warns go
        alerts = st.Alerter(webhook=base + "/hook", cooldown=0)
        with alerts.cond:
            alerts.send(ev("down", "down"))
            for n in range(299):
                alerts.send(ev("warn", n))
        wait_for(200)
        titles = [json.loads(b)["title"] for p, b in got if p == "/hook"]
        assert len(titles) == 200, len(titles)
        assert "event down" in titles and titles[-1] == "event 298" and "event 0" not in titles
        got.clear()
        limit["on"] = True
        # a 429 with Retry-After is tried again; a channel that is down does not stop the others
        alerts = st.Alerter(discord="http://127.0.0.1:9/discord", ntfy=base + "/ntfy", webhook=base + "/hook",
                            cooldown=0)
        alerts.send(ev("crit", "once"))
        wait_for(3)
        assert [p for p, _ in got] == ["/ntfy", "/hook", "/hook"], [p for p, _ in got]   # discord is down; the rest go on
        assert json.loads(got[1][1])["title"] == json.loads(got[2][1])["title"] == "event once"
        # Discord's limits: title 256, 6000 characters in all; ntfy's body 4000 bytes, cut on a character
        sent_to = []
        saved_post = st.Alerter.__dict__["post"]
        st.Alerter.post = staticmethod(lambda url, data, headers: sent_to.append((url, data)))
        try:
            big = {"title": "T" * 400, "lines": ["é" * 3000, "y" * 3000], "level": "crit", "source": "local", "url": None,
                   "ts": 0}
            alerts.to_discord(big)
            alerts.to_ntfy({**big, "lines": ["é" * 3000]})
        finally:
            st.Alerter.post = saved_post
        embed = json.loads(sent_to[0][1])["embeds"][0]
        assert len(embed["title"]) == 256 and len(embed["description"]) + len(embed["title"]) + len(embed["footer"]["text"]) <= 6000
        assert len(sent_to[1][1]) <= 4000 and sent_to[1][1].decode("utf-8")       # whole characters only
    finally:
        sink.shutdown()
        sink.server_close()


def test_a_release_is_marked_as_alerted_only_once_it_is_queued():
    saved, sent = st.ALERTS, []
    st.ALERTS = st.Alerter(webhook="http://127.0.0.1:9/none")
    fetch = lambda: {"version": "9.9.8", "url": None}

    def broken(ev):
        raise OSError("queue broke")
    try:
        with tempfile.TemporaryDirectory() as d:
            db = new_db(d, "q.db")
            st.init_db(db, "local")
            st.ALERTS.send = broken
            try:
                st.check_release(db, fetch)
            except OSError:
                pass
            st.ALERTS.send = lambda ev: sent.append(ev)
            st.check_release(db, fetch)          # not marked by the failed try: alerted now
            st.check_release(db, fetch)          # marked now: not again
            assert len(sent) == 1
    finally:
        st.ALERTS = saved
        st.LATEST.update(version=None, url=None)


# ---------- the dashboard ----------

def test_board_minis_compare_and_gzip():
    import gzip
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "b.db")
        st.init_db(db, "local")
        t0 = int(time.time())
        targets = [st.make_target(st.slug(f"{g}-{n}"), g, n, **st.parse_host(h)) for g, n, h, _ in st.DEMO_TARGETS
                   if g in ("Services", "Sites / Braga", "Sites / Lisbon")]
        for name, remote in (("local", False), ("porto", True)):
            ping, trace = st.demo_probes(t0, remote)
            st.seed_demo(db, name, targets, ping, trace, t0, days=1)
        with st.db_open(db) as c:
            b = st.board(c, ["local", "porto"], "local", targets, 86400, t0)
        assert b["cells"] == len(b["targets"][0]["sev"]) == len(b["targets"][0]["med"]) >= 96
        by = {x["id"]: x for x in b["targets"]}
        assert by["services-vps-frankfurt"]["status"] == "down" and "3" in by["services-vps-frankfurt"]["sev"][-4:]
        assert by["sites-braga-braga-01"]["status"] in ("warn", "crit")
        braga = next(c for c in b["clusters"] if c["hop"]["ip"] == "203.0.113.70")
        assert len(braga["targets"]) == 9 and braga["hop"]["why"] == "loss"      # one hop behind nine problems
        assert b["local"] is None                                              # porto sees the VPS down too
        assert any(e["kind"] == "status" and e["target"] == "services-vps-frankfurt" and e["to"] == "down" for e in b["events"])
        assert by["sites-braga-braga-01"]["by_source"]["porto"] == "ok"        # porto reaches Braga another way
        st.Handler.db, st.Handler.targets, st.Handler.sources, st.Handler.agents = db, targets, ["local", "porto"], {}
        srv, url = serve(st.Handler)
        try:
            req = urllib.request.Request(url + "/api/board?range=21600", headers={"Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=10) as r:
                assert r.headers["Content-Encoding"] == "gzip"
                assert json.loads(gzip.decompress(r.read()))["cells"] in (72, 73)
            minis = call(url + "/api/minis?range=86400&ids=sites-braga-braga-01,nope")
            assert list(minis) == ["sites-braga-braga-01"] and 60 <= len(minis["sites-braga-braga-01"]) <= 80
            cmp = call(url + "/api/compare?id=sites-braga-braga-01&range=86400")
            assert [s["name"] for s in cmp["sources"]] == ["local", "porto"]
            with urllib.request.urlopen(url + "/fonts/archivo.woff2", timeout=5) as r:
                assert r.headers["Content-Type"] == "font/woff2" and "immutable" in r.headers["Cache-Control"]
        finally:
            srv.shutdown()
            srv.server_close()
            st.BOARD_CACHE.clear()


def test_mariadb_dialect():
    assert st.db_kind("mariadb://u:p@h/db") == st.db_kind("mysql://h/db") == "mariadb"
    assert st.db_kind("/data/smoketrace.db") == st.db_kind(Path("x.db")) == "sqlite"
    assert st.mariadb_sql("INSERT OR IGNORE INTO asn VALUES (?, NULL, 0)") == "INSERT IGNORE INTO asn VALUES (%s, NULL, 0)"
    assert st.mariadb_sql("INSERT OR REPLACE INTO ping VALUES (?,?)") == "REPLACE INTO ping VALUES (%s,%s)"
    assert st.mariadb_sql("SELECT '%' FROM t WHERE a=?") == "SELECT '%%' FROM t WHERE a=%s"


def test_copy_between_databases():
    """SQLite into another database (MariaDB with TEST_DB) and back: every row, rows already there kept."""
    with tempfile.TemporaryDirectory() as d:
        a, b, c = Path(d, "a.db"), new_db(d, "b.db"), Path(d, "c.db")
        for x in (a, b, c):
            st.init_db(x, "local")
        st.store(a, *st.round_rows("local", 300, {"t": [10.0, 11.0]}, {"t": [hop(1, "a", asn="AS1"), hop(2, "b")]}), 300)
        st.store(a, *st.round_rows("local", 600, {"t": [12.0]}, {}), 600)
        st.note_site(a, "local", "192.0.2.1")
        st.store(b, *st.round_rows("local", 600, {"t": [99.0]}, {}), 600)      # already there: it stays
        st.copy_db(a, b)
        st.copy_db(b, c)
        for x in (b, c):
            with st.db_open(x) as db:
                assert db.execute("SELECT ts, median FROM ping ORDER BY ts").fetchall() == [(300, 10.5), (600, 99.0)]
                assert db.execute("SELECT path FROM path").fetchone()[0] == "a,b"
                assert db.execute("SELECT asn FROM asn").fetchone()[0] == "AS1"
                assert db.execute("SELECT ip FROM site WHERE name=?", ("local",)).fetchone()[0] == "192.0.2.1"
                assert st.last_rounds(db) == {"local": 600}


class Counting:
    """Stands in for a database connection and counts the statements run through it."""

    def __init__(self, db):
        self.db, self.calls = db, 0

    def execute(self, sql, params=()):
        self.calls += 1
        return self.db.execute(sql, params)


def seeded_fleet(db, sources, targets, rounds):
    """Every source's last rounds for every target, all through one shared hop: a few hops change route."""
    now = int(time.time()) // st.STEP * st.STEP
    for name in sources:
        for k in range(rounds):
            ts = now - k * st.STEP
            pings = {t["id"]: [10.0 + i % 3] * 4 for i, t in enumerate(targets)}
            traces = {t["id"]: [hop(1, "10.0.0.1"), hop(2, f"10.9.{k % 2}.1")] for t in targets}
            st.store(db, *st.round_rows(name, ts, pings, traces), ts)
    return now


def test_board_reads_in_bulk():
    """250 targets, 3 sites: a board reads in chunks of targets (about sites x targets / 100 statements, not sites
    squared), and the merged board is the same as one statement per target gives (BULK = 1)."""
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "bulk.db")
        st.init_db(db, "local")
        sources = ["local", "porto", "braga"]
        targets = [target(f"t{i:03d}") for i in range(250)]
        st.Handler.sources, st.Handler.targets = sources, targets
        now = seeded_fleet(db, sources, targets, 12)
        chunks = math.ceil(len(targets) / 25)           # the chunk size the reads use at 24 h: BULK_CHUNK / 4 (memory)
        saved = getattr(st, "BULK_CHUNK", 100)
        try:
            with st.db_open(db) as c:
                one = Counting(c)
                st.board(one, sources, "local", targets, 86400, now)
                assert one.calls <= 5 * chunks + 12, one.calls               # its pings, seeds and routes, and two sites' 24 h
                st.BOARD_CACHE.clear()
                counted = Counting(c)
                merged = st.Handler.fresh_board(counted, st.ALL, 86400, now)[0]
                assert counted.calls <= len(sources) * 5 * chunks + 30, counted.calls
                st.BOARD_CACHE.clear()
                st.BULK_CHUNK = 1                                             # one statement per target: the old reads
                per_target = st.Handler.fresh_board(c, st.ALL, 86400, now)[0]
                assert per_target == merged
        finally:
            st.BULK_CHUNK = saved
            st.BOARD_CACHE.clear()


def test_metrics_of_a_stopped_site_have_only_status_and_last_round():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "metrics.db")
        st.init_db(db, "local")
        now = int(time.time()) // st.STEP * st.STEP
        old, new = target("old"), target("new")
        st.store(db, *st.round_rows("local", now - 3600, {"old": [10.0, 12.0], "new": [10.0]}, {}), now - 3600)
        st.store(db, *st.round_rows("local", now, {"new": [11.0]}, {}), now)
        with st.db_open(db) as c:
            text = st.metrics(c, ["local"], [old, new], now)
        lines = text.splitlines()
        assert any(l.startswith('smoketrace_status{target="old",') and l.endswith(" 4") for l in lines)    # stale: 4
        assert any(l.startswith('smoketrace_last_round_timestamp_seconds{target="old",') for l in lines)
        for frozen in ("median_seconds", "loss_ratio", "jitter_seconds", "route_changes_24h"):
            assert f'smoketrace_{frozen}{{target="old",' not in text, frozen
        assert 'smoketrace_median_seconds{target="new",' in text                   # a live site keeps its figures


def test_store_leaves_old_rows_to_prune_and_prune_runs_beside_writers():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "prune.db")
        st.init_db(db, "local")
        now = int(time.time()) // st.STEP * st.STEP
        old = now - 40 * 86400
        with st.db_open(db) as c:                      # a target no longer configured, 40 days old
            c.executemany("INSERT INTO ping VALUES (?,?,?,?,?,?,?)",
                          [("local", "gone", old + k * st.STEP, 10.0, 0.0, 1.0, "[10.0]") for k in range(1200)])
            c.executemany("INSERT INTO rounds VALUES (?, ?)", [("local", old + k * st.STEP) for k in range(1200)])
        st.store(db, *st.round_rows("local", now, {"t": [10.0]}, {}), now)
        with st.db_open(db) as c:
            assert c.execute("SELECT COUNT(*) FROM ping WHERE target='gone'").fetchone()[0] == 1200   # not in store()
        errors = []

        def writer():                                  # the rounds keep coming while the prune runs
            try:
                for k in range(40):
                    st.store(db, *st.round_rows("local", now - k * st.STEP, {"t": [11.0]}, {}), now)
            except Exception as e:
                errors.append(repr(e))
        w = threading.Thread(target=writer)
        w.start()
        st.prune(db, now)
        w.join()
        assert not errors, errors
        cut = now - st.RETENTION_DAYS * 86400
        with st.db_open(db) as c:
            assert c.execute("SELECT COUNT(*) FROM ping WHERE ts<?", (cut,)).fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM rounds WHERE ts<?", (cut,)).fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM ping WHERE target='t'").fetchone()[0] == 40     # 40 rounds, one each


def test_unused_hop_names_go_when_there_are_many():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "ptr.db")
        st.init_db(db, "local")
        ips = [f"10.20.{i // 250}.{i % 250 + 1}" for i in range(10500)]
        with st.db_open(db) as c:
            c.executemany("INSERT INTO ptr VALUES (?, ?, ?)", [(ip, "name", 5) for ip in ips])
            c.executemany("INSERT INTO ptr VALUES (?, ?, ?)", [("10.30.0.1", "", 0)])     # not looked up yet: kept
            c.execute("INSERT INTO path VALUES ('local', 't', 600, ?)", (f"{ips[0]},,{ips[1]}",))
        st.prune_names(db)
        with st.db_open(db) as c:
            left = {r[0] for r in c.execute("SELECT ip FROM ptr")}
            assert ips[0] in left and ips[1] in left and "10.30.0.1" in left
            assert len(left) == 2 + 1 and ips[2] not in left      # all but the 2 in a route, and the unlooked-up one


def test_transient_errors_are_retried_and_others_are_not():
    st_err = st.sqlite3.OperationalError
    with tempfile.TemporaryDirectory() as d:
        path = Path(d, "busy.db")
        st.init_db(path, "local")
        holder = st.sqlite3.connect(path, timeout=0)
        holder.execute("BEGIN IMMEDIATE")                 # a real busy error, with its SQLite code
        try:
            holder2 = st.sqlite3.connect(path, timeout=0)
            try:
                holder2.execute("BEGIN IMMEDIATE")
                raise AssertionError("the lock was free")
            except st_err as e:
                assert st.transient(e)
            finally:
                holder2.close()
        finally:
            holder.rollback()
            holder.close()
    assert st.transient(Exception(1213, "deadlock"))
    assert st.transient(st_err("database is locked"))     # as Python 3.10 gives it: no error code
    assert not st.transient(Exception(1064, "syntax error"))
    tries = []

    def flaky():
        tries.append(1)
        if len(tries) < 3:
            raise Exception(1205, "lock wait timeout")
        return "done"
    assert st.with_retry(flaky) == "done" and len(tries) == 3
    once = []

    def broken():
        once.append(1)
        raise Exception(1064, "syntax error")
    try:
        st.with_retry(broken)
        raise AssertionError("not retried, not raised")
    except Exception as e:
        assert e.args[0] == 1064 and len(once) == 1


def test_a_writer_takes_the_write_lock_before_it_reads():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d, "lock.db")
        st.init_db(path, "local")
        with st.db_open(path, write=True):
            other = st.sqlite3.connect(path, timeout=0)
            try:
                other.execute("BEGIN IMMEDIATE")
                raise AssertionError("a second writer got in while the first was at its reads")
            except st.sqlite3.OperationalError:
                pass
            finally:
                other.close()


def test_copy_from_an_older_database_with_an_extra_column():
    with tempfile.TemporaryDirectory() as d:
        src, dst = Path(d, "old.db"), Path(d, "new.db")
        with st.db_open(src) as c:                      # no path, rounds, site, asn, ptr or meta; an extra column
            c.execute("CREATE TABLE ping (source TEXT, target TEXT, ts INTEGER, median REAL, loss REAL, jitter REAL,"
                      " rtts TEXT, note TEXT, PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
            c.execute("CREATE TABLE trace (source TEXT, target TEXT, ts INTEGER, hops TEXT,"
                      " PRIMARY KEY (source, target, ts)) WITHOUT ROWID")
            c.executemany("INSERT INTO ping VALUES ('local', 't', ?, 10.0, 0.0, 1.0, '[10.0]', 'x')",
                          [(k * st.STEP,) for k in range(5200)])          # more than one copy page
        st.init_db(dst, "local")
        st.copy_db(src, dst)
        with st.db_open(dst) as c:
            assert c.execute("SELECT COUNT(*) FROM ping").fetchone()[0] == 5200
            assert c.execute("SELECT MAX(ts) FROM ping").fetchone()[0] == 5199 * st.STEP


def test_store_writes_only_placeholder_values():
    """PyMySQL sends an executemany as one batch only when every value is a placeholder: no NULL or 0 literal."""
    import re
    seen, real = [], st.db_open

    class Recording:
        def __init__(self, db):
            self.db = db

        def execute(self, sql, params=()):
            seen.append(sql)
            return self.db.execute(sql, params)

        def executemany(self, sql, rows):
            seen.append(sql)
            return self.db.executemany(sql, rows)

    @contextlib.contextmanager
    def recording(path, *a, **k):
        with real(path) as db:
            yield Recording(db)
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "sql.db")
        st.init_db(db, "local")
        hops = [hop(1, "10.0.0.1", asn="AS64500"), hop(2, "10.0.0.2")]
        st.db_open = recording
        try:
            st.store(db, *st.round_rows("local", 600, {"t": [10.0]}, {"t": hops}), 600)
        finally:
            st.db_open = real
    values = [s.split(" VALUES ", 1)[1] for s in seen if " VALUES " in s]
    assert len(values) >= 6
    for v in values:
        assert re.fullmatch(r"\((\?,?\s*)+\)", v.strip()), v


def test_every_round_never_repeats_a_round_and_stops():
    """The clock goes back past the step that just ran: the step 300 that was never run is run (a guard on the
    last step would wait a day), no step runs twice, no sleep is longer than a step, and STOP ends the loop."""
    import types
    clock, ran = {"now": 1000.0}, []

    class Stop:
        calls = 0

        def is_set(self):
            return len(ran) >= 3

        def wait(self, secs):
            self.calls += 1
            assert secs <= st.STEP
            clock["now"] += secs
            if self.calls == 1:
                clock["now"] -= 700                   # to 500 s: the step 300, not run yet
    saved = st.STOP, st.time, st.log
    st.STOP, st.log = Stop(), (lambda msg: None)
    st.time = types.SimpleNamespace(time=lambda: clock["now"], monotonic=time.monotonic)
    try:
        st.every_round(ran.append)
    finally:
        st.STOP, st.time, st.log = saved
    assert ran == [900, 300, 600] and len(set(ran)) == len(ran), ran


def test_a_round_that_took_less_than_a_step_from_its_real_start_is_not_reported():
    """A round begun 200 s into its step and taking 150 s overran nothing: it is not logged as 350 s."""
    import types
    clock, lines, mono = {"now": 300.0 + 200}, [], iter([0.0, 150.0])
    ran = []

    class Stop:
        def is_set(self):
            return len(ran) >= 1

        def wait(self, secs):
            pass
    saved = st.STOP, st.time, st.log
    st.STOP = Stop()
    st.time = types.SimpleNamespace(time=lambda: clock["now"], monotonic=lambda: next(mono))
    st.log = lines.append
    def round_takes_150_s(ts):
        ran.append(ts)
        clock["now"] += 150.0                         # the wall clock moves on while the round runs
    try:
        st.every_round(round_takes_150_s)
    finally:
        st.STOP, st.time, st.log = saved
    assert ran == [300] and not any("took" in x for x in lines), lines


def test_only_the_first_round_stores_its_pings_early():
    """A collector's first round writes its pings before the traces, the later rounds write once: the second
    round's pings are not written twice (the early write repeats the full write's rows)."""
    calls = []
    t = [{"id": "a", "host": "192.0.2.1", "probe": "icmp", "group": "g", "name": "a"}]
    saved = st.store, st.every_round
    st.store = lambda path, rp, rt, now: calls.append((now, len(rp)))
    st.every_round = lambda fn: (fn(600), fn(900))
    try:
        st.collector("unused", "local", lambda: t, lambda targets, ts: {"a": [1.0]}, lambda tg, ts: [])
    finally:
        st.store, st.every_round = saved
    assert calls == [(600, 1), (600, 1), (900, 1)], calls


def test_pings_are_handed_over_before_the_traces_end():
    """A round's pings reach on_pings while mtr is still running: a trace that waits for that does not time out,
    and the traces still come back, unchanged, once they end."""
    saved = st.STEP
    st.STEP = 300
    stored, seen = threading.Event(), []
    try:
        def slow_trace(t, ts):
            assert stored.wait(5), "the pings were not handed over while the trace ran"
            return [{"hop": 1, "ip": "192.0.2.1", "loss": 0.0}]

        def on_pings(pings):
            seen.append(pings)
            stored.set()
        pings, traces = st.probe_round([{"id": "a", "host": "192.0.2.1", "probe": "icmp"}], 600,
                                       lambda targets, ts: {"a": [1.0, 2.0]}, slow_trace, on_pings=on_pings)
    finally:
        st.STEP = saved
    assert seen == [{"a": [1.0, 2.0]}] and pings == {"a": [1.0, 2.0]}, (seen, pings)
    assert list(traces) == ["a"] and traces["a"][0]["ip"] == "192.0.2.1", traces


ROUTE_HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
EXAMPLE_INI = ("# header\n\n[LAN]\nRouter = 192.168.1.1\n\n[Internet]\nCloudflare DNS = 1.1.1.1\n"
               "Google DNS = 8.8.8.8\n")


def test_example_targets_use_this_machines_gateway():
    """The first start's router is the default gateway of /proc/net/route (little-endian hex, lowest metric, the
    gateway flag set). It is left out for a public gateway (a VPS), Docker's bridge, and no default route at all;
    the other groups are never touched and the file is not rewritten by default_gateway itself."""
    home = ROUTE_HEAD + "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" \
        "wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" \
        "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    assert st.default_gateway(home) == st.ipaddress.IPv4Address("192.168.1.1")
    assert "Router = 192.168.1.1\n" in st.example_targets(EXAMPLE_INI, home)
    vps = ROUTE_HEAD + "eth0\t00000000\t010071CB\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"      # 203.0.113.1
    assert st.default_gateway(vps) is None
    assert "LAN" not in st.example_targets(EXAMPLE_INI, vps) and "Router" not in st.example_targets(EXAMPLE_INI, vps)
    bridge = ROUTE_HEAD + "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"      # 172.17.0.1
    assert st.default_gateway(bridge, "172.17.0.2") is None
    assert st.default_gateway(bridge) is None
    other = ROUTE_HEAD + "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"      # 172.18.0.1
    assert st.default_gateway(other, "172.18.0.5") is None
    assert st.default_gateway(other, "192.168.1.9") == st.ipaddress.IPv4Address("172.18.0.1")
    assert st.default_gateway("") is None and st.default_gateway(ROUTE_HEAD) is None
    text = st.example_targets(EXAMPLE_INI, "")
    assert text == "# header\n\n[Internet]\nCloudflare DNS = 1.1.1.1\nGoogle DNS = 8.8.8.8\n", repr(text)
    assert st.example_targets(EXAMPLE_INI, home).count("[Internet]") == 1


def child_that_stops_itself(body, after):
    """A python child that runs body, and sends itself SIGTERM once after() says it is up: the same handler a real
    SIGTERM reaches, on every OS (_thread.interrupt_main runs a Python handler; Windows has SIGTERM as a name)."""
    return ("import _thread, signal, sys, threading, time, urllib.request\n"
            f"sys.path.insert(0, {str(st.HERE)!r})\n"
            "def stop_when_up():\n"
            f"    {after}\n"
            "    _thread.interrupt_main(signal.SIGTERM)\n"
            "threading.Thread(target=stop_when_up, daemon=True).start()\n" + body)


def run_child(script, limit=60):
    """Run the child: its exit code, and its output. A child that does not end in time fails the test."""
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=limit)
    return done.returncode, done.stdout + done.stderr


def test_sigterm_stops_the_demo_cleanly():
    """The server stops with exit code 0, says so in its log, and leaves the database whole."""
    import sqlite3
    with tempfile.TemporaryDirectory() as d:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        after = ("while True:\n"
                 f"        try:\n            urllib.request.urlopen('http://127.0.0.1:{port}/livez', timeout=1).read(); break\n"
                 "        except OSError:\n            time.sleep(0.2)")
        body = ("sys.argv = ['smoketrace.py', '--demo', '--bind', '127.0.0.1', '--port', '" + str(port) + "',"
                f" '--db', {str(Path(d, 'stop.db'))!r}]\n"
                "import smoketrace\nsmoketrace.main()\n")
        code, out = run_child(child_that_stops_itself(body, after))
        assert code == 0 and "stopped" in out, (code, out[-800:])
        c = sqlite3.connect(Path(d, "demo.db"))
        try:
            assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            c.close()


def test_sigterm_ends_an_agent_whose_round_is_stuck_in_a_trace():
    """A push agent with a trace still running when SIGTERM comes: it exits with code 0 at once, not after the
    traceroute (the pool would otherwise wait for it)."""
    after = ("while not globals().get('ticks'):\n        time.sleep(0.05)\n    time.sleep(0.5)")     # a trace has started
    body = ("import json\nimport smoketrace as st\n"
            "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
            "ticks = []\n"
            "class Fake(BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers()\n"
            "        target = st.make_target('t1', 'g', 'T1', '10.0.0.9')\n"
            "        self.wfile.write(json.dumps({'step': 300, 'pings': 20, 'trace_step': None, 'latest': None,\n"
            "                                     'targets': [st.agent_view(target)]}).encode())\n"
            "    def do_POST(self):\n"
            "        self.rfile.read(int(self.headers.get('Content-Length') or 0))\n"
            "        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers()\n"
            "        self.wfile.write(b'{}')\n"
            "    def log_message(self, *_):\n        pass\n"
            "srv = ThreadingHTTPServer(('127.0.0.1', 0), Fake)\n"
            "threading.Thread(target=srv.serve_forever, daemon=True).start()\n"
            "def ping(targets, ts):\n    return {t['id']: [1.0] * 20 for t in targets}\n"
            "def trace(t, ts):\n    ticks.append(ts)\n    time.sleep(60)\n    return []\n"
            "st.run_agent(f'http://127.0.0.1:{srv.server_address[1]}', 'tok', ping, trace)\n")
    code, out = run_child(child_that_stops_itself(body, after), limit=30)
    assert code == 0 and "stopped" in out, (code, out[-800:])


def test_a_failed_upgrade_leaves_the_old_schema_whole():
    """The 0.1 schema upgrade fails on its second rename: the first rename must not stay (one transaction)."""
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "old.db")
        with st.db_open(db) as c:
            c.execute("CREATE TABLE ping (target TEXT, ts INTEGER, median REAL, loss REAL, jitter REAL, rtts TEXT,"
                      " PRIMARY KEY (target, ts)) WITHOUT ROWID")
            c.execute("INSERT INTO ping VALUES ('t', 300, 10.0, 0.0, 1.0, '[10.0]')")
            c.execute("CREATE VIEW trace AS SELECT 't' AS target, 0 AS ts, '[]' AS hops")    # a rename of it fails
        try:
            st.init_db(db, "local")
            raise AssertionError("the upgrade should have failed")
        except st.sqlite3.OperationalError:
            pass
        with st.db_open(db) as c:
            assert [r[1] for r in c.execute("PRAGMA table_info(ping)")] == ["target", "ts", "median", "loss", "jitter", "rtts"]
            assert c.execute("SELECT COUNT(*) FROM ping").fetchone()[0] == 1
            assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='ping_v1'").fetchone()


def test_copying_clears_the_route_backfill_mark():
    with tempfile.TemporaryDirectory() as d:
        a, b = Path(d, "a.db"), Path(d, "b.db")
        for x in (a, b):
            st.init_db(x, "local")
        st.store(a, *st.round_rows("local", 300, {"t": [10.0]}, {"t": [hop(1, "a")]}), 300)
        with st.db_open(b) as c:
            c.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('path_backfill_v1', '1')")
        st.copy_db(a, b)
        with st.db_open(b) as c:
            assert c.execute("SELECT COUNT(*) FROM meta WHERE k='path_backfill_v1'").fetchone()[0] == 0


def test_compare_does_not_read_the_replies_when_it_does_not_bucket():
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "cmp.db")
        st.init_db(db, "local")
        now = int(time.time()) // st.STEP * st.STEP
        with st.db_open(db) as c:
            c.execute("INSERT INTO ping VALUES ('local', 't', ?, 10.0, 0.0, 1.0, 'not json')", (now,))  # never read
            c.execute("INSERT INTO ping VALUES ('local', 't', ?, 10.0, 0.0, 1.0, '[10.0]')", (now - st.STEP,))
        with st.db_open(db) as c:
            out = st.compare(c, ["local"], target("t"), 86400, now)
        assert out["bucket"] == st.STEP and [p[1] for p in out["sources"][0]["points"]] == [10.0, 10.0]


def test_a_new_config_bumps_the_generation_and_clears_the_boards():
    saved = st.STEP, st.PINGS, dict(st.CONFIG), st.Handler.targets, st.Handler.agents, st.Handler.sources
    try:
        gen = st.CONFIG["gen"]
        st.BOARD_CACHE[("local", 86400)] = (0, None, {}, b"{}", None)
        st.apply_config(args(name="local"), {"step": 300, "pings": 20, "targets": [target("t")], "agents": {},
                                             "files": [], "source": "demo", "edited": None})
        assert st.CONFIG["gen"] == gen + 1 and not st.BOARD_CACHE
    finally:
        st.STEP, st.PINGS = saved[0], saved[1]
        st.CONFIG.clear()
        st.CONFIG.update(saved[2])
        st.Handler.targets, st.Handler.agents, st.Handler.sources = saved[3], saved[4], saved[5]
        st.BOARD_CACHE.clear()


def test_a_site_edit_bumps_the_generation():
    class Page:                                       # the handler's parts that edit_site uses
        headers = {"Content-Type": "application/json"}

        def __init__(self, db):
            self.db, self.sources, self.agents, self.out = db, ["local"], {}, None

        def site_list(self, db):
            return {"sites": []}

        def json(self, obj):
            self.out = obj
    saved = st.signed_in, st.editable_why
    st.signed_in, st.editable_why = (lambda cookie: True), (lambda: None)
    gen = st.CONFIG["gen"]
    try:
        with tempfile.TemporaryDirectory() as d:
            db = new_db(d, "edit.db")
            st.init_db(db, "local")
            page = Page(db)
            st.Handler.edit_site(page, json.dumps({"name": "local", "place": "Lisbon"}).encode())
        assert page.out["ok"] and st.CONFIG["gen"] == gen + 1
    finally:
        st.signed_in, st.editable_why = saved


def test_board_matches_the_old_reads_on_demo_data():
    """Demo data, two sites, 24 h and 7 d: the 'all' board is the one the old reads give (one statement per target
    and site, the old text, each site's board with no shared status memo, then merged)."""
    old_text = {st.PING_SQL: "SELECT ts, median, loss, jitter FROM ping WHERE source=? AND target=? AND ts>=? ORDER BY ts",
                st.PATH_SQL: "SELECT ts, path FROM path WHERE source=? AND target=? AND ts>=? ORDER BY ts"}

    def one_per_target(db, sql, src, tids, since, seed=None):
        out = {}
        for tid in tids:
            rows = db.execute(old_text[sql], (src, tid, since)).fetchall() if not seed else st.load_paths(db, src, tid, since)
            if rows:
                out[tid] = [tuple(r) for r in rows]
        return out
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "oracle.db")
        st.init_db(db, "local")
        t0 = int(time.time())
        targets = [st.make_target(st.slug(f"{g}-{n}"), g, n, **st.parse_host(h)) for g, n, h, _ in st.DEMO_TARGETS]
        sources = ["local", "porto"]
        for name, remote in (("local", False), ("porto", True)):
            ping, trace = st.demo_probes(t0, remote)
            st.seed_demo(db, name, targets, ping, trace, t0, days=2)
        st.Handler.sources, st.Handler.targets = sources, targets
        saved_reads = st.bulk_rows
        try:
            with st.db_open(db) as c:
                assert "spark" not in st.summary(c, "local", targets[0], t0, full=False)      # target detail's summary
                for rng in (86400, 7 * 86400):
                    st.bulk_rows = one_per_target
                    try:
                        expected = st.merge_boards([st.board(c, sources, s, targets, rng, t0) for s in sources])
                    finally:
                        st.bulk_rows = saved_reads
                    st.BOARD_CACHE.clear()
                    got = st.Handler.fresh_board(c, st.ALL, rng, t0)[0]
                    assert len(expected["targets"]) >= 40 and any(x["sev"].strip(".") for x in expected["targets"])
                    assert got == expected, rng
                    st.BOARD_CACHE.clear()
        finally:
            st.bulk_rows = saved_reads
            st.BOARD_CACHE.clear()


def test_many_agents_push_at_once():
    """Eight agents push 3 rounds of 40 targets at the same moment, with the daily prune running beside them."""
    with tempfile.TemporaryDirectory() as d:
        names = [f"site{i}" for i in range(8)]
        db, srv, url = server_with(d, sources=["local", *names], targets=[target(f"t{i}") for i in range(40)],
                                   agents={n: {"token": f"{n}-{TOKEN}", "url": None} for n in names})
        now, go, errors = int(time.time()) // st.STEP * st.STEP, threading.Barrier(len(names)), []
        hops = [{"ttl": k, "ip": f"10.0.0.{k}", "asn": "AS64500", "loss": 0, "avg": 1.0} for k in range(1, 9)]

        def push(n):
            go.wait()
            try:
                for r in range(3):
                    call(url + "/api/agent/push",
                         {"ts": now - r * st.STEP, "pings": {f"t{i}": [1.0] * 20 for i in range(40)},
                          "traces": {f"t{i}": hops for i in range(40)}}, token=f"{n}-{TOKEN}")
            except Exception as e:
                errors.append(repr(e))
        def prune_once():
            try:
                st.prune(db, now)
            except Exception as e:
                errors.append(repr(e))
        try:
            ts = [threading.Thread(target=push, args=(n,)) for n in names]
            ts.append(threading.Thread(target=prune_once))
            [t.start() for t in ts]
            [t.join() for t in ts]
            assert not errors, errors
            with st.db_open(db) as c:
                for table in ("ping", "trace", "path"):
                    assert c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 8 * 3 * 40, table
        finally:
            srv.shutdown()
            srv.server_close()


def test_a_board_made_under_an_old_config_is_not_kept():
    """A config applied while a board is made clears the cache first: that board must not land after the clear."""
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "gen.db")
        st.init_db(db, "local")
        st.Handler.sources, st.Handler.targets = ["local"], [target("t")]
        now = int(time.time()) // st.STEP * st.STEP
        saved_board = st.board

        def board_then_new_config(*a, **k):
            out = saved_board(*a, **k)
            with st.CACHE_LOCK:                       # what apply_config does, while this board is still being made
                st.CONFIG["gen"] += 1
                st.BOARD_CACHE.clear()
            return out
        st.BOARD_CACHE.clear()
        st.board = board_then_new_config
        try:
            with st.db_open(db) as c:
                st.Handler.fresh_board(c, "local", 86400, now)
            assert ("local", 86400) not in st.BOARD_CACHE
        finally:
            st.board = saved_board
            st.BOARD_CACHE.clear()


def test_boards_keep_their_gzipped_bytes_and_no_shared_cache_for_answers():
    import gzip
    with tempfile.TemporaryDirectory() as d:
        db = new_db(d, "gzip.db")
        st.init_db(db, "local")
        st.Handler.sources, st.Handler.targets = ["local"], [target("t")]
        now = int(time.time()) // st.STEP * st.STEP
        try:
            with st.db_open(db) as c:
                data, body, gz = st.Handler.fresh_board(c, "local", 86400, now)
            cached = st.BOARD_CACHE[("local", 86400)]
            assert cached[3] == body and gzip.decompress(cached[4]) == body and gz == cached[4]
            assert not hasattr(st, "gzipped")         # no lru_cache that one-off answers would evict boards from
        finally:
            st.BOARD_CACHE.clear()


def test_a_board_that_cannot_start_its_refresh_is_not_stuck():
    class NoThreads:
        def __init__(self, *a, **k):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")
    saved = st.threading.Thread
    st.REFRESHING.discard(("local", 86400))
    st.threading.Thread = NoThreads
    try:
        st.refresh_board("local", 86400)
        assert ("local", 86400) not in st.REFRESHING          # the next viewer asks again, rather than never
    finally:
        st.threading.Thread = saved
        st.REFRESHING.discard(("local", 86400))


def test_concurrent_scrapes_compute_metrics_once():
    with tempfile.TemporaryDirectory() as d:
        db, srv, url = server_with(d)
        saved, calls = st.metrics, []

        def slow_metrics(*a, **k):
            calls.append(1)
            time.sleep(0.3)                           # the others arrive while this one is still computing
            return saved(*a, **k)
        st.metrics = slow_metrics
        st.Handler.metrics_cache = (0, None, "")
        try:
            def scrape():
                urllib.request.urlopen(url + "/metrics", timeout=5).read()
            threads = [threading.Thread(target=scrape) for _ in range(4)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            assert len(calls) == 1, len(calls)
        finally:
            st.metrics = saved
            st.Handler.metrics_cache = (0, None, "")
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    failed = []
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
            except Exception:               # the rest still run: one CI run shows every failure
                traceback.print_exc()
                failed.append(name)
    if failed:
        raise SystemExit(f"{len(failed)} failed: {', '.join(failed)}")
    print("ok")
