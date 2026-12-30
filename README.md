<p align="center">
  <img src="docs/icon.svg" width="76" height="76" alt="">
</p>

<h1 align="center">smoketrace</h1>

<p align="center">
  <b>SmokePing, with the route behind every spike.</b><br>
  Latency, jitter and packet loss for every target, and an mtr traceroute taken in the same minutes,
  so a latency step and the route change that caused it sit on one screen, and in your alerts.
</p>

<p align="center">
  <a href="https://github.com/ST-DEVPT/smoketrace/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ST-DEVPT/smoketrace/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ST-DEVPT/smoketrace/releases"><img alt="Release" src="https://img.shields.io/github/v/release/ST-DEVPT/smoketrace?color=2a78d6"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%E2%80%933.15-3b7a39">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-3b7a39">
  <a href="https://github.com/ST-DEVPT/smoketrace/pkgs/container/smoketrace"><img alt="Image" src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-2c6b8a"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-4f4d48"></a>
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#why-smoketrace">Why smoketrace?</a> ·
  <a href="#add-a-remote-site">Remote sites</a> ·
  <a href="#alerts">Alerts</a> ·
  <a href="#every-option">Every option</a> ·
  <a href="#common-problems">Common problems</a> ·
  <a href="docs/smokeping.md">From SmokePing</a> ·
  <a href="docs/how-it-works.md">How it works</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/overview-light.jpg">
    <img alt="The overview: groups on the left; under the title, the finding (12 of 55 targets need attention, 9 of them lose packets at one backbone router); a strip of status counts; a heatmap with a row per target over the last 24 hours; on the right, what needs attention" src="docs/overview.jpg">
  </picture>
</p>

## What it does

SmokePing tells you *that* the latency to a target jumped at 05:10. smoketrace also tells you *why*: every round
(five minutes by default) it pings each target 20 times and takes a traceroute in the same minutes, keeps both,
and reads the traceroute for you.

- **The overview answers first**: "12 of 55 targets need attention. 9 of them lose packets at one backbone router",
  with a link that shows only those nine. Groups on the left, and a list of what needs attention. The heatmap has
  a row per target and a cell per slice of the last 24 hours: green while OK, yellow for warning, orange for
  critical, red for down, grey where there is no data. A tick marks a route change. Its other modes colour latency
  against the target's usual value, or colour loss.
- **Each target's page** puts latency, loss and the route on one time axis. Click any moment for its traceroute
  against the previous route: both routes are drawn as lines beside the hops, so you see where they part.
- **It reads mtr for you**: loss on one hop that the next hops do not share is ICMP rate-limiting, not an
  outage; loss that starts at a hop and lasts to the end is real, and is marked where it starts. Every hop shows
  its network (AS and operator), and its reverse DNS name where the owner of the address has one.
- **Several sites**: agents at other places probe the same targets, so you can tell "the target is down" from
  "the path from here is broken". The **Sites** page shows where each one is: its public address, the network
  and country that address is announced from, and the place you type in.
- **Alerts** on Discord, ntfy or any webhook that say why: the hop where loss starts, the route that changed,
  what the other sites see. **Prometheus** metrics and a Grafana dashboard.
- **Edit targets on the page**, or keep a text file, or point it at SmokePing's config as it is and import
  SmokePing's history.
- One container, or a Python program that needs no packages beyond its standard library (fping and mtr do the
  probing). English and Portuguese, dark and light, desktop and phone.

<table>
  <tr>
    <td valign="top" width="50%"><img alt="Cards for the targets that are not OK, each with a small latency chart" src="docs/cards.jpg"></td>
    <td valign="top" width="50%"><img alt="The table view of the Sites group, sorted by severity, with a history strip per target" src="docs/table.jpg"></td>
  </tr>
</table>

<p align="center"><img alt="A target's page: a latency step, the loss under it, route B in the route strip, the traceroute against route A, the latency by hop and the events" src="docs/detail.jpg"></p>

<table>
  <tr>
    <td valign="top" width="68%">
      <img alt="The traceroute on route B against route A: the two route lines part at hop 5, and the new route runs on to hop 8; the AS and operator of every hop" src="docs/trace.jpg"><br><br>
      <img alt="Two paths taking turns over three hours, route B costing 3 ms, with the tooltip open" src="docs/flap.jpg">
    </td>
    <td valign="top" align="center">
      <img alt="A target's page on a phone" src="docs/phone.jpg" width="280">
    </td>
  </tr>
</table>

<p align="center"><img alt="Two traceroute tables for a target that loses packets: the loss on each hop, and the hop where the loss starts and lasts" src="docs/loss.jpg" width="420"></p>

## Why smoketrace?

Several tools watch latency or reachability. This is what each one is built around. The facts come from each
project's own documentation, checked on 2026-12-29.

| | smoketrace | SmokePing | Uptime Kuma / Gatus | Prometheus + smokeping_prober + Grafana | Trippy | PingPlotter |
| --- | --- | --- | --- | --- | --- | --- |
| What it measures | ping, TCP, DNS, mtr | ping, DNS, HTTP and more through probes | HTTP, TCP, ping, DNS and more | ping | a traceroute | a traceroute |
| Route history beside the latency | yes, 30 days | no, its traceroute probe gives RTT only | not in their feature lists | not in the stack | live only | yes, 10 minutes in the free edition |
| Several sites | yes, agents (push or pull) | yes, slaves | Gatus: remote instances, experimental | one prober per site | one instance per machine | the Cloud plan only |
| How often | every 5 min by default, down to 60 s | every 5 min by default | Kuma: 20 s in its example; set per check | every second | continuously | continuously |
| What you run | one container | Perl, RRDtool, fping and a web server | one service (Node.js, or a Go binary) | three services | a terminal program | a desktop program |
| Licence | MIT | GPL-2.0 | MIT / Apache-2.0 | Apache-2.0 (prober) | Apache-2.0 | commercial; free edition for one target |

Uptime Kuma and Gatus check HTTP and keywords and publish status pages, which smoketrace does not, and Gatus
sends alerts to far more channels. SmokePing keeps its history in RRD files, where smoketrace keeps 30 days, and
smokeping_prober samples about once a second, where smoketrace's shortest interval is 60 seconds. PingPlotter has
the same kind of route history, and it is the closest rival here. Uptime Kuma or Gatus run well beside smoketrace
for the HTTP checks and a status page; smoketrace shows what those checks cannot: the route behind a latency change.

## Install

You need Docker with Compose. The whole setup is three steps and one file.

**Try it first**, with made-up data and nothing to configure:

```bash
docker run --rm -p 127.0.0.1:8099:8099 --read-only --tmpfs /data --cap-drop ALL \
  --security-opt no-new-privileges:true -e DEMO=1 ghcr.io/st-devpt/smoketrace:latest
```

Then open `http://127.0.0.1:8099`. The demo needs no probing capability, so it drops them all; its database is a
file in `/data`, which the `--tmpfs` line makes writable, and it vanishes when the demo stops.

**1. Get the compose file and set a password.** This creates a file named `.env` next to it, with a random
password for the page, and shows it. Keep the line that `cat` prints: it is your sign-in password.

```bash
mkdir smoketrace && cd smoketrace
curl -O https://raw.githubusercontent.com/ST-DEVPT/smoketrace/main/docker-compose.yml
printf 'PASSWORD=%s\n' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > .env
cat .env
```

**2. Start it:**

```bash
docker compose up -d
```

**3. Open** `http://127.0.0.1:8099` on this computer, sign in, and go to **Targets** → **Add target**. The example
targets report after about a minute; a target you add joins the next round.

The compose file binds the page to `127.0.0.1`, so only this computer can reach it. To open it to your network, add
`BIND=0.0.0.0` to `.env`, run `docker compose up -d` again, and keep the password. Push agents and Prometheus need
that. For the internet, put the page behind HTTPS first ([below](#behind-https)).

The short version of the file is:

```yaml
services:
  smoketrace:
    image: ghcr.io/st-devpt/smoketrace:latest
    container_name: smoketrace
    restart: unless-stopped
    network_mode: host                 # traceroutes start at your real gateway
    volumes:
      - ./data:/data                   # database and targets: back up this folder
    environment:
      TZ: Europe/Lisbon
      NAME: home                       # what the page calls this server
      PASSWORD: ${PASSWORD:?put PASSWORD in a file named .env}
      BIND: ${BIND:-127.0.0.1}         # this computer only, unless .env says BIND=0.0.0.0
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_RAW]                 # fping and mtr need raw ICMP, nothing else
    security_opt: ["no-new-privileges:true"]
```

**macOS and Windows.** Docker runs in a virtual machine there, so traceroutes do not start at your gateway, and the
first hops are Docker's. Use the demo to look around, or [`docker-compose.bridge.yml`](docker-compose.bridge.yml) to
try the page with its limits explained at the top of that file. For real monitoring, use a Linux host.

**Update** to a new version: `docker compose pull && docker compose up -d`. The version you run is shown in the
corner of the page. When a newer one is out, the page says so (and the alerts do, once), and it can update itself
through an updater you already run ([below](#updates)).

> [!WARNING]
> Without `PASSWORD`, anyone who reaches port 8099 sees your targets, the routes to them and every site's public
> address, and the Targets and Sites pages stay read-only. The sample value `change-me` stops the server at start.
> See [SECURITY.md](SECURITY.md).

**Without Docker**, on Debian or Ubuntu, [`install.sh`](install.sh) sets smoketrace up as a systemd service. It
installs `fping` and `mtr-tiny`, asks for a password (or makes one), and keeps your settings when you run it again to
update:

```bash
curl -fsSLO https://raw.githubusercontent.com/ST-DEVPT/smoketrace/main/install.sh
sudo sh install.sh
```

**On a NAS, in Portainer or in a Proxmox container**, see [docs/nas.md](docs/nas.md). We have not tested those systems
ourselves.

## Add targets

On the **Targets** page: **Add target**, then a group, a name and an address. The address can be:

| Address | Latency | Traceroute |
| --- | --- | --- |
| `1.1.1.1` or `host.example.com` | 20 pings, like SmokePing's FPing | mtr over ICMP |
| `tcp://shop.example.com:443` | the time to open a TCP connection, for hosts that drop ping | mtr over TCP to that port |
| `dns://9.9.9.9/example.org` | how fast that DNS server answers that name | mtr over TCP to port 53 |

Groups nest with ` / `: `Sites / Lisbon` puts Lisbon under Sites. Each target can be left to some sites only, and
have its own loss and latency limits. Changes are probed from the next round.

The page keeps the list in `data/targets.json`. You can also write `data/targets.ini` by hand (the first start
writes an example), one `[Group]` per section and one `Name = address` per line; the page takes it over at its
first change. Coming from SmokePing? smoketrace can [read its config as it is](docs/smokeping.md).

## Add a remote site

An agent is the same image at another place (another office, a VPS, a friend's house). It has no config of its
own: the server tells it what to probe.

<p align="center"><img alt="The Sites page: two sites, each with its public address, network, country, place, last round and version" src="docs/sites.jpg"></p>

The quickest way is **Sites** → **Add site** (signed in): give the site a name, and the page writes the `AGENTS` entry
for the server and the command, the compose file or the `install.sh` line for the site, with a new random token in
them. The token is made in your browser and shown once; the server does not keep it. By hand, it is three steps:

**1. Make a token** (any long random string, at least 16 characters):

```bash
openssl rand -hex 24
```

**2. On the server**, add the site to `AGENTS` in `docker-compose.yml` and restart it (`docker compose up -d`):

```yaml
      AGENTS: porto=the-token-from-step-1
```

**3. At the site**, get [`docker-compose.agent.yml`](docker-compose.agent.yml), put the **same token** in
`TOKEN` and the server's address in `SERVER`, and start it:

```yaml
    environment:
      TZ: Europe/Lisbon
      TOKEN: the-token-from-step-1
      SERVER: https://smoketrace.example.com
```

```bash
docker compose -f docker-compose.agent.yml up -d
```

After its first round, *porto* appears under **Seen from** at the top of the page. **All**, the default, shows
every site at once: each target takes the status of the site where it is worst, with that site's figures, and its
page draws every site on the chart. Pick a site to see the targets from there only.

The **Sites** page lists every site with its public address, its network (AS) and its country. Each site finds
its own address once an hour with one DNS question to Google's name servers (`o-o.myaddr.l.google.com`), and the
network and country come from Team Cymru, like the operators on the hops. Where that is wrong (a VPN, a VPS
registered elsewhere), type the place, the country or the provider on the page: what you type wins. An agent that
sends no address (because its `ASN` is `0`, or its lookup failed) gets the address its push comes from, when that
address is public.

`AGENTS` goes on the **server** (its list of sites); `TOKEN` and `SERVER` go on the **agent**. If the agent cannot
reach the server but the server can reach the agent, turn it around: on the agent replace `SERVER` with
`LISTEN: 0.0.0.0:8100`, open port 8100 to the server only, and on the server write
`AGENTS: porto=token@http://porto-host:8100`. Over the internet, use HTTPS or a VPN: the token travels with every
round. A server that redirects is not followed by an agent, because the token would go with it; put the address the
server really answers on in `SERVER`.

## Alerts

Add any of these to the server's `environment:` and restart:

```yaml
      DISCORD_WEBHOOK: https://discord.com/api/webhooks/...
      NTFY_URL: https://ntfy.sh/my-smoketrace-topic
      WEBHOOK_URL: https://example.com/hooks/smoketrace   # a JSON POST: kind, level, title, lines, target, source, url, ts
      PUBLIC_URL: https://smoketrace.example.com          # so alerts link to the target's page
```

An alert is sent when a target's status changes and the change holds for two rounds, when a target's route changes
and holds for two traceroutes, when it recovers, and when a site stops sending rounds (and when it is back). It
carries what you would look up first:

> **Cloudflare DNS is critical** · seen from home  
> Median 36.2 ms · loss 20 %  
> Was OK  
> Real loss starts at hop 5 (xe-0-0-5.lon.transit-two.example, 198.51.100.121, AS64498 Transit Two, EU)  
> Seen from porto: OK

A non-down change waits up to `ALERT_COOLDOWN` (15 minutes by default) before a second alert about the same target.
Going down and recovering are never held back. A `429` or a `5xx` answer is tried up to three times in all (a
`Retry-After` of more than a minute counts as a minute); an alert that is still unsent when the process is killed, or
when the 5 s stop ends, is not sent, and it is not sent again after a restart. The webhook's
status events also carry `previous`, the status before.

`ALERT_ROUTES: "0"` keeps route changes out of the alerts (useful where load-balanced paths take turns).

## Evidence for your provider

**Export** on a target's page puts what was measured in a form you can send: a picture (PNG), a report to print or save
as PDF, Markdown for a ticket, and the numbers as CSV and JSON. It holds the latency and loss over the period, the hop
where loss starts, the route now and before, and how your other sites see the same target.

Private addresses and their names, and each site's public address, place and note, are left out unless you switch that
off. The words say what was measured, and its limits: ICMP can be rate-limited, and the way back can differ from the
way out.

## Prometheus and Grafana

`http://<server>:8099/metrics` has, for every target and site: `smoketrace_median_seconds`,
`smoketrace_loss_ratio`, `smoketrace_jitter_seconds`, `smoketrace_status` (0 OK, 1 warning, 2 critical, 3 down,
4 no data), `smoketrace_route_changes_24h` and `smoketrace_last_round_timestamp_seconds`, labelled `target`,
`name`, `group`, `host`, `probe` and `source`. With a `PASSWORD` set, give Prometheus a `METRICS_TOKEN`:

```yaml
scrape_configs:
  - job_name: smoketrace
    scrape_interval: 60s
    authorization: {credentials: the-metrics-token}
    static_configs: [{targets: ["smoketrace.lan:8099"]}]
```

[`docs/grafana.json`](docs/grafana.json) is a dashboard to import. Its three stat panels show *No data* when
smoketrace is silent, rather than `0`.

## Updates

Every 6 hours the server asks GitHub for the latest release. When it is newer than the one running:

- the sidebar says a newer version is out, with what changed and **How to update** (the two commands, for the server
  and for the sites, with a copy button);
- one alert goes to Discord, ntfy or the webhook, once per version;
- each push agent logs it at its next round, and the **Sites** page shows every site's version, marking those that
  are not on the server's.

**Update from the page.** smoketrace never touches Docker itself (that takes the Docker socket, which is root on
the host). It calls an updater you run instead: set `UPDATE_URL` to its webhook, and `UPDATE_TOKEN` if it wants a
bearer token, and **Update** appears next to the notice (with `PASSWORD` set, for signed-in users). Any updater
whose webhook or HTTP API pulls the image again and recreates the container will do, for instance a stack webhook
in Portainer (Business Edition) or Komodo; check its own docs for the address and that it pulls the image. The
page waits for the new version to answer and reloads. It updates the server only: each site runs its own command.

```yaml
      UPDATE_URL: https://updater.lan/the-webhook-your-updater-gives-you
      # UPDATE_TOKEN: the-updater-token        # sent as Authorization: Bearer ...
```

`UPDATE_CHECK: "0"` turns the check off; nothing is then asked of GitHub.

## Every option

Every option is an environment variable. The compose file lists the common ones; this table lists all. Without Docker, the same names go in the service file
(see [Without Docker](#without-docker-debian-ubuntu)), and a few of them also exist as flags: run
`python3 smoketrace.py --help` for those.

**Server**

| Option | Default | What it does |
| --- | --- | --- |
| `NAME` | `local` | What the page calls this server's own probe. Letters, digits, `_` and `-`. |
| `PASSWORD` | none | Sign-in for the page and its API. Needed to edit targets on the page. `change-me` is refused unless `ALLOW_DEFAULT_PASSWORD=1`. |
| `ALLOW_DEFAULT_PASSWORD` | off | `1`: serve with the sample password `change-me`, with a warning in the log. Anyone can sign in. |
| `TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | The networks of reverse proxies, comma-separated, whose `X-Forwarded-For` and `X-Forwarded-Proto` headers the server believes. |
| `PUBLIC_URL` | none | The page's address, e.g. `https://smoketrace.example.com`, for links in alerts. |
| `PORT` | `8099` | The port the page listens on. |
| `BIND` | `0.0.0.0` in Docker, `127.0.0.1` otherwise | The address the page listens on. The example compose files set `127.0.0.1`. |
| `TZ` | UTC | The time zone for the logs, e.g. `Europe/Lisbon`. |
| `AGENTS` | none | The remote sites: `porto=token,office=token`. `name=token@http://site:8100` when the server fetches from the site. A site added later probes every target; untick it on a target to leave that one out. |
| `SMOKEPING_CONFIG` | none | Read SmokePing's config from this folder or file ([details](docs/smokeping.md)). |
| `TARGETS` | `/data/targets.ini` in Docker, next to `smoketrace.py` otherwise | The hand-written targets file; the page keeps its list next to it, in `targets.json`. |
| `DB` | `/data/smoketrace.db` in Docker, next to `smoketrace.py` otherwise | The database: a SQLite file, or MariaDB as `mariadb://user:password@host:3306/database` ([details](#sqlite-or-mariadb)). 30 days are kept. |
| `DB_PASSWORD` | none | MariaDB's password, when it is not in `DB`. |
| `COPY_FROM` | none | One-off: copy another database's history into `DB` ([details](#sqlite-or-mariadb)). |

**Alerts**

| Option | Default | What it does |
| --- | --- | --- |
| `DISCORD_WEBHOOK` | none | A Discord channel webhook. |
| `NTFY_URL` | none | An ntfy topic, e.g. `https://ntfy.sh/your-topic`. |
| `WEBHOOK_URL` | none | Any URL; every alert is POSTed to it as JSON. |
| `ALERT_ROUTES` | `1` | `0`: alerts for status changes only. |
| `ALERT_COOLDOWN` | `15m` | The least time between two alerts about the same target, for changes that are not down or recovery. `0` turns it off. |
| `LOSS_WARN` | `10` | Loss in % for a warning (2 of 20 pings). Per target on the Targets page. |
| `LOSS_CRIT` | `20` | Loss in % for critical (4 of 20 pings). Per target on the Targets page. |

**Updates** ([details](#updates))

| Option | Default | What it does |
| --- | --- | --- |
| `UPDATE_CHECK` | `1` | `0`: never ask GitHub for a newer release. |
| `UPDATE_URL` | none | An updater's webhook the page's **Update** button calls (needs `PASSWORD`). |
| `UPDATE_TOKEN` | none | Sent to `UPDATE_URL` as a bearer token. |

**Prometheus and tuning**

| Option | Default | What it does |
| --- | --- | --- |
| `METRICS_TOKEN` | none | `/metrics` asks for it as a bearer token (and is closed without it when `PASSWORD` is set). |
| `STEP` | `300` | Seconds between two rounds of pings (`180`, `3m`), 60 to 3600. Wins over SmokePing's `step`. Agents follow the server. |
| `TRACE_STEP` | every round | Seconds between two traceroutes of a target (`900`, `15m`), rounded to whole rounds. A target that starts losing pings is traced the next round anyway. Agents follow the server. |
| `TRACE_PARALLEL` | `16` | Traceroutes at once, 1 to 64. Fewer use less CPU; more trace every target more often. |
| `ASN` | `1` | `0`: no AS numbers and operator names on hops, and no public address lookups for the Sites page. |
| `RDNS` | `1` | `0`: no reverse DNS names under the hops' addresses (also off with `ASN=0`, unless `RDNS=1`). The server asks its own resolver, for public addresses only. |

**Agent** (in `docker-compose.agent.yml`)

| Option | Default | What it does |
| --- | --- | --- |
| `TOKEN` | none | This site's token, the same one the server lists for it in `AGENTS`. Required. |
| `SERVER` | none | The server's address; the agent sends its rounds there. |
| `LISTEN` | none | Instead of `SERVER`: wait for the server to fetch the rounds, e.g. `0.0.0.0:8100`. |
| `TRACE_PARALLEL`, `ASN`, `TZ` | as above | As on the server. |

**One-off**

| Option | What it does |
| --- | --- |
| `DEMO=1` | Made-up data and no probes, to try the page. It keeps its own `demo.db` next to `DB`, so your history is never touched. |
| `IMPORT_RRD` | Import SmokePing's history from this folder ([how](docs/smokeping.md#bring-the-history-along)). |

The round length (5 minutes) and the pings per round (20) are SmokePing's defaults; with SmokePing's config, its
`*** Database ***` sets them, and `STEP` wins over both. For pings every 3 minutes and a traceroute of each target
every 15: `STEP: 3m` and `TRACE_STEP: 15m`.

## SQLite or MariaDB

smoketrace keeps its history in SQLite by default: one file, `/data/smoketrace.db` in Docker, nothing to set up. It
can use MariaDB (10.5 or later) instead, for instance one you already run and back up, or to keep the history off
the probe's own disk. MySQL 8 may work too; CI tests MariaDB only. Set `DB` to the database's address and the rest
is the same:

```yaml
    environment:
      DB: mariadb://smoketrace@db.lan:3306/smoketrace     # mysql:// works too
      DB_PASSWORD: <the generated password>               # or mariadb://smoketrace:password@db.lan/smoketrace
```

Create the database and a user for it once; smoketrace makes its tables at the first start. Make the password
the same way as the page's, with `head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'`, and use it in the
statements below and as `DB_PASSWORD`:

```sql
CREATE DATABASE smoketrace;
CREATE USER 'smoketrace'@'%' IDENTIFIED BY '<the generated password>';
GRANT ALL ON smoketrace.* TO 'smoketrace'@'%';
```

[`docker-compose.mariadb.yml`](docker-compose.mariadb.yml) runs smoketrace with a MariaDB of its own. A local
socket instead of TCP: `mariadb://smoketrace@localhost/smoketrace?socket=/run/mysqld/mysqld.sock`. Special
characters in a password in the address are written `%XX` (`@` is `%40`); `DB_PASSWORD` takes it as it is.

Without Docker, MariaDB needs [PyMySQL](https://pypi.org/project/PyMySQL/) (`pip install --require-hashes -r
requirements.txt`, or Debian's `python3-pymysql`); SQLite needs nothing. The image has it.

**Moving your history across.** `COPY_FROM` (or `--copy-from`) copies another database's rows into `DB`, once,
either way round; rows already in `DB` are kept. Stop smoketrace first, then, with Docker:

```sh
docker compose run --rm smoketrace python smoketrace.py --copy-from /data/smoketrace.db
```

Start smoketrace again with the new `DB` in the compose file.

## Common problems

**The agent stops with "an agent needs its token in TOKEN".** `TOKEN` is missing on the agent. It is the same token
that follows the site's name in the server's `AGENTS`. `AGENTS` itself belongs on the server, not on the agent.

**The agent logs "push ... failed, N round(s) kept: HTTP Error 400".** Before 0.13.1 one round the server
refused blocked every round after it. Update the server and the agent; the agent then drops a refused round
and logs the server's reason, and the server's log says what it left out (`from porto's round ..., left out`).

**The site never shows under "Seen from".** Check the agent's log (`docker logs smoketrace-agent`).
`HTTP Error 401`: the token on the agent differs from the one in the server's `AGENTS`, or the server was not
restarted after `AGENTS` changed. `cannot fetch targets` with a connection error: `SERVER` is wrong or blocked;
open that address in a browser from the site.

**The server stops at start with "PASSWORD is still change-me".** That is the sample value. Set your own in `.env`.
To run with the sample anyway, set `ALLOW_DEFAULT_PASSWORD=1`, and know that anyone can sign in.

**An agent logs "can't fork", "Unable to start net module" or "can't start new thread".** Update the image to
0.11 or later. Before 0.11, each mtr killed for running too long left its helper processes behind until the
container could not start any more; `init: true` in the compose service also cures it.

**The Targets page is read-only.** Set `PASSWORD` and sign in. Without a sign-in, anyone who opens the page could
change what your server probes.

**No data after five minutes.** `docker logs smoketrace` shows what went wrong: a round that goes well logs nothing,
so "latency probe failed", or a round that took longer than the step, means the machine is overloaded or cannot
reach the target. Lower `TRACE_PARALLEL` first.

**"cannot read" a SmokePing file.** See [Moving from SmokePing](docs/smokeping.md): paths in its config are found
in the mounted folder, and the secrets file must be readable by root.

**"cannot open the database" in Docker.** The `data` folder was made by another user, or restored from a backup
with other owners. As root, `sudo chown root data` and the files in it; the container runs as root without the
capability that would let it write to a folder owned by someone else.

**Back up or move it.** Everything is in the `data` folder: stop the container, copy the folder, start it again.

### Behind HTTPS

To reach the page from the internet, put it behind a reverse proxy, and list the proxy's address in
`TRUSTED_PROXIES` so sign-in counts each client on its own. With [Caddy](https://caddyserver.com):

```
smoketrace.example.com {
    reverse_proxy 127.0.0.1:8099
}
```

### Without Docker (Debian, Ubuntu)

```bash
sudo apt install git python3 fping mtr-tiny
sudo git clone https://github.com/ST-DEVPT/smoketrace /opt/smoketrace
sudo cp /opt/smoketrace/smoketrace.service /etc/systemd/system/
sudo systemctl edit smoketrace      # add [Service] and Environment=NAME=home lines
sudo systemctl daemon-reload && sudo systemctl enable --now smoketrace
```

The options are `Environment=NAME=value` lines in the service file. Settings in it take effect, and the unit's own
flags are not needed for them. The password goes in `/etc/smoketrace.env`, which only root can read, as
`PASSWORD=...`. To update, run `git pull` in `/opt/smoketrace` and restart the service.

## More

- [How it works](docs/how-it-works.md): reading the screen, the rounds, the API, the limits.
- [Moving from SmokePing](docs/smokeping.md): its config as it is, and its history.
- [SECURITY.md](SECURITY.md) and the [changelog](CHANGELOG.md).

## Development

```bash
python3 test_smoketrace.py      # parsers, routes, probes over loopback, sign-in, metrics, agents, alerts, editing
python3 smoketrace.py --demo    # the page against made-up data
python3 test_ui.py              # the page in Chromium against the demo: navigation, slowed answers, editing
python3 docs/screenshots.py     # regenerates the images in docs/ (needs Playwright)
```

CI runs the tests on Python 3.10 to 3.15, the demo end to end, the page in a real browser, a real round of fping,
TCP, DNS and mtr against the runner itself, an RRD import through rrdtool, and the image as shipped: a server and
an agent, each with only `NET_RAW`, probing for real.

<!-- demo.smoketrace.dev link goes here once the live demo exists -->

<p align="center"><sub>Made in Portugal 🇵🇹 by <a href="https://github.com/ST-DEVPT">ST-DEVPT</a> · tools for the homelab, built to be left alone.</sub></p>
