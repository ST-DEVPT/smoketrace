# Changelog

Versions follow [semantic versioning](https://semver.org).

## [0.18.0] - 2026-12-30

**Before you upgrade**

- `PASSWORD=change-me` (the sample value) stops the server at start. Set your own password in `docker-compose.yml`
  or `.env`. To run with the sample anyway, set `ALLOW_DEFAULT_PASSWORD=1`; the page then warns in the log.
- Everyone signs in once more. Sessions are now signed with a random key kept in the database, and sign-out really
  ends a session.
- The example compose files and the systemd unit bind to `127.0.0.1`. Existing compose files are unchanged, and the
  image still listens on every interface, so an existing install keeps its page on the network.
- A site cannot be called `all`. If `AGENTS` names one, rename it before you upgrade, or the server will not start.
- Sample tokens (any token starting `paste-`, from the example files) are refused for `AGENTS` and `TOKEN`.
- A SmokePing `Include` is read only from the config's own folder or from `/etc/smokeping`, `/config`,
  `/usr/local/etc/smokeping` and `/opt/smokeping`. An include elsewhere is skipped, with a line in the log.
- An agent no longer follows a redirect for its server address, because it would send its token to the new place.
  The log says where the server redirects; put that address in `SERVER`.
- `ALERT_COOLDOWN` is new (default `15m`, `0` turns it off): the least time between two alerts about one target.
  Going down and recovering are never held back by it.
- Route changes no longer count when a route is cut short by an outage, so counts of route changes (and of
  `smoketrace_route_changes_24h`) may differ from before the upgrade.
- SmokePing slaves that no target names probe nothing.

Agents may stay on their version: a 0.17 agent keeps pushing or being pulled. Updating an agent changes little: its
backlog is sent as compact JSON, and its first round waits for its first targets. The clock and database changes
are on the server and apply to every agent, old or new.

**New**

- **Evidence for your provider.** *Export* on a target's page makes a picture, a report to print, Markdown for a
  ticket, CSV and JSON from what was measured. Private addresses and each site's own address, place and note are left
  out unless you switch that off.
- **Add site.** The Sites page writes everything a new agent needs, with a random token made in the browser and shown
  once.
- **`install.sh`** sets up the server or an agent as a systemd service on Debian and Ubuntu, and updates it.
- **The first chart comes sooner.** A new collector stores its first pings before the traceroutes end, and the example
  targets watch this machine's own gateway instead of `192.168.1.1`.
- A Portainer template, a guide for NAS systems ([docs/nas.md](docs/nas.md)) and `docker-compose.bridge.yml` for
  looking around on macOS and Windows.

**Fixed, most serious first**

- **Sign-out works.** It is a form that posts to the server, and the session is refused from then on, also after a
  restart. Sign-in from another site is refused.
- **Sign-in is limited per address.** A wrong password costs a growing wait, up to 30 seconds (one second for an address
  on your own network). An IPv6 `/64` counts as one address. Behind a proxy, set `TRUSTED_PROXIES` to the proxy's network: its `X-Forwarded-For` and
  `X-Forwarded-Proto` headers are believed only from there.
- **Requests are bounded.** A connection that sends nothing is closed after 30 seconds. Each route has a limit
  on its body size, and a refused request is answered before its body is read. Viewers have
  a limit of their own that leaves room for agents, and one address holds at most 32 connections unless it is a
  trusted proxy. Several addresses together can still fill the server; an idle connection is closed after 30 seconds.
- **No token is sent to a redirect.** Requests that carry a token (agents, the updater) do not follow
  redirects, and their reads are bounded.
- **The page runs only its own scripts.** Its inline scripts are allowed by hash, and nothing else, so an injected
  script does not run.
- **Writes survive a busy database.** Writes retry when the database is locked
  (SQLite and MariaDB). Stopping with Ctrl-C or `SIGTERM` finishes the store in progress, waits up to 5 s for an alert
  being sent (a second signal ends that wait at once, without the checkpoint), and checkpoints the
  database. Old rows are pruned in the background, in short windows, not during a round. An upgrade of an old
  SQLite database is one transaction.
- **Alerts are steadier.** A status change is alerted when the last two stored rounds agree, so a single blip is
  not. After a restart an outage is not repeated. An alert is sent after its state is saved, so one still queued when
  the process is killed, or unsent when the 5 s stop ends, is not sent. Alerts go through one queue and one sender;
  Discord and ntfy text is cut to their limits; a `429` or a `5xx` answer gets up to three tries in all. A release
  is marked as alerted only once its alert is queued. A hop is blamed for loss only when the round lost pings.
- **Routes are not changed by outages.** A traceroute cut short, or an outage on the route, is not a route change.
  A rate-limited hop is blamed only when the round's pings were lost too.
- **One bad target does not blank the rest.** An unresolvable TCP or DNS name no longer stops the latency of every
  target, and a missing or stuck `fping` no longer loses the round's TCP and DNS numbers. A typo in `targets.ini` keeps the last good configuration running. A failing `fping` (no raw sockets)
  does not mark every ICMP target down.
- **Targets and SmokePing.** A target's edit is checked as a whole before it is saved; a warning above the critical
  loss is refused. SmokePing labels with brackets, `=` or long titles no longer break `targets.json` on the next
  start. Comments and line continuations in SmokePing's config no longer corrupt the node before them.
- **Names are plain text.** The page refuses control and right-to-left override characters in names; in files they
  become a space.
- **Route counts agree.** The board, Events, the chart and `/metrics` count the same route changes, also one right
  after a period begins.
- **IPv6 works.** `::1`, `[::1]` and `dns://[...]` are accepted, and `icmp6://` targets are measured over IPv6.
- **DNS probes** have one fixed deadline and unpredictable query ids.
- **The page on a phone and with a keyboard.** The chart and the heatmap scrub with a finger; the readout stays on
  the screen; a first tap on the heatmap shows it and the second opens the target. Target names are links in the
  table and the cards, focus survives the 60-second refresh, and Escape closes any open dialog. Cards show the
  board and range they were asked for, and large lists load in batches.
- **A faster overview.** Canvases are not redrawn from scratch on every frame.
- **Portuguese.** Decimal commas everywhere, singular forms where they are due, and the page's HTTP error
  messages in Portuguese. The server's own validation messages are still in English.
- **Boards read in chunks.** Boards, the overview and `/metrics` read the database in groups of targets, so `all` with
  many sites sends far fewer queries and never holds a whole site's history in memory. A stopped
  site's metrics keep only its status and last round.
- **Agents with a wrong clock.** An agent on this version whose clock is a round or more off has its rounds moved to the
  right time, and the log says by how much. A clock that once ran ahead no longer stops a pulled agent's rounds, and a
  round the server could not store is fetched again.
- **Grafana** shows *No data* when smoketrace is silent, not `0`.
- **systemd.** Settings written as `Environment=` lines in the unit now take effect. Before, the unit's own flags
  overrode them, so `DB`, `PORT`, `BIND` and `TARGETS` set that way were ignored; the shipped unit now uses
  `Environment=` lines only. Secrets go in `/etc/smoketrace.env`, read by root only.
- **Import from SmokePing (RRD).** History is imported at SmokePing's own step, and the board no longer shows gaps in
  it.
- **The image** is built with Alpine's latest security fixes, which its base image does not have yet (busybox, OpenSSL,
  SQLite).

## [0.17.0] - 2026-12-27

- **Hops have names.** The traceroute shows each public hop's reverse DNS name under its address (also in the
  problems list, the hop chart's tooltip and alerts), as asked in #10. The server looks them up in the background
  and keeps them for a day; agents need no change. Private and carrier-grade NAT addresses are never asked, since
  the server's own network would answer for an agent's. `RDNS=0` (or `ASN=0`) turns it off.

## [0.16.0] - 2026-11-10

- **Heatmap colours that hold without hue.** Warning, critical and down cells now step clearly in lightness in
  both themes (in the light theme warning and critical had almost the same lightness, so with red-green colour
  blindness they read as one). The cells, the table's history strips, the loss bars and their legends have their
  own colours for this; status text and icons keep theirs.
- **The page is locked to its own server**: a Content-Security-Policy (it loads and talks to this server only,
  nothing may frame it, forms post here only) and `Referrer-Policy: no-referrer`, on the page and the sign-in.

## [0.15.1] - 2026-11-08

- The image runs Python 3.15 (was 3.14); CI tests 3.10 to 3.15.
- CI actions updated: actions/setup-python 7.1.0, docker/login-action 4.7.0.

## [0.15.0] - 2026-10-24

- **New versions are announced.** Every 6 hours the server asks GitHub for the latest release. When it is newer,
  the sidebar says so (with a dot on the menu button on phones), with what changed and how to update, for the
  server and for every site; one alert goes out per version (Discord, ntfy, webhook), remembered across restarts;
  agents log it. `UPDATE_CHECK=0` turns the check off.
- **Update from the page.** With `UPDATE_URL` (the webhook or HTTP API of an updater you run, one that pulls the
  image and recreates the container) and `PASSWORD`, an **Update** button asks the updater, waits for the new
  version to answer and reloads the page. It updates the server; each site runs its own command. smoketrace is
  never given the Docker socket.
- **Every site's version** on the Sites page, marked when it is not on the server's (agents now say their
  version; older ones show none).
- **A review of the page in every style** (dark and light, English and Portuguese, 390, 768 and 1440 px), measured,
  not eyeballed, on the overview, a target, Targets with its form, Sites, the update dialog and the sign-in: no
  sideways scroll and no clipped text; every HTML text reaches 4.5:1 contrast (the light theme's secondary grey
  and the amber of warning text were 3.8 to 4.4; the amber of heatmap cells and icons stays as it was, so the
  cells still darken with severity); every control that stands alone is at least 24 px (table headers, Edit, the
  sidebar's buttons); "Sign out" no longer breaks over two lines; the update commands wrap instead of hiding
  their end; focus shows on every keyboard stop of the overview. Not measured: text drawn on the charts' canvas.

## [0.14.1] - 2026-10-24

A review of the whole project; what it found:

- **Fixed: `DEMO=1` deleted the real history.** The demo starts by deleting its database, and in the image `DB` is
  `/data/smoketrace.db`, so turning the demo on in an existing compose file wiped it (and, since 0.14.0, dropped
  every table of a MariaDB `DB`). The demo now keeps its own `demo.db` next to `DB`, refuses a MariaDB `DB`, and a
  test checks it can never pick the database `DB` names.
- **Fixed: an agent behind a proxy could lose every round.** 0.13.1 dropped any round answered 400, but a 400 may
  come from a proxy in front of the server (plain HTTP sent to an HTTPS port, a firewall) and then every round was
  thrown away. A round is dropped only when smoketrace itself refused it (its `bad round` answer, any version) or
  it is too large to ever pass; any other answer keeps it until the path is fixed.
- **Fixed: a pull agent's container was always "unhealthy".** Its health check built the address from `LISTEN`
  wrongly (`127.0.0.1:81000.0.0.0:8100`). CI now starts a pull agent and waits for Docker to call it healthy.
- **Fixed: `PINGS=1` broke every chart longer than a day** (a division by `PINGS - 1`).
- Errors inside a request are answered (500; 503 to an agent's push, which keeps that round and sends it again)
  instead of the connection being dropped; a trace whose row the daily prune already removed reads as empty.
- **All sites** lines its sites' heatmap cells up: a site's board made a cell earlier is made again.
- **Sign-in**: wrong passwords go one a second however many are sent at once, even all at the same moment (the
  rest are answered 429 at once, without a thread held for each).
- The image's one package, PyMySQL, is pinned by hash (`requirements.txt`, kept current by Dependabot), and a
  failed install fails the build.
- Docs: the compose files' pinned-version example and the `ASN=0` notes; SECURITY.md lists the Sites page, the
  outside lookups and MariaDB.

## [0.14.0] - 2026-10-24

- **MariaDB as the database, if you want it.** SQLite stays the default. `DB=mariadb://user:password@host:3306/name`
  (or `mysql://`, MySQL 8 too) keeps the history in MariaDB instead; the password can go in `DB_PASSWORD`.
  smoketrace makes its tables at the first start. [`docker-compose.mariadb.yml`](docker-compose.mariadb.yml)
  runs it with a MariaDB of its own. The image now carries PyMySQL for this; without Docker, `pip install PyMySQL`.
- **`--copy-from`** (`COPY_FROM`): one-off, copies another database's history into `DB`, SQLite to MariaDB or
  back; rows already there are kept.
- Rounds stored at the same moment from several sites retry when MariaDB reports a deadlock, and the daily
  clean-up of old rows runs apart from the round that triggers it.

## [0.13.1] - 2026-10-22

- **Fixed: one refused round stopped an agent for good.** The agent kept a round the server refused (HTTP 400)
  at the head of its queue and sent it again before any other, so every round after it piled up behind it
  ("push failed, 6 round(s) kept: HTTP Error 400"). It now drops a refused round, logs the server's reason, and
  sends the rest; a wrong token or a server error still keeps the rounds for later.
- **The server refuses less.** A target the agent is no longer given (removed, or its agent unticked, between
  the agent's fetch and its push) or one target's bad figures used to refuse the whole round. Now only that
  target's part is left out and logged; the round is kept. A round that is wrong as a whole (its time, its shape)
  is still refused, now with the reason in the answer.

## [0.13.0] - 2026-10-21

- **Sites page**: every site (this server and its agents) with its public address, the network and country that
  address is announced from, its last round and how many targets it probes. Type a place, a country, a provider
  or a note where what was found is wrong; what you type wins, everywhere the site is named. Editing needs
  `PASSWORD`, like the targets.
- **Where a site is, measured, not guessed.** 0.12 took a site's provider from the first hop of its traceroutes
  with an AS number, which is often the upstream, and its country from that AS's name, which is where the AS is
  registered. Each site now asks for its own public address once an hour (one DNS question to Google's name
  servers) and sends it with its rounds; the network, prefix and country come from Team Cymru's origin lookup of
  that address. A 0.12 agent sends no address: its push's own address is used when it is public. `ASN=0` turns
  the lookups off.
- **Charts no longer wait after a quiet spell.** A board nobody had looked at for 10 minutes was thrown away, so
  the next visitor waited for a new one (seconds for a week of 555 targets). It is now kept and shown at once, a
  fresh one is made behind it, and the page fetches that a few seconds later. The overview's first board is made
  when the server starts, and each board is compressed once for every viewer instead of once per request.
- **OK cells in the heatmap are a muted green** (and so are the OK stretches of the table's history strips), so
  a working target reads as working at a glance.

## [0.12.0] - 2026-10-21

- **Fixed: the heatmap's buttons stopped working.** A click on empty space in the page (between the controls, on the
  heatmap's header) was read as a click on a view button, because the page itself carried a `data-view` marker.
  The view became "dash", was saved, and from then on no view button was pressed and the heatmap's colour buttons
  did nothing; it survived reloads. The marker is renamed, a saved view must be heatmap, table or cards, and
  `test_ui.py` clicks empty space to keep it so. 1200 random clicks across the overview found nothing else.
- **The overview no longer waits on a new round.** Each round made the next visitor wait while the board was
  rebuilt: up to 15 s for a week of every site on 555 targets. The last board is now served at once while the new
  one is made behind it, and the boards someone looked at in the last 10 minutes are rebuilt right after each
  round (only those, so a view opened once does not cost CPU every round from then on).
- A target's page asks for its data and the other sites' together instead of one after the other.
- **Working targets are green again**: the status dot of an OK target, in the list, the heatmap rows and the cards.
- **Names as you write them**: host names may have capitals and `_` (`My_Host.lan`), and so may site names in
  `NAME` and `AGENTS` (`FS_OPO`). A host that starts with `-` is still refused.
- **Where each site is**: *Seen from* shows each site's country, and its provider in the tooltip, taken from its
  own traceroutes (the network of its first hop with an AS number). The same line heads each site's traceroute.
  Nothing is sent to an outside service.
- The probe timeout kill also works where there are no process groups (Windows, for development).

## [0.11.0] - 2026-10-21

- **Agents and servers no longer run out of processes.** In the image, Python was PID 1: each mtr killed for
  running too long left its helpers (mtr-packet, the child that looks up AS numbers) as zombies nobody reaped,
  until mtr could not fork, fping failed with "Resource temporarily unavailable" and every round stopped with
  "can't start new thread". `tini` is now PID 1 and reaps them, and a probe that times out is killed with its
  whole process group. CI checks that the containers run under tini with no zombies.
- **Every site's traceroute.** When a target's page compares sites (always with *All*), the traceroute panel
  shows each site's traceroute of the same moment, one under the other with the site's name, and *Latency by hop*
  draws one chart per site.

## [0.10.0] - 2026-10-21

- **Every site on one page.** With agents, *Seen from* starts with **All**, now the default: each target shows
  the status of the site where it is worst, with that site's latency and loss, and a heatmap cell is the worst any
  site saw. The problems say which site sees each one, the timeline says where each change happened, and a target's
  page shows its worst site with every site drawn on the chart. Picking *home*, *porto* or another site shows the
  targets from there only, as before; the choice is remembered.

## [0.9.0] - 2026-10-21

- **Edit a target where you see it.** With `PASSWORD` set, a target's page has an *Edit* button, the table and the
  cards have an *Edit* link on every row, and a group's page has *Add target* with the group filled in. The same form
  as on the Targets page opens over the page you are on; saving keeps you there, removing a target from its own page
  goes back to the overview.
- **New agents probe every target.** An agent no target names yet (one just added to `AGENTS`, or a SmokePing slave
  that no `slaves =` line mentions) is added to every target, including SmokePing targets that listed only other
  agents or none. `targets.json` now remembers the agents it has seen, so an agent you untick on a target stays off
  after a restart.
- **Pings and traceroutes on their own clocks**: `STEP` sets the time between rounds of pings (`3m`, wins over
  SmokePing's `step`) and `TRACE_STEP` the time between two traceroutes of a target (`15m`); each round traces its
  share. A target that starts losing pings is traced the next round out of turn, once: one that loses pings every
  round, like a router that rate-limits ICMP, is traced in its turn like the rest. Agents take both from the server.
  The start-up log and the overview's round line say both.
- **Navigation**: a group or *Overview* picked in the sidebar while on the Targets page now opens it; before, the
  address changed and the Targets page stayed.

## [0.8.0] - 2026-10-21

- **Edit targets on the page.** A *Targets* page lists every target by group, and with `PASSWORD` set you can add,
  change and remove them: group, name, address (`host`, `tcp://host:port`, `dns://server/name`), which sites probe
  it, and its own loss and latency limits. A bad field is pointed out where it is. A renamed or moved target keeps
  its id, so its history stays. Changes are probed from the next round and reach the agents on theirs.
  The page keeps the list in `targets.json` next to `targets.ini`; the first change copies the current targets
  there (from `targets.ini`, or from SmokePing's config with their agents and limits; SmokePing's agents, round
  length and pings still apply). Without `PASSWORD` the page is read-only.
- **The version** is shown in the corner of the page, linked to its release notes, and in the start-up log.
- **Simpler documentation**: install in three steps, a remote site in three steps, every option in one place
  (also commented in `docker-compose.yml` and `docker-compose.agent.yml`), and the common problems with their
  fixes. SmokePing and the inner workings moved to `docs/`.
- **Agents**: with the server's `AGENTS` line pasted on an agent instead of `TOKEN`, the agent takes its token
  from it and says so in the log; with no token at all, the error says where the token comes from.
- The systemd unit keeps its targets in `/var/lib/smoketrace`, where the page can write them.

## [0.7.0] - 2026-10-21

**Navigation fixed.** Moving around quickly could show the wrong data:

- A slow answer could paint over a newer one: a week-long overview arriving after you had gone back to 24 hours
  (the 24 h button pressed, a week of data shown), a target's 30 days after you had picked 3 hours, an earlier
  traceroute after a later click, a background refresh switching the source back. Each kind of request is now
  numbered and only the newest is shown.
- Back from a target returns to the overview where you left it: the page, the heatmap and the table scroll.
  <kbd>Esc</kbd> and the *Overview* link go back the same way instead of adding a history entry.
- The moment whose traceroute you picked is in the address (`#/t/<id>?at=<time>`): reload, back and forward and a
  shared link show that moment, and changing `at=` on the same target loads it.
- `test_ui.py` checks all of this in a real browser, with slowed answers; CI runs it.

**The look, reworked** (using the guidance of the *impeccable*, *taste*, *ui-ux-pro-max* and *no-ai-slop* skills):

- The line under the title states the finding for what you are looking at ("12 of 55 targets need attention. 9 of
  them lose packets at 100.70.42.1 (Regional Backbone)") with the link that shows only those; a target's page
  says what is true about it now ("Losing 30 % of pings for 49 min. Real loss starts at hop 5 …").
- One strip of counts is also the status filter; the separate status chips are gone, and zeros print in grey.
- What is fine is grey and only trouble has colour, in the heatmap, the table and the icons; no data is a dash,
  not a cell.
- The traceroute draws both routes as transit lines beside the hops: one line where they share a router, two
  where they part, a red station where real loss starts. The "before" column shows only when the hops differ, and
  the table fits its column on a laptop and on a phone.
- The median is the one line in colour on the chart; app-sized type (32 px title, 32 px figures); drawn icons
  instead of text arrows and triangles; themed selection and scrollbars; a refresh button next to "Updated";
  loading shows the layout with grey bars; losing the connection is a quiet notice that says how old the figures
  are, not a red band.
- Copy rewritten to say the fact first, without colon reveals or closing aphorisms.

## [0.6.0] - 2026-10-20

Hundreds of targets, measured on 555 with a week of history:

- **Less CPU for traceroutes.** At most 16 mtr run at once (`TRACE_PARALLEL`, was up to 64): each one's raw
  socket receives every ICMP reply of all the others, so their CPU grew with the square of how many ran
  together. When the targets do not all fit in a round, each is traced in turn every few rounds, and a target
  that lost packets is traced the next round as well. Route-change alerts count new traces only.
- **The dashboard is computed once per round**, not every 20 seconds per viewer, and so is `/metrics` however
  often it is scraped. Computing it is faster too: 24 hours went from 7 s to 0.6 s, a week from 26 s to 2.5 s,
  `/metrics` from 4.6 s to 0.7 s. Routes are kept in a narrow table of their own, so reading a week of routes no
  longer reads (and parses) every traceroute.
- **Storing a round** went from 1.8 s to under 0.3 s: old rows are removed target by target along the
  primary key, and the full sweep for removed targets runs once a day.
- **The table view** adds rows as they scroll into view (it took ~300 ms to draw 555 rows on every refresh),
  and a refresh keeps the table's scroll position.
- **Fixed**: a view choice saved by an older version (`view` in the browser's storage) drew the heatmap of the
  group shown before instead of the current one. Saved choices are now checked.
- Upgrading adds two tables; traces already stored get their route in the background after the start (about
  half a minute per million traces).

## [0.5.0] - 2026-10-20

- **A dashboard for many targets.** The overview is organised by your groups (SmokePing's tree or the sections of
  `targets.ini`), shown as a tree on the left with counts; picking a group scopes the whole page to it.
- **Readouts** for what is in view: how many are OK, down and degraded, the median latency with its trend, the
  worst loss and the route changes. Down, degraded, worst loss and route changes are filters.
- **Filters that stack**: status, probe, "route changed" and a search over names, groups and addresses (`/`),
  with sorting by severity, latency, loss, jitter, how far above usual, or route changes. They live in the URL,
  so a filtered view can be shared or bookmarked.
- **Three views of the same list**: a heatmap (one row per target, coloured by status, latency against the
  target's usual, or loss; groups fold into one row; hover for the numbers, click for that moment's traceroute),
  a sortable table with a history strip, and cards with a small chart each.
- **Needs attention**: every problem with how long it has lasted, the hop where loss starts or where the trace
  stops, and what the other sites see. Targets that lose packets at the same hop are grouped first ("one cause
  is likelier than many"), and problems seen from one site only point at that site.
- **A timeline** of status changes, route changes and agents going quiet; each entry opens that moment.
- Each target's page adds its own events and, with several sites, their medians on the same chart
  (*Compare sites*).
- A new look, shared with rack-fan-control: warm greys, Archivo and IBM Plex Mono (bundled, no outside
  requests), dark and light following the system; the sign-in page matches.
- `/api/board`, `/api/minis` and `/api/compare` serve the dashboard; answers over 1.4 KB are gzip-compressed.
- `LOSS_WARN` defaults to 10 % (two of 20 pings) instead of 5 %, so a single lost ping no longer warns.
- The demo has a fleet of 55 targets across sites and clouds, with a shared-hop outage to find.

## [0.4.2] - 2026-10-19

- **Traceroutes for many targets**: the number of mtr running at once grows with the targets (8 up to 64) so
  every trace of a round fits in the step; with 8, 555 targets took about 15 minutes a round and nothing was
  stored until it ended.

## [0.4.1] - 2026-10-19

- **Many targets**: fping's timeout grows with the number of ICMP targets (at `-i10` every packet waits 10 ms,
  so 640 hosts at 20 pings need over two minutes) and stays below the step; before, any config past ~300 hosts
  hit a fixed 90 s timeout and every round came back as 100% loss.

## [0.4.0] - 2026-10-19

- **Alerts** on Discord, ntfy or any webhook, when a target's status or its route changes and holds for two
  rounds, when it recovers, and when an agent stops or starts sending rounds. Each alert says what you would look
  up first: the median and loss, the hop where real loss starts (with its AS), where the traceroute stops, the
  AS path before and after, what the other sites see, and a link to the target (`PUBLIC_URL`).
- **TCP and DNS probes**: `tcp://host:port` times a TCP connection (for hosts that drop ICMP) and traces over
  that port; `dns://server/name` times a DNS server's answer and traces over TCP 53. SmokePing's `TCPPing`
  (`port`) and `DNS` (`lookup`) targets are now probed too.
- **AS and operator of every hop** (mtr `-z`, names from Team Cymru, looked up once and kept), in the traceroute
  table, an "AS path changed" note and the alerts. `ASN=0` turns it off.
- **Prometheus**: `/metrics` with median, loss, jitter, status, route changes and the last round, per target and
  source (`METRICS_TOKEN`); `docs/grafana.json` is a dashboard to import.
- **Sign-in**: `PASSWORD` protects the dashboard and its API with a signed, HttpOnly session cookie.
- **Agents the server pulls from**: `LISTEN` on the agent and `name=token@http://agent:8100` in `AGENTS` (or
  `url =` under a SmokePing slave), for sites the server can reach but that cannot reach the server.
  Rounds are dropped from the agent only once the server has acknowledged them.
- **SmokePing's history**: `--import-rrd` copies up to 30 days from SmokePing's RRD files (master and slaves).
- **Per-target limits**: `loss_warn`, `loss_crit` and `latency_warn` in SmokePing's config, inherited down the
  tree; `LOSS_WARN` and `LOSS_CRIT` for the defaults.
- **SmokePing's config from another container**: `SMOKEPING_CONFIG` may be a folder (a `config` file, or the split
  files of Debian and linuxserver/smokeping); absolute paths such as `@include /config/target/dns.conf` are found
  in the mounted folder; an include that cannot be found is logged and skipped instead of stopping the start.
- Imported hourly history draws as a continuous line; the image runs Python 3.14.

## [0.3.0] - 2026-10-19

- **Reads SmokePing's config**: point `SMOKEPING_CONFIG` at it and smoketrace takes the targets from
  `*** Targets ***` (the `+`/`++` tree becomes the groups, `menu` or `title` the names), follows `@include`,
  inherits `probe`, `slaves` and `nomasterpoll` the way SmokePing does, and uses `step` and `pings` from
  `*** Database ***`. Targets on a probe other than FPing (DNS, Curl, TCPPing…) and multi-host graphs are listed
  in the log and left out.
- **SmokePing's slaves are the agents**: the names in `*** Slaves ***` with their secrets from the `secrets` file.
  Start an agent with the slave's secret as its `TOKEN`; it probes only the targets whose `slaves` name it, with
  the primary's step and pings. `nomasterpoll = yes` leaves a target to the agents. `AGENTS` still works and
  wins over the secrets file.
- **Config changes without a restart**: the primary re-reads its config (every included file and the secrets)
  when one changes, before the next round, and the agents follow on their next round. A broken edit is logged
  and the last good config stays.
- The overview lists, for each source, only the targets it probes.

## [0.2.0] - 2026-10-19

- **Docker**: a multi-arch image (`ghcr.io/st-devpt/smoketrace`, amd64 and arm64) and a compose file. The
  container gets `NET_RAW` and nothing else, a read-only root and no-new-privileges, and uses the host's network
  so traceroutes start at your real gateway. The first start writes an example `data/targets.ini`.
- **Remote agents**: the same image, started with `SERVER` and `TOKEN`, probes the server's targets from another
  site and pushes every round; while the server is unreachable it keeps up to a day of rounds. The server lists
  its agents in `AGENTS` (`name=token`), checks every pushed round field by field, and keeps each source apart.
- **Seen from**: the dashboard switches between the server's own probe and each agent, and the overview shows
  how every source sees every target, so "down for everyone" and "down from one site" look different.
- **English and Portuguese**: the dashboard follows the browser's language, with a switch in the header;
  messages, files and the demo are in English.
- Every option can be set with an environment variable (`TARGETS`, `DB`, `BIND`, `PORT`, `NAME`, `AGENTS`,
  `SERVER`, `TOKEN`, `DEMO`).
- Databases from 0.1.0 are upgraded on start: their data becomes the server's own source (`NAME`).

## [0.1.0] - 2026-10-19

First release.

- **Latency the SmokePing way**: 20 pings to every target every five minutes with fping, with SmokePing's own
  flags; the median, the loss, the jitter, and the smoke of all 20 replies.
- **A traceroute every round**: an mtr to every target, in the same minutes as the pings, so the route and the
  latency always describe the same window.
- **Route changes on the chart**: every path gets a letter for the target's whole history; a route strip under
  the chart and a line at every change, through latency and loss.
- **Traceroute diff**: click any moment for its traceroute against the previous route or the previous round,
  hop by hop, with the latency difference and the destination's.
- **Rate-limit or real loss**: loss that stops at a hop is tagged rate-limit; loss that lasts to the
  destination is marked where it starts; a target that stops answering says which hop answered last.
- **Overview**: every target with its status by shape and label, latency, jitter, loss, a 24-hour sparkline and
  its route changes; filters, search, dark and light, phone.
- **Demo mode** with a week of synthetic data, and a hardened systemd unit.
