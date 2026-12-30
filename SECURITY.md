# Security

smoketrace shows your targets, their addresses, the routes to them and their history. Without `PASSWORD`, anyone
who can reach the page sees all of it, and the Targets and Sites pages are read-only. Set a password, keep the page
off the open internet, or put it behind HTTPS and a sign-in of your own.

## Sign-in and sessions

- `PASSWORD=change-me`, the sample value from the example files, stops the server at start. `ALLOW_DEFAULT_PASSWORD=1`
  serves it anyway, with a warning in the log.
- A session is a cookie that is `HttpOnly` and `SameSite=Strict`, and `Secure` when the request came through an HTTPS
  proxy. It is valid 30 days. Its signature key is derived from `PASSWORD` and a random key kept in the database, so
  a copied cookie cannot be checked for the password offline. Changing `PASSWORD` ends every session.
- Sign-out is a `POST` to `/logout`. It revokes that one session, and the revocation is kept in the database, so
  it holds across restarts until the session would have expired. A `GET` to `/logout` does nothing.
- A sign-in request from another site (`Sec-Fetch-Site: cross-site`) is refused.
- The limit is per address, not global. Each address (an IPv6 `/64` counts as one, since it is one customer's
  network) has its own count of wrong passwords. A wrong password is answered after one second, and the wait grows
  for each further wrong password from that address: one second for the first five, then doubling, to 30 seconds at
  most. An address on a private network that is not a trusted proxy (a host on your LAN, or a Docker bridge without
  `TRUSTED_PROXIES`) is not doubled: it waits one second after each wrong password, so a LAN guesser can try one
  password a second without end. Use a long password. While an address is in its wait, its sign-ins are answered
  `429` without being checked. Other addresses are not held up.
- With `PASSWORD` set, `/metrics` answers only to `METRICS_TOKEN` sent as a bearer token; without `METRICS_TOKEN` it
  answers nothing. Without `PASSWORD`, it is open, as the whole page is.

## Proxies

- `TRUSTED_PROXIES` lists the networks of the reverse proxies you run (default `127.0.0.1/32,::1/128`). Only a
  request from one of them has its `X-Forwarded-For` read, and the address is taken from the right, because the
  leftmost value is what a client can forge.
- `X-Forwarded-Proto` is believed from loopback, from a private network (a Docker bridge) and from the trusted
  proxies. Anyone else's header is ignored.
- A proxy that is not trusted but sends `X-Forwarded-For` makes every one of its clients count as one address for
  sign-in, and the log says so once. Add its address to `TRUSTED_PROXIES`.

## Limits on the HTTP server

- A connection that sends nothing for 30 seconds is closed.
- Request bodies have a size limit per route: sign-in 4 KB, the Update call 4 KB, the Targets and Sites pages 64 KB.
  A pushed round may be 8 MB. A refused request is answered before its body is read, and the server then reads at
  most 5 seconds and 4 MB of what is left, so a sender cannot hold a thread.
- One address holds at most 32 connections, unless it is a trusted proxy. Viewers share a pool of 96 request slots,
  and a busy page does not hold back an agent's push. The server has 128 connection slots for everyone, though, and
  idle connections take them too: four addresses holding 32 each make the server refuse new connections, agents
  included, until those close or time out (30 seconds of silence). A viewer's request body must arrive within 5
  seconds, an agent's push within 60.
- Edits to targets and sites must be sent as `application/json`, which a form on another site cannot send, and only
  while signed in. Every field is checked as a target from a file is checked, and the list is written whole.
- Host names that could be read as a command-line option are refused, wherever the target comes from.

## Agents

- An agent authenticates with a token of at least 16 characters, compared in constant time. The sample tokens from
  the example files (starting `paste-`) are refused. Secrets taken from SmokePing's secrets file are accepted as
  they are, with a warning when they are shorter.
- A pushed round is rebuilt from known fields only: targets the server has, numbers in range, hop addresses that
  are IP addresses.
- The token travels with every round, so over the internet put the server behind HTTPS or a VPN.
- A token is never sent to a redirect. A server that redirects is not followed; the log says where it points.

## Files and the SmokePing import

- An `Include` in SmokePing's config is read only if it resolves to a regular file, at most 4 MB, under the config's
  own folder or under `/etc/smokeping`, `/config`, `/usr/local/etc/smokeping` or `/opt/smokeping`. Other paths, such
  as `/etc/passwd` or `/dev/zero`, are refused with a line in the log. The main config path itself is not restricted.
- The same rule applies to a secrets file.

## The page

- The page is sent with a Content-Security-Policy. It loads and talks to this server only, nothing may frame it, its
  forms post here only, and its scripts run only if their SHA-256 hash is in the policy. Styles may be inline.
- `Referrer-Policy: no-referrer` on the page and the sign-in.
- Names from targets, agents and AS records are escaped before they reach the page.

## Alerts and the updater

- Alerts go to the channels you configure. An alert that fails with `429` or `5xx` is tried up to three times in all,
  waiting for `Retry-After` (at most 60 seconds, 5 seconds when it is absent). Text is cut to each channel's limit.
- `UPDATE_URL` is called with `UPDATE_TOKEN` as a bearer token, and never follows a redirect. The Update button needs
  `PASSWORD` and a sign-in, since it restarts the server. smoketrace is never given the Docker socket.

## What leaves the server

This is the complete list. Nothing else is sent anywhere.

1. **Probes**: pings, TCP connections, DNS queries and traceroutes to the addresses in your targets, from the server
   and from every agent. On first start the example targets are Cloudflare, Google and Quad9 (`1.1.1.1`,
   `8.8.8.8`, `9.9.9.9`), and this machine's default gateway when that is a private
   address.
2. **Name resolution** for targets written as names, through the server's resolver.
3. **Public address** (ASN on): once an hour, each server and agent asks Google's name server
   (`o-o.myaddr.l.google.com`, one DNS question) for the address it is seen from.
4. **Networks and countries** (ASN on): the network of each hop and site address, and their AS names, are asked of
   Team Cymru over DNS (`origin.asn.cymru.com`, `asn.cymru.com`). `mtr` asks the same for the hops it traces.
   If `/etc/resolv.conf` names no resolver, smoketrace asks `1.1.1.1`.
5. **Reverse DNS** (RDNS on, the default): the names of public hop addresses are asked of the server's resolver.
   Private and carrier-grade NAT addresses are never asked. `RDNS=0` turns this off; `ASN=0` turns it off as well.
6. **Release check** (`UPDATE_CHECK`, on by default): every 6 hours the server asks the GitHub API for the latest
   release, without any token. `UPDATE_CHECK=0` turns this off. Agents never ask.
7. **Alerts**: to the Discord, ntfy and webhook addresses you set.
8. **Updater**: to `UPDATE_URL` when you press Update.
9. **Agents**: an agent pushes its rounds to `SERVER`; with `AGENTS` written as `url`, the server pulls from the agent.

The page loads no fonts, scripts or styles from anywhere else: its fonts are in the image.

## Containers and the host

- The image runs with one capability, `NET_RAW`, which fping and mtr need for ICMP, a read-only root filesystem and
  `no-new-privileges`. The compose files drop every other capability.
- The image listens on every interface (`BIND=0.0.0.0`), since a port mapping needs that. The example compose files
  and the systemd unit bind to `127.0.0.1`, so the page answers on the host only until you set `BIND=0.0.0.0`. Set a
  password before you do. The Portainer template sets `0.0.0.0` and asks for the password.
- Outside Docker, smoketrace listens on `127.0.0.1` unless `BIND` says otherwise.
- The systemd unit runs as a dynamic, unprivileged user with the same single capability. Its secrets are read from
  `/etc/smoketrace.env`, which only root may read.
- The image installs one Python package for MariaDB, PyMySQL, pinned by hash in `requirements.txt`. The base image is
  pinned by digest.

## Limits

- Sign-in is protected by delays, not by a lock-out or a second factor. A strong password matters.
- The session key is kept in the database. Whoever can read the database can read the key.
- Agent tokens and alert addresses are stored in plain text in the configuration you write.
- The MariaDB and Docker paths are tested in CI only; the rest runs in the test suite on every change.

## Reporting a vulnerability

Please use [private vulnerability reporting](https://github.com/ST-DEVPT/smoketrace/security/advisories/new)
rather than a public issue.
