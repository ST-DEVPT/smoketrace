# smoketrace on a NAS, in Portainer, or in a Proxmox container

**First: the page listens on this computer only.** `docker-compose.yml` sets `BIND` to `127.0.0.1` unless you say
otherwise, so on a NAS nobody else can open the page. Set `BIND=0.0.0.0` in the app's environment (or in `.env`).
The Portainer template below already sets it.

smoketrace is a Docker stack (or a service on Debian and Ubuntu, see `install.sh`). Every NAS below runs Docker
through its own app menu, so the steps differ by vendor. The same rules apply everywhere:

- Use the repository's `docker-compose.yml` as it is. Change `PASSWORD` (required: the stack refuses to start
  without it) and `BIND`, and give the data folder a full path.
- The container needs `network_mode: host` (traceroutes must start at the real gateway) and `NET_RAW` only. No
  privileged mode, no Docker socket, no other capability.
- A `$` in a compose value is written `$$`; in `.env` put such a value in single quotes.
- **If an app has no `.env` file:** replace the expression `${PASSWORD:?...}` with your password, `${BIND:-127.0.0.1}`
  with `0.0.0.0`, and `${TZ:-UTC}` with `UTC`, so the environment reads `PASSWORD: your-password`.

**Checked in CI:** the compose files parse with `docker compose config`, the default `BIND` is `127.0.0.1` and
`BIND=0.0.0.0` changes it, and the server refuses to start without `PASSWORD`. Nothing here has been run on a NAS.
Every vendor step below is **not tested by us**. Menu names change between releases; check them on your system.

## Data folder

`./data` is relative to a project folder you may not know about, and shared folders are rarely owned by root. Replace
it with a full path on the NAS, for example `/volume1/docker/smoketrace/data`. The container runs as root but without
`CAP_DAC_OVERRIDE`, so the folder must be writable by root in the container: if the log says it cannot open the
database, make the folder owned by root on the host (for example `chown root`), or use a folder the stack created itself.

## Portainer (stack)

Portainer can deploy the stack from the repository with `portainer-template.json`, or you can paste the compose file.
The template asks for `PASSWORD` and sets `BIND` to `0.0.0.0`, so the page is reachable from your network.
Not tested by us.

## Synology (Container Manager)

Container Manager, then Project, then Create. Give the project a name, choose a folder for it, select "Create
docker-compose.yml" and paste the repository's file. Change `PASSWORD`, `BIND` and the data path.
Not tested by us.

## QNAP (Container Station)

Container Station, then Applications, then Create, and paste the compose file. Use a path under a shared folder for
`data`, such as `/share/Container/smoketrace/data`.
Not tested by us.

## TrueNAS SCALE

Apps, then Discover (or Custom App), then "Install via YAML", and paste the compose file. TrueNAS SCALE takes
compose content in this form. Use a dataset path such as `/mnt/<pool>/smoketrace/data`.
Not tested by us.

## Unraid

Unraid needs the Compose Manager plugin to run a compose file. Without it, add a container by hand, or save this
template as an XML file under `/boot/config/plugins/dockerMan/templates-user/` and pick it in Docker, Add Container.
The repository has no Unraid template; this one is an example.
Not tested by us.

```xml
<?xml version="1.0"?>
<Container version="2">
  <Name>smoketrace</Name>
  <Repository>ghcr.io/st-devpt/smoketrace:latest</Repository>
  <Network>host</Network>
  <Privileged>false</Privileged>
  <Support>https://github.com/ST-DEVPT/smoketrace</Support>
  <Overview>Network path and latency monitoring: pings and traceroutes to your targets, with history and alerts.</Overview>
  <Category>Tools:Network</Category>
  <WebUI>http://[IP]:[PORT:8099]/</WebUI>
  <ExtraParams>--read-only --cap-drop=ALL --cap-add=NET_RAW --security-opt=no-new-privileges:true --pids-limit=2048</ExtraParams>
  <PostArgs/>
  <Requires>Set PASSWORD before starting.</Requires>
  <Config Name="Data folder" Target="/data" Default="/mnt/user/appdata/smoketrace" Mode="rw" Description="The database and your targets. Back this folder up." Type="Path" Display="always" Required="true" Mask="false">/mnt/user/appdata/smoketrace</Config>
  <Config Name="PASSWORD" Target="PASSWORD" Default="" Mode="" Description="Sign-in for the page and its API. Required." Type="Variable" Display="always" Required="true" Mask="true"></Config>
  <Config Name="BIND" Target="BIND" Default="0.0.0.0" Mode="" Description="0.0.0.0 opens the page to your network; 127.0.0.1 is this server only." Type="Variable" Display="always" Required="false" Mask="false">0.0.0.0</Config>
  <Config Name="Time zone" Target="TZ" Default="UTC" Mode="" Description="Time zone for the logs, for example Europe/Lisbon." Type="Variable" Display="advanced" Required="false" Mask="false">UTC</Config>
</Container>
```

## Proxmox LXC

Docker inside an unprivileged LXC needs the container options `nesting` and `keyctl` turned on. Proxmox's own wiki
says that nesting exposes procfs and sysfs to the container, and recommends a virtual machine for Docker.
An unprivileged container already has NET_RAW inside its own namespace, and `lxc.cap.keep` would drop every
capability not listed, so do not set it to `net_raw` alone.
The alternative is to run `install.sh` inside a Debian or Ubuntu container, which runs smoketrace as a systemd service
without Docker. Not tested by us, either way.

## Checking it works

Open the page from another machine, sign in, and check the Targets page. The example targets use this machine's
default gateway as the router when it is a private address (typical on a NAS or a home LAN); on a public address, such as a
VPS, the router line is left out. If the router shows "Down" and the address is not the one you expect, correct it
on the Targets page.
