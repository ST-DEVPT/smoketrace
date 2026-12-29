# smoketrace on a NAS or a Proxmox container

smoketrace is a Docker stack (or a service on Debian and Ubuntu, see `install.sh`). Every NAS below runs Docker
through its own app menu, so the steps differ by vendor. The same rules apply everywhere:

- Use the repository's `docker-compose.yml` as it is, change only `PASSWORD`, and give the data folder a full path.
- The container needs `network_mode: host` (traceroutes must start at the real gateway) and `NET_RAW` only. No
  privileged mode, no Docker socket, no other capability.
- `PASSWORD` is required. The stack refuses to start without it.
- A `$` in a compose value is written `$$`; in `.env` put such a value in single quotes.

**Checked in CI:** the compose files parse with `docker compose config`, and the server refuses to start without `PASSWORD`. Nothing here has been run on a NAS.
**Not tested by us:** every vendor step below. Menu names change between releases; check them against your system.

## Data folder

`./data` is relative to a project folder you may not know about, and shared folders are rarely owned by root. Replace
it with a full path on the NAS, for example `/volume1/docker/smoketrace/data`. The container runs as root but without
`CAP_DAC_OVERRIDE`, so the folder must be writable by root in the container: if the log says it cannot open the
database, make the folder owned by root on the host (for example `chown root`), or use a folder the stack created itself.

## Synology (Container Manager)

Container Manager, then Project, then Create. Give the project a name, choose a folder for it, select "Create
docker-compose.yml" and paste the repository's file. Change `PASSWORD` and the data path.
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

Unraid needs the Compose Manager plugin to run a compose file. Without it, a template by hand with host networking,
the `NET_RAW` capability, and a data path such as `/mnt/user/appdata/smoketrace`. The repository has no Unraid template.
Not tested by us.

## Proxmox LXC

Docker inside an unprivileged LXC needs the container options `nesting` and `keyctl` turned on. Proxmox's own wiki
says that nesting exposes procfs and sysfs to the container, and recommends a virtual machine for Docker. The
alternative is to run `install.sh` inside a Debian or Ubuntu container, which runs smoketrace as a systemd service
without Docker. Not tested by us, either way.

## Checking it works

On the page, the server reports itself healthy and the Targets page shows the example targets after about a minute.
If the first target shows "Down" for a router address, change it on Targets to your own router.
