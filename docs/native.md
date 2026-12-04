# Installing Parallax natively

Parallax can run on the host as a systemd service instead of in rootful
Docker. The service runs as its own unprivileged user, `parallax`, and holds
only two capabilities: `CAP_NET_ADMIN` (wg0, nftables, routes) and
`CAP_NET_BIND_SERVICE` (DNS on port 53). Everything else about the host is
sandboxed away. [ADR 0013](adr/0013-native-install.md) explains the choices.

Parallax runs on Linux only: it needs nftables, kernel WireGuard, `ip` and
systemd. On Windows or macOS, run it in a Linux VM or on a small Linux box
such as a Raspberry Pi.

The host-side setup in [setup.md](setup.md) applies here too: the router's
port forward, a host firewall, the endpoint, grants and certificates (and
router static routes if you opt out of masquerade). The package does two of
setup.md's steps for you, the `wireguard` module and `ip_forward`. This page
covers what differs from Docker.

## Install

Packages and static binaries for x86_64 and aarch64 are on the
[releases page](https://github.com/parallax-vpn/parallax-server/releases), with a
`SHA256SUMS` file. To check a download was built by this repository's CI
(needs the GitHub CLI; [releasing.md](releasing.md)):

```sh
gh attestation verify parallax_<version>-1_amd64.deb --repo parallax-vpn/parallax-server
```

**Debian, Ubuntu:**

```sh
sudo apt install ./parallax_<version>-1_amd64.deb
```

**Arch (prebuilt package from GitHub Releases):**

```sh
sudo pacman -U parallax-<version>-1-x86_64.pkg.tar.zst
```

**Arch (AUR `PKGBUILD`, `parallax-bin`):**

`packaging/aur/parallax-bin/` ships a `PKGBUILD` that installs the same static
release binary, systemd units, sysusers/tmpfiles/sysctl configs and license
files (with licenses placed under `/usr/share/licenses/parallax-bin/`). Its
`sha256sums*` arrays are populated from each release's `SHA256SUMS` once
published ([releasing.md](releasing.md)). Build and install it with `makepkg`
(or your AUR helper once published):

```sh
cd packaging/aur/parallax-bin
makepkg -si
```

Each package installs:

| Path | What |
|---|---|
| `/usr/bin/parallax` | the binary (static, musl) |
| `/usr/lib/systemd/system/parallax.service` | the service |
| `/usr/lib/systemd/system/parallax-tailscaled.service` | Parallax's own subnet router, for Tailscale peers (below) |
| `/usr/share/parallax/tailscaled.json` | its start-up settings: stopped, no routes (below) |
| `/usr/lib/sysusers.d/parallax.conf` | the `parallax` system user: no shell, no login |
| `/usr/lib/tmpfiles.d/parallax.conf` | `/etc/parallax`, mode 0700, owned by `parallax` |
| `/usr/lib/modules-load.d/parallax.conf` | loads `wireguard` at boot |
| `/usr/lib/sysctl.d/90-parallax.conf` | `net.ipv4.ip_forward = 1` |
| `/usr/share/doc/parallax/parallax.toml.example` | the example configuration |

Installing creates the user and `/etc/parallax`, loads the module and turns
on forwarding right away, so no reboot is needed. The service is installed
but **not enabled**: it has nothing to run until it has a configuration.

It depends on `nftables`, `wireguard-tools` and `iproute2`. `iptables` and
`ipset` are optional, only for `backend = "iptables-nft"`, and `tailscale`
only for Tailscale peers.

**Static binary, any distribution:** install the binary and the files under
`packaging/` at the paths above, then do what a package does:

```sh
sudo install -m 0755 parallax /usr/bin/parallax
sudo install -m 0644 packaging/systemd/parallax.service /usr/lib/systemd/system/
sudo install -m 0644 packaging/systemd/parallax-tailscaled.service /usr/lib/systemd/system/
sudo install -D -m 0644 packaging/tailscale/tailscaled.json /usr/share/parallax/tailscaled.json
sudo install -m 0644 packaging/sysusers.d/parallax.conf /usr/lib/sysusers.d/
sudo install -m 0644 packaging/tmpfiles.d/parallax.conf /usr/lib/tmpfiles.d/
sudo install -m 0644 packaging/modules-load.d/parallax.conf /usr/lib/modules-load.d/
sudo install -m 0644 packaging/sysctl.d/90-parallax.conf /usr/lib/sysctl.d/
sudo systemd-sysusers parallax.conf
sudo systemd-tmpfiles --create parallax.conf
sudo systemctl daemon-reload
sudo systemctl restart systemd-sysctl systemd-modules-load   # ip_forward and wireguard now
```

## First start

Put the configuration at `/etc/parallax/parallax.toml`, readable only by the
service. It can hold private and preshared keys:

```sh
sudo install -m 0600 -o parallax -g parallax my-parallax.toml /etc/parallax/parallax.toml
sudo systemctl enable --now parallax
sudo parallax status
```

Before it starts the daemon, the service:

1. imports `parallax.toml` into the database
   (`/var/lib/parallax/parallax.db`), but only if the database is empty;
2. runs `parallax doctor` and refuses to start if a check fails;
3. creates the server key (`/etc/parallax/wg-server.key`) if there isn't
   one, and records its public key in the configuration.

Then `parallax daemon` applies the configuration, brings up `wg0` and starts
the DNS server and the HTTPS proxy. `systemctl start` returns once that has
worked, or fails if it hasn't. The journal shows what went wrong, including
`doctor`'s report from before the daemon started:

```sh
sudo journalctl -u parallax
```

After the first import the database is the configuration. Unlike in Docker,
`parallax.toml` isn't renamed: the unit only imports it. It's ignored from
then on, so delete it once the service runs. Change the configuration
with `sudo parallax config edit` (see setup.md, "Editing the configuration").

Then set the backup passphrase and keep it in your password manager:

```sh
sudo parallax backup passphrase --generate
```

Stopping the service (`sudo systemctl stop parallax`) removes what it set
up: the firewall table (on iptables-nft, its `PARALLAX_*` chains and ipsets),
its rules in Docker's `DOCKER-USER` chain, and `wg0`. Before that, its own
subnet router stops advertising its routes; if that fails, the firewall and
`wg0` stay up, and the log says why. `parallax-tailscaled`, once enabled,
starts, stops and restarts with it. `sudo systemctl reload parallax` re-applies, like SIGHUP in
Docker. Every saved change applies anyway.

## The iptables-nft backend

The service's two capabilities cover the default `nftables` backend. With
`backend = "iptables-nft"` it needs `CAP_NET_RAW` too: `iptables-restore`
looks up the ipsets its rules match through a raw socket, and fails with
"Can't open socket to ipset" without it. `parallax doctor` checks for it, so
the service won't start until it's there. Add it with a drop-in of its own,
which keeps the packaged unit as it is across upgrades:

```sh
sudo mkdir -p /etc/systemd/system/parallax.service.d
printf '[Service]\nCapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n' \
  | sudo tee /etc/systemd/system/parallax.service.d/iptables-nft.conf
sudo systemctl daemon-reload
sudo systemctl restart parallax
```

Both lines add to the unit's own, so the service then holds three
capabilities. Going back to `nftables`, remove just that file, then
`daemon-reload` and restart again. (`systemctl revert` would also remove any
other overrides you made.)

The backend also needs the nf_tables variant of `iptables`, which
`parallax doctor` checks. The legacy one writes other tables, and its lock
in `/run` is read-only to the service. On Debian and Ubuntu:
`sudo update-alternatives --set iptables /usr/sbin/iptables-nft`.

## Running `parallax` commands

Run the CLI as root: `sudo parallax <command>`. While the service runs,
whatever reads or changes the configuration goes through its socket
(`/run/parallax/parallax.sock`, which only `parallax` and root can open), so
the daemon holds the database and applies each change as it's saved.
`sudo parallax doctor` checks the host as root, with the configuration from
the daemon. There's no `parallax` group. Opening the CLI to
another user would hand them the gateway. Files the configuration names
(the server key, the backup passphrase) are written as `parallax`, even
under `sudo`: root never writes where only the service's configuration
says to.

When the service isn't running, root refuses commands that would open the
database itself:

```
/var/lib/parallax/parallax.db belongs to user 'parallax', and no daemon answers on /run/parallax/parallax.sock. ...
```

Root would leave files there (the database's `-wal` and `.db-log`) that the
service can't open afterwards. Start the service, or run the command as the
service's user: `sudo -u parallax parallax ...`. Before the first start
nothing of the service's exists yet, so root may restore a backup then
(below). The service takes ownership of `/var/lib/parallax` when it starts.

## Certificates for proxied services

The service reads certificates from `server.proxy.certificates` as the
`parallax` user. certbot keeps `/etc/letsencrypt/live` and `archive`
readable by root only, so point Parallax at a copy that root owns and the
service may only read, and set
`server.proxy.certificates = "/etc/parallax-certs"`. Not under
`/etc/parallax`: the service owns that directory, and a hook running as root
mustn't write anywhere the service could redirect it. A certbot deploy hook
keeps the copy current. It runs after every renewal, as root. Copy only the
certificates Parallax should hold:

```sh
#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/parallax (mode 0755)
set -eu
name=$(basename "$RENEWED_LINEAGE")
case "$name" in
    immich.mydomain.com) ;;   # the hostnames Parallax proxies
    *) exit 0 ;;
esac
dest=/etc/parallax-certs/$name
install -d -m 0750 -o root -g parallax /etc/parallax-certs "$dest"
install -m 0640 -o root -g parallax \
    "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" "$dest/"
```

Run it once by hand for the first copy:
`sudo env RENEWED_LINEAGE=/etc/letsencrypt/live/immich.mydomain.com /etc/letsencrypt/renewal-hooks/deploy/parallax`.
The proxy picks up renewed files within a minute.

## Backups and restores

Backups work as described in [backup.md](backup.md). Use `sudo parallax ...`
where that page uses `docker compose exec parallax parallax ...`. They go to
`/var/lib/parallax/backups`. Copy them off the machine too.

The service can't see `/home`, `/root`, `/tmp` or `/var/tmp`. To restore
while it runs, put the backup in the backup directory first:

```sh
sudo -u parallax install -d -m 0700 /var/lib/parallax/backups
sudo -u parallax sh -c 'umask 077 && cat > /var/lib/parallax/backups/parallax-backup-20261124T153000Z.tar' < parallax-backup-20261124T153000Z.tar
sudo parallax backup restore /var/lib/parallax/backups/parallax-backup-20261124T153000Z.tar
```

As `parallax`, not `sudo install -o parallax`: root following a link the
service left in its own directory would hand it whatever the link points
to. Your shell opens the backup and `cat` only reads what it's given, so
the file can stay private to you.

**On a fresh install,** restore before the first start, from wherever the
backup is. No `parallax.toml` is needed:

```sh
sudo parallax backup restore ~/parallax-backup-20261124T153000Z.tar
sudo systemctl enable --now parallax
```

That restores the database and the server key. When the backup is
encrypted, it also saves the passphrase you give it for the next backups,
unless one is already set. On its first
start the service takes ownership of `/var/lib/parallax` and applies the
restored configuration. You don't need the `parallax apply` the restore
suggests.

## Upgrading and removing

Semantic versioning (`0.x` for now): a minor bump (`0.1.x` → `0.2.0`) can
change the database schema or configuration; a patch bump does not. Migrations
run automatically when the daemon starts and are one-way: an older binary
refuses a database migrated by a newer one. Existing databases keep their
stored `network.masquerade` values across upgrades, while hand-written TOML
files that omit `masquerade` now default to `masquerade = true` (set
`masquerade = false` explicitly before importing to keep routed mode).

Before upgrading across a minor version, take a manual backup
([backup.md](backup.md)):

```sh
sudo parallax backup create
```

Verify the new package with `gh attestation verify` or `SHA256SUMS`
([releasing.md](releasing.md)), then install it:

- **Debian, Ubuntu:** `sudo apt install ./parallax_<version>-1_<arch>.deb`. A
  running `parallax` (and `parallax-tailscaled`) restarts onto the new binary
  automatically.
- **Arch (`.pkg.tar.zst` or AUR):** install the new package with
  `sudo pacman -U ...` or rebuild `packaging/aur/parallax-bin` (`makepkg -si`),
  then restart the service yourself:

  ```sh
  sudo systemctl restart parallax
  ```

  Restarting `parallax` restarts `parallax-tailscaled` too. Switching between
  `parallax` and `parallax-bin` removes the other package first (they conflict),
  which stops and disables `parallax.service`, so re-enable it afterwards with
  `sudo systemctl enable --now parallax` (and `parallax-tailscaled` if used).
- **Static binary:** replace `/usr/bin/parallax` and any updated files under
  `packaging/`, then re-run `systemd-sysusers` and `systemd-tmpfiles` if those
  files changed, followed by `sudo systemctl daemon-reload && sudo systemctl restart parallax`.

If you run `parallax-headscale` alongside a native install, update
`PARALLAX_VERSION` in `docker/.env` and pull/recreate the Headscale container
at the same time so both stay on the same release. Back up Headscale's data
before upgrading if you may need to roll back ([backup.md](backup.md)). Check
the upgraded gateway:

```sh
sudo parallax doctor
sudo parallax status
```

To roll back a minor upgrade, stop the service and reinstall the previous
package, then move the migrated database files aside before restoring the
pre-upgrade backup as the `parallax` user (an older binary refuses to open a
migrated database, and running `parallax` directly as root is refused while
`/var/lib/parallax` belongs to `parallax` and the daemon is stopped):

```sh
sudo systemctl stop parallax
# reinstall the previous parallax package here
sudo -u parallax sh -c 'mkdir -p /var/lib/parallax/pre-rollback && mv /var/lib/parallax/parallax.db* /var/lib/parallax/pre-rollback/'
sudo -u parallax parallax backup restore /var/lib/parallax/backups/parallax-backup-<time>.tar
sudo systemctl start parallax
```

A restore leaves `logs.db` alone: if a newer version migrated `logs.db` as
well, the older daemon logs a warning and runs with activity logging off until
`logs.db*` is moved aside. If you also downgraded `parallax-headscale`, restore
its separate Headscale backup before starting it.

Removing the package (`apt remove`, `pacman -R`) stops the service, which
takes `wg0` and the firewall table down with it. Even `apt purge` keeps
`/etc/parallax` (the server key, the backup passphrase) and
`/var/lib/parallax` (the database, the backups), and
`/var/lib/parallax-tailscale` (the subnet router's state and node key).
Losing the server key means a new config for every device. To remove those
too, after taking a backup:

```sh
sudo rm -r /etc/parallax /var/lib/parallax /var/lib/parallax-tailscale
```

## Headscale

Headscale is the control plane only. Tailscale traffic doesn't pass through
it, except relayed packets when its embedded DERP relay is on. It can run
anywhere Parallax can reach `server_url`: in rootless Docker (the
`headscale` service in `docker/compose.yml` works as it is: `docker compose
up -d headscale` pulls `parallax-headscale`, built from the commit Parallax
is tested with, ADR 0014; set `PARALLAX_VERSION` in `docker/.env` to the
Parallax version you installed), its own package, or another machine. Rootless Docker isn't supported for Parallax
itself (setup.md explains why), but it is for Headscale. Parallax reads its
nodes with the API key in `/etc/parallax/headscale-api.key` (mode 0600,
owned by `parallax`); see setup.md, Headscale.

### The subnet router

Tailscale peers need a Tailscale client on this machine as the subnet
router (setup.md, The subnet router). Install `tailscale` from your
distribution (Arch) or Tailscale's own repository (Debian, Ubuntu), then:

- **This machine isn't on Tailscale yet:** use Parallax's own unit, which
  the daemon logs in and manages. Disable Tailscale's unit first; the two
  conflict.

  ```sh
  sudo systemctl disable --now tailscaled
  sudo systemctl enable --now parallax-tailscaled
  ```

  It runs as root, but with only `CAP_NET_ADMIN` and `CAP_NET_RAW`, only
  `/dev/net/tun`, and the same sandbox as the service
  (`systemd-analyze security` rates it 2.3). It makes `parallax` its
  operator, so the service can log it in and change its routes. Its state is
  in `/var/lib/parallax-tailscale`; its socket is Tailscale's usual one, so
  `tailscale status` works as always. It starts stopped and advertising
  nothing, whatever it saved (`/usr/share/parallax/tailscaled.json`), and
  routes only once the service brings it up after its firewall: after a
  crash or a power cut it starts before Parallax, with no firewall yet. It
  leaves `/run/tailscale/tailscaled.sock.parallax`, which tells the service
  it's Parallax's own: the service logs in no other client.
- **This machine is already on Tailscale** (`tailscaled.service`, logged in
  to your Headscale): leave `parallax-tailscaled` off. Parallax uses that
  client without changing it; `parallax doctor` says what to run. Parallax
  never logs `tailscaled.service` in, even logged out: it starts on the
  routes it saved, before Parallax's firewall.

## What the service may do

`packaging/systemd/parallax.service` has the full list. In short:

- runs as `parallax`, with `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` as its
  only capabilities, both ambient so the `nft`, `ip` and `wg` it runs get
  them too. It can't gain more: `NoNewPrivileges`, and a bounding set of
  just those two (plus `CAP_NET_RAW` with the iptables-nft drop-in, above);
- the whole file system is read-only except `/var/lib/parallax`,
  `/run/parallax` and `/etc/parallax`. It sees no home directories, its own
  `/tmp`, no devices and no kernel tunables, modules or logs;
- sockets are limited to Unix, IPv4, IPv6 and netlink, and system calls to
  systemd's `@system-service` set;
- it shares the host's network. That's its job: it owns `wg0`, its nftables
  table and its routes, and the kernel can't limit `CAP_NET_ADMIN` to those.

`systemd-analyze security parallax.service` rates it 1.6 ("OK"). What's left
is the host network and the two capabilities.
