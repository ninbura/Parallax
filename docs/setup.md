# Setting up a Parallax gateway

This guide walks through setting up a Parallax gateway in rootful Docker, from
a clean Linux machine to working WireGuard and Tailscale devices. To run
Parallax on the host as an unprivileged systemd service instead (`.deb`, Arch
package, AUR `PKGBUILD` or static binary), see [native.md](native.md); the
host, router, endpoint, grants, Headscale and certificate sections below apply
to both.

## What you need

- **A Linux host** with a current kernel and `nftables` supporting prefix NAT
  (NETMAP; any current distribution, checked by `parallax doctor`), plus
  **rootful Docker** with Compose (see
  [Rootful Docker, not rootless](#rootful-docker-not-rootless)).
- **The `wireguard` kernel module** loaded at boot (the container has no
  `SYS_MODULE`):

  ```sh
  echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf
  sudo modprobe wireguard
  ```

  On kernels with WireGuard built in rather than as a module, `modprobe`
  succeeds and does nothing; that's fine.
- **IPv4 forwarding** enabled in `/etc/sysctl.d/`. The container shares the
  host network namespace and cannot set it for you:

  ```sh
  echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/90-parallax.conf
  sudo sysctl --system
  ```
- **Router port forwards** from your internet router to the gateway host:
  - **WireGuard:** `51820/udp` (or your `server.wireguard.listen_port`). Test
    from outside your network (such as a phone on cellular): clients behind
    your own router depend on hairpin NAT, which may be blocked.
  - **Headscale (for Tailscale devices):** HTTPS (`443/tcp`) routed through a
    reverse proxy (nginx, Caddy, Traefik) to Headscale's `listen_addr`
    (`8080/tcp`). Tailscale clients require an `https://` `server_url` with a
    valid certificate.
  - **Embedded DERP (optional, recommended for Tailscale):** `3478/udp` (STUN)
    to the Headscale host if you keep `derp = "embedded"` so relays stay
    self-hosted. If you prefer Tailscale's public relays (`derp = "tailscale"`),
    you don't need `3478/udp`.
- **Masquerade vs. static routes on your home router:**
  - **Masquerade (`masquerade = true`, the default, works with any router):**
    replies from LAN devices come back through the gateway with no router
    changes needed. LAN hosts on other machines see the gateway's address
    instead of each peer's tunnel address (services on the gateway host itself
    still see real tunnel addresses, the HTTPS proxy still sends
    `X-Forwarded-For`, and Parallax's firewall and activity logs still identify
    every peer).
  - **Routed mode (`masquerade = false`, opt-in):** add static routes on your
    home router sending the WireGuard supernet (`10.8.0.0/16` in the example)
    and the Tailscale range (`100.64.0.0/10`) to the gateway host's LAN
    address. Use this only if LAN services on other hosts (such as nginx
    `allow` snippets) need to see real peer tunnel addresses directly.
- **A host firewall, if any, must allow Parallax's traffic too.** Parallax owns
  its own nftables table but cannot override another firewall on the host, and
  a packet must pass both. With `ufw` active:

  ```sh
  # WireGuard port, plus DNS and the HTTPS proxy from wg0
  sudo ufw allow proto udp to <gateway LAN address> port <listen_port>
  sudo ufw allow in on wg0 to <DNS address, e.g. 10.8.0.1> port 53 proto udp
  sudo ufw allow in on wg0 to <DNS address, e.g. 10.8.0.1> port 53 proto tcp
  sudo ufw allow in on wg0 to <proxy address, e.g. 10.8.0.1> port 8443 proto tcp

  # Tailscale subnet router (direct connections) + DNS and proxy from tailscale0
  sudo ufw allow 41641/udp
  sudo ufw allow in on tailscale0 to <DNS address, e.g. 10.8.0.1> port 53 proto udp
  sudo ufw allow in on tailscale0 to <DNS address, e.g. 10.8.0.1> port 53 proto tcp
  sudo ufw allow in on tailscale0 to <proxy address, e.g. 10.8.0.1> port 8443 proto tcp

  # Forwarded traffic from tunnels to each LAN interface (needed when ufw's default routed policy is deny)
  sudo ufw route allow in on wg0 out on <LAN interface, e.g. eth0>
  sudo ufw route allow in on tailscale0 out on <LAN interface, e.g. eth0>
  ```

  If you also grant `internet` to any peers, add the same `ufw route allow`
  rules out your WAN interface. Parallax's own nftables table still enforces
  each peer's grants on every forwarded packet. If you run Headscale with
  embedded DERP on the same host, also allow `3478/udp` (STUN) and whatever
  port your reverse proxy listens on for Headscale HTTPS.

  The DNS server and the HTTPS proxy run in the host network namespace, so
  `ufw` sees their tunnel traffic as incoming to the host. TCP carries DNS
  answers too large for UDP. The `:8443` rule matters when you have proxied
  services (`hostnames`): Parallax redirects a peer's `:443` traffic to the
  proxy port, and without the rule `ufw` drops it there.

## Quick start (Docker)

### 1. Prepare the configuration

Clone the repository (or copy the `docker/` directory and `example/parallax.toml`)
onto your gateway host, then create your initial `parallax.toml` and edit
Headscale's `config.yaml`:

```sh
mkdir -p docker/config docker/backups
cp example/parallax.toml docker/config/parallax.toml
```

In `docker/config/parallax.toml`, update these fields for your network:

- `[server.wireguard]`: set `endpoint` to your public hostname and port (see
  [Choosing the endpoint](#choosing-the-endpoint)). Leave `public_key` alone:
  Parallax generates `/etc/parallax/wg-server.key` and fills `public_key` in on
  the first start.
- `[server.headscale]`: set `server_url` to the HTTPS URL where your reverse
  proxy exposes Headscale (for example `https://headscale.mydomain.com`).
- `[server.dns]`: set `public_resolver` to your LAN router if your network
  blocks outbound port 53.
- `[[network]]`: set `interface` (from `ip -br link`), `subnet` (your real LAN
  CIDR), `mapped_to` (a collision-free `/24` in `198.18.0.0/15`, mirroring the
  third octet makes it easy to remember), `upstream_dns` (your LAN DNS server),
  and `domains` (your local zone). `masquerade` defaults to `true`; set
  `masquerade = false` only if you added static routes on your router. Set
  `gateway_address` if any services run on the gateway host itself.
- `[[service]]` and `[[grant]]`: replace the example Immich service and grants
  with your own, and remove the demo `[[peer]]` blocks (they hold throwaway
  keys).

In `docker/headscale/config.yaml`, set:

- `server_url` to the same `https://...` address you put in `parallax.toml`.
- `dns.base_domain` to a MagicDNS domain that does not match or sit above one
  of your network `domains` (for example `ts.mydomain.com` under
  `mydomain.com`).
- `derp.server.enabled`: keep `true` for embedded DERP (and forward `3478/udp`),
  or set `false` to use Tailscale's public relays.

Point your reverse proxy at `http://127.0.0.1:8080` (with WebSocket upgrade
headers enabled) for `server_url`, and check Headscale's config before starting:

```sh
cd docker
sudo docker compose run --rm headscale check config -f /etc/headscale/config.yaml
```

### 2. Start Headscale, create its API key, and start Parallax

From the `docker/` directory, bring Headscale up first, wait until it answers,
mint the API key Parallax needs (checking that a key was printed before writing
the file), and then start Parallax:

```sh
sudo docker compose up -d headscale
until sudo docker compose exec headscale headscale users list >/dev/null 2>&1; do sleep 1; done
key=$(sudo docker compose exec headscale headscale apikeys create --expiration 365d | tail -n 1)
test -n "$key" && printf '%s\n' "$key" | sudo sh -c 'umask 077; cat > config/headscale-api.key'
sudo docker compose up -d parallax
sudo docker compose logs -f parallax
```

Compose pulls the released images from GHCR (`ghcr.io/parallax-vpn/parallax` and
`ghcr.io/parallax-vpn/parallax-headscale`, tag `latest`). To pin a release until you
choose to upgrade, put `PARALLAX_VERSION=<version>` (for example `0.1.0`) in
`docker/.env`. [releasing.md](releasing.md) shows how to verify an image's
build provenance attestation. To build both images from your checkout instead,
pass `-f compose.yml -f compose.build.yml` and `--build` to `docker compose up`.

On the first start, the container:

1. imports `docker/config/parallax.toml` into `/var/lib/parallax/parallax.db`
   (mode 0600, in the `parallax-state` volume) and renames the TOML file to
   `parallax.toml.imported` so nobody keeps editing a file Parallax no longer
   reads;
2. runs `parallax doctor` and stops if any required check fails;
3. generates `wg-server.key` (mode 0600) in `docker/config/` and records its
   public key in the database;
4. starts its own `tailscaled` (idle and advertising nothing until Tailscale
   peers exist) and hands over to `parallax daemon`, which applies the
   firewall, brings up `wg0`, starts the built-in DNS server and HTTPS proxy,
   and syncs Headscale's policy and split DNS.

Check the gateway once it is up:

```sh
sudo docker compose exec parallax parallax doctor
sudo docker compose exec parallax parallax status
```

### 3. Set the backup passphrase

Do this once, right after the first start, and save the printed passphrase in
your password manager:

```sh
sudo docker compose exec parallax parallax backup passphrase --generate
```

Backups run daily into `docker/backups/`; copy that folder off the machine as
well. Restoring is a single command, including on a fresh machine. See
[backup.md](backup.md).

### 4. Add your first devices

**WireGuard (desktops, laptops, routers):**

```sh
sudo docker compose exec parallax parallax peer add laptop --grant personal --platform linux
```

`peer add` prints the client configuration once, including its private key, and
stores only the public key unless you pass `--keep-private-key`. The gateway
accepts the device as soon as the command returns. Use `--platform` with
`linux`, `macos`, `windows`, or `mobile`.

**Tailscale (phones, tablets, TVs, desktops):**

```sh
sudo docker compose exec parallax parallax peer add grandma --transport tailscale --grant family
```

That creates a Headscale user of the same name (`--user` picks another) and
prints a single-use pre-auth key (valid until the end of the next UTC day) with
a `tailscale up --accept-routes` command for desktop/CLI login.

- **iOS and Android:** install the Tailscale app, open its login settings to
  set the custom server URL to your Headscale `server_url`, and sign in. The
  page it opens shows an `hskey-authreq-...` registration ID (or URL); approve
  it on the gateway:

  ```sh
  sudo docker compose exec parallax parallax peer register grandma hskey-authreq-0123456789abcdef01234567
  ```

- **Apple TV (tvOS):** generate a single-use pre-auth key on the gateway (for
  example for a `living-room-tv` peer, or another device under an existing
  Tailscale peer):

  ```sh
  sudo docker compose exec parallax parallax export living-room-tv
  ```

  On the Apple TV, open **Settings → Apps → Tailscale → Alternate Coordination
  Server URL**, enter your Headscale `server_url`, open the Tailscale app, and
  sign in with that pre-auth key. tvOS accepts Parallax's advertised mapped
  routes and split DNS automatically.

## Upgrading (Docker)

Semantic versioning (`0.x` for now): a minor bump (`0.1.x` → `0.2.0`) can
change the database schema or configuration; a patch bump (`0.1.0` → `0.1.1`)
does not. Database migrations run automatically on startup and are one-way — an
older binary refuses a database migrated by a newer one. Existing databases keep
their stored `network.masquerade` values across upgrades, while hand-written
TOML files that omit `masquerade` now default to `masquerade = true` (set
`masquerade = false` explicitly before importing to keep routed mode).

Before upgrading across a minor version, take a manual backup so you can roll
back if needed ([backup.md](backup.md)), and back up Headscale's data volume if
you may also roll back `parallax-headscale`:

```sh
cd docker
sudo docker compose exec parallax parallax backup create
```

Then update both images together (`parallax` and `parallax-headscale` always
share a version because Parallax's Headscale client targets that pinned
Headscale build):

- **Using released GHCR images:** if you pinned `PARALLAX_VERSION` in
  `docker/.env`, update it to the new version, then pull and recreate (from
  `docker/`):

  ```sh
  sudo docker compose pull
  sudo docker compose up -d
  ```

- **Building from a git checkout:** from the repository root, pull the repo,
  then rebuild and recreate with `compose.build.yml`:

  ```sh
  git pull --ff-only
  cd docker
  sudo docker compose -f compose.yml -f compose.build.yml up -d --build
  ```

  Plain `docker compose up -d --build` without `-f compose.build.yml` does not
  build from your checkout (it only pulls missing GHCR images).

After the containers start, check the logs and run `doctor` and `status`:

```sh
sudo docker compose exec parallax parallax doctor
sudo docker compose exec parallax parallax status
```

To roll back a minor upgrade, stop the stack, switch `PARALLAX_VERSION` in
`docker/.env` back to the previous release, move the migrated `parallax.db*`
files aside inside `parallax-state` (an older binary refuses to open a migrated
database), restore the pre-upgrade backup offline, and start the stack again:

```sh
sudo docker compose down
# set PARALLAX_VERSION in docker/.env back to the previous version, then:
sudo docker compose run --rm --no-deps --entrypoint sh parallax -c \
    'mkdir -p /var/lib/parallax/pre-rollback && mv /var/lib/parallax/parallax.db* /var/lib/parallax/pre-rollback/'
sudo docker compose run --rm --no-deps parallax backup restore /var/lib/parallax/backups/parallax-backup-<time>.tar
sudo docker compose up -d
```

A restore leaves `logs.db` alone: if the newer release migrated `logs.db` too,
the older daemon logs a warning and runs with activity logging off until
`logs.db*` is moved aside. Changing `PARALLAX_VERSION` back also downgrades
`parallax-headscale`; restore your separate Headscale backup before `up -d` if
Headscale's database changed.

## Rootful Docker, not rootless

Parallax creates `wg0`, loads an nftables table and runs its DNS server in the
host's own network namespace, and needs `CAP_NET_ADMIN` over it. Under
rootless Docker, the container's root is your unprivileged user on the host:
its capabilities only cover namespaces the rootless daemon created, never the
host's real network. Usually its "host network" is also a private namespace
behind a userspace proxy, so the host's LAN interfaces aren't there, every
incoming connection appears to come from the proxy, LAN devices can't reach
tunnel peers, and throughput drops.

`parallax doctor` checks `/proc/self/uid_map` and refuses to start in a user
namespace, so this fails at startup instead of half working. A rootful daemon
with `userns-remap` enabled refuses host networking on its own; give the
Parallax service `userns_mode: host` there.

### Next to a rootless daemon

A host can run both. Parallax uses the rootful system daemon; everything
else can stay on the rootless one:

```sh
sudo systemctl enable --now docker.service
cd docker && sudo docker compose up -d
```

`sudo docker` talks to the rootful daemon's socket (`/var/run/docker.sock`);
your user's `docker` keeps talking to the rootless one through `DOCKER_HOST`.
Keep the rootless user **out of the `docker` group**: membership gives full
access to the rootful daemon, which is root on the host. Without it (and
without sudo), the rootless side has no path to root.

## Checking the host: `parallax doctor`

The container runs `parallax doctor` on every start and refuses to apply if
any required check fails. Run it by hand to see every problem at once:

```sh
cd docker && sudo docker compose exec parallax parallax doctor
# or before the first start:
cd docker && sudo docker compose run --rm --no-deps parallax doctor
```

Before the first start there is no database yet, so the configuration check
fails ("no database at ..."); the host checks still run.

| Check | Fails or warns when | Fix |
|---|---|---|
| configuration | there's no database yet, or the configuration in it is invalid | import one ([Quick start](#quick-start-docker)), or fix the listed errors with `parallax config edit` |
| user namespace | running under rootless Docker or `userns-remap` | use a rootful daemon (above) |
| CAP_NET_ADMIN | the container lacks the capability; or, not running as root, it isn't ambient, so `nft`, `ip` and `wg` start without it | `cap_add: [NET_ADMIN]`; natively, `AmbientCapabilities=` as in `packaging/systemd/parallax.service` |
| CAP_NET_BIND_SERVICE | the DNS, proxy or WireGuard listen port is below `net.ipv4.ip_unprivileged_port_start` and the capability is missing (only checked then) | run as root, or use the native unit's capabilities |
| CAP_NET_RAW (`iptables-nft` backend only) | the capability is missing, or, not running as root, it isn't ambient; `iptables-restore` needs it to look up ipsets | Docker grants it by default; natively, the drop-in in [native.md](native.md#the-iptables-nft-backend) |
| ip_forward | `net.ipv4.ip_forward` is 0 | `/etc/sysctl.d/` (above) |
| tools | `nft`, `wg` or `ip` is missing; for `iptables-nft`, `iptables`, `iptables-restore` or `ipset` is missing, or `iptables` is the legacy variant | the image ships them; natively, install them (and `update-alternatives --set iptables /usr/sbin/iptables-nft`) |
| interface \<name\> | a configured LAN or WAN interface doesn't exist | check `ip link` and update with `parallax config edit` |
| wireguard | a WireGuard interface can't be created | `/etc/modules-load.d/` (above) |
| NETMAP | the kernel or `nft` rejects prefix NAT (`nftables` backend only) | a newer kernel or nftables |
| backups (warns) | automatic backups are off, the directory isn't writable, no passphrase is set, or unencrypted backups go to a network filesystem | [backup.md](backup.md) |
| byte counts (warns; when `server.logs.level = "detailed"` or any enabled peer logs at `detailed`) | `net.netfilter.nf_conntrack_acct` is 0 | [logging.md](logging.md) |
| public IP (warns; only when a peer has `internet` without `all_networks`) | the home's public IP couldn't be determined yet | [The home's public IP](#the-homes-public-ip-guests-with-internet) |
| headscale (warns; while any peer uses Tailscale) | Headscale's API is unreachable or the API key is missing/expired | [Headscale](#headscale) |
| headscale policy (warns) | Headscale holds a non-Parallax policy, isn't in `policy.mode: database`, or a user's own subnet route overlaps Parallax's routes and was left out | `parallax headscale policy --take-over` or `config.yaml` ([Headscale's policy](#headscales-policy)) |
| headscale dns (warns) | Headscale's live DNS settings don't match `server.headscale.dns` | check `headscale-dns` volume or `parallax headscale dns` ([DNS for Tailscale devices](#dns-for-tailscale-devices)) |
| headscale features (warns) | MagicDNS/zone clash (also reports MagicDNS, certificates and Taildrop state) | [Tailscale's own features](#tailscales-own-features) |
| tailscale router (warns) | the subnet router isn't logged in, or its advertised/approved routes don't match | [The subnet router](#the-subnet-router) |

## Choosing the endpoint

`server.wireguard.endpoint` is what WireGuard clients dial. It must resolve to
your public address **from everywhere, including inside your own network and
through the tunnel**:

- A client resolves the endpoint when the tunnel starts, with whatever DNS it
  has then. If your local DNS answers the same name with a LAN address (split
  horizon, or a wildcard such as `*.example.com -> 192.168.1.5`), a phone
  connected at home pins the LAN address and loses the tunnel as soon as it
  leaves Wi-Fi.
- The iOS app re-resolves on network changes, but by then its DNS points at
  the gateway, through the tunnel that just broke.
- The endpoint cannot be a name your services use either: through the tunnel,
  service names resolve to mapped addresses, and the endpoint must not.

Workable choices:

1. **A name with no local record**, kept current by a DDNS updater (your
   router's DDNS, or a small container). The only option that survives
   public-IP changes with no manual step.
2. **A dedicated name with a specific local record** to the public address
   (for example `public.example.com`, overriding a local wildcard), plus the
   same public record (DNS only, not proxied). Static: update both records if
   your public IP changes. Client configs keep working without re-export.
3. **A local CNAME to a name outside your zones** (a DDNS hostname in another
   domain). Your router chases the target upstream, so it stays current. A CNAME
   to a name *inside* a locally overridden zone resolves locally and does not
   help.
4. **The public IP itself.** Simplest; re-export configs if it changes.

## The home's public IP (guests with `internet`)

A guest with an `internet` rule reaches public addresses only. Your own
public IP is public too, but your router hairpins traffic sent to it back
into your port forwards, so a guest would reach the services its grants
leave out. Parallax drops it for those peers, and for that it has to
know it. Peers whose grants include `all_networks` reach your networks
anyway and keep it.

It finds it, in order:

1. `server.public_ip.address`, if you set one. No lookup at all.
2. The endpoint, if it's a public IPv4 address.
3. The endpoint's hostname through `server.dns.public_resolver`. Only an
   answer that is one public address counts. Parallax trusts that resolver:
   one that answers your hostname with some other public address (a block
   page) gets that address dropped instead of yours. If yours might, set
   the address.
4. Encrypted DNS (DNS over HTTPS), if you turn it on; see below.

The daemon looks at startup, every 5 minutes, and when you change one of
these settings, and re-applies when the address changes. If every way
fails, it keeps the last address it found (across restarts too) and logs
why. `parallax status` shows the address; `parallax doctor` warns while
it's unknown.

### When your resolver rewrites your own hostname

If `public_resolver` is your router and it answers your endpoint's
hostname with the LAN address (a wildcard such as `*.example.com ->
192.168.1.5`, or split horizon), step 3 can't work, and if your network
also blocks outbound DNS to anything but the router, no plain lookup can.
Either set the address, or let Parallax ask an encrypted DNS provider over
HTTPS (port 443):

```toml
[server.public_ip]
encrypted_dns = ["quad9", "cloudflare"]
```

It's off by default. When on, the provider learns that your gateway looked
up your endpoint's hostname, from your public IP, every 5 minutes, and only
when everything before it failed. Providers are asked one after another,
never at once, so the second sees the question only when the first fails.
Quad9 is the better first choice: it records no client IP addresses.
Cloudflare truncates them and deletes them within 25 hours. Both are reached
by IP address, so there's no lookup before the lookup, and their
certificates are checked against `server.proxy.upstream_ca`.

## Grants

What a device reaches is set by **grants**: named bundles of rules
(`all_networks`, `network`, `host` with ports, `service`, `internet`,
`public_dns`). A peer has any number of them and reaches what they give
together; rules only add. A grant with `everyone = true` applies to every
peer, current and future:

```toml
[[grant]]
name = "family"
rules = [{ kind = "service", name = "immich" }]

[[grant]]
name = "public"
everyone = true
rules = [{ kind = "public_dns" }]
```

A peer's address never encodes its access, so changing its grants needs no
new client config, with one exception: a WireGuard peer with `allowed_ips =
grants_only` routes only what its grants reach, so after giving it a new
destination, export its config again (`parallax export <peer>`).

Manage grants from the command line, from either side (in Docker, prefix each
with `sudo docker compose exec parallax`; natively, `sudo`):

```sh
parallax grant create photos service:immich public_dns
parallax grant attach photos --to sister-phone,mom-tablet
parallax grant rule add photos host:nas.mydomain.com:139/tcp,445/tcp
parallax peer grants laptop add photos      # or: set a,b / remove photos
parallax grant everyone public on
parallax grant show                          # every grant, its rules, who has it
```

Rules are written `all_networks`, `internet`, `public_dns`, `network:<name>`,
`service:<name>` or `host:<address or name>[:<ports>]`, ports as `ufw` writes
them. With the daemon running, the firewall and WireGuard are updated by the
time the command returns, and the DNS server, HTTPS proxy and Headscale policy
follow right after; without it, run `parallax apply`. Adding what's already
there does nothing and says so; removing a rule or detaching a grant that
isn't there is refused, since a typo would otherwise leave the access in
place. `grant remove` asks for `--force` while anyone has the grant. Renaming
a grant renames its nginx snippet (`snippets/parallax-<grant>.conf`), so
update any `include` of it.

Configurations written with `[[template]]` (from before grants) still import:
each template becomes a grant of the same name, and each peer keeps its
template's access and client settings.

## Public names and `public_dns`

Parallax's DNS server answers each peer only the names it may reach: the
zones of its granted networks and the hostnames of its granted services.
Names outside your zones are answered only for peers with a `public_dns`
rule in their grants, through `server.dns.public_resolver` (default
`1.1.1.1`):

```toml
[[grant]]
name = "personal"
rules = [{ kind = "all_networks" }, { kind = "public_dns" }]
```

Without it, a guest's lookups don't leave through your connection. The
official mobile WireGuard apps send every query to the gateway, so a phone
without it resolves only its granted home names while connected;
`parallax export` warns about it. Tailscale splits DNS natively on phones and
TVs, so Tailscale guests lose nothing without `public_dns`.

## Networks that block outbound DNS

If your network only allows DNS to your router, point the public resolver
there:

```toml
[server.dns]
public_resolver = "192.168.1.1"
```

## How the daemon runs

The daemon holds the database. `parallax` commands run with `docker compose
exec` (or `sudo parallax` natively) talk to it over its socket
(`/run/parallax/parallax.sock`, root-only), and every change applies as soon as
it's saved: no restart, no SIGHUP. It also re-applies once a minute if the
firewall or `wg0` was changed behind its back, and just after midnight UTC so
expired peers drop. `parallax status` shows how the last apply went. SIGHUP
still re-applies on demand (`sudo docker compose kill -s HUP parallax`, or
`sudo systemctl reload parallax` natively). Stopping the container or service
withdraws its own subnet router's routes and removes the firewall table and
`wg0`. If DNS or the proxy stops, the container exits and Docker's restart
policy takes over.

## Adding WireGuard devices

```sh
sudo docker compose exec parallax parallax peer add laptop --grant personal --platform linux
sudo docker compose exec parallax parallax peer add sister-phone --grant family \
    --dns tunnel_wide --allowed-ips grants_only --platform mobile
```

`--grant` takes one or more grants (repeat it, or separate with commas).
`--dns` and `--allowed-ips` set what the client config does; without them
the peer gets `[server.wireguard.peer_defaults]`. The address is the next
free one in `server.wireguard.supernet`.

`peer add` prints the client config once, with the private key, and stores
only the public key unless you pass `--keep-private-key`. The gateway accepts
the device as soon as the command returns. `export <peer>
--platform <linux|macos|windows|mobile>` re-renders a config later (with a
placeholder for the key if it was not retained).

## Headscale

Tailscale devices log in to Headscale. Its image, `parallax-headscale`, is
built from a pinned commit of Headscale's main branch
(`docker/headscale.Dockerfile`): `tailscale cert` and HTTPS `tailscale serve`
aren't in a Headscale release yet (ADR 0014). It's released together with
the `parallax` image under the same version, since Parallax's Headscale
client is written against that commit. Its configuration is
`docker/headscale/config.yaml`; set `server_url` and `dns.base_domain` there,
and check a change before restarting it:

```sh
sudo docker compose run --rm headscale check config -f /etc/headscale/config.yaml
```

Headscale listens on plain HTTP (`8080/tcp`) inside the compose stack and must
sit behind a TLS reverse proxy (such as nginx or Caddy) at `server_url`, with
WebSocket upgrades forwarded. If your router does not allow forwarding `443`
straight to `443`, you can forward external `443/tcp` to a high port (such as
`4443/tcp`) on your reverse proxy and keep `443/tcp` open on the LAN so
devices on Wi-Fi and the gateway itself reach `server_url` too. If you run the
reverse proxy on the same host as the `parallax` container and your LAN DNS
returns your public IP for `server_url`, add an `extra_hosts` entry or a local
DNS record pointing `server_url` at the host's LAN IP so `parallax` reaches
Headscale without hairpinning through your router.

Parallax reads Headscale's users and nodes, creates users and pre-auth
keys, and approves logins through its API at `server.headscale.server_url`,
with an admin API key. Create one and put it where
`server.headscale.api_key_file` says (`/etc/parallax/headscale-api.key`,
which is `docker/config/` on the host):

```sh
key=$(sudo docker compose exec headscale headscale apikeys create --expiration 365d | tail -n 1)
test -n "$key" && printf '%s\n' "$key" | sudo sh -c 'umask 077; cat > config/headscale-api.key'
```

A key expires (90 days without `--expiration`); Parallax then keeps the
devices Headscale listed last, logs the refusal, and `parallax doctor` warns
until there's a new key in the file. No restart is needed. Don't restart
meanwhile: what Headscale listed isn't stored, and Tailscale peers get no
access until Headscale answers again.

### Tailscale peers

A Tailscale peer is a Headscale user, and every device that user logs in
gets the peer's grants:

```sh
parallax peer add grandma --transport tailscale --grant family
```

That creates the Headscale user `grandma` (`--user` picks another name) and
prints a single-use pre-auth key, valid until the end of the next day
(UTC), with the `tailscale up --accept-routes` command that logs a computer in
with it. `parallax export grandma` prints a fresh one.

- **Phones and tablets (iOS, Android):** open the Tailscale app, set its custom
  server to your `server_url`, sign in, and approve the login with the ID or
  URL on the page it opens:

  ```sh
  parallax peer register grandma hskey-authreq-0123456789abcdef01234567
  ```

- **Apple TV (tvOS):** generate a single-use key with `parallax export <peer>`,
  set **Settings → Apps → Tailscale → Alternate Coordination Server URL** to
  your `server_url`, and sign in with that key in the Tailscale app.

To give grants to a Headscale user that exists already (one you made before, or
one whose devices are logged in), add `--existing`; without it, `peer add`
refuses a user that exists, so a typo can't give someone else's devices access.
The user `parallax` is the subnet router's and can't be a peer. Tagged devices
belong to their tags, not to a user, so they never get a peer's grants.

The daemon asks Headscale for its nodes every 10 seconds and applies again
when a user's devices or their addresses change, so a new device gets its
access within that. `parallax headscale status` shows each user with its
peer and devices, and `parallax status` the devices in effect.
`parallax peer remove` takes the grants away; the Headscale user and its
devices stay in Headscale until you remove them there (`headscale nodes
delete`, `headscale users destroy`).

### Headscale's policy

Parallax writes Headscale's policy from the grants and keeps it there
(ADR 0017). Each Tailscale peer's devices may send into the routes its
grants reach anything in, and to the DNS and proxy addresses; Parallax's
firewall then decides which hosts and ports, as for WireGuard. A user's own
devices reach each other, as on any tailnet, and no one reaches another
user's devices. Headscale offers a device only the routes its policy lets it
send into, so a guest's phone doesn't send the rest of your networks to the
gateway at all. Nothing in it makes the gateway an exit node.

Headscale has to keep its policy in its database (`policy.mode: database`,
as `docker/headscale/config.yaml` has it). The daemon writes it after each
change and puts it back within 10 seconds if someone edits it. It only ever
replaces an empty policy or one it wrote (the first line says so): if
Headscale has a policy of your own, the daemon leaves it, logs that Tailscale
devices aren't limited to their grants there, and `parallax doctor` warns.
`parallax headscale policy` prints Parallax's policy and says whether
Headscale has it; `parallax headscale policy --take-over` replaces yours with
it once, and the daemon keeps it from then on.

### The subnet router

Tailscale devices reach your networks through the gateway's own Tailscale
client, the subnet router. While any peer is on Tailscale, the daemon logs
it in to Headscale as `server.headscale.subnet_router_node`, under a
Headscale user of its own (`parallax`), with a single-use pre-auth key. It
advertises every network as peers address it (`mapped_to`, if set) and the
DNS and proxy addresses, and approves exactly those routes. Its own
filtering and NAT stay off: Parallax's firewall decides what each device
reaches, and each network's `masquerade` decides NAT, as for WireGuard. The
daemon looks every 30 seconds and after each saved change, and puts back
any setting that drifted. `parallax doctor` shows its state. The image's
own client starts stopped and advertising nothing, even after a crash or a
power cut, and the daemon brings it up once its firewall is in place.

Devices accept the routes as usual (`tailscale up --accept-routes` on Linux;
the apps on phones and TVs do by default).

### DNS for Tailscale devices

Headscale tells Tailscale devices which DNS server to ask, and
`server.headscale.dns` says what Parallax gives it: `split` (the default)
sends your zones to Parallax's DNS server and everything else to the
device's own; `tunnel_wide` sends every lookup to Parallax's; `none` leaves
it to Headscale's `config.yaml`. Headscale reads these settings only when it
starts, and has no API for them, but takes any setting from a `HEADSCALE_*`
variable over its `config.yaml`. So the daemon writes them as variables to
`PARALLAX_HEADSCALE_ENV` (in `docker/compose.yml`, a volume the headscale
container shares), and Parallax's Headscale image loads that file and
restarts Headscale when it changes. Your `config.yaml` stays yours. A
restart drops devices' connection to Headscale for a few seconds; their
tunnels keep working. It only happens when your zones or the DNS address
change.

Another Headscale (your own build, a native install) gets the same
variables from `parallax headscale dns`: put them in its environment (a
systemd `EnvironmentFile=`, compose's `env_file`) and restart it.
`parallax doctor` checks the running Headscale's settings either way.

**If this machine is already on Tailscale** (its own `tailscaled`, logged
in to the same Headscale as another node), don't start a second one: they'd
share `tailscale0`, its port and its routing table. Parallax then uses that
client as the router and never changes its settings or its routes; the
daemon's log and `parallax doctor` say what to run (`tailscale set
--advertise-routes=...` and the route approval). One whose login expired
stays yours to log in again. Parallax never logs in a host's own client,
even a logged-out one: after a crash or a power cut it would start again
with the routes it saved, before Parallax is back, with no firewall in
between. Log it in as your own node, or use the image's own client, which
starts routing nothing. A host client that an older Parallax logged in as
its own node has its routes taken away, and the log and `parallax doctor`
say to log it out. The Headscale user `parallax` is Parallax's:
don't give your own account that name. A machine on Tailscale's hosted
service rather than your Headscale can't be the router: Parallax reads its
nodes from Headscale.

With Docker, mount the host's `/run/tailscale` and set
`PARALLAX_TAILSCALED=host` (both commented out in `docker/compose.yml`).
Tailscale's `tailscaled.service` deletes and recreates `/run/tailscale` each
time it restarts (an upgrade, `systemctl restart`), which leaves the
container's mount on the deleted directory until the container restarts.
Keep the directory across restarts with a drop-in:

```sh
sudo systemctl edit tailscaled
```

```ini
[Service]
RuntimeDirectoryPreserve=yes
```

When Parallax stops, its own router stops advertising its routes (the
daemon takes them away before it removes its firewall), so Tailscale peers
never reach a network unfiltered. If it can't (the router doesn't answer,
or its socket can't be reached while `tailscale0` is still up), it leaves
the firewall and `wg0` in place and says so in its log. The routes
come back on the next start.

### Tailscale's own features

Parallax doesn't take any of Tailscale's features away (ADR 0018). Between
a user's own devices, everything works as on any tailnet: they reach each
other, send files with Taildrop, and use Tailscale SSH (Parallax's policy
allows it as any user or root, without the periodic login check of
Tailscale's default; a device serves SSH only once its owner runs
`tailscale set --ssh`). A subnet router of the user's own, with its routes
approved in Headscale, is reachable from that user's devices and nobody
else's. Parallax never approves those routes, and leaves out one that
overlaps its own routes, the tailnet's addresses, or a route another user's
node or a tagged node serves (`parallax doctor` names it). Exit nodes stay off. MagicDNS
names, certificates and Taildrop are Headscale's settings in `config.yaml`;
`parallax doctor` shows them, and warns when a network's zone is your
MagicDNS domain or inside it (on devices one would hide the other). A
MagicDNS domain below a zone, as `ts.mydomain.com` under `mydomain.com`, is
fine.

When the gateway uses this machine's own Tailscale, your own user's devices
reach the gateway host itself on its tailnet address, as Tailscale allows
them; Parallax's firewall restricts that exception to the host router's own
user's untagged devices (and omits it altogether in own-router mode), keeping
WireGuard peers and other tailnet users to their grants even if Headscale has
not taken Parallax's policy. Under the `iptables-nft` fallback backend
(IPv4-only), IPv6 filtering stays with the host's own firewall.

Not available with Headscale: Funnel, Tailscale Services and app
connectors. Not offered by Parallax: Taildrive, and sharing a device with
another user.

### Certificates for Tailscale devices

For `tailscale cert` and HTTPS `tailscale serve`, `dns.base_domain` must be a
public domain you control (not `server_url`'s), and Headscale answers the
ACME DNS-01 challenge through your DNS provider. Uncomment the `challenge`
block in `config.yaml`, put the provider's token in the file it names (mode
0600), and set `dns.certificates.enabled: true`. Headscale checks the
challenge record through public resolvers on port 53; on a network that
blocks outbound DNS, list your router under `dns.challenge.resolvers`.

## Editing the configuration

The database is the source of truth; TOML is how you read and change it:

```sh
sudo docker compose exec parallax parallax config edit   # $EDITOR, then a diff and "save?"
sudo docker compose exec parallax parallax config export -o /etc/parallax/export.toml
sudo docker compose exec parallax parallax config import /etc/parallax/new.toml
```

`config edit` opens the configuration as TOML (in `$VISUAL` or `$EDITOR`,
else `vi`), checks it, shows what changes in the configuration and in the
generated files, and saves only when you confirm; the gateway applies it
right away. An invalid edit can be fixed and retried, and nothing is saved
until it's valid. A missing certificate or CA bundle doesn't stop a save:
the change goes live except for the proxied access it adds, the command
says so, and that access follows on its own once the file is there. If someone
else saved a change while your editor was open, nothing is saved and your
version is kept in a file it names. `config import` replaces the whole
configuration with a file (copy it into `docker/config/` first, which the
container sees as `/etc/parallax`). Both give a WireGuard peer without an
address the next free one. The export and the database hold any retained
private keys, so keep exports private: `config export -o <file>` writes mode
0600 (in `docker/config/` here), while a shell redirect (`> file`) creates the
file with your shell's umask.

Export and edit always write one canonical layout: sections in order (server,
networks, services, grants, peers), one block per entry, short settings on one
line, and one rule per line, with defaults included. Comments aren't kept in
the database, so keep notes elsewhere.

Every artifact is regenerated from scratch; nothing else under
`/var/lib/parallax` is meant to be edited.

## Proxied HTTPS services and certificates

A service with `hostnames` is reached only through Parallax's HTTPS proxy
(`[server.proxy]`, port 8443 on the gateway address by default), which lets
those names through to the service and nothing else. The proxy terminates
TLS, so it needs a certificate for each such hostname. Parallax never issues
one: point `server.proxy.certificates` at a folder you keep current.

- Every directory under the folder holding `fullchain.pem` and `privkey.pem`
  is one certificate. certbot's `live/<name>` directories work as they are.
- Mount only what Parallax should hold. All of `/etc/letsencrypt` hands it
  every key there, wildcards included. For one certificate, mount
  `live/<name>` and `archive/<name>` read-only at the same paths (the files
  in `live/` link into `archive/`) and set
  `certificates = "/etc/letsencrypt/live"`. `docker/compose.yml` has the
  lines, commented out.
- Renewals are picked up within a minute; no restart.
- `parallax plan` and `apply` fail, naming the hostname, when no certificate
  covers a proxied hostname someone is granted. Through the daemon, the
  change goes live anyway except for the proxied access it adds, which
  waits for the certificate (see `parallax status`).

The proxy verifies the upstream's certificate against the hostname, using
`server.proxy.upstream_ca` (the system bundle by default). An nginx with a
publicly trusted certificate for the name needs nothing more.

## nginx

Include the generated snippets in vhosts when nginx sees real peer tunnel
addresses — either in routed mode (`masquerade = false`) or when nginx runs on
the gateway host itself (`gateway_address`). On another host behind a
masqueraded network, nginx sees the gateway's LAN address instead, so forwarded
peers match the LAN allow rule rather than their per-peer rules; for proxied
services (`hostnames`), requests always connect from Parallax's HTTPS proxy
regardless of `masquerade` (rely on the proxy or `X-Forwarded-For`).
`nginx/snippets/parallax-<grant>.conf` holds `allow`
lines for every peer with that grant;
`nginx/snippets/parallax-service-<name>.conf` (for services marked
`nginx_vhost = true`) holds every peer that reaches the service, the local LAN,
and `deny all`. Parallax does not reload nginx; copy the snippets (or
bind-mount the output directory) and reload yourself. The lists name peers by
address, and an address keeps its peer when grants change: until nginx reloads,
a peer that lost a grant may still pass a vhost's allow list, for instance when
it keeps another vhost on the same address and port. Reload nginx after
changing grants.

## Split DNS on clients

See [client-dns.md](client-dns.md). Short version: Linux WireGuard configs
carry the `resolvectl` `PostUp`, macOS and Windows configs carry the one-time
recipe as comments, and the official mobile WireGuard apps get tunnel-wide DNS
with a warning (and public names only with `public_dns`). Tailscale splits DNS
natively on every OS, including phones and Apple TV.
