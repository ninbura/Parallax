<img src="assets/brand/social-preview.png" alt="Parallax: every network, no collisions">

# Parallax

A Linux VPN gateway written in Rust that puts WireGuard and Tailscale (via
self-hosted Headscale) behind one access model. It remaps your home subnets
into a collision-free range, rewrites DNS to match, and enforces per-peer
grants in the gateway firewall so split tunnels and scoped guest access work
from any network.

## Why

- Most home LANs use `192.168.1.0/24`, which clashes with the hotel, office
  or friend's network. Parallax NETMAPs each LAN to a virtual prefix in
  `198.18.0.0/15` (`192.168.1.5` ⇄ `198.18.1.5`) and rewrites DNS answers
  from the same mapping, so raw IPs and home hostnames both work off-site.
- Access is **named grants**: bundles of rules for networks, services, hosts
  and ports (by IP or DNS name), internet access, and public DNS. Each peer
  holds one or more grants and reaches their union. Grants apply to both
  transports, and `everyone` grants apply to all peers.
- The gateway's nftables firewall enforces grants per source address on every
  outbound tunnel packet, regardless of what the client puts in `AllowedIPs`.
  Changing a peer's grants needs no new client config, and revoking access
  cuts open connections right away.
- When one host serves several web apps, Parallax's built-in HTTPS proxy
  gates access by hostname (`Host`, SNI and `:authority`) so a guest granted
  one service cannot reach sibling sites on the same IP. Optional nginx
  `allow/deny` snippets are generated too.

## Status

WireGuard works end to end, and most of the Headscale/Tailscale transport has
landed. Both transports are always part of the same gateway, with no
WireGuard-only mode or transport toggles.

What works today:

- **Engine, daemon and database:** `parallax daemon` keeps the configuration
  in a Turso database (SQLite file format), runs the built-in DNS server and
  HTTPS proxy in-process, applies changes on save, repairs firewall or
  WireGuard drift, expires peers at UTC midnight, and tears down cleanly on
  stop.
- **WireGuard transport:** server key generation, address allocation from one
  supernet, live `wg` sync, and per-platform client exports (`linux`, `macos`,
  `windows`, `mobile`).
- **Headscale / Tailscale transport (in progress):** Parallax reads and drives
  Headscale through its admin API (`/api/v1`) and manages a `tailscaled`
  subnet router that advertises and approves the mapped subnets and DNS/proxy
  address (or leaves an existing host `tailscaled` untouched and tells you
  what to run). A Tailscale peer is a Headscale user: `peer add --transport
  tailscale`, `export` (pre-auth keys) and `peer register` (phone/TV logins)
  handle onboarding, and every device that user logs in inherits its grants.
  Headscale ACL policy and split-DNS generation are not implemented yet, so
  direct tailnet peer-to-peer traffic still uses Headscale's own policy and
  split DNS is set in `docker/headscale/config.yaml`.
- **Operations:** `parallax doctor` host checks, automatic `age`-encrypted
  backups with one-command restore (`docs/backup.md`), per-peer activity
  logging into a separate `logs.db` covering WireGuard, Tailscale devices,
  the proxy and DNS (`docs/logging.md`), rootful Docker images
  (`docs/setup.md`), and native unprivileged systemd packages for
  Debian/Ubuntu and Arch (`docs/native.md`).

## Where it's going

The end goal is one gateway where WireGuard and Tailscale run side by side
under one peer list and one set of grants, managed through a built-in web
GUI (Dioxus), alongside a Parallax desktop client (GPUI) so desktops get
automatic split DNS and multiple simultaneous gateways. Phones and TVs stay
on the official Tailscale app (which already splits DNS and runs on Apple
TV), and stock WireGuard and Tailscale apps stay supported everywhere.

What is left to build:

- **Finish the Headscale transport:** generate Headscale's ACL policy and
  split-DNS config from Parallax's grants (default-deny between guests and
  other tailnet devices), support managed Headscale out of the box alongside
  external Headscale (including Headscale state in backups), and verify across
  phones and TVs.
- **Built-in web GUI:** a Dioxus app served by `parallax daemon` to manage
  networks, services, grants and peers across both transports, with a diff
  before apply, an add-device flow that recommends a transport and outputs a
  WireGuard QR or Tailscale login key, a "what can this peer reach" view, and
  activity logs.
- **Parallax desktop client:** a Rust core with a GPUI app for Linux, macOS
  and Windows. Gives desktops automatic split DNS, connects to several
  Parallax gateways at once next to an existing Tailscale network, and falls
  back from WireGuard UDP to WireGuard over TLS on TCP 443 on UDP-hostile
  networks.
- **Later:** client stats, IPv6 mapping (NPTv6), multiple WireGuard
  interfaces, cross-transport bridging, and client-side prefix remapping if
  two Parallax gateways pick overlapping ranges.

## Try it

Build the CLI and walk through the example scenario locally (no root needed):

```sh
cargo build
cp example/parallax.toml /tmp/parallax.toml
sed -i 's#/etc/parallax/wg-server.key#/tmp/wg-server.key#' /tmp/parallax.toml
parallax="target/debug/parallax --db /tmp/parallax.db"
$parallax config import /tmp/parallax.toml
$parallax keygen --write-config
$parallax validate
$parallax generate -o /tmp/parallax-out
$parallax peer add tablet --grant family --platform mobile
$parallax grant attach personal --to tablet
$parallax peer show
$parallax config export
```

The database is the source of truth. TOML is how a configuration gets in
(`config import`), out (`config export`), and edited (`config edit`):

```sh
EDITOR=nvim $parallax config edit -o /tmp/parallax-out
```

With a running gateway and Headscale configured (`docs/setup.md`), Tailscale
peers use the same CLI:

```sh
parallax peer add grandma --transport tailscale --grant family
parallax export grandma                            # fresh login key
parallax peer register grandma hskey-authreq-...   # approve a phone or TV login
parallax headscale status
```

`apply` and `daemon` need Linux with `nft`, `wg` and `ip`. Run the gateway in
rootful Docker (`docker/`, `docs/setup.md`), or natively as an unprivileged
systemd service from a `.deb`, an Arch package or a static binary
(`docs/native.md`). See also: `docs/client-dns.md`, `docs/backup.md`,
`docs/logging.md`, `docs/releasing.md`.

## Layout

- `crates/parallax-core`: model, validation, allocation, WireGuard and
  Tailscale transports, Headscale API and subnet router logic, generators,
  plan/apply, reconcile, doctor. UI-agnostic; all I/O behind traits.
- `crates/parallax-store`: the database (Turso, in SQLite's file format) for
  configuration, encrypted backups, and activity logs.
- `crates/parallax-proxy`: the HTTPS proxy (a task in `parallax daemon`).
- `crates/parallax-dns`: the DNS server (a task in `parallax daemon`):
  per-peer answers, home zones rewritten into mapped space.
- `crates/parallax-cli`: `daemon`, `status`, `validate`, `plan`, `generate`,
  `apply`, `keygen`, `config import|export|edit`,
  `grant create|remove|rename|show|rule|attach|detach|everyone`,
  `peer add|remove|register|show|grants`, `headscale status`,
  `log level|dns|show`, `export`, `doctor`,
  `backup create|list|restore|passphrase`. While the daemon runs, every
  command goes through its socket.
- `docker/`: images, entrypoint, compose with `parallax` + `headscale`
  (pulls released images from GHCR; `compose.build.yml` builds them).
- `packaging/`: the native install: systemd units (`parallax.service` and
  `parallax-tailscaled.service`), sysusers.d, tmpfiles.d, modules-load.d,
  sysctl.d, and the nfpm config for the `.deb` and Arch package.
- `example/parallax.toml`: the canonical scenario, fully commented.
- `tests/integration/`: `netns.sh` (Linux namespace test covering mapping,
  DNS, grants, the HTTPS proxy, activity logging, the bypass matrix, and
  Tailscale peers and subnet routing) and `headscale-binaries.sh`.
- `dev/bench/`: firewall (`firewall.sh`) and activity logging (`logging.sh`)
  benchmarks on network namespaces.
- `dev/staging/`: a real gateway on a dev machine with fake LANs, for
  end-to-end checks and phone tests ([README](dev/staging/README.md)).
- `docs/`: design (`docs/design.md`), guides, and ADRs (`docs/adr/`).

## Tests

```sh
cargo test --workspace                                       # unit, property, golden, CLI end-to-end
UPDATE_GOLDEN=1 cargo test -p parallax-core --test golden    # refresh goldens after an intended change
sudo ./tests/integration/netns.sh                            # Linux only, needs root
sudo dev/staging/staging.sh up && sudo dev/staging/staging.sh smoke   # staging gateway
```

## License

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`). The
licenses of the Rust crates built into `parallax` are collected into
`THIRD-PARTY-LICENSES` (`about.toml`), shipped in the packages, the image
and each release. The `parallax-headscale` image carries Headscale's
BSD-3-Clause license and those of the Go modules built into it, under
`/usr/share/licenses/headscale`.

The Parallax name, wordmark, Bead mascot and the visual assets in `assets/`
are excluded from the code license; see `assets/LICENSE`.
