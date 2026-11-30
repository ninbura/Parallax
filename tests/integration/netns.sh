#!/usr/bin/env bash
# Parallax integration test on Linux network namespaces. Needs root, and:
# nft, wg, ip, dnsmasq, dig, curl, openssl, ping, python3, and the parallax
# binary (PARALLAX=...). KEEP_LOG=<file> keeps a copy of the daemon's log
# (under NETNS_SUITE=parallel, <file>.<suite> for each shard).
# NETNS_PREFIX=<prefix> names the namespaces (default: one per run, so several
# runs can share a machine). Interfaces live inside them and keep their names.
# NETNS_DAEMON=unit runs the daemon (and a doctor) as an unprivileged user under
# packaging/systemd/parallax.service's sandbox and capabilities, as a native
# install does; needs systemd. The default, root, is how the Docker image runs it.
# NETNS_SUITE picks the sections, each suite on the same fresh setup:
#   all          (the default) every section, in order
#   parallel     all shards concurrently on this machine, sharing one binary copy
#   wg-core      doctor, the unit's first start, and (a) to (m)
#   wg-names     (p), (o), (n), (q) (named hosts, public IP, lifecycle, port forwards)
#   wg-grants    (r), (ab), (s), (t), (v), (af) (grants, proxy port/CA, activity log, file writes, web GUI)
#   hs-users     (u) (Headscale users, policy, split DNS; no subnet router)
#   hs-router    (w), (x) (subnet router, phone, logging, clean teardown)
#   hs-stop      (aa), (ac) (unclean stop, failed first apply, host tailscaled)
#   hs-edge      (z), (y) (hidden socket, moved Headscale, expired node)
#   hs-features  (ad) part 1: Taildrop, Tailscale SSH, MagicDNS, own subnet router, Pebble certs
#   hs-host      (ad) part 2: gateway host's own Tailscale over IPv4 and IPv6
#   hs-parity    (ae) (Tailscale parity with WireGuard)
# The hs- suites need HEADSCALE, TAILSCALED and TAILSCALE; all and parallel
# without them skip the Headscale sections.
#
# Topology (every namespace is fresh; names below are without the prefix):
#   home    192.168.1.5   "nginx" (TLS, picks the site by Host: immich and a sibling
#           other.mydomain.com) + home DNS + plain HTTP on 8080 + an echo on 7000
#   gw      eth0 192.168.1.1 (home LAN), wan0 203.0.113.1 (clients), up0 (internet),
#           docker0 172.17.0.1 (a Docker bridge); runs `parallax daemon` (apply, DNS,
#           the HTTPS proxy), which the CLI drives over its socket
#   client  wan0 203.0.113.2 -> gw; lan0 192.168.1.10 on a *foreign* LAN with the
#           same prefix as home; WireGuard interfaces wgp (personal), wgf (family)
#           and wgx (friend)
#   foreign 192.168.1.5   the foreign host (same address as home's) + foreign DNS
#   net     the internet: 9.9.9.9 (a public server and the public resolver),
#           1.2.3.4 (stands in for the home's public IP, which the router would
#           hairpin back into the home) and
#           10.99.0.5 (a private subnet the router knows but Parallax doesn't, like
#           another VLAN)
#   ctr     172.17.0.2, a "container" behind the gateway's Docker bridge
#   tsc     wan0 203.0.114.2 -> gw wan1 203.0.114.1 (10.114.0.2 -> 10.114.0.1 to Headscale); a
#           phone on Tailscale, for (w)
#   tsp     wan0 10.116.0.2 -> gw wan2 10.116.0.1; lan0 192.168.1.10 on a foreign LAN
#           (tsf); a desktop on Tailscale with the personal grant, for (ae)
#   tsf     192.168.1.5   the Tailscale desktop's foreign host (home's address again) +
#           its DNS, for (ae)
#   tso     wan0 10.117.0.2 -> gw wan3 10.117.0.1; another user's Tailscale device,
#           for (ad) host mode
#
# Grants: personal (all_networks + internet, public DNS), family (the proxied
# Immich, a service on the gateway host, two echo ports), friend (internet only),
# one peer each; (r) combines them and adds a grant for everyone.
#
# Assertions: (a) mapped virtual IP lands on the real host, (b) the DNS server
# answers in virtual space, (c) guest reaches only its grants even with 0.0.0.0/0
# AllowedIPs, (d) reapply is idempotent, (e) concurrent changes through the daemon,
# (f) colliding guest network with split DNS, (g) the proxy: by name only, one
# hostname, Host/SNI/:authority checked, (h) internet means public addresses,
# (i) nothing else on the gateway, its Docker bridge or the public address,
# (j) IPv6 from a peer is dropped, (k) a revoked grant cuts open connections,
# (l) DNS answers each tier only its names, and no private address outside the
# configured networks, (m) large DNS answers, (o) guests with internet can't reach
# the home's public IP, and a lookup answered with a private address is refused,
# (p) hosts granted by DNS name are looked up on save and bad ones refused, (q) names
# on the home's public IP reach one port forward each, or HTTPS through the proxy,
# (n) the daemon tears down on SIGTERM and after a failed first apply, re-applies on
# SIGHUP and repairs a deleted table, and keeps the home's public IP across the restart, (r) a peer with two grants
# reaches both and nothing more, a grant for everyone reaches every peer, and changing
# grants keeps addresses and client configs, (s) `grant` and `peer grants` commands
# change access when they return, and a refused one changes nothing, (t) activity
# logging records logged peers' connections, bytes, blocked attempts, proxied
# requests and (when asked) DNS queries, and nobody else's, (u) with HEADSCALE, TAILSCALED and TAILSCALE set, a Tailscale peer (a Headscale user) gets its
# devices' addresses from Headscale, and nobody else's, (w) the subnet router: the daemon logs Parallax's
# tailscaled in to Headscale, advertises and approves the mapped routes, and a phone
# on Tailscale reaches what its grant allows, DNS included, and is logged under its peer, (x) a stopping daemon
# withdraws the router's routes, (z) and keeps the firewall when it can't
# tell they're gone, (aa) after an unclean stop the router routes nothing until
# the daemon is back, (ac) a host's own tailscaled is never logged in, and one
# Parallax logged in loses its routes, (y) an operator's expired node, its tailscaled
# restarted, stays theirs, (ad) Tailscale works as it normally would: a user's own
# devices reach each other, with Taildrop, Tailscale SSH and MagicDNS names, a gateway
# host's own Tailscale stays reachable from them, a user's own subnet router serves
# that user, and `tailscale cert` works (with PEBBLE), none of it for another user's
# devices, (ae) over Tailscale as over WireGuard: the proxy's bypasses fail, personal
# reaches what family doesn't next to a colliding foreign LAN, nothing else on the
# gateway, no IPv6, no exit node for internet, and a revoked grant cuts open
# connections and leaves the policy, (ab) the proxy follows a port change without a restart,
# and without a CA bundle a change still applies, all but the proxied access it adds. Every change goes through
# the daemon and takes effect without SIGHUP.
set -euo pipefail
# Under pipefail `cmd | grep -q` fails when grep stops reading before cmd has
# written everything (SIGPIPE), so a check can flake or a `&& fail` pass
# (issue #89). Let grep read it all: `cmd | grep >/dev/null pattern`.

# First, so a misspelt suite fails before anything is set up, never runs less.
SUITE="${NETNS_SUITE:-all}"
case $SUITE in
    all | parallel | wg-core | wg-names | wg-grants | hs-users | hs-router | hs-stop | hs-edge | hs-features | hs-host | hs-parity) ;;
    *) echo "NETNS_SUITE is all, parallel, wg-core, wg-names, wg-grants, hs-users, hs-router, hs-stop, hs-edge, hs-features, hs-host or hs-parity, not '$SUITE'"; exit 2 ;;
esac
HS_ON=
if [ -n "${HEADSCALE:-}" ] && [ -n "${TAILSCALED:-}" ] && [ -n "${TAILSCALE:-}" ]; then
    case $SUITE in
        wg-core | wg-names | wg-grants) ;;
        *) HS_ON=1 ;;
    esac
elif [ "$SUITE" != all ] && [ "$SUITE" != parallel ] && [ "$SUITE" != wg-core ] && [ "$SUITE" != wg-names ] && [ "$SUITE" != wg-grants ]; then
    echo "NETNS_SUITE=$SUITE needs HEADSCALE, TAILSCALED and TAILSCALE (tests/integration/headscale-binaries.sh)"; exit 2
fi
runs() { [ "$SUITE" = all ] || [ "$SUITE" = "$1" ]; } # suite: whether its sections run
hs_runs() { [ -n "$HS_ON" ] && runs "$1"; }           # the same, for a Headscale suite

PARALLAX="${PARALLAX:-$(cd "$(dirname "$0")/../.." && pwd)/target/debug/parallax}"
[ -x "$PARALLAX" ] || { echo "parallax binary not found at $PARALLAX (cargo build first)"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
for t in nft wg ip dnsmasq dig curl openssl ping python3; do command -v $t >/dev/null || { echo "missing $t"; exit 2; }; done

PREFIX="${NETNS_PREFIX-pxit$$-}"
[[ $PREFIX =~ ^[A-Za-z0-9_-]*$ ]] || { echo "NETNS_PREFIX may hold only letters, digits, _ and -"; exit 2; }

MODE="${NETNS_DAEMON:-root}"
case $MODE in
    root) ;;
    unit) command -v systemd-run >/dev/null && command -v runuser >/dev/null && [ -d /run/systemd/system ] \
              || { echo "NETNS_DAEMON=unit needs systemd and runuser"; exit 2; }
          # The iptables-nft backend's capability check, below.
          for t in iptables iptables-restore ipset; do
              command -v $t >/dev/null || { echo "NETNS_DAEMON=unit needs $t"; exit 2; }
          done ;;
    *) echo "NETNS_DAEMON is root or unit"; exit 2 ;;
esac

# The unit's private /tmp would hide one under /tmp.
WORK_IN=$([ "$MODE" = unit ] && echo /run || echo /tmp)

# Parallel mode: copy the binaries once into $WORK_IN (so every shard hardlinks
# them without duplicating tmpfs RAM) and run all shards side by side.
if [ "$SUITE" = parallel ]; then
    SELF=$(realpath "$0")
    SHARDS=(wg-core wg-names wg-grants)
    need=$(stat -L -c %s "$PARALLAX")
    if [ -n "$HS_ON" ]; then
        SHARDS=(hs-features hs-parity hs-users wg-grants wg-names hs-stop hs-host hs-router wg-core hs-edge)
        need=$((need + $(stat -L -c %s "$HEADSCALE") + $(stat -L -c %s "$TAILSCALED") + $(stat -L -c %s "$TAILSCALE")))
        [ -z "${PEBBLE:-}" ] || need=$((need + $(stat -L -c %s "$PEBBLE")))
    fi
    # Binaries once, plus 96 MiB working headroom per concurrent shard (fits in
    # a 1.6 GiB /run tmpfs on 16 GiB runners while catching low-space hosts).
    need=$((need / 1024 + ${#SHARDS[@]} * 96 * 1024))
    free=$(df --output=avail -k "$WORK_IN" | tail -n1)
    [ "$free" -ge "$need" ] || { echo "only $((free / 1024)) MiB free in $WORK_IN; parallel run needs about $((need / 1024)) MiB"; exit 2; }
    PWORK=$(mktemp -d "$WORK_IN/parallax-par.XXXXXX")
    PPIDS=()
    pclean() {
        trap '' INT TERM HUP
        set +e
        for p in "${PPIDS[@]:-}"; do [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
        for p in "${PPIDS[@]:-}"; do [ -n "$p" ] && wait "$p" 2>/dev/null; done
        rm -rf "$PWORK"
    }
    trap pclean EXIT
    trap 'exit 130' INT TERM HUP
    chmod 0755 "$PWORK"
    mkdir -m 0755 "$PWORK/bin"
    cp "$PARALLAX" "$PWORK/bin/parallax"
    chmod 0555 "$PWORK/bin/parallax"
    PENV=(PARALLAX="$PWORK/bin/parallax" NETNS_DAEMON="$MODE" NETNS_SHARED_BIN=1)
    if [ -n "$HS_ON" ]; then
        cp "$HEADSCALE" "$PWORK/bin/headscale"
        cp "$TAILSCALED" "$PWORK/bin/tailscaled"
        cp "$TAILSCALE" "$PWORK/bin/tailscale"
        chmod 0555 "$PWORK/bin/headscale" "$PWORK/bin/tailscaled" "$PWORK/bin/tailscale"
        PENV+=(HEADSCALE="$PWORK/bin/headscale" TAILSCALED="$PWORK/bin/tailscaled" TAILSCALE="$PWORK/bin/tailscale")
        if [ -n "${PEBBLE:-}" ]; then
            cp "$PEBBLE" "$PWORK/bin/pebble"
            chmod 0555 "$PWORK/bin/pebble"
            PENV+=(PEBBLE="$PWORK/bin/pebble")
        fi
    fi
    # Initialize /run/netns once before shards call `ip netns add` concurrently.
    ip netns add "${PREFIX}init" && ip netns del "${PREFIX}init"
    T0=$SECONDS
    declare -A SPID=()
    for s in "${SHARDS[@]}"; do
        SENV=("${PENV[@]}" NETNS_SUITE="$s" NETNS_PREFIX="${PREFIX}${s}-" NETNS_TIME_FILE="$PWORK/$s.sec")
        [ -z "${KEEP_LOG:-}" ] || SENV+=(KEEP_LOG="${KEEP_LOG}.$s")
        # Launch the shard directly (no wrapper subshell) so $! is the shard's
        # own PID and pclean's SIGTERM runs its cleanup trap.
        env "${SENV[@]}" "$BASH" "$SELF" >"$PWORK/$s.log" 2>&1 &
        SPID[$s]=$!
        PPIDS+=($!)
        sleep 0.2
    done
    FAILED=()
    for s in "${SHARDS[@]}"; do
        if wait "${SPID[$s]}"; then
            echo "PASS suite $s ($(cat "$PWORK/$s.sec" 2>/dev/null || echo '?')s)"
            grep '^SKIP:' "$PWORK/$s.log" || true
        else
            echo "FAIL suite $s ($(cat "$PWORK/$s.sec" 2>/dev/null || echo '?')s)"
            FAILED+=("$s")
        fi
    done
    if [ "${#FAILED[@]}" -gt 0 ]; then
        for s in "${FAILED[@]}"; do
            echo "=== log: $s ==="
            cat "$PWORK/$s.log"
        done
        exit 1
    fi
    if [ -z "$HS_ON" ]; then
        echo "SKIP: (u), (w), (x), (z), (aa), (ac), (ad), (ae) and (y), Headscale (set HEADSCALE, TAILSCALED and TAILSCALE; see tests/integration/headscale-binaries.sh)"
    fi
    echo "ALL PASS ($((SECONDS - T0))s)"
    exit 0
fi

NAMESPACES=""
for ns in home gw client foreign net ctr tsc lab tsp tsf tso; do NAMESPACES+=" $PREFIX$ns"; done
# Cleanup kills everything in these namespaces, so never adopt ones that already exist.
for ns in $NAMESPACES; do
    ip netns list | grep >/dev/null "^$ns\( \|$\)" && { echo "namespace $ns already exists; delete it first"; exit 2; }
done
UNIT_FILE="$(cd "$(dirname "$0")/../.." && pwd)/packaging/systemd/parallax.service"

# Hardlink only explicitly staged read-only binaries from `parallel` mode; in a
# standalone run always copy so we never share inodes with caller files.
copy_bin() {
    if [ -n "${NETNS_SHARED_BIN:-}" ]; then
        ln "$1" "$2" 2>/dev/null || cp "$1" "$2"
    else
        cp "$1" "$2"
    fi
}

# The run copies the binary (and Tailscale's) in, and both are often RAM-backed
# tmpfs: a full one fails a case halfway with "No space left on device". Say so
# first: the copies, and 256 MiB for databases, logs and Headscale. (Parallel
# mode already checked the aggregate budget before launching shards.)
if [ -z "${NETNS_SHARED_BIN:-}" ]; then
    need=$(stat -L -c %s "$PARALLAX")
    [ -z "$HS_ON" ] || need=$((need + $(stat -L -c %s "$TAILSCALE") + $(stat -L -c %s "$TAILSCALED")))
    need=$((need / 1024 + 256 * 1024))
    free=$(df --output=avail -k "$WORK_IN" | tail -n1)
    [ "$free" -ge "$need" ] || { echo "only $((free / 1024)) MiB free in $WORK_IN; a run needs about $((need / 1024)) MiB"; exit 2; }
fi
WORK=$(mktemp -d "$WORK_IN/parallax-it.XXXXXX")
PIDS=()
UNITS=()
CREATED=() # only these are cleaned up: a run that lost a race for a name leaves the winner's alone
cleanup() {
    # A second signal (Ctrl-C twice, `timeout` signalling the process group, CI
    # cancelling) would end bash mid-cleanup and leave the namespaces behind.
    trap '' INT TERM HUP
    set +e
    for u in "${UNITS[@]:-}"; do [ -n "$u" ] && systemctl stop "$u" 2>/dev/null; done
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    # $! above is the backgrounded `inns` subshell, not the server it starts: kill
    # whatever still runs in each namespace, or they outlive the test and keep the
    # caller's stdout open.
    for ns in "${CREATED[@]:-}"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
    done
    sleep 0.2
    for ns in "${CREATED[@]:-}"; do ip netns del "$ns" 2>/dev/null; done
    [ -n "${KEEP_LOG:-}" ] && cp "$WORK/daemon.log" "$KEEP_LOG"
    [ -n "${NETNS_TIME_FILE:-}" ] && echo "$SECONDS" > "$NETNS_TIME_FILE"
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    [ -s "$WORK/daemon.log" ] && { echo "--- daemon log"; tail -30 "$WORK/daemon.log"; }
    exit 1
}
inns() { local ns=$PREFIX$1; shift; ip netns exec "$ns" "$@"; } # role (gw, home, ...), command

# ---------------------------------------------------------------- topology
for ns in $NAMESPACES; do ip netns add "$ns"; CREATED+=("$ns"); ip netns exec "$ns" ip link set lo up; done
veth() { ip link add "$1" netns "$PREFIX$2" type veth peer name "$3" netns "$PREFIX$4"; } # name, ns, peer, ns
veth eth0 gw lan0 home
veth wan0 gw wan0 client
veth lan0 client lan0 foreign
veth up0 gw up0 net
veth vethctr gw eth0 ctr
veth wan1 gw wan0 tsc
inns gw ip addr add 192.168.1.1/24 dev eth0;   inns gw ip link set eth0 up
inns gw ip addr add 203.0.113.1/24 dev wan0;   inns gw ip link set wan0 up
inns gw ip addr add 198.51.100.1/24 dev up0;   inns gw ip link set up0 up
inns gw ip addr add 203.0.114.1/24 dev wan1;   inns gw ip link set wan1 up
inns gw ip route add default via 198.51.100.2
inns gw ip link add docker0 type bridge
inns gw ip addr add 172.17.0.1/16 dev docker0; inns gw ip link set docker0 up
inns gw ip link set vethctr master docker0 up
# Docker's DOCKER-USER chain, as iptables-nft makes it, with the FORWARD jump
# Docker adds. The policy accepts: only Parallax's own accepts are checked here.
inns gw nft add table ip filter
inns gw nft add chain ip filter FORWARD '{ type filter hook forward priority 0; policy accept; }'
inns gw nft add chain ip filter DOCKER-USER
inns gw nft add rule ip filter FORWARD jump DOCKER-USER
inns gw nft add rule ip filter DOCKER-USER return
# Docker's chain as it was, without Parallax's accepts: listed, its own return
# and FORWARD's jump kept, nothing commented "parallax" left.
docker_user_is_dockers() {
    local listing
    listing=$(inns gw nft list chain ip filter DOCKER-USER) || return 1
    grep -q 'return' <<< "$listing" || return 1
    inns gw nft list chain ip filter FORWARD | grep 'jump DOCKER-USER' >/dev/null || return 1
    ! grep -q 'comment "parallax"' <<< "$listing"
}
inns home ip addr add 192.168.1.5/24 dev lan0; inns home ip link set lan0 up
# No static routes back to 10.8.0.0/16 or 100.64.0.0/10: default masquerade = true
# carries replies back through 192.168.1.1 without router routes.
inns client ip addr add 203.0.113.2/24 dev wan0; inns client ip link set wan0 up
inns client ip addr add 192.168.1.10/24 dev lan0; inns client ip link set lan0 up
inns foreign ip addr add 192.168.1.5/24 dev lan0; inns foreign ip link set lan0 up
inns net ip addr add 198.51.100.2/24 dev up0; inns net ip link set up0 up
inns net ip addr add 9.9.9.9/32 dev lo
inns net ip addr add 10.99.0.5/32 dev lo
inns net ip addr add 1.2.3.4/32 dev lo
inns ctr ip addr add 172.17.0.2/16 dev eth0; inns ctr ip link set eth0 up
inns ctr ip route add default via 172.17.0.1
inns tsc ip addr add 203.0.114.2/24 dev wan0; inns tsc ip link set wan0 up
# The phone's way to Headscale. A private address: for a public one, Tailscale
# redials control only on port 443 within 2 minutes of its last dial, so two
# map streams ending close together (as Parallax's router changes its routes)
# would cut the phone off for good.
inns gw ip addr add 10.114.0.1/24 dev wan1
inns tsc ip addr add 10.114.0.2/24 dev wan0
inns gw sysctl -qw net.ipv4.ip_forward=1

# ---------------------------------------------------------------- certificates
# A throwaway CA; one certificate covers both sites on the home "nginx".
mkdir -p "$WORK/ca" "$WORK/certs/immich.mydomain.com"
(
    cd "$WORK/ca"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -subj /CN=parallax-test-ca -keyout ca.key -out ca.pem \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj /CN=immich.mydomain.com -keyout leaf.key -out leaf.csr
    printf 'subjectAltName=DNS:immich.mydomain.com,DNS:other.mydomain.com,DNS:public.mydomain.com\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' > leaf.ext
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
        -extfile leaf.ext -out leaf.pem
) >/dev/null 2>&1 || fail "could not make the test certificates"
cat "$WORK/ca/leaf.pem" "$WORK/ca/ca.pem" > "$WORK/certs/immich.mydomain.com/fullchain.pem"
cp "$WORK/ca/leaf.key" "$WORK/certs/immich.mydomain.com/privkey.pem"
CA="$WORK/ca/ca.pem"
# The clients' own copy: (ab) takes the proxy's bundle away, not theirs.
cp "$CA" "$WORK/ca/client-ca.pem"

# ---------------------------------------------------------------- services
serve() { # ns, address, port, body
    inns "$1" python3 - "$2" "$3" "$4" <<'PY' &
import sys, http.server
addr, port, body = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer((addr, port), H).serve_forever()
PY
    PIDS+=($!)
}
echo_server() { # ns, port: echoes lines back, for connections held across an apply
    # Quiet: held connections end in resets when (n) tears the gateway down.
    inns "$1" python3 - "$2" 2>/dev/null <<'PY' &
import sys, socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
PY
    PIDS+=($!)
}
# The home "nginx": TLS on 443, the site picked by Host, like a box with several vhosts.
inns home python3 - "$WORK/ca/leaf.pem" "$WORK/ca/leaf.key" <<'PY' &
import sys, ssl, http.server
sites = {"immich.mydomain.com": b"home-immich", "other.mydomain.com": b"home-other-vhost"}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = sites.get((self.headers.get("Host") or "").split(":")[0], b"home-default")
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
PIDS+=($!)
serve_peer_ip() { # ns, address, port: echoes the client IP seen by the server
    inns "$1" python3 - "$2" "$3" <<'PY' &
import sys, http.server
addr, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer((addr, port), H).serve_forever()
PY
    PIDS+=($!)
}
serve home 0.0.0.0 8080 home-other
serve_peer_ip home 0.0.0.0 8081
echo_server home 7000
serve gw 0.0.0.0 9090 gw-self
serve gw 0.0.0.0 9091 gw-hidden
serve_peer_ip gw 0.0.0.0 9092
echo_server gw 7000
serve foreign 0.0.0.0 443 foreign-immich
serve net 9.9.9.9 80 internet
serve net 10.99.0.5 80 vlan
serve net 1.2.3.4 80 home-public
serve net 1.2.3.4 8080 home-public-other
# A web server behind the home's public IP (a port forward), with every site on it.
inns net python3 - "$WORK/ca/leaf.pem" "$WORK/ca/leaf.key" <<'PY' &
import sys, ssl, http.server
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = ("forwarded-" + (self.headers.get("Host") or "").split(":")[0]).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("1.2.3.4", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
PIDS+=($!)
serve ctr 0.0.0.0 80 container
# Home DNS: authoritative-ish answers for mydomain.com (big.mydomain.com has 40
# addresses, more than a 512-byte UDP answer holds); foreign DNS for hisdomain.com;
# a "public resolver" on the internet, with one name that points into private space.
BIG=()
for i in $(seq 10 49); do BIG+=(--host-record=big.mydomain.com,192.168.1.$i); done
inns home dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --listen-address=192.168.1.5 --bind-interfaces \
    --address=/immich.mydomain.com/192.168.1.5 --address=/other.mydomain.com/192.168.1.5 \
    --host-record=vlan.mydomain.com,10.99.0.5 --host-record=vlan.mydomain.com,192.168.1.6 \
    --host-record=web.mydomain.com,192.168.1.5 --host-record=away.mydomain.com,10.99.0.5 \
    --host-record=game.mydomain.com,1.2.3.4 --host-record=public.mydomain.com,1.2.3.4 \
    "${BIG[@]}" >/dev/null 2>&1 &
PIDS+=($!)
inns net dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --listen-address=9.9.9.9 --bind-interfaces \
    --address=/example.org/9.9.9.9 --address=/rebind.example.org/192.168.1.5 >/dev/null 2>&1 &
PIDS+=($!)
inns foreign dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --listen-address=192.168.1.5 --bind-interfaces \
    --address=/immich.hisdomain.com/192.168.1.5 >/dev/null 2>&1 &
PIDS+=($!)
sleep 1

# ---------------------------------------------------------------- gateway
FAMILY_GRANTS='{ kind = "service", name = "immich" }, { kind = "service", name = "gwapp" }, { kind = "host_port", ip = "192.168.1.5", port = 7000 }, { kind = "host_port", ip = "192.168.1.1", port = 7000 }'
cat > "$WORK/parallax.toml" <<TOML
[server]
wan_interface = "up0"
[server.wireguard]
supernet = "10.8.0.0/16"
endpoint = "203.0.113.1:51820"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
private_key_file = "$WORK/wg-server.key"
[server.dns]
public_resolver = "9.9.9.9"
[server.firewall]
docker_coexistence = true
[server.backup]
directory = "$WORK/backups"
passphrase_file = "$WORK/backup.passphrase"
[server.proxy]
certificates = "$WORK/certs"
upstream_ca = "$CA"
[server.logs]
path = "$WORK/logs.db"
[[network]]
name = "home"
interface = "eth0"
gateway_address = "192.168.1.1"
subnet = "192.168.1.0/24"
mapped_to = "198.18.1.0/24"
upstream_dns = ["192.168.1.5"]
domains = ["mydomain.com"]
[[service]]
name = "immich"
host = "192.168.1.5"
port = 443
hostnames = ["immich.mydomain.com"]
[[service]]
name = "gwapp"
host = "192.168.1.1"
port = 9090
[[grant]]
name = "personal"
rules = [{ kind = "all_networks" }, { kind = "internet" }, { kind = "public_dns" }]
[[grant]]
name = "family"
rules = [$FAMILY_GRANTS]
[[grant]]
name = "friend"
rules = [{ kind = "internet" }]
TOML
SOCK="$WORK/run/parallax.sock"
# A copy every user can run. Root runs this one too in unit mode, as it
# would /usr/bin/parallax: it starts the CLI again as the service's user for
# the service's files, and that user can't reach a build under a home.
copy_bin "$PARALLAX" "$WORK/parallax"
# The subnet router's socket, (w); the daemon runs `tailscale` from PATH.
TS_SOCK="$WORK/tsr/sock"
mkdir -p "$WORK/bin" "$WORK/tsr" "$WORK/hs-dns"
if [ -n "$HS_ON" ]; then
    copy_bin "$TAILSCALE" "$WORK/bin/tailscale"
    copy_bin "$TAILSCALED" "$WORK/bin/tailscaled"
fi
export PATH="$WORK/bin:$PATH"
if [ "$MODE" = unit ]; then
    P="$WORK/parallax --db $WORK/parallax.db --socket $SOCK --tailscale-socket $TS_SOCK"
else
    P="$PARALLAX --db $WORK/parallax.db --socket $SOCK --tailscale-socket $TS_SOCK"
fi
$P config import "$WORK/parallax.toml" >/dev/null
$P keygen --write-config >/dev/null
# Addresses come from the supernet in order: 10.8.0.2, .3, .4.
$P peer add laptop --grant personal --keep-private-key --platform linux > "$WORK/laptop.conf" 2>/dev/null
$P peer add guest --grant family --dns tunnel_wide --allowed-ips grants_only --keep-private-key \
    --platform mobile > "$WORK/guest.conf" 2>/dev/null
$P peer add friend --grant friend --allowed-ips full_tunnel --keep-private-key --platform linux \
    > "$WORK/friend.conf" 2>/dev/null
$P validate >/dev/null
if runs wg-core; then
    inns gw $P doctor > "$WORK/doctor" || { cat "$WORK/doctor"; fail "doctor rejects the gateway namespace"; }
    # Root in a user namespace (as under rootless Docker) must be refused. That root
    # maps only uid 0, so run a copy it can reach (not one under someone's home).
    if inns gw unshare -U -r "$WORK/parallax" --db "$WORK/parallax.db" --socket "$SOCK" doctor > "$WORK/doctor-userns" 2>&1; then
        fail "doctor accepted a user namespace"
    fi
    grep -q "^FAIL  user namespace" "$WORK/doctor-userns" || fail "doctor did not name the user namespace"
    pass "doctor passes on the gateway and refuses a user namespace"
fi

# As a native install runs it: `nobody` (the test's stand-in for the `parallax`
# user) in the gateway namespace, with the unit's sandbox and capabilities. Only
# what names the unit's own install (its user, paths, commands) is left out; the
# test brings its own.
if [ "$MODE" = unit ]; then
    SANDBOX=()
    while IFS= read -r line; do
        case ${line%%=*} in
            User | Group | Exec* | Restart* | StateDirectory* | RuntimeDirectory* | ReadWritePaths) ;;
            *) SANDBOX+=(-p "$line") ;;
        esac
    done < <(sed -n '/^\[Service\]/,/^\[/p' "$UNIT_FILE" | grep -E '^[A-Za-z]+=')
    printf '%s\n' "${SANDBOX[@]}" | grep >/dev/null '^AmbientCapabilities=CAP_NET_ADMIN' \
        || fail "could not read the sandbox from $UNIT_FILE"
    AS_UNIT=(systemd-run --quiet --collect -p User=nobody -p "NetworkNamespacePath=/run/netns/${PREFIX}gw"
        -p "ReadWritePaths=$WORK" -p "Environment=PATH=$WORK/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
        "${SANDBOX[@]}")
    # Leave executables (which may be hardlinked to parallel mode's shared
    # root-owned copies) owned by root, never writable by `nobody`.
    chown nobody "$WORK"
    find "$WORK" -mindepth 1 -maxdepth 1 ! -name parallax ! -name bin -exec chown -R nobody {} +
fi
if [ "$MODE" = unit ] && runs wg-core; then
    # A first start from nothing: the unit's own ExecStartPre lines, in order,
    # pointed at a fresh directory.
    for d in first bad none; do mkdir "$WORK/$d"; done
    sed "s|^private_key_file = .*|private_key_file = \"$WORK/first/wg-server.key\"|" "$WORK/parallax.toml" \
        > "$WORK/first/parallax.toml"
    printf '[server\n' > "$WORK/bad/parallax.toml"
    chown -R nobody "$WORK/first" "$WORK/bad" "$WORK/none"
    starts=0
    first_start() { # directory
        local line
        while IFS= read -r line; do
            line=${line#ExecStartPre=}
            line=${line//\/usr\/bin\/parallax/"$WORK/parallax --db $1/parallax.db --socket $1/parallax.sock"}
            line=${line//\/etc\/parallax\/parallax.toml/"$1/parallax.toml"}
            starts=$((starts + 1))
            "${AS_UNIT[@]}" --unit="${PREFIX}first-$starts" -p Type=exec --wait --pipe /bin/sh -c "$line" || return 1
        done < <(grep '^ExecStartPre=' "$UNIT_FILE")
    }
    first_start "$WORK/first" > "$WORK/first.out" 2>&1 \
        || { cat "$WORK/first.out"; fail "the unit's first start (import, doctor, keygen) fails as the service"; }
    grep -q "^imported" "$WORK/first.out" || { cat "$WORK/first.out"; fail "the first start did not import the TOML"; }
    [ "$(stat -c '%U %a' "$WORK/first/wg-server.key")" = "nobody 600" ] \
        || fail "the first start's server key is not the service's own, 0600"
    if first_start "$WORK/bad" > "$WORK/bad.out" 2>&1; then fail "a broken TOML did not stop the first start"; fi
    grep -q "^imported" "$WORK/bad.out" && fail "a broken TOML was imported"
    if first_start "$WORK/none" > "$WORK/none.out" 2>&1; then fail "a start with no TOML and no database passed"; fi
    grep -q "^FAIL  configuration" "$WORK/none.out" \
        || { cat "$WORK/none.out"; fail "with no TOML, doctor did not say there's no configuration"; }
    pass "the unit's first start: imports, checks and makes the key as the service; a broken TOML stops it"
    "${AS_UNIT[@]}" --unit="${PREFIX}doctor" -p Type=exec --wait --pipe \
        "$WORK/parallax" --db "$WORK/parallax.db" --socket "$SOCK" doctor > "$WORK/doctor-unit" 2>&1 \
        || { cat "$WORK/doctor-unit"; fail "doctor fails as the native service"; }
    grep -q "^ok    CAP_NET_ADMIN: held, and ambient" "$WORK/doctor-unit" \
        || { cat "$WORK/doctor-unit"; fail "doctor did not see CAP_NET_ADMIN as ambient"; }
    pass "doctor passes as the native service: unprivileged, sandboxed, two ambient capabilities"

    # The iptables-nft backend (issue #52): `iptables-restore` looks the ipsets its
    # rules match up through a raw socket. The unit leaves CAP_NET_RAW out, so
    # doctor stops the start; docs/native.md's drop-in adds it. A drop-in's
    # capability lines add to the unit's, but systemd-run's -p replaces them, so
    # the merged sets are spelled out here.
    WITH_NET_RAW=()
    for p in "${AS_UNIT[@]}"; do
        case $p in
            CapabilityBoundingSet=* | AmbientCapabilities=*) WITH_NET_RAW+=("$p CAP_NET_RAW") ;;
            *) WITH_NET_RAW+=("$p") ;;
        esac
    done
    [ "$(printf '%s\n' "${WITH_NET_RAW[@]}" | grep -c ' CAP_NET_RAW$')" = 2 ] \
        || fail "could not add CAP_NET_RAW to the unit's capabilities"
    mkdir "$WORK/ipt"
    sed 's|^docker_coexistence = true$|&\nbackend = "iptables-nft"|' "$WORK/parallax.toml" > "$WORK/ipt/parallax.toml"
    grep -q '^backend = "iptables-nft"$' "$WORK/ipt/parallax.toml" || fail "could not set the iptables-nft backend"
    printf '*filter\n:PARALLAX_PROBE - [0:0]\n-A PARALLAX_PROBE -m set --match-set netraw_probe src -j ACCEPT\nCOMMIT\n' \
        > "$WORK/ipt/rules"
    chown -R nobody "$WORK/ipt"
    "${AS_UNIT[@]}" --unit="${PREFIX}ipt-import" -p Type=exec --wait --pipe \
        "$WORK/parallax" --db "$WORK/ipt/parallax.db" --socket "$WORK/ipt/parallax.sock" \
        config import "$WORK/ipt/parallax.toml" > "$WORK/ipt/import" 2>&1 \
        || { cat "$WORK/ipt/import"; fail "could not import the iptables-nft configuration as the service"; }
    ipt_doctor() { # unit name, then systemd-run's options
        local name=$1; shift
        "$@" --unit="${PREFIX}$name" -p Type=exec --wait --pipe \
            "$WORK/parallax" --db "$WORK/ipt/parallax.db" --socket "$WORK/ipt/parallax.sock" doctor
    }
    ipt_restore() { # unit name, then systemd-run's options
        local name=$1; shift
        "$@" --unit="${PREFIX}$name" -p Type=exec --wait --pipe \
            /bin/sh -c 'ipset create -exist netraw_probe hash:net && iptables-restore --noflush "$1"' sh "$WORK/ipt/rules"
    }
    if ipt_doctor ipt-doctor "${AS_UNIT[@]}" > "$WORK/ipt/doctor" 2>&1; then
        cat "$WORK/ipt/doctor"; fail "doctor passed iptables-nft under the unit without CAP_NET_RAW"
    fi
    grep -q '^FAIL  CAP_NET_RAW: missing' "$WORK/ipt/doctor" \
        || { cat "$WORK/ipt/doctor"; fail "doctor did not name the missing CAP_NET_RAW"; }
    if ipt_restore ipt-restore "${AS_UNIT[@]}" > "$WORK/ipt/restore" 2>&1; then
        fail "iptables-restore matched an ipset under the unit without CAP_NET_RAW (is the unit too wide?)"
    fi
    grep -q "Can't open socket to ipset" "$WORK/ipt/restore" \
        || { cat "$WORK/ipt/restore"; fail "iptables-restore failed under the unit for another reason"; }
    ipt_doctor ipt-doctor-raw "${WITH_NET_RAW[@]}" > "$WORK/ipt/doctor-raw" 2>&1 \
        || { cat "$WORK/ipt/doctor-raw"; fail "doctor fails iptables-nft under the unit with the drop-in"; }
    grep -q '^ok    CAP_NET_RAW: held, and ambient' "$WORK/ipt/doctor-raw" \
        || { cat "$WORK/ipt/doctor-raw"; fail "doctor did not see CAP_NET_RAW as ambient with the drop-in"; }
    inns gw iptables -S PARALLAX_PROBE >/dev/null 2>&1 && fail "iptables-restore loaded rules without CAP_NET_RAW"
    # With it the service makes the set and commits the rule itself, as apply does.
    ipt_restore ipt-restore-raw "${WITH_NET_RAW[@]}" > "$WORK/ipt/restore-raw" 2>&1 \
        || { cat "$WORK/ipt/restore-raw"; fail "the service can't make an ipset and load a rule matching it with the drop-in"; }
    inns gw iptables -S PARALLAX_PROBE | grep -- '-m set --match-set netraw_probe src -j ACCEPT' >/dev/null \
        || { inns gw iptables -S PARALLAX_PROBE; fail "the rule matching the service's ipset is not in"; }
    inns gw iptables -F PARALLAX_PROBE
    inns gw iptables -X PARALLAX_PROBE
    inns gw ipset destroy netraw_probe
    pass "iptables-nft under the unit: doctor asks for CAP_NET_RAW; with the drop-in the service makes an ipset and loads a rule matching it"
fi

# The daemon applies, then serves DNS and the proxy on the tunnel address. Drift
# checks are hourly here, so the tests below can change live rules on purpose;
# (n) restarts it with a short interval.
start_daemon() { # reconcile interval in seconds
    local unit="${PREFIX}daemon-${#UNITS[@]}"
    if [ "$MODE" = unit ]; then
        UNITS+=("$unit")
        "${AS_UNIT[@]}" --unit="$unit" -p "StandardOutput=append:$WORK/daemon.log" \
            -p "StandardError=append:$WORK/daemon.log" \
            "$WORK/parallax" --db "$WORK/parallax.db" --socket "$SOCK" --tailscale-socket "$TS_SOCK" \
            daemon -o "$WORK/out" --reconcile-every "$1" --headscale-env "$WORK/hs-dns/dns.env"
    else
        inns gw sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/daemon.pid" \
            $P daemon -o "$WORK/out" --reconcile-every "$1" --headscale-env "$WORK/hs-dns/dns.env" \
            >> "$WORK/daemon.log" 2>&1 &
        PIDS+=($!)
    fi
    for _ in $(seq 100); do
        # Up once it answers, even about a failed apply ((ab) restarts it so).
        if { $P status 2>&1 || true; } | grep >/dev/null 'last apply' && inns gw ss -Hltn 'sport = :53' | grep >/dev/null . \
            && inns gw ss -Hltn 'sport = :8443' | grep >/dev/null .; then
            if [ "$MODE" = unit ]; then
                # 0 would mean it already exited, and `kill 0` hits this whole test.
                local pid
                pid=$(systemctl show -p MainPID --value "$unit")
                [ "${pid:-0}" -gt 0 ] || fail "the daemon's unit $unit has no main process"
                echo "$pid" > "$WORK/daemon.pid"
            fi
            return 0
        fi
        sleep 0.1
    done
    fail "parallax daemon did not start"
}
start_daemon 3600
[ "$(stat -c %a "$SOCK")" = 600 ] && [ "$(stat -c %a "$WORK/run")" = 700 ] \
    || fail "the socket or its directory is not owner-only"
# The server's key comes first in the export, before any peer's.
GW_PUB=$($P config export | sed -n 's/^public_key = "\(.*\)"/\1/p' | head -n1)

# Through the daemon: an import applies on save, `apply` re-applies. No SIGHUP;
# the DNS server re-reads its routes right after the apply, and the proxy gets
# its routes from the daemon around it.
apply() { # [TOML file to import]
    if [ -n "${1:-}" ]; then
        $P config import "$1" >/dev/null 2>&1 || fail "import of $1 through the daemon failed"
    else
        $P apply >/dev/null || fail "apply through the daemon failed"
    fi
    sleep 0.3
}

# ---------------------------------------------------------------- clients
# Deliberately widen AllowedIPs to 0.0.0.0/0 (minus the foreign LAN, which stays local):
# the client config is never an enforcement point.
mkclient() { # iface, conf, addr
    local key
    key=$(sed -n 's/^PrivateKey = //p' "$2")
    inns client ip link add "$1" type wireguard
    inns client ip addr add "$3/32" dev "$1"
    inns client wg set "$1" private-key <(echo "$key") peer "$GW_PUB" endpoint 203.0.113.1:51820 \
        allowed-ips 0.0.0.0/0 persistent-keepalive 5
    inns client ip link set "$1" up
}
mkclient wgp "$WORK/laptop.conf" 10.8.0.2
mkclient wgf "$WORK/guest.conf" 10.8.0.3
mkclient wgx "$WORK/friend.conf" 10.8.0.4
# Split tunnel routes for the laptop: virtual range, the gateway and the test's internet hosts.
for dst in 198.18.1.0/24 10.8.0.1/32 9.9.9.9/32 10.99.0.5/32 1.2.3.4/32; do
    inns client ip route add $dst dev wgp src 10.8.0.2
done
# Guest and friend send everything through their tunnel (full tunnel), in their own
# routing tables so all three tunnels coexist in one namespace.
inns client ip rule add from 10.8.0.3 table 200
inns client ip route add default dev wgf table 200
inns client ip rule add from 10.8.0.4 table 201
inns client ip route add default dev wgx table 201
sleep 1

curl_as() { # src, [curl args...], url  -> body or "BLOCKED"
    local src=$1; shift
    # A local veth and WireGuard: an open port connects in milliseconds, so a
    # dropped one is known in 1.5 s, not three (most checks expect drops).
    # Not 1: a SYN lost once is sent again after Linux's 1 s initial RTO.
    inns client curl -s --connect-timeout 1.5 -m 3 --interface "$src" "$@" || echo BLOCKED
}
https_as() { # src, name, address, [curl args...]  -> body or "BLOCKED"
    local src=$1 name=$2 addr=$3; shift 3
    # curl's connect timeout covers the TLS handshake too, which a busy
    # runner can stretch past a bare connect's. The later option wins.
    curl_as "$src" --connect-timeout 3 --cacert "$WORK/ca/client-ca.pem" --resolve "$name:443:$addr" "$@" "https://$name/"
}

LAPTOP=10.8.0.2 GUEST=10.8.0.3 FRIEND=10.8.0.4

# A change from the command line, live when it returns ((s), (w), (ae)).
g() { $P "$@" >/dev/null 2>"$WORK/grant.err" || { cat "$WORK/grant.err"; fail "parallax $*"; }; sleep 0.3; }
# Activity logging's host settings ((t), (w)): byte counts, and a short
# TIME_WAIT, which ends closed TCP flows at once.
log_settings() {
    inns gw sysctl -qw net.netfilter.nf_conntrack_acct=1
    inns gw sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_time_wait=1
}
# wg0 is new after a daemon restart: the clients' sessions are gone until they
# handshake again (up to ~15 s). Traffic from each starts it; wait for all
# three, so a BLOCKED check means the firewall ((n), (ab)).
reconnect() { # what for
    for _ in $(seq 30); do
        for src in $LAPTOP $GUEST $FRIEND; do curl_as $src -m 1 http://198.18.1.1:9090/ >/dev/null; done
        inns gw wg show wg0 latest-handshakes | awk '$2 == 0 { n++ } END { exit n > 0 || NR < 3 }' && return 0
    done
    inns gw wg show wg0 latest-handshakes; fail "$1: the clients did not reconnect after the restart"
}

status_as() { # src, name, [dig args...]  -> the response status, e.g. NOERROR
    local src=$1 name=$2; shift 2
    inns client dig +time=2 +tries=1 -b "$src" @10.8.0.1 "$name" "$@" | sed -n 's/.*status: \([A-Z]*\).*/\1/p'
}
short_as() { # src, name, [dig args...]
    local src=$1 name=$2; shift 2
    inns client dig +short +time=2 +tries=1 -b "$src" @10.8.0.1 "$name" "$@" || true
}

if runs wg-core; then
    # (a) mapped virtual IP lands on the real host; default masquerade needs no
    # static routes on home, while routed mode preserves the peer's tunnel IP.
    [ "$(curl_as $LAPTOP http://198.18.1.5:8080/)" = home-other ] || fail "(a) personal -> 198.18.1.5:8080"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8081/)" = 192.168.1.1 ] || fail "(a) default masquerade did not SNAT LAN traffic to 192.168.1.1"
    [ "$(https_as $LAPTOP immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(a) personal -> immich directly"
    [ "$(https_as $LAPTOP other.mydomain.com 198.18.1.5)" = home-other-vhost ] || fail "(a) personal -> the sibling vhost directly"
    [ "$(curl_as $LAPTOP http://198.18.1.1:9090/)" = gw-self ] || fail "(a) personal -> service on the gateway host"
    [ "$(curl_as $LAPTOP http://198.18.1.1:9092/)" = "$LAPTOP" ] || fail "(a) local delivery to gateway_address was masqueraded"
    $P config export > "$WORK/masq-before.toml" || fail "(a) config export"
    sed 's/^masquerade = true$/masquerade = false/' "$WORK/masq-before.toml" > "$WORK/routed.toml"
    $P config import "$WORK/routed.toml" >/dev/null || fail "(a) switching to masquerade = false"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8081/)" = BLOCKED ] || fail "(a) routed mode reached home without a return route"
    inns home ip route add 10.8.0.0/16 via 192.168.1.1
    [ "$(curl_as $LAPTOP http://198.18.1.5:8081/)" = "$LAPTOP" ] || fail "(a) routed mode did not preserve peer source IP"
    inns home ip route del 10.8.0.0/16 via 192.168.1.1
    $P config import "$WORK/masq-before.toml" >/dev/null || fail "(a) restoring default masquerade = true"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8081/)" = 192.168.1.1 ] || fail "(a) restoring default masquerade broke LAN reachability"
    pass "(a) personal peer reaches the mapped virtual address on the real host and on the gateway host (default masquerade + routed opt-out)"

    # (b) DNS answers in virtual space
    ANS=$(inns client dig +short -b $LAPTOP @10.8.0.1 immich.mydomain.com)
    [ "$ANS" = 198.18.1.5 ] || fail "(b) DNS answered '$ANS'"
    pass "(b) DNS rewrites immich.mydomain.com to 198.18.1.5"

    # (c) guest: granted host:port works, everything else is dropped despite 0.0.0.0/0
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = BLOCKED ] || fail "(c) guest reached a non-granted port"
    [ "$(curl_as $GUEST http://198.18.1.1:9090/)" = gw-self ] || fail "(c) guest -> granted service on the gateway host"
    [ "$(curl_as $GUEST http://198.18.1.1:9091/)" = BLOCKED ] || fail "(c) guest reached a non-granted port on the gateway host"
    [ "$(curl_as $GUEST http://198.18.1.1:8080/)" = BLOCKED ] || fail "(c) guest reached the gateway LAN address"
    ANS=$(inns client dig +short +time=1 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com || true)
    [ "$ANS" = 198.18.1.5 ] || fail "(c) guest could not look up its granted name (tunnel-wide DNS): '$ANS'"
    pass "(c) guest reaches only its granted host:port; wider AllowedIPs change nothing"

    # (d) reapply is idempotent
    inns gw nft list table inet parallax > "$WORK/nft1"; inns gw wg showconf wg0 > "$WORK/wg1"
    apply
    inns gw nft list table inet parallax > "$WORK/nft2"; inns gw wg showconf wg0 > "$WORK/wg2"
    diff -q "$WORK/nft1" "$WORK/nft2" >/dev/null || fail "(d) nft ruleset changed on reapply"
    diff -q "$WORK/wg1" "$WORK/wg2" >/dev/null || fail "(d) wg config changed on reapply"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8080/)" = home-other ] || fail "(d) traffic broken after reapply"
    pass "(d) reapply is idempotent"

    # (e) changes through the daemon: eight `peer add`s at once all land, with distinct
    # addresses, and are live on wg0 when each command returns (one writer, no SIGHUP)
    ADDS=()
    for i in $(seq 8); do
        $P peer add "dev$i" --grant family >/dev/null 2>"$WORK/add$i.err" &
        ADDS+=($!)
    done
    for i in $(seq 8); do
        wait "${ADDS[$((i - 1))]}" || { cat "$WORK/add$i.err"; fail "(e) concurrent peer add dev$i failed"; }
    done
    ADDRS=$($P peer show | sed -n 's/^dev[0-9]* .*address=\([^ ]*\).*/\1/p' | sort -u)
    [ "$(grep -c . <<<"$ADDRS")" = 8 ] || fail "(e) eight peers, eight addresses: '$ADDRS'"
    [ "$(inns gw wg show wg0 peers | grep -c .)" = 11 ] || fail "(e) the new peers are not on wg0"
    for i in $(seq 8); do $P peer remove "dev$i" >/dev/null 2>&1 || fail "(e) peer remove dev$i"; done
    [ "$(inns gw wg show wg0 peers | grep -c .)" = 3 ] || fail "(e) removed peers are still on wg0"
    grep -q 'applying (SIGHUP)' "$WORK/daemon.log" && fail "(e) something sent SIGHUP"
    pass "(e) concurrent peer adds through the daemon land with distinct addresses and apply on save"

    # (f) colliding guest network: same name pattern, both boxes at 192.168.1.5
    FOREIGN=$(inns client dig +short @192.168.1.5 immich.hisdomain.com)   # via lan0, local resolver
    [ "$FOREIGN" = 192.168.1.5 ] || fail "(f) foreign resolver answered '$FOREIGN'"
    HOME_ANS=$(inns client dig +short -b $LAPTOP @10.8.0.1 immich.mydomain.com)
    [ "$HOME_ANS" = 198.18.1.5 ] || fail "(f) home name via the gateway answered '$HOME_ANS'"
    [ "$(inns client curl -s -m 3 --resolve immich.hisdomain.com:443:$FOREIGN http://immich.hisdomain.com:443/)" = foreign-immich ] \
        || fail "(f) immich.hisdomain.com did not reach the foreign box"
    [ "$(https_as $LAPTOP immich.mydomain.com "$HOME_ANS")" = home-immich ] \
        || fail "(f) immich.mydomain.com did not reach the home box"
    pass "(f) foreign 192.168.1.5 and home 198.18.1.5 are both reachable, names resolve to the right one"

    # (g) the proxy: the guest reaches Immich by name, and nothing else on that box
    ANS=$(inns client dig +short +time=1 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com || true)
    [ "$(https_as $GUEST immich.mydomain.com "$ANS" -w ' %{http_version}')" = "home-immich 2" ] \
        || fail "(g) guest -> immich by name through the proxy (HTTP/2)"
    [ "$(https_as $GUEST immich.mydomain.com "$ANS" --http1.1)" = home-immich ] \
        || fail "(g) guest -> immich by name through the proxy (HTTP/1.1)"
    [ "$(curl_as $GUEST -k https://198.18.1.5/)" = BLOCKED ] || fail "(g) guest reached the raw IP (no SNI)"
    [ "$(https_as $GUEST other.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(g) guest reached the sibling vhost"
    [ "$(https_as $GUEST other.mydomain.com 198.18.1.5 -k)" = BLOCKED ] || fail "(g) guest reached the sibling vhost (no verify)"
    CODE=$(https_as $GUEST immich.mydomain.com 198.18.1.5 --http1.1 -H 'Host: other.mydomain.com' -o /dev/null -w '%{http_code}')
    [ "$CODE" = 421 ] || fail "(g) Host != SNI answered '$CODE'"
    CODE=$(https_as $GUEST immich.mydomain.com 198.18.1.5 --http2 -H 'Host: other.mydomain.com' -o /dev/null -w '%{http_code} %{http_version}')
    [ "$CODE" = "421 2" ] || fail "(g) HTTP/2 :authority != SNI answered '$CODE'"
    [ "$(curl_as $GUEST http://198.18.1.5:443/)" = BLOCKED ] || fail "(g) guest spoke plain HTTP to 443"
    pass "(g) guest reaches immich by name through the proxy; raw IP, sibling vhost, Host and :authority mismatches fail"

    # (h) internet: public addresses only, except for an all_networks tier
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = internet ] || fail "(h) friend -> a public address"
    [ "$(curl_as $FRIEND http://10.99.0.5/)" = BLOCKED ] || fail "(h) friend reached a private subnet through the router"
    [ "$(curl_as $FRIEND http://198.18.1.5:8080/)" = BLOCKED ] || fail "(h) friend reached a configured network"
    [ "$(curl_as $LAPTOP http://10.99.0.5/)" = vlan ] || fail "(h) personal (all_networks) -> a private subnet through the router"
    [ "$(curl_as $GUEST http://9.9.9.9/)" = BLOCKED ] || fail "(h) guest without internet reached a public address"
    pass "(h) internet reaches public addresses only; all_networks keeps private space"

    # (i) nothing else on the gateway: other ports, the proxy, the Docker bridge, the public address
    [ "$(inns gw curl -s -m 3 http://172.17.0.2/)" = container ] || fail "(i) the container is not up"
    for src in $GUEST $FRIEND; do
        [ "$(curl_as $src http://172.17.0.1:9090/)" = BLOCKED ] || fail "(i) $src reached the Docker bridge address"
        [ "$(curl_as $src http://172.17.0.2/)" = BLOCKED ] || fail "(i) $src reached a container"
        [ "$(curl_as $src http://203.0.113.1:9090/)" = BLOCKED ] || fail "(i) $src reached the gateway's public address"
        [ "$(curl_as $src http://10.8.0.1:9091/)" = BLOCKED ] || fail "(i) $src reached another port on the gateway"
    done
    for src in $LAPTOP $FRIEND; do
        [ "$(curl_as $src -k --resolve immich.mydomain.com:8443:10.8.0.1 https://immich.mydomain.com:8443/)" = BLOCKED ] \
            || fail "(i) $src reached the proxy port without a proxied grant"
    done
    pass "(i) other gateway ports, the proxy port, the Docker bridge and the public address are dropped"

    # (j) IPv6: the gateway forwards it, a peer sends it, and the firewall drops it.
    # WireGuard alone would drop it (AllowedIPs is IPv4), so widen the guest's on the gateway.
    inns gw sysctl -qw net.ipv6.conf.all.forwarding=1
    inns gw ip -6 addr add fd00:1::1/64 dev eth0 nodad
    inns home ip -6 addr add fd00:1::5/64 dev lan0 nodad
    inns home ip -6 route add fd00:8::/64 via fd00:1::1
    inns gw ip -6 route add fd00:8::/64 dev wg0
    inns client ip -6 addr add fd00:8::2/128 dev wgf nodad
    inns client ip -6 route add fd00:1::/64 dev wgf
    inns client wg set wgf peer "$GW_PUB" allowed-ips 0.0.0.0/0,::/0
    GUEST_PUB=$(inns client wg show wgf public-key)
    widen() { inns gw wg set wg0 peer "$GUEST_PUB" allowed-ips 10.8.0.3/32,fd00:8::2/128; }
    ping6_as() { inns client ping -6 -c 1 -W 2 -I fd00:8::2 "$1" >/dev/null 2>&1 && echo reached || echo BLOCKED; }
    widen
    inns gw nft flush chain inet parallax input
    inns gw nft flush chain inet parallax forward
    [ "$(ping6_as fd00:1::5)" = reached ] || fail "(j) IPv6 setup: without Parallax's rules the guest can't reach home"
    [ "$(ping6_as fd00:1::1)" = reached ] || fail "(j) IPv6 setup: without Parallax's rules the guest can't reach the gateway"
    apply
    widen
    [ "$(ping6_as fd00:1::5)" = BLOCKED ] || fail "(j) IPv6 from a peer was forwarded"
    [ "$(ping6_as fd00:1::1)" = BLOCKED ] || fail "(j) IPv6 from a peer reached the gateway"
    apply   # back to IPv4-only AllowedIPs
    pass "(j) IPv6 from a peer is dropped, forwarded or to the gateway"

    # (k) revoking a grant cuts connections that are already open: forwarded to the LAN,
    # to a service on the gateway host, and through the proxy. The laptop's connection
    # is the control: its grants don't change, so it must survive the same apply.
    inns client python3 - "$WORK/hold" "$CA" <<'PY' > "$WORK/hold.out" 2>&1 &
import os, socket, ssl, sys, threading, time
gate, ca = sys.argv[1], sys.argv[2]
def tcp(src, addr):
    s = socket.create_connection((addr, 7000), timeout=3, source_address=(src, 0))
    def ask(word):
        s.sendall(word + b"\n")
        return s.recv(64) == word + b"\n"
    return ask
def https(src, addr):
    ctx = ssl.create_default_context(cafile=ca)
    raw = socket.create_connection((addr, 443), timeout=3, source_address=(src, 0))
    s = ctx.wrap_socket(raw, server_hostname="immich.mydomain.com")
    def ask(_):
        s.sendall(b"GET / HTTP/1.1\r\nHost: immich.mydomain.com\r\n\r\n")
        # The head and the body can come in separate reads.
        got = b""
        while b"home-immich" not in got:
            part = s.recv(4096)
            if not part:
                return False
            got += part
        return True
    return ask
cases = [
    ("guest-lan", tcp, "10.8.0.3", "198.18.1.5"),
    ("guest-gateway", tcp, "10.8.0.3", "198.18.1.1"),
    ("guest-proxy", https, "10.8.0.3", "198.18.1.5"),
    ("laptop-lan", tcp, "10.8.0.2", "198.18.1.5"),
]
results = {}
def run(name, kind, src, addr):
    try:
        ask = kind(src, addr)
        if not ask(b"one"):
            results[name] = "BROKEN"; return
        opened.add(name)
        print(f"open {name}", flush=True)
        while not os.path.exists(gate):
            time.sleep(0.1)
        results[name] = "ALIVE" if ask(b"two") else "CLOSED"
    except OSError:
        results[name] = "CLOSED" if name in opened else "BROKEN"
opened = set()
threads = []
for c in cases:
    t = threading.Thread(target=run, args=c); t.start(); threads.append(t)
for t in threads:
    t.join()
for name, *_ in cases:
    print(f"{name} {results.get(name, 'BROKEN')}", flush=True)
PY
    PIDS+=($!)
    for _ in $(seq 50); do [ "$(grep -c '^open' "$WORK/hold.out")" = 4 ] && break; sleep 0.1; done
    [ "$(grep -c '^open' "$WORK/hold.out")" = 4 ] || { cat "$WORK/hold.out"; fail "(k) could not open the held connections"; }
    # The whole configuration (peers included), and a copy whose family grant
    # keeps only its gwapp rule.
    $P config export > "$WORK/full.toml"
    python3 - "$WORK/full.toml" > "$WORK/revoked.toml" <<'PY'
# `config export` writes several rules one per line inside `rules = [`.
import sys
grant, in_rules = None, False
for line in open(sys.argv[1]):
    if line.startswith("[["):
        grant = None
    elif line.startswith("name = ") and grant is None:
        grant = line.split('"')[1]
    if line.startswith("rules = ["):
        in_rules = line.rstrip().endswith("[")
    elif in_rules and line.startswith("]"):
        in_rules = False
    elif in_rules and grant == "family" and '"gwapp"' not in line:
        continue
    sys.stdout.write(line)
PY
    python3 - "$WORK/full.toml" "$WORK/revoked.toml" <<'PY' || fail "(k) could not write the revoked config"
import sys, tomllib
def rules(path):
    g = next(g for g in tomllib.load(open(path, "rb"))["grant"] if g["name"] == "family")
    return g["rules"]
full, revoked = rules(sys.argv[1]), rules(sys.argv[2])
assert len(full) == 4 and revoked == [{"kind": "service", "name": "gwapp"}], (full, revoked)
PY
    apply "$WORK/revoked.toml"
    touch "$WORK/hold"
    for _ in $(seq 100); do [ "$(grep -cE ' (ALIVE|CLOSED|BROKEN)$' "$WORK/hold.out")" = 4 ] && break; sleep 0.1; done
    for c in guest-lan guest-gateway guest-proxy; do
        grep -q "^$c CLOSED$" "$WORK/hold.out" || { cat "$WORK/hold.out"; fail "(k) $c survived the revoked grant"; }
    done
    grep -q "^laptop-lan ALIVE$" "$WORK/hold.out" || { cat "$WORK/hold.out"; fail "(k) the laptop's connection did not survive an unrelated change"; }
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(k) guest opened a new connection after the revoke"
    # The DNS server re-read its routes after the same apply: the name went with the grant.
    ST=$(inns client dig +time=2 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
    [ "$ST" = REFUSED ] || fail "(k) guest still looked up immich after the revoke: '$ST'"
    apply "$WORK/full.toml"   # restore the grants
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(k) guest grant not restored"
    ANS=$(inns client dig +short +time=2 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com || true)
    [ "$ANS" = 198.18.1.5 ] || fail "(k) guest name not restored: '$ANS'"
    pass "(k) a revoked grant cuts open connections (LAN, gateway host, proxy) and the name; others survive"

    # (l) DNS answers each tier only the names it may reach
    [ "$(short_as $LAPTOP example.org)" = 9.9.9.9 ] || fail "(l) personal (public_dns) could not look up a public name"
    [ -z "$(short_as $LAPTOP rebind.example.org)" ] || fail "(l) a public name answered with a private address"
    [ "$(status_as $LAPTOP rebind.example.org)" = NOERROR ] || fail "(l) rebind.example.org: wanted an empty NOERROR"
    [ "$(status_as $LAPTOP immich.mydomain.com AAAA)" = NOERROR ] && [ -z "$(short_as $LAPTOP immich.mydomain.com AAAA)" ] \
        || fail "(l) a home name answered AAAA"
    [ "$(short_as $LAPTOP vlan.mydomain.com)" = 198.18.1.6 ] \
        || fail "(l) vlan.mydomain.com: wanted only 198.18.1.6, not the address on no configured network"
    [ "$(status_as $GUEST other.mydomain.com)" = REFUSED ] || fail "(l) guest looked up a sibling vhost's name"
    [ "$(status_as $GUEST example.org)" = REFUSED ] || fail "(l) guest (no public_dns) looked up a public name"
    [ "$(status_as $GUEST example.org +tcp)" = REFUSED ] || fail "(l) guest looked up a public name over TCP"
    [ "$(status_as $FRIEND example.org)" = REFUSED ] || fail "(l) friend (internet, no public_dns) looked up a public name"
    [ "$(status_as $FRIEND immich.mydomain.com)" = REFUSED ] || fail "(l) friend looked up a home name"
    ST=$(inns gw dig +time=2 +tries=1 @10.8.0.1 immich.mydomain.com | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
    [ "$ST" = REFUSED ] || fail "(l) a source outside every tier got '$ST'"
    pass "(l) DNS: personal gets home and public names; guest only its hostname; friend nothing; rebinding answers and unknown private addresses dropped"

    # (m) large answers: truncated over plain UDP, then complete over TCP (dig retries itself)
    BIG_ANS=$(short_as $LAPTOP big.mydomain.com +noedns)
    [ "$(grep -c '^198\.18\.1\.' <<<"$BIG_ANS")" = 40 ] || fail "(m) big.mydomain.com over UDP then TCP: '$BIG_ANS'"
    inns client dig +noedns +ignore +time=2 +tries=1 -b $LAPTOP @10.8.0.1 big.mydomain.com | grep >/dev/null 'flags: qr tc' \
        || fail "(m) the 512-byte UDP answer was not truncated"
    [ "$(short_as $LAPTOP big.mydomain.com +tcp | grep -c '^198\.18\.1\.')" = 40 ] || fail "(m) big.mydomain.com over TCP"
    pass "(m) a 40-address answer truncates over UDP and arrives whole over TCP, rewritten"
fi

if runs wg-names; then
    # (p) a host granted by name: looked up through its network's resolver when the change
    # is saved; the tier reaches that port and may look the name up. A name that doesn't
    # resolve is refused, and so is one that resolves outside every configured network.
    $P config export > "$WORK/named-before.toml"
    grep -q 'host = "192.168.1.5", ports = \["7000/tcp"\]' "$WORK/named-before.toml" \
        || fail "(p) host_port grants written with ip = ... don't export as host grants with ports"
    named() { # host -> a config granting family a few ports on it, 8080/tcp among them
        sed "/host = \"192.168.1.5\", ports = \[\"7000\/tcp\"\] }/a\\
    { kind = \"host\", host = \"$1\", ports = [\"8080\/tcp\", \"5353\/udp\", \"9000-9010\/tcp\"] }," \
            "$WORK/named-before.toml" > "$WORK/named-$1.toml"
        echo "$WORK/named-$1.toml"
    }
    [ "$(status_as $GUEST web.mydomain.com)" = REFUSED ] || fail "(p) guest looked up a name it isn't granted"
    apply "$(named web.mydomain.com)"
    grep -qx "name web.mydomain.com: 192.168.1.5" <<<"$($P status)" || { $P status; fail "(p) the name was not looked up on save"; }
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = home-other ] || fail "(p) guest -> the host granted by name"
    [ "$(short_as $GUEST web.mydomain.com)" = 198.18.1.5 ] || fail "(p) guest could not look up the name it's granted"
    refused() { # host, what the refusal must say
        if $P config import "$(named "$1")" > "$WORK/named.err" 2>&1; then
            fail "(p) a save granting $1 was accepted"
        fi
        grep -qF "$2" "$WORK/named.err" || { cat "$WORK/named.err"; fail "(p) the refusal of $1 doesn't say why"; }
    }
    refused nosuch.mydomain.com "nosuch.mydomain.com"
    refused away.mydomain.com "away.mydomain.com resolved to 10.99.0.5, outside every configured network"
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = home-other ] || fail "(p) a refused save changed the gateway"
    apply "$WORK/named-before.toml"
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = BLOCKED ] || fail "(p) the grant by name outlived its removal"
    grep -q "^name " <<<"$($P status)" && fail "(p) a name no longer used is still listed"
    pass "(p) a host granted by name: looked up on save, reached on its port, its name answers; bad names are refused"

    # (o) the home's public IP: guests with internet drop it (the router would hairpin it
    # back into the home); the owner's all_networks tier doesn't. The endpoint here
    # is a documentation address, so not the public IP; a fixed address counts the moment
    # it's saved. A hostname is looked up and re-applied when it changes; an answer with
    # a private address is refused, and the last address found stays.
    public_ip_is() { # address
        for _ in $(seq 50); do grep -qx "home public IP: $1" <<<"$($P status)" && return 0; sleep 0.1; done
        $P status; return 1
    }
    grep -q "home public IP" <<<"$($P status)" && fail "(o) the private endpoint was taken as the public IP"
    grep -q "the endpoint 203.0.113.1:51820 is not a public address" "$WORK/daemon.log" \
        || fail "(o) the daemon did not say why the public IP is unknown"
    # A refused save changes nothing, not even the public IP its own endpoint gives (#45):
    # it adds a name, so its endpoint's hostname is looked up, but the name doesn't resolve.
    sed 's/^endpoint = .*/endpoint = "home.example.org:51820"/' "$(named nosuch.mydomain.com)" \
        > "$WORK/refused-ip.toml"
    grep -q '^endpoint = "home.example.org:51820"$' "$WORK/refused-ip.toml" || fail "(o) no endpoint to change"
    $P config import "$WORK/refused-ip.toml" > "$WORK/refused-ip.err" 2>&1 \
        && fail "(o) a save granting nosuch.mydomain.com was accepted"
    grep -q "nosuch.mydomain.com" "$WORK/refused-ip.err" \
        || { cat "$WORK/refused-ip.err"; fail "(o) the save was refused for another reason"; }
    STATUS=$($P status) || fail "(o) status failed"
    grep -q "home public IP" <<<"$STATUS" && fail "(o) a refused save recorded the public IP its endpoint gives"
    $P config export > "$WORK/public-ip.toml"
    sed -i 's/^\[server.public_ip\]$/&\naddress = "1.2.3.4"/' "$WORK/public-ip.toml"
    apply "$WORK/public-ip.toml"
    public_ip_is 1.2.3.4 || fail "(o) a saved public_ip.address is not in effect"
    [ "$(curl_as $FRIEND http://1.2.3.4/)" = BLOCKED ] || fail "(o) friend reached the home's public IP"
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = internet ] || fail "(o) friend lost the internet"
    [ "$(curl_as $LAPTOP http://1.2.3.4/)" = home-public ] || fail "(o) personal (all_networks) can't reach the home's public IP"
    # A hostname the public resolver answers with 9.9.9.9 (dnsmasq answers all of example.org).
    sed -e '/^address = "1.2.3.4"$/d' -e 's/^endpoint = .*/endpoint = "home.example.org:51820"/' \
        "$WORK/public-ip.toml" > "$WORK/public-ip-name.toml"
    apply "$WORK/public-ip-name.toml"
    public_ip_is 9.9.9.9 || fail "(o) the endpoint's hostname was not looked up"
    for _ in $(seq 50); do grep -q "applying (the home's public IP changed)" "$WORK/daemon.log" && break; sleep 0.1; done
    grep -q "applying (the home's public IP changed)" "$WORK/daemon.log" || fail "(o) no re-apply for the looked-up address"
    sleep 0.3
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = BLOCKED ] || fail "(o) friend reached the looked-up public IP"
    [ "$(curl_as $FRIEND http://1.2.3.4/)" = home-public ] || fail "(o) the old address is still dropped"
    sed -e 's/^endpoint = .*/endpoint = "rebind.example.org:51820"/' \
        "$WORK/public-ip-name.toml" > "$WORK/public-ip-rebind.toml"
    apply "$WORK/public-ip-rebind.toml"
    for _ in $(seq 50); do grep -q "isn't a public address" "$WORK/daemon.log" && break; sleep 0.1; done
    grep -q "rebind.example.org through 9.9.9.9: answered 192.168.1.5, which isn't a public address" "$WORK/daemon.log" \
        || fail "(o) a private answer was not refused"
    grep -q "keeping the last known 9.9.9.9" "$WORK/daemon.log" || fail "(o) the last known address was not kept"
    public_ip_is 9.9.9.9 || fail "(o) the address changed after a refused answer"
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = BLOCKED ] || fail "(o) friend reached the home's public IP after a refused lookup"
    # Without a daemon, `generate` looks the public IP up as `apply` does (#44): on a
    # database that never stored one, the guests' drop still has the address.
    FRESH="${P%% --db *} --db $WORK/fresh.db --socket $WORK/fresh.sock"
    # As the service's user: root refuses a database under its directory.
    [ "$MODE" = unit ] && FRESH="runuser -u nobody -- $FRESH"
    $FRESH config import "$WORK/public-ip-name.toml" >/dev/null || fail "(o) import into a fresh database failed"
    inns gw $FRESH generate -o "$WORK/fresh-out" >/dev/null 2>"$WORK/fresh.err" \
        || { cat "$WORK/fresh.err"; fail "(o) generate without a daemon failed"; }
    grep -Eq 'elements = \{.* 9\.9\.9\.9, .*198\.18\.0\.0/15' "$WORK/fresh-out/nftables/parallax.nft" \
        || fail "(o) generate without a daemon did not look the public IP up"
    pass "(o) guests drop the home's public IP: configured, looked up and re-applied on change; a private answer is refused"

    # (n) the daemon's lifecycle: SIGTERM takes the gateway down and removes the socket;
    # a new daemon re-applies on SIGHUP and puts back a table someone deleted.
    # Docker coexistence is on: the accepts are in Docker's chain until the end.
    [ "$(inns gw nft list chain ip filter DOCKER-USER | grep -c 'comment "parallax"')" -ge 2 ] \
        || fail "(n) Parallax's DOCKER-USER accepts aren't there while it runs"
    DAEMON=$(cat "$WORK/daemon.pid")
    kill -TERM "$DAEMON"
    for _ in $(seq 50); do kill -0 "$DAEMON" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$DAEMON" 2>/dev/null && fail "(n) the daemon did not stop on SIGTERM"
    inns gw nft list table inet parallax >/dev/null 2>&1 && fail "(n) the table outlived the daemon"
    inns gw ip link show wg0 >/dev/null 2>&1 && fail "(n) wg0 outlived the daemon"
    docker_user_is_dockers || fail "(n) DOCKER-USER isn't Docker's own after the daemon stopped"
    [ -e "$SOCK" ] && fail "(n) the socket outlived the daemon"
    if [ "$MODE" = unit ]; then
        # Root opening the service's database would leave files the service can't open.
        if $P validate > "$WORK/root.err" 2>&1; then fail "(n) root opened the service's database directly"; fi
        grep -q "belongs to user 'nobody', and no daemon answers" "$WORK/root.err" \
            || { cat "$WORK/root.err"; fail "(n) root's refusal doesn't say whose database it is"; }
        if inns gw timeout 20 $P daemon -o "$WORK/out" > "$WORK/root-daemon.err" 2>&1; then
            fail "(n) root ran a daemon on the service's database"
        fi
        grep -q "a daemon run as root would leave files that user can't open" "$WORK/root-daemon.err" \
            || { cat "$WORK/root-daemon.err"; fail "(n) root's daemon didn't say why it refused"; }
        inns gw nft list table inet parallax >/dev/null 2>&1 && fail "(n) root's refused daemon applied anyway"
        runuser -u nobody -- "$WORK/parallax" --db "$WORK/parallax.db" --socket "$SOCK" validate >/dev/null \
            || fail "(n) without a daemon the service's user opens the database itself"
    else
        $P validate >/dev/null || fail "(n) without a daemon the CLI opens the database itself"
    fi
    # A first apply that fails partway takes down what it set up (#53): another
    # socket holds WireGuard's port, so wg0 can't come up once the table and wg0 are in.
    # Not through `inns`: $! must be python itself, or killing it leaves the port held.
    ip netns exec "${PREFIX}gw" python3 -c 'import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 51820)); time.sleep(60)' &
    HOLDER=$!
    PIDS+=($HOLDER)
    for _ in $(seq 50); do inns gw ss -Hlun 'sport = :51820' | grep >/dev/null . && break; sleep 0.1; done
    inns gw ss -Hlun 'sport = :51820' | grep >/dev/null . || fail "(n) could not hold WireGuard's port"
    if [ "$MODE" = unit ]; then
        UNITS+=("${PREFIX}held")
        held=(timeout 30 "${AS_UNIT[@]}" --unit="${PREFIX}held" --wait --pipe "$WORK/parallax"
            --db "$WORK/parallax.db" --socket "$SOCK" daemon -o "$WORK/out")
    else
        held=(inns gw timeout 30 $P daemon -o "$WORK/out")
    fi
    status=0
    "${held[@]}" > "$WORK/held.log" 2>&1 || status=$?
    # 124: still running when `timeout` stopped it, so it started.
    case $status in 0|124) cat "$WORK/held.log"; fail "(n) the daemon started with WireGuard's port taken" ;; esac
    kill "$HOLDER" 2>/dev/null || true
    wait "$HOLDER" 2>/dev/null || true
    inns gw ss -Hlun 'sport = :51820' | grep >/dev/null . && fail "(n) WireGuard's port is still held"
    grep -q "the first apply failed" "$WORK/held.log" || { cat "$WORK/held.log"; fail "(n) the held port didn't fail the first apply"; }
    inns gw nft list table inet parallax >/dev/null 2>&1 && { cat "$WORK/held.log"; fail "(n) a failed first apply left the table"; }
    inns gw ip link show wg0 >/dev/null 2>&1 && { cat "$WORK/held.log"; fail "(n) a failed first apply left wg0"; }
    docker_user_is_dockers || { cat "$WORK/held.log"; fail "(n) DOCKER-USER isn't Docker's own after a failed first apply"; }
    grep -q "removed table inet parallax" "$WORK/held.log" && grep -q "removed interface wg0" "$WORK/held.log" \
        && grep -q "removed Parallax's DOCKER-USER rules" "$WORK/held.log" \
        || { cat "$WORK/held.log"; fail "(n) a failed first apply didn't log what it took down"; }
    start_daemon 1
    reconnect "(n)"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8080/)" = home-other ] || fail "(n) traffic after a restart"
    # The lookup still fails (see (o)); the address from before the restart stays.
    public_ip_is 9.9.9.9 || fail "(n) the home's public IP was lost in the restart"
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = BLOCKED ] || fail "(n) friend reached the home's public IP after a restart"
    before=$(grep -c 'applying (SIGHUP)' "$WORK/daemon.log" || true)
    kill -HUP "$(cat "$WORK/daemon.pid")"
    for _ in $(seq 50); do [ "$(grep -c 'applying (SIGHUP)' "$WORK/daemon.log")" -gt "$before" ] && break; sleep 0.1; done
    [ "$(grep -c 'applying (SIGHUP)' "$WORK/daemon.log")" -gt "$before" ] || fail "(n) SIGHUP did not re-apply"
    sleep 3   # a few idle reconcile ticks: an unchanged gateway must not count as drift
    grep -q 'applying (the live' "$WORK/daemon.log" && fail "(n) an unchanged gateway was taken for drift"
    inns gw nft delete table inet parallax
    for _ in $(seq 50); do inns gw nft list table inet parallax >/dev/null 2>&1 && break; sleep 0.1; done
    inns gw nft list table inet parallax >/dev/null 2>&1 || fail "(n) the deleted table did not come back"
    grep -q 'applying (the live' "$WORK/daemon.log" || fail "(n) the repair was not logged as drift"
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = BLOCKED ] || fail "(n) guest grants after the repair"
    [ "$(curl_as $LAPTOP http://198.18.1.5:8080/)" = home-other ] || fail "(n) traffic after the repair"
    pass "(n) SIGTERM tears down, DOCKER-USER accepts too; a failed first apply takes down what it set up; SIGHUP re-applies; a deleted table comes back on its own"

    # (q) names on the home's public IP are port forwards: friend (full tunnel, internet,
    # which drops the public IP) reaches the one port it's granted there, and HTTPS by name
    # through the proxy, which connects to the public IP itself. A host grant there (every
    # port) and a raw web port are refused.
    $P config export > "$WORK/current.toml"
    sed -e 's/^\[server.public_ip\]$/&\naddress = "1.2.3.4"/' \
        -e '0,/^\[\[grant\]\]$/s//[[service]]\nname = "forwarded"\nhost = "public.mydomain.com"\nports = ["443\/tcp"]\nhostnames = ["public.mydomain.com"]\n\n&/' \
        "$WORK/current.toml" > "$WORK/forward-base.toml"
    grep -q '^address = "1.2.3.4"$' "$WORK/forward-base.toml" && grep -q '^name = "forwarded"$' "$WORK/forward-base.toml" \
        || fail "(q) could not write the test configuration"
    forward() { # extra friend grants -> a config file
        sed "s|^rules = \[{ kind = \"internet\" }\]\$|rules = [{ kind = \"internet\" }, $1]|" \
            "$WORK/forward-base.toml" > "$WORK/forward.toml"
        grep -qF "$1" "$WORK/forward.toml" || fail "(q) could not grant friend $1"
        echo "$WORK/forward.toml"
    }
    apply "$(forward '{ kind = "host", host = "game.mydomain.com", ports = ["8080/tcp"] }, { kind = "service", name = "forwarded" }')"
    # Friend's session may still be handshaking with the daemon (n) restarted.
    for _ in $(seq 10); do [ "$(curl_as $FRIEND http://9.9.9.9/)" = internet ] && break; done
    grep -qx "name game.mydomain.com: 1.2.3.4" <<<"$($P status)" || { $P status; fail "(q) game.mydomain.com was not looked up"; }
    [ "$(curl_as $FRIEND http://1.2.3.4:8080/)" = home-public-other ] || fail "(q) friend -> the granted port forward"
    [ "$(curl_as $FRIEND http://1.2.3.4/)" = BLOCKED ] || fail "(q) friend reached another port on the public IP"
    [ "$(short_as $FRIEND game.mydomain.com)" = 1.2.3.4 ] || fail "(q) friend could not look up the forwarded name"
    [ "$(https_as $FRIEND public.mydomain.com 1.2.3.4)" = forwarded-public.mydomain.com ] \
        || fail "(q) friend -> HTTPS by name through the proxy to the public IP"
    [ "$(https_as $FRIEND other.mydomain.com 1.2.3.4)" = BLOCKED ] || fail "(q) friend reached another site behind the forward"
    [ "$(https_as $FRIEND other.mydomain.com 1.2.3.4 -k)" = BLOCKED ] || fail "(q) friend reached another site (no verify)"
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = internet ] || fail "(q) friend lost the internet"
    refused_forward() { # grant, what the refusal must say
        if $P config import "$(forward "$1")" > "$WORK/forward.err" 2>&1; then
            fail "(q) a save granting friend $1 was accepted"
        fi
        grep -qF "$2" "$WORK/forward.err" || { cat "$WORK/forward.err"; fail "(q) the refusal of $1 doesn't say why"; }
    }
    refused_forward '{ kind = "host", host = "game.mydomain.com" }' "every port there is a port forward"
    refused_forward '{ kind = "host", host = "game.mydomain.com", ports = ["80/tcp"] }' "grant it as a service with hostnames"
    apply "$WORK/forward-base.toml"
    [ "$(curl_as $FRIEND http://1.2.3.4:8080/)" = BLOCKED ] || fail "(q) the port forward outlived its grant"
    pass "(q) names on the home's public IP: one granted port, HTTPS by name through the proxy; all ports and raw web refused"
fi

if runs wg-grants; then
    # (r) grants combine: friend also gets family and reaches both, nothing more; a grant
    # for everyone reaches every peer without being attached; and none of it changes an
    # address or what a client config holds (only comments may differ).
    $P config export > "$WORK/grants-base.toml"
    FRIEND_CONF=$($P export friend --platform linux 2>/dev/null | grep -v '^#')
    sed '/^name = "friend"$/{n;s/^grants = \["friend"\]$/grants = ["friend", "family"]/}' \
        "$WORK/grants-base.toml" > "$WORK/union.toml"
    grep -q '^grants = \["friend", "family"\]$' "$WORK/union.toml" || fail "(r) could not give friend two grants"
    apply "$WORK/union.toml"
    grep -q '^friend  grants=family,friend  .*address=10.8.0.4 ' <<<"$($P peer show friend)" \
        || { $P peer show friend; fail "(r) friend's grants or address"; }
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(r) friend -> family's Immich"
    [ "$(curl_as $FRIEND http://198.18.1.1:9090/)" = gw-self ] || fail "(r) friend -> family's service on the gateway"
    [ "$(curl_as $FRIEND http://9.9.9.9/)" = internet ] || fail "(r) friend lost its own internet"
    [ "$(curl_as $FRIEND http://198.18.1.5:8080/)" = BLOCKED ] || fail "(r) friend reached what neither grant gives"
    [ "$(short_as $FRIEND immich.mydomain.com)" = 198.18.1.5 ] || fail "(r) friend could not look up family's name"
    [ "$(curl_as $GUEST http://9.9.9.9/)" = BLOCKED ] || fail "(r) guest got friend's internet"
    sed '/^# Peers$/i\
[[grant]]\
name = "everyone-web"\
everyone = true\
rules = [{ kind = "host", host = "192.168.1.5", ports = ["8080/tcp"] }]\
' "$WORK/union.toml" > "$WORK/everyone.toml"
    apply "$WORK/everyone.toml"
    for src in $LAPTOP $GUEST $FRIEND; do
        [ "$(curl_as $src http://198.18.1.5:8080/)" = home-other ] || fail "(r) $src missed the grant for everyone"
    done
    [ "$($P export friend --platform linux 2>/dev/null | grep -v '^#')" = "$FRIEND_CONF" ] \
        || fail "(r) friend's client config changed with its grants"
    apply "$WORK/grants-base.toml"
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = BLOCKED ] || fail "(r) the grant for everyone outlived its removal"
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(r) friend kept family after it was detached"
    pass "(r) two grants reach their union and nothing more; a grant for everyone reaches every peer; addresses and client configs stay"

    # (ab) the proxy follows a port change without a restart (#116): the redirect and the
    # proxy move to the new port, and the old one closes. Without its CA bundle, a change
    # that only takes proxied access away still applies to the firewall, and the proxy
    # refuses everything until the bundle is back. One that also adds some is saved and
    # applied too, all but the proxied access it adds, which follows by itself once the
    # bundle is back (#131).
    [ "$(grep -c '^port = 8443$' "$WORK/grants-base.toml")" = 1 ] || fail "(ab) no proxy port to change"
    sed 's/^port = 8443$/port = 9443/' "$WORK/grants-base.toml" > "$WORK/port.toml"
    apply "$WORK/port.toml"
    inns gw ss -Hltn 'sport = :9443' | grep >/dev/null . || fail "(ab) the proxy does not listen on its new port"
    if inns gw ss -Hltn 'sport = :8443' | grep >/dev/null .; then fail "(ab) the proxy still listens on its old port"; fi
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(ab) guest -> immich on the new port"
    apply "$WORK/union.toml"
    inns gw ss -Hltn 'sport = :8443' | grep >/dev/null . || fail "(ab) the proxy did not move back to 8443"
    if inns gw ss -Hltn 'sport = :9443' | grep >/dev/null .; then fail "(ab) the proxy still listens on 9443"; fi
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(ab) friend -> family's Immich"
    mv "$CA" "$CA.away"
    # Friend loses family; guest keeps Immich, so the proxy still needs the bundle.
    if $P config import "$WORK/grants-base.toml" > "$WORK/no-ca.out" 2>&1; then
        fail "(ab) the apply without a CA bundle did not report the proxy"
    fi
    grep >/dev/null 'saved, but applying it failed' "$WORK/no-ca.out" \
        || { cat "$WORK/no-ca.out"; fail "(ab) a revocation without the CA bundle was refused"; }
    sleep 0.3
    [ "$(curl_as $FRIEND http://198.18.1.1:9090/)" = BLOCKED ] || fail "(ab) the revocation did not reach the firewall"
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) the proxy served without its CA bundle"
    mv "$CA.away" "$CA"
    apply
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(ab) guest -> immich once the CA bundle is back"
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) friend kept family"
    # #131: in one change guest loses family and friend gains it, without the bundle.
    sed '/^name = "guest"$/{n;s/^grants = \["family"\]$/grants = []/}' "$WORK/union.toml" > "$WORK/swap.toml"
    grep -q '^grants = \[\]$' "$WORK/swap.toml" || fail "(ab) could not take family from guest"
    mv "$CA" "$CA.away"
    if $P config import "$WORK/swap.toml" > "$WORK/no-ca.out" 2>&1; then
        fail "(ab) the change adding proxied access without a CA bundle did not report the proxy"
    fi
    grep >/dev/null 'saved, but applying it failed' "$WORK/no-ca.out" \
        || { cat "$WORK/no-ca.out"; fail "(ab) a change that also adds proxied access was refused without the CA bundle"; }
    grep >/dev/null "$CA" "$WORK/no-ca.out" || { cat "$WORK/no-ca.out"; fail "(ab) the failure does not name the CA bundle"; }
    grep >/dev/null 'waits until' "$WORK/no-ca.out" \
        || { cat "$WORK/no-ca.out"; fail "(ab) the failure does not say the proxied access waits"; }
    sleep 0.3
    [ "$(curl_as $GUEST http://198.18.1.1:9090/)" = BLOCKED ] || fail "(ab) guest kept family past the missing CA bundle"
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) guest kept Immich past the missing CA bundle"
    [ "$(curl_as $FRIEND http://198.18.1.1:9090/)" = gw-self ] || fail "(ab) friend's direct access waited on the CA bundle"
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) the proxy served friend without its CA bundle"
    # A restart still without the bundle: the saved change comes up the same way.
    pid=$(cat "$WORK/daemon.pid")
    kill -TERM "$pid"
    for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$pid" 2>/dev/null && fail "(ab) the daemon did not stop on SIGTERM"
    start_daemon 1
    reconnect "(ab)"
    [ "$(curl_as $FRIEND http://198.18.1.1:9090/)" = gw-self ] || fail "(ab) friend's direct access after a restart without the CA bundle"
    [ "$(curl_as $GUEST http://198.18.1.1:9090/)" = BLOCKED ] || fail "(ab) guest got family back with the restart"
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) the restarted proxy served friend without its CA bundle"
    if $P status > "$WORK/status.out" 2>&1; then fail "(ab) status after the restart hides the held-back access"; fi
    grep >/dev/null 'waits until' "$WORK/status.out" || { cat "$WORK/status.out"; fail "(ab) status does not say what waits"; }
    mv "$CA.away" "$CA"
    # No apply asked for: the retry on the next tick brings friend's Immich.
    for _ in $(seq 50); do
        [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = home-immich ] && break
        sleep 0.2
    done
    [ "$(https_as $FRIEND immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(ab) friend's Immich did not follow the CA bundle back"
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ab) guest got Immich back with the CA bundle"
    $P status > "$WORK/status.out" 2>&1 || { cat "$WORK/status.out"; fail "(ab) status still shows the failed apply"; }
    apply "$WORK/grants-base.toml"
    pass "(ab) a proxy port change needs no restart; without the CA bundle a change applies, the proxied access it adds follows the bundle back"

    # (s) the same from the command line: each `grant` and `peer grants` command is live
    # when it returns, and one that's refused (a rule that isn't there, a grant someone
    # still has) leaves access as it was. Laptop's own grants never change: the control.
    GUEST_CONF=$($P export guest --platform mobile 2>/dev/null | grep -v '^#')
    refused() { if $P "$@" >/dev/null 2>&1; then fail "(s) parallax $* should be refused"; fi; }
    web() { curl_as "$1" http://198.18.1.5:8080/; }
    [ "$(web $GUEST)" = BLOCKED ] || fail "(s) guest reached 8080 before any grant gave it"
    g grant create web host:192.168.1.5:8080/tcp
    [ "$(web $GUEST)" = BLOCKED ] || fail "(s) a grant attached to no one gave access"
    g grant attach web --to guest
    [ "$(web $GUEST)" = home-other ] || fail "(s) guest -> its attached grant"
    [ "$(web $FRIEND)" = BLOCKED ] || fail "(s) friend got guest's grant"
    g peer grants guest remove web
    [ "$(web $GUEST)" = BLOCKED ] || fail "(s) guest kept a grant detached from its side"
    g grant everyone web on
    for src in $GUEST $FRIEND; do [ "$(web $src)" = home-other ] || fail "(s) $src missed the grant for everyone"; done
    refused grant rule remove web host:192.168.1.5:8080/udp
    refused grant detach web --from friend
    refused grant remove web
    [ "$(web $FRIEND)" = home-other ] || fail "(s) a refused change took access away"
    g grant rename web lan-web
    [ "$(web $GUEST)" = home-other ] || fail "(s) a rename changed access"
    g grant remove lan-web --force
    for src in $GUEST $FRIEND; do [ "$(web $src)" = BLOCKED ] || fail "(s) $src kept a removed grant"; done
    [ "$(web $LAPTOP)" = home-other ] || fail "(s) laptop's access changed with others' grants"
    [ "$(https_as $GUEST immich.mydomain.com 198.18.1.5)" = home-immich ] || fail "(s) guest lost family"
    grep -q '^guest  grants=family  .*address=10.8.0.3 ' <<<"$($P peer show guest)" \
        || { $P peer show guest; fail "(s) guest's grants or address"; }
    [ "$($P export guest --platform mobile 2>/dev/null | grep -v '^#')" = "$GUEST_CONF" ] \
        || fail "(s) guest's client config changed with its grants"
    pass "(s) grant and peer grants commands change access on return; refused ones change nothing"

    # (t) activity logging: off, the firewall has no logging rules; levels set by grant
    # and by peer record what each level covers (guest at `blocked`: its blocked
    # attempts, not its connections; laptop at `detailed`: connections and their bytes),
    # with both destinations, and nothing of anyone else; off again, the rules go.
    inns gw nft list table inet parallax | grep 'log_flows\|log prefix' >/dev/null \
        && fail "(t) logging rules with nobody logged"
    log_settings
    feed_up() { # which feed's start to wait for in the daemon's log
        for _ in $(seq 50); do grep -q "activity logging: reading $1" "$WORK/daemon.log" && return 0; sleep 0.1; done
        fail "(t) the collector didn't start reading $1"
    }
    # `blocked` alone first: only the blocked attempts feed runs, so the guest's
    # allowed connection is never even marked.
    g log level blocked --grant family
    feed_up "blocked attempts"
    grep -q 'activity logging: reading connections' "$WORK/daemon.log" \
        && fail "(t) connections are read with only blocked attempts logged"
    [ "$(curl_as $GUEST http://198.18.1.1:9090/)" = gw-self ] || fail "(t) guest -> its gateway service"
    [ "$(curl_as $GUEST http://198.18.1.5:8080/)" = BLOCKED ] || fail "(t) guest reached 8080"
    g log level detailed --peer laptop
    feed_up connections
    [ "$(curl_as $LAPTOP http://198.18.1.5:8080/)" = home-other ] || fail "(t) laptop -> 8080"
    [ "$(curl_as $FRIEND http://198.18.1.5:8080/)" = BLOCKED ] || fail "(t) friend reached 8080"
    # A flow's end is reported when connection tracking removes it, after TIME_WAIT.
    # Its periodic sweep is shared by every namespace and may take a minute when
    # others hold long-lived flows; reading the table removes an expired entry at
    # once, as the sweep would (where the kernel has /proc/net/nf_conntrack).
    for _ in $(seq 60); do
        inns gw cat /proc/net/nf_conntrack >/dev/null 2>&1 || true
        $P log show --peer laptop --kind closed | grep >/dev/null . && break
        sleep 1
    done
    LOGS=$($P log show --limit 1000)
    echo "$LOGS" | grep >/dev/null '  guest  blocked  tcp 198.18.1.5:8080 (192.168.1.5, home)  grants family$' \
        || { echo "$LOGS"; fail "(t) guest's blocked attempt, with both destinations"; }
    echo "$LOGS" | grep >/dev/null '  guest  \(opened\|closed\)  ' \
        && { echo "$LOGS"; fail "(t) guest's connections recorded at blocked"; }
    echo "$LOGS" | grep >/dev/null '  laptop  opened  tcp 198.18.1.5:8080 (192.168.1.5, home)' \
        || { echo "$LOGS"; fail "(t) laptop's connection"; }
    echo "$LOGS" | grep >/dev/null '  laptop  closed  tcp 198.18.1.5:8080 (192.168.1.5, home)  [0-9.]* [KMG]*i*B out, [0-9.]* [KMG]*i*B in' \
        || { echo "$LOGS"; fail "(t) laptop's bytes when the flow ended"; }
    echo "$LOGS" | grep >/dev/null '  friend  ' && { echo "$LOGS"; fail "(t) friend is logged at off"; }
    [ "$($P log show --peer guest --kind blocked | wc -l)" -ge 1 ] || fail "(t) log show --peer --kind"
    # The proxy and DNS: at `connections` one record per proxied request (never its
    # path) and each refusal; DNS queries only once `log dns` turns them on.
    g log level connections --grant family
    ANS=$(inns client dig +short +time=1 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com || true)
    [ "$(curl_as $GUEST --cacert "$CA" --resolve "immich.mydomain.com:443:$ANS" https://immich.mydomain.com/secret-album-42)" = home-immich ] \
        || fail "(t) guest -> immich through the proxy"
    https_as $GUEST immich.mydomain.com "$ANS" --http1.1 -H 'Host: other.mydomain.com' -o /dev/null >/dev/null || true
    g log dns on --peer guest
    inns client dig +short +time=1 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com >/dev/null || true
    inns client dig +short +time=1 +tries=1 -b $GUEST @10.8.0.1 other.mydomain.com >/dev/null || true
    for _ in $(seq 20); do
        [ "$($P log show --peer guest --kind query | wc -l)" -ge 2 ] \
            && [ "$($P log show --peer guest --kind request,refused | wc -l)" -ge 2 ] && break
        sleep 0.5
    done
    LOGS=$($P log show --peer guest --kind request,refused,query --limit 1000)
    echo "$LOGS" | grep >/dev/null '  guest  request  tcp 198.18.1.5:443 (192.168.1.5, home)  GET immich.mydomain.com 200  grants family$' \
        || { echo "$LOGS"; fail "(t) guest's proxied request"; }
    echo "$LOGS" | grep >/dev/null '  guest  refused  tcp 198.18.1.5:443 (192.168.1.5, home)  GET immich.mydomain.com 421: this connection serves a different hostname' \
        || { echo "$LOGS"; fail "(t) guest's misdirected request"; }
    echo "$LOGS" | grep >/dev/null 'secret-album-42' && { echo "$LOGS"; fail "(t) a URL path was recorded"; }
    [ "$(echo "$LOGS" | grep -c '  guest  query  ')" -eq 2 ] \
        || { echo "$LOGS"; fail "(t) only the queries after log dns on"; }
    echo "$LOGS" | grep >/dev/null '  guest  query  udp 10.8.0.1:53  immich.mydomain.com. A answered  grants family$' \
        || { echo "$LOGS"; fail "(t) guest's DNS query"; }
    echo "$LOGS" | grep >/dev/null '  guest  query  udp 10.8.0.1:53  other.mydomain.com. A refused' \
        || { echo "$LOGS"; fail "(t) guest's refused DNS query"; }
    g log dns inherit --peer guest
    g log level inherit --grant family
    g log level inherit --peer laptop
    inns gw nft list table inet parallax | grep 'log_flows\|log prefix' >/dev/null \
        && fail "(t) logging rules left after everyone went back to off"
    # The records stay readable with logging off.
    [ "$($P log show --peer laptop | wc -l)" -ge 2 ] || fail "(t) records after logging went off"
    pass "(t) each level records what it covers (blocked attempts; connections and bytes; proxied requests and refusals, no paths) with both destinations; DNS queries only when asked; nobody else's; off removes the rules"

    # (v) Root writes what the service's configuration names as the service: a
    # configuration naming a file in root's own directory gets no write from root.
    if [ "$MODE" = unit ]; then
        mkdir -m 0700 "$WORK/rootonly"
        echo untouched > "$WORK/rootonly/victim"
        $P config export > "$WORK/before.toml" || fail "(v) config export"
        sed "s#^passphrase_file = .*#passphrase_file = \"$WORK/rootonly/victim\"#" "$WORK/before.toml" > "$WORK/rogue.toml"
        grep -q "rootonly/victim" "$WORK/rogue.toml" || fail "(v) the exported configuration has no passphrase_file"
        $P config import "$WORK/rogue.toml" >/dev/null || fail "(v) importing through the daemon"
        if $P backup passphrase --generate --replace > "$WORK/rogue.out" 2>&1; then
            fail "(v) root wrote the file the service's configuration named in root's directory"
        fi
        [ "$(cat "$WORK/rootonly/victim")" = untouched ] || fail "(v) root's file changed"
        grep -q "(as uid $(id -u nobody)).*$WORK/rootonly/victim: Permission denied" "$WORK/rogue.out" \
            || { cat "$WORK/rogue.out"; fail "(v) the refusal isn't the service's user being denied root's file"; }
        $P config import "$WORK/before.toml" >/dev/null || fail "(v) putting the configuration back"
        $P backup passphrase --generate --replace > "$WORK/own.out" 2>&1 \
            || { cat "$WORK/own.out"; fail "(v) the service's own passphrase file"; }
        [ "$(stat -c %U "$WORK/backup.passphrase")" = nobody ] || fail "(v) the passphrase isn't the service's"
        pass "(v) root writes the files the service's configuration names as the service, and nowhere else"
    fi

    # (af) Web GUI: embedded SSR + WASM bundle (including JS snippets) on
    # localhost by default, 0600 one-time setup token, session auth + CLI
    # password reset, and explicit `gui` firewall gating when bound to a
    # specific LAN IP or 0.0.0.0 (even ahead of `all_networks` on gateway_address).
    for _ in $(seq 30); do
        [ "$(inns gw curl -sf http://127.0.0.1:20568/healthz || true)" = ok ] && break
        sleep 0.1
    done
    [ "$(inns gw curl -sf http://127.0.0.1:20568/healthz || true)" = ok ] \
        || fail "(af) GUI did not answer /healthz on 127.0.0.1:20568"
    GUI_HTML=$(inns gw curl -sf http://127.0.0.1:20568/)
    echo "$GUI_HTML" | grep >/dev/null 'Parallax' || fail "(af) GUI SSR HTML missing title"
    echo "$GUI_HTML" | grep >/dev/null '/assets/boot.js' || fail "(af) GUI SSR HTML missing WASM boot script"
    [ "$(inns gw curl -sf http://127.0.0.1:20568/assets/app.css | wc -c)" -gt 100 ] \
        || fail "(af) bundled app.css missing or empty"
    [ "$(inns gw curl -sf http://127.0.0.1:20568/assets/parallax_gui_web_bg.wasm | wc -c)" -gt 10000 ] \
        || fail "(af) bundled WASM missing or empty"
    # Every relative ES module imported by parallax_gui_web.js must resolve 200.
    inns gw curl -sf http://127.0.0.1:20568/assets/parallax_gui_web.js > "$WORK/gui-glue.js" \
        || fail "(af) fetching parallax_gui_web.js failed"
    SNIPPETS=$(python3 - "$WORK/gui-glue.js" <<'PY'
import re, sys
js = open(sys.argv[1]).read()
for m in re.finditer(r"from ['\"]\./([^'\"]+)['\"]", js):
    print(m.group(1))
PY
)
    [ -n "$SNIPPETS" ] || fail "(af) no wasm-bindgen snippet imports found in parallax_gui_web.js"
    for snip in $SNIPPETS; do
        [ "$(inns gw curl -sf "http://127.0.0.1:20568/assets/$snip" | wc -c)" -gt 0 ] \
            || fail "(af) bundled snippet /assets/$snip missing or empty"
    done
    [ "$(inns gw curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:20568/api/snapshot)" = 401 ] \
        || fail "(af) /api/snapshot was not locked before setup"
    # Setup without the 0600 one-time token must be refused.
    [ "$(inns gw curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
        -d '{"password":"initial-gui-password"}' http://127.0.0.1:20568/api/auth/setup)" = 403 ] \
        || fail "(af) /api/auth/setup succeeded without setup token"
    [ -f "$WORK/out/gui-setup.token" ] || fail "(af) gui-setup.token was not written"
    [ "$(stat -c %a "$WORK/out/gui-setup.token")" = 600 ] \
        || fail "(af) gui-setup.token permissions are not 600"
    SETUP_TOK=$(tr -d '\r\n' < "$WORK/out/gui-setup.token")
    inns gw curl -sf -c "$WORK/gui.cookies" -H 'content-type: application/json' \
        -d "{\"password\":\"initial-gui-password\",\"setup_token\":\"$SETUP_TOK\"}" \
        http://127.0.0.1:20568/api/auth/setup >/dev/null \
        || fail "(af) first-run /api/auth/setup with valid token failed"
    [ ! -e "$WORK/out/gui-setup.token" ] || fail "(af) gui-setup.token was not deleted after setup"
    SNAP=$(inns gw curl -sf -b "$WORK/gui.cookies" http://127.0.0.1:20568/api/snapshot)
    echo "$SNAP" | grep >/dev/null '"peer_count"' || fail "(af) authenticated /api/snapshot missing peer_count"
    echo "$SNAP" | grep >/dev/null '"topology"' || fail "(af) authenticated /api/snapshot missing topology"
    printf 'rotated-gui-password\n' | $P gui password --stdin >/dev/null \
        || fail "(af) parallax gui password --stdin failed"
    [ "$(inns gw curl -s -b "$WORK/gui.cookies" -o /dev/null -w '%{http_code}' http://127.0.0.1:20568/api/snapshot)" = 401 ] \
        || fail "(af) CLI password reset did not invalidate existing GUI session"
    inns gw curl -sf -c "$WORK/gui2.cookies" -H 'content-type: application/json' \
        -d '{"password":"rotated-gui-password"}' http://127.0.0.1:20568/api/auth/login >/dev/null \
        || fail "(af) login with CLI-set password failed"
    [ "$(inns gw curl -s -b "$WORK/gui2.cookies" -o /dev/null -w '%{http_code}' http://127.0.0.1:20568/api/snapshot)" = 200 ] \
        || fail "(af) /api/snapshot failed after login with rotated password"

    # Bind GUI on a specific LAN IP (192.168.1.1 -> virtual 198.18.1.1) and
    # then 0.0.0.0 to verify tunnel firewall gating in both modes.
    $P config export > "$WORK/before-gui.toml" || fail "(af) config export"
    set_gui_listen() { # addr, dst
        python3 - "$WORK/before-gui.toml" "$2" "$1" <<'PY'
import sys
src, dst, addr = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(src).read().splitlines()
out, in_gui = [], False
for line in lines:
    if line.startswith("["):
        in_gui = (line.strip() == "[server.gui]")
    if in_gui and line.startswith("listen ="):
        out.append(f'listen = "{addr}"')
    else:
        out.append(line)
open(dst, "w").write("\n".join(out) + "\n")
PY
    }
    set_gui_listen 192.168.1.1 "$WORK/gui-lan.toml"
    $P config import "$WORK/gui-lan.toml" >/dev/null || fail "(af) importing gui listen=192.168.1.1"
    for _ in $(seq 30); do
        [ "$(inns gw curl -sf http://192.168.1.1:20568/healthz || true)" = ok ] && break
        sleep 0.1
    done
    [ "$(inns gw curl -sf http://192.168.1.1:20568/healthz || true)" = ok ] \
        || fail "(af) GUI did not rebind onto 192.168.1.1:20568"
    [ "$(curl_as $LAPTOP http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) laptop reached LAN-bound GUI without gui rule"
    [ "$(curl_as $GUEST http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached LAN-bound GUI without gui rule"
    g grant rule add personal gui
    [ "$(curl_as $LAPTOP http://198.18.1.1:20568/healthz)" = ok ] \
        || fail "(af) laptop with gui rule could not reach LAN-bound GUI"
    [ "$(curl_as $GUEST http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached LAN-bound GUI after personal got gui rule"

    # #161: keep-alive connections on both the host LAN IP and the tunnel
    # mapped gateway_address must close before `config import` returns when
    # the GUI moves back to 127.0.0.1 (removing the Rule::Gui firewall drop
    # while `personal` still has `all_networks` over gateway_address).
    rm -f "$WORK/gui-ka-go" "$WORK/gui-ka-gw.ready" "$WORK/gui-ka-gw.out" \
          "$WORK/gui-ka-laptop.ready" "$WORK/gui-ka-laptop.out"
    start_gui_ka() { # ns, src_ip (or ""), host, port, tag
        inns "$1" python3 - "$2" "$3" "$4" "$WORK/gui-ka-$5.ready" "$WORK/gui-ka-go" "$WORK/gui-ka-$5.out" <<'PY' &
import os, socket, sys, time
src, host, port, ready, go, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
req = f"GET /healthz HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: keep-alive\r\n\r\n".encode()
bind = (src, 0) if src else None
s = socket.create_connection((host, port), timeout=5, source_address=bind)
s.settimeout(5)
s.sendall(req)
first = b""
while b"\r\n\r\nok" not in first:
    chunk = s.recv(4096)
    if not chunk:
        break
    first += chunk
if not first.startswith(b"HTTP/1.1 200 OK") or not first.endswith(b"\r\n\r\nok"):
    open(out, "w").write(f"FIRST_FAIL:{first!r}\n")
    sys.exit(0)
open(ready, "w").write("ready\n")
deadline = time.monotonic() + 30
while not os.path.exists(go) and time.monotonic() < deadline:
    time.sleep(0.02)
s.settimeout(2)
try:
    s.sendall(req)
    second = s.recv(4096)
    if second == b"":
        open(out, "w").write("CLOSED\n")
    else:
        open(out, "w").write(f"STILL_OPEN:{second[:80]!r}\n")
except (socket.timeout, TimeoutError):
    open(out, "w").write("TIMED_OUT\n")
except OSError:
    open(out, "w").write("CLOSED\n")
finally:
    s.close()
PY
    }
    start_gui_ka gw "" 192.168.1.1 20568 gw
    KA_GW_PID=$!
    start_gui_ka client "$LAPTOP" 198.18.1.1 20568 laptop
    KA_LAPTOP_PID=$!
    for _ in $(seq 100); do
        [ -f "$WORK/gui-ka-gw.ready" ] && [ -f "$WORK/gui-ka-laptop.ready" ] && break
        sleep 0.05
    done
    if [ ! -f "$WORK/gui-ka-gw.ready" ] || [ ! -f "$WORK/gui-ka-laptop.ready" ]; then
        kill "$KA_GW_PID" "$KA_LAPTOP_PID" 2>/dev/null || true
        wait "$KA_GW_PID" "$KA_LAPTOP_PID" 2>/dev/null || true
        fail "(af) keep-alive probe did not establish before GUI rebind"
    fi
    $P config import "$WORK/before-gui.toml" >/dev/null \
        || fail "(af) importing before-gui.toml during keep-alive teardown check"
    touch "$WORK/gui-ka-go"
    wait "$KA_GW_PID" "$KA_LAPTOP_PID" || true
    [ "$(cat "$WORK/gui-ka-gw.out" 2>/dev/null || true)" = CLOSED ] \
        || fail "(af) host keep-alive connection survived GUI move off 192.168.1.1: $(cat "$WORK/gui-ka-gw.out" 2>/dev/null || true)"
    [ "$(cat "$WORK/gui-ka-laptop.out" 2>/dev/null || true)" = CLOSED ] \
        || fail "(af) tunnel keep-alive connection survived GUI move off 192.168.1.1: $(cat "$WORK/gui-ka-laptop.out" 2>/dev/null || true)"
    [ "$(curl_as $LAPTOP http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) laptop reached retired 192.168.1.1:20568 GUI immediately after move to 127.0.0.1"

    set_gui_listen 0.0.0.0 "$WORK/gui-open.toml"
    $P config import "$WORK/gui-open.toml" >/dev/null || fail "(af) importing gui listen=0.0.0.0"
    for _ in $(seq 30); do
        [ "$(inns gw curl -sf http://10.8.0.1:20568/healthz || true)" = ok ] && break
        sleep 0.1
    done
    [ "$(inns gw curl -sf http://10.8.0.1:20568/healthz || true)" = ok ] \
        || fail "(af) GUI did not rebind onto 10.8.0.1:20568"
    # Even `laptop` (`personal` with `all_networks` over gateway_address) is blocked without `gui`.
    [ "$(curl_as $LAPTOP http://10.8.0.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) laptop reached GUI on wg0 gateway IP without gui rule"
    [ "$(curl_as $LAPTOP http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) laptop reached GUI on mapped gateway_address without gui rule"
    [ "$(curl_as $GUEST http://10.8.0.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached GUI without gui rule"
    [ "$(curl_as $GUEST http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached GUI on mapped gateway_address without gui rule"

    g grant rule add personal gui
    [ "$(curl_as $LAPTOP http://10.8.0.1:20568/healthz)" = ok ] \
        || fail "(af) laptop with gui rule could not reach GUI on 10.8.0.1:20568"
    [ "$(curl_as $LAPTOP http://198.18.1.1:20568/healthz)" = ok ] \
        || fail "(af) laptop with gui rule could not reach GUI on 198.18.1.1:20568"
    [ "$(curl_as $GUEST http://10.8.0.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached GUI after personal got gui rule"
    [ "$(curl_as $GUEST http://198.18.1.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) guest reached GUI on mapped gateway_address after personal got gui rule"

    g grant rule remove personal gui
    [ "$(curl_as $LAPTOP http://10.8.0.1:20568/healthz)" = BLOCKED ] \
        || fail "(af) laptop kept GUI access after gui rule was removed"
    $P config import "$WORK/before-gui.toml" >/dev/null || fail "(af) restoring gui listen=127.0.0.1"
    pass "(af) web GUI serves embedded SSR+WASM+snippets, requires 0600 setup token, enforces session auth and CLI password reset, and gates tunnel reachability on an explicit gui rule"
fi

# (u) Tailscale peers are Headscale users: a real Headscale and nodes logged in to
# it (userspace tailscaled) in the gateway's namespace. `peer add` creates the
# user and prints a key; `peer register` approves a login from the app. The
# daemon puts every node of the user in its peer's tier set within a poll, never
# another user's, keeps them while Headscale is down, and drops a deleted one. Needs HEADSCALE, TAILSCALED and TAILSCALE
# (tests/integration/headscale-binaries.sh builds them); skipped without.
#
# Every hs- suite starts the same way: Headscale, the family user's peer and
# the policy and split DNS the daemon gives it, then (after (u)) the subnet
# router and the phone of (w).
if [ -n "$HS_ON" ]; then
    HS="$WORK/hs"
    mkdir -p "$HS/ts"
    # A tailscaled in a namespace still reaches the host's systemd-resolved over
    # the system D-Bus, and resets DNS on whichever host link has its
    # tailscale0's interface index. Each one here gets no D-Bus and a plain
    # resolv.conf, so it leaves the host's DNS alone.
    printf '# netns test: not systemd-resolved\nnameserver 192.0.2.53\n' > "$WORK/ts-resolv.conf"
    chmod 0644 "$WORK/ts-resolv.conf"
    no_host_dns() { # ns, command...  (a private mount namespace)
        local ns=$1; shift
        inns "$ns" unshare -m --propagation private sh -c \
            'mount --bind "$0" /etc/resolv.conf && { [ ! -d /run/dbus ] || mount -t tmpfs tmpfs /run/dbus; } && exec "$@"' \
            "$WORK/ts-resolv.conf" "$@"
    }
    # No internet here: one offline DERP region, so Headscale starts.
    cat > "$HS/derp.yaml" <<YAML
regions:
  900:
    regionid: 900
    regioncode: test
    regionname: Offline test region
    nodes:
      - name: 900a
        regionid: 900
        hostname: 127.0.0.1
YAML
    cat > "$HS/config.yaml" <<YAML
server_url: http://127.0.0.1:18080
# Also on wan1, for the phone in (w).
listen_addr: 0.0.0.0:18080
metrics_listen_addr: ""
unix_socket: $HS/headscale.sock
noise:
  private_key_path: $HS/noise.key
database:
  sqlite:
    path: $HS/db.sqlite
derp:
  urls: []
  paths: [$HS/derp.yaml]
# info: a slow start shows what it was doing (#91).
log:
  level: info
# As docker/headscale/config.yaml has it: Parallax writes the policy.
policy:
  mode: database
# MagicDNS names under a name of their own below the home zone, as
# docker/headscale/config.yaml has it; (ad) turns certificates on.
dns:
  magic_dns: true
  base_domain: ts.mydomain.com
YAML
    # Under the image's entrypoint, which loads the DNS settings the daemon
    # writes and restarts Headscale when they change.
    HS_ENTRY="$(cd "$(dirname "$0")/../.." && pwd)/docker/headscale-entrypoint.sh"
    start_headscale() {
        # Its own pid, not the backgrounded subshell's, so (u) can stop it.
        inns gw env PARALLAX_HEADSCALE_BIN="$HEADSCALE" PARALLAX_HEADSCALE_ENV="$WORK/hs-dns/dns.env" \
            sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$HS/headscale.pid" \
            sh "$HS_ENTRY" serve -c "$HS/config.yaml" >> "$HS/headscale.log" 2>&1 &
        PIDS+=($!)
        # The backgrounded subshell lives as long as Headscale does; (u) waits
        # on it to know the first one has stopped.
        HS_BG=$!
        local pid=$! start=$SECONDS
        # A first start makes its database and keys, which can take a while
        # on a busy CI runner (#91). One that exits says so at once.
        while [ $((SECONDS - start)) -lt 30 ]; do
            inns gw curl -sf -m 1 http://127.0.0.1:18080/version >/dev/null && return 0
            kill -0 "$pid" 2>/dev/null \
                || { cat "$HS/headscale.log" 2>/dev/null || true; fail "(u) Headscale exited before it answered (after $((SECONDS - start)) s)"; }
            sleep 0.1
        done
        cat "$HS/headscale.log" 2>/dev/null || true; fail "(u) Headscale is running but didn't answer in 30 s"
    }
    start_headscale
    HS_KEY=$(inns gw "$HEADSCALE" -c "$HS/config.yaml" apikeys create 2>/dev/null | tail -n1)
    hs_api() { # method, path, [JSON body]
        inns gw curl -sf -m 5 -X "$1" -H "Authorization: Bearer $HS_KEY" \
            -H 'Content-Type: application/json' ${3:+-d "$3"} "http://127.0.0.1:18080$2"
    }
    install -m 0600 /dev/null "$WORK/headscale-api.key"
    echo "$HS_KEY" > "$WORK/headscale-api.key"
    [ "$MODE" = unit ] && chown nobody "$WORK/headscale-api.key"
    $P config export > "$WORK/current.toml"
    python3 - "$WORK/current.toml" "$WORK/tailscale.toml" "$WORK/headscale-api.key" <<'PY'
import re, sys
src, dst, key = sys.argv[1:]
s = open(src).read()
s = re.sub(r'(?m)^server_url = ".*"$', 'server_url = "http://127.0.0.1:18080"', s, count=1)
s = re.sub(r'(?m)^api_key_file = ".*"$', f'api_key_file = "{key}"', s, count=1)
open(dst, "w").write(s)
PY
    grep -q '^server_url = "http://127.0.0.1:18080"$' "$WORK/tailscale.toml" || fail "(u) could not point the configuration at Headscale"
    apply "$WORK/tailscale.toml"
    # The peer is a Headscale user: Parallax creates it, and prints a key that
    # logs one device in.
    inns gw $P peer add family-devices --transport tailscale --grant family --user family > "$WORK/ts-add.out" 2> "$WORK/ts-add.err" \
        || { cat "$WORK/ts-add.err"; fail "(u) peer add --transport tailscale failed"; }
    grep -q "created Headscale user 'family'" "$WORK/ts-add.err" || { cat "$WORK/ts-add.err"; fail "(u) peer add did not create the Headscale user"; }
    AUTH=$(sed -n 's/^tailscale up --login-server http:\/\/127.0.0.1:18080 --accept-routes --auth-key \(hskey-auth-[^ ]*\)$/\1/p' "$WORK/ts-add.out")
    [ -n "$AUTH" ] || { cat "$WORK/ts-add.out"; fail "(u) peer add printed no login key"; }
    # The daemon gives Headscale the policy from the grants: the user may send
    # into the routes its grant reaches, and to the DNS server.
    # A database with no policy yet answers 500; a read that fails otherwise
    # is a failure, never an empty policy.
    hs_policy() {
        inns gw curl -s -m 5 -H "Authorization: Bearer $HS_KEY" http://127.0.0.1:18080/api/v1/policy \
            | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin)["policy"])
except (ValueError, KeyError):
    sys.exit(1)'
    }
    wait_policy() { # fixed string, want: in | out
        local p
        for _ in $(seq 40); do
            if p=$(hs_policy); then
                if grep -F -- "$1" <<<"$p" >/dev/null; then [ "$2" = in ] && return 0; else [ "$2" = out ] && return 0; fi
            fi
            sleep 0.5
        done
        return 1
    }
    wait_policy '{"src": ["family@"], "dst": ["198.18.1.0/24"], "ip": ["*"]}' in \
        || { hs_policy; fail "(u) the daemon did not give Headscale the family user's routes"; }
    hs_policy | head -n1 | grep -q '^// Generated by Parallax' || fail "(u) the policy does not say Parallax wrote it"
    hs_policy | grep -q '"10.8.0.1/32"' || fail "(u) the policy does not open the DNS server"
    HS_USER=$(hs_api GET /api/v1/user | python3 -c '
import json, sys
print(next(u["id"] for u in json.load(sys.stdin)["users"] if u["name"] == "family"))')
    node_ip() { # given name -> "id ipv4"
        hs_api GET /api/v1/node | python3 -c '
import json, sys
n = next(n for n in json.load(sys.stdin)["nodes"] if n["givenName"] == sys.argv[1])
print(n["id"], next(a for a in n["ipAddresses"] if "." in a))' "$1"
    }
    # Not grep -q: it stops reading at the match, and with pipefail nft's SIGPIPE
    # would fail the pipeline exactly when the address is there. On one line:
    # nft wraps a long element list.
    in_set() { inns gw nft list table inet parallax | tr '\n' ' ' | grep "elements = {[^}]*\b$1\b" >/dev/null; }
    wait_set() { # address, want: in | out
        for _ in $(seq 30); do
            if in_set "$1"; then [ "$2" = in ] && return 0; else [ "$2" = out ] && return 0; fi
            sleep 0.5
        done
        return 1
    }
    ts_peers() { # socket dir -> host names of the peers it has; "unreadable" if its status isn't
        { inns gw "$TAILSCALE" --socket="$HS/$1/sock" status --json || true; } | python3 -c '
import json, sys
try:
    peers = json.load(sys.stdin).get("Peer") or {}
except ValueError:
    print("unreadable")
else:
    print(" ".join(sorted(p["HostName"] for p in peers.values())))'
    }
    has_peer() { case " $(ts_peers "$1") " in *" $2 "*) return 0 ;; *) return 1 ;; esac; } # socket dir, host name
    # True when `tailscale debug netmap` on `$1` (socket path) has a PacketFilter
    # rule allowing source IP `$2` on port `$3`.
    netmap_allows_src() {
        inns gw "$TAILSCALE" --socket="$1" debug netmap 2>/dev/null | python3 -c '
import ipaddress, json, sys
src_ip = ipaddress.ip_address(sys.argv[1])
port = int(sys.argv[2])
try:
    nm = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
for rule in nm.get("PacketFilter") or []:
    srcs = rule.get("SrcIPs") or rule.get("Srcs") or []
    src_ok = False
    for s in srcs:
        if s == "*":
            src_ok = True
            break
        try:
            if src_ip in ipaddress.ip_network(s, strict=False):
                src_ok = True
                break
        except ValueError:
            pass
    if not src_ok:
        continue
    for d in rule.get("DstPorts") or rule.get("Dsts") or []:
        p = d.get("Ports") or {}
        if p.get("First", 0) <= port <= p.get("Last", 0):
            sys.exit(0)
sys.exit(1)' "$2" "$3"
    }
    hs_dns() { hs_api GET '/api/v1/config?docs=false' | sed -n '/^dns:/,/^[a-z]/p'; }
    wait_hs_dns() { # fixed string in Headscale's dns section, squeezed
        local d
        for _ in $(seq 60); do
            d=$(hs_dns 2>/dev/null | tr -d ' \n') && grep -F -- "$1" <<<"$d" >/dev/null && return 0
            sleep 0.5
        done
        return 1
    }
    # Loaded before any device logs in: the entrypoint restarts Headscale for it.
    wait_hs_dns 'split:mydomain.com:-10.8.0.1' \
        || { hs_dns; cat "$WORK/hs-dns/dns.env"; fail "(u) Headscale did not load the split DNS settings the daemon wrote"; }
fi

if hs_runs hs-users; then
    # Someone else's user in the same Headscale, which no peer has: never taken
    # without --existing.
    STRANGER=$(hs_api POST /api/v1/user '{"name":"stranger"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["user"]["id"])')
    inns gw $P peer add strangers --transport tailscale --grant family --user stranger > /dev/null 2> "$WORK/ts-twin.err" \
        && fail "(u) peer add took an existing Headscale user without --existing"
    grep -q "already has a user 'stranger' with 0 device(s); pass --existing" "$WORK/ts-twin.err" \
        || { cat "$WORK/ts-twin.err"; fail "(u) peer add did not say the user exists"; }
    ts_node() { # name, socket dir: a userspace tailscaled in the gateway's namespace
        mkdir -p "$HS/$1"
        no_host_dns gw "$TAILSCALED" --tun=userspace-networking --state=mem: --socket="$HS/$1/sock" \
            --statedir="$HS/$1" --port=0 >> "$HS/$1.log" 2>&1 &
        PIDS+=($!)
        for _ in $(seq 50); do [ -S "$HS/$1/sock" ] && break; sleep 0.1; done
    }
    ts_node ts
    printf '%s' "$AUTH" | inns gw timeout 30 "$TAILSCALE" --socket="$HS/ts/sock" up --login-server=http://127.0.0.1:18080 \
        --auth-key=file:/dev/stdin --hostname=tablet >/dev/null 2>&1 || { tail -20 "$HS/ts.log"; fail "(u) the tablet did not log in with the printed key"; }
    read -r NODE NODE_IP < <(node_ip tablet)
    wait_set "$NODE_IP" in || { inns gw nft list table inet parallax | grep -A5 'set ts_'; fail "(u) the tablet's address $NODE_IP never reached the firewall"; }
    # A second device of the same user, logged in from the app's sign-in page:
    # the operator approves it with the id on that page.
    ts_node laptop
    inns gw timeout 60 "$TAILSCALE" --socket="$HS/laptop/sock" up --login-server=http://127.0.0.1:18080 \
        --hostname=laptop > "$HS/laptop-up.out" 2>&1 &
    LAPTOP_UP=$!
    for _ in $(seq 100); do grep -q '/register/hskey-authreq-' "$HS/laptop-up.out" && break; sleep 0.1; done
    PAGE=$(grep -o 'http[^ ]*/register/hskey-authreq-[0-9a-f]*' "$HS/laptop-up.out" | head -n1)
    [ -n "$PAGE" ] || { cat "$HS/laptop-up.out"; fail "(u) the laptop's login showed no sign-in page"; }
    inns gw $P peer register family-devices "$PAGE" > "$WORK/ts-register.out" 2>&1 \
        || { cat "$WORK/ts-register.out"; fail "(u) peer register failed"; }
    wait "$LAPTOP_UP" || { cat "$HS/laptop-up.out"; fail "(u) the laptop did not finish logging in after peer register"; }
    read -r LAPTOP LAPTOP_IP < <(node_ip laptop)
    wait_set "$LAPTOP_IP" in || fail "(u) the laptop, the user's second device, never reached the firewall"
    in_set "$NODE_IP" || fail "(u) the tablet lost its access when the laptop joined"
    # Someone else's device in the same tailnet gets nothing.
    S_AUTH=$(hs_api POST /api/v1/preauthkey "{\"user\":\"$STRANGER\",\"reusable\":false,\"expiration\":\"2099-01-01T00:00:00Z\"}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["preAuthKey"]["key"])')
    ts_node stranger
    printf '%s' "$S_AUTH" | inns gw timeout 30 "$TAILSCALE" --socket="$HS/stranger/sock" up --login-server=http://127.0.0.1:18080 \
        --auth-key=file:/dev/stdin --hostname=stranger >/dev/null 2>&1 || { tail -20 "$HS/stranger.log"; fail "(u) the stranger did not log in"; }
    read -r STRANGER_NODE STRANGER_IP < <(node_ip stranger)
    # Once the daemon has seen it, and applied what it saw.
    for _ in $(seq 40); do
        $P status | grep "^Headscale node $STRANGER_NODE: user stranger, $STRANGER_IP$" >/dev/null && break
        sleep 0.5
    done
    $P status | grep "^Headscale node $STRANGER_NODE: user stranger, $STRANGER_IP$" >/dev/null \
        || { $P status; fail "(u) the daemon never saw the stranger's device"; }
    sleep 2
    in_set "$STRANGER_IP" && fail "(u) another Headscale user's device got the peer's access"
    # Devices of one user see each other; another user's devices see neither,
    # and they don't see it: Headscale gives a device only the peers its policy
    # lets it reach, or that may reach it.
    for _ in $(seq 40); do
        [ "$(ts_peers ts)" = laptop ] && [ "$(ts_peers laptop)" = tablet ] && [ -z "$(ts_peers stranger)" ] && break
        sleep 0.5
    done
    [ "$(ts_peers ts)" = laptop ] && [ "$(ts_peers laptop)" = tablet ] \
        || fail "(u) the user's two devices don't see each other (tablet: '$(ts_peers ts)', laptop: '$(ts_peers laptop)')"
    [ -z "$(ts_peers stranger)" ] || fail "(u) another user's device sees '$(ts_peers stranger)'"
    inns gw $P headscale status > "$WORK/hs-status"
    grep -q "^user family (id $HS_USER): peer family-devices, 2 nodes$" "$WORK/hs-status" \
        && grep -q "^node $NODE tablet: user family, $NODE_IP, online$" "$WORK/hs-status" \
        && grep -q "^user stranger (id $STRANGER): no peer, 1 node$" "$WORK/hs-status" \
        || { cat "$WORK/hs-status"; fail "(u) headscale status did not show the users and their nodes"; }
    $P status | grep "^Headscale node $NODE: user family, $NODE_IP$" >/dev/null || { $P status; fail "(u) the daemon's status lacks the node"; }
    # Taken with --existing, the user's device gets the grant; removed, it loses it.
    inns gw $P peer add strangers --transport tailscale --grant family --user stranger --existing > /dev/null 2> "$WORK/ts-adopt.err" \
        || { cat "$WORK/ts-adopt.err"; fail "(u) peer add --existing did not take the stranger's user"; }
    grep -q "Headscale user 'stranger' exists with 1 device(s)" "$WORK/ts-adopt.err" \
        || { cat "$WORK/ts-adopt.err"; fail "(u) peer add --existing did not say how many devices the user has"; }
    wait_set "$STRANGER_IP" in || fail "(u) the adopted user's device never got the grant"
    wait_policy '"src": ["family@", "stranger@"]' in || { hs_policy; fail "(u) the adopted user is not in the policy"; }
    sleep 2
    [ -z "$(ts_peers stranger)" ] || fail "(u) a user with the same grant sees another user's devices: '$(ts_peers stranger)'"
    $P peer remove strangers > /dev/null 2>&1 || fail "(u) could not remove the adopted peer"
    wait_set "$STRANGER_IP" out || fail "(u) the removed peer's device kept the grant"
    wait_policy 'stranger@' out || { hs_policy; fail "(u) the removed peer's user stayed in the policy"; }
    # A hand edit of Parallax's policy is put back. One Parallax didn't write is
    # left alone, doctor says so, and --take-over replaces it.
    # Edited below its first line, which says Parallax wrote it.
    EDITED=$(hs_policy | python3 -c 'import json,sys; print(json.dumps({"policy": sys.stdin.read().splitlines()[0] + "\n{}\n"}))')
    hs_api PUT /api/v1/policy "$EDITED" >/dev/null || fail "(u) could not edit the policy"
    wait_policy '"src": ["family@"]' in || { hs_policy; fail "(u) a hand edit of Parallax's policy was not put back"; }
    hs_api PUT /api/v1/policy '{"policy": "{\"grants\": []}"}' >/dev/null || fail "(u) could not set the operator's policy"
    for _ in $(seq 30); do grep -q "it has a policy Parallax didn't write" "$WORK/daemon.log" && break; sleep 0.5; done
    grep -q "it has a policy Parallax didn't write" "$WORK/daemon.log" || fail "(u) the daemon did not say the policy is someone else's"
    [ "$(hs_policy)" = '{"grants": []}' ] || { hs_policy; fail "(u) the daemon replaced a policy it didn't write"; }
    inns gw $P doctor > "$WORK/doctor-policy" 2>&1 || true
    grep -q "^warn  headscale policy: .*--take-over" "$WORK/doctor-policy" \
        || { cat "$WORK/doctor-policy"; fail "(u) doctor did not warn about the operator's policy"; }
    inns gw $P headscale policy --take-over > /dev/null 2> "$WORK/take-over.err" \
        || { cat "$WORK/take-over.err"; fail "(u) headscale policy --take-over failed"; }
    hs_policy | grep -qF '"src": ["family@"]' || { hs_policy; fail "(u) --take-over did not write Parallax's policy"; }
    inns gw $P doctor > "$WORK/doctor-policy" 2>&1 || true
    grep -q "^ok    headscale policy: " "$WORK/doctor-policy" && grep -q "^ok    headscale dns: " "$WORK/doctor-policy" \
        || { cat "$WORK/doctor-policy"; fail "(u) doctor does not see Parallax's policy and DNS settings in place"; }
    HS_PID=$(cat "$HS/headscale.pid")
    # The entrypoint's restarts may have been seen as Headscale down already.
    # The daemon warns once per run of the same failure, so a failure not yet
    # followed by an answer would hide the one below: wait for that answer.
    hs_answered() {
        case $(grep -E "keeping the addresses it gave last|get no access until it answers|Headscale answers again" \
            "$WORK/daemon.log" | tail -n 1) in
            '' | *"Headscale answers again"*) return 0 ;;
            *) return 1 ;;
        esac
    }
    for _ in $(seq 60); do hs_answered && break; sleep 0.5; done
    hs_answered || { tail -20 "$WORK/daemon.log"; fail "(u) the daemon never saw Headscale answer again before the outage"; }
    kept=$(grep -c "keeping the addresses it gave last" "$WORK/daemon.log" || true)
    kill "$HS_PID"
    # Gone before the restart below, so that one can't be answered by this one.
    wait "$HS_BG" || true
    # A poll that finds it down (one every 10 s), then what that poll left.
    for _ in $(seq 60); do
        [ "$(grep -c "keeping the addresses it gave last" "$WORK/daemon.log" || true)" -gt "$kept" ] && break
        sleep 0.5
    done
    [ "$(grep -c "keeping the addresses it gave last" "$WORK/daemon.log" || true)" -gt "$kept" ] \
        || fail "(u) Headscale being down was not logged"
    sleep 1
    in_set "$NODE_IP" || fail "(u) the tablet lost its access while Headscale was down"
    start_headscale
    hs_api DELETE "/api/v1/node/$NODE" >/dev/null || fail "(u) could not delete the tablet"
    wait_set "$NODE_IP" out || fail "(u) a deleted node kept its peer's access"
    in_set "$LAPTOP_IP" || fail "(u) deleting the tablet took the laptop's access too"
    # Neither the laptop nor the stranger's device stays for the sections below.
    for n in "$LAPTOP" "$STRANGER_NODE"; do
        hs_api DELETE "/api/v1/node/$n" >/dev/null || fail "(u) could not delete node $n"
    done
    wait_set "$LAPTOP_IP" out || fail "(u) the deleted laptop kept its access"
    # Split DNS: the daemon's settings, loaded by the entrypoint, send the home
    # zone to Parallax's DNS server. A changed file is put back by the daemon,
    # and Headscale restarts to load it.
    hs_dns | tr -d ' \n' | grep -q 'override_local_dns:falsenameservers:global:\[\]split:mydomain.com:-10.8.0.1' \
        || { hs_dns; cat "$WORK/hs-dns/dns.env"; fail "(u) Headscale does not send the home zone to Parallax's DNS server"; }
    # tunnel_wide: the daemon writes new settings, and a new Headscale serves
    # them; then back.
    set_hs_dns() { # mode
        $P config export > "$WORK/current.toml"
        python3 - "$WORK/current.toml" "$1" <<'PY'
import re, sys
path, mode = sys.argv[1:]
s = open(path).read()
head, sep, rest = s.partition("[server.headscale]\n")
assert sep, "no [server.headscale] section"
body, nxt, tail = rest.partition("\n[")
body = re.sub(r'(?m)^dns = .*\n?', '', body)
open(path, "w").write(head + sep + f'dns = "{mode}"\n' + body + nxt + tail)
PY
        apply "$WORK/current.toml"
    }
    set_hs_dns tunnel_wide
    wait_hs_dns 'override_local_dns:truenameservers:global:-10.8.0.1split:{}' \
        || { hs_dns; cat "$WORK/hs-dns/dns.env"; fail "(u) Headscale did not restart with the tunnel-wide DNS settings"; }
    grep -q "restarting Headscale to load them" "$HS/headscale.log" || fail "(u) the entrypoint did not say it restarted Headscale"
    set_hs_dns split
    wait_hs_dns 'override_local_dns:falsenameservers:global:[]split:mydomain.com:-10.8.0.1' \
        || { hs_dns; fail "(u) Headscale did not go back to split DNS"; }
    # A file that holds anything else is refused, and Headscale keeps what it has.
    # (The daemon puts its own back within a poll; then Headscale restarts
    # once more, and (w) needs it answering.)
    echo 'HEADSCALE_SERVER_URL=http://elsewhere' >> "$WORK/hs-dns/dns.env"
    for _ in $(seq 20); do grep -q "holds something other than Parallax's DNS settings" "$HS/headscale.log" && break; sleep 0.5; done
    grep -q "holds something other than Parallax's DNS settings" "$HS/headscale.log" || fail "(u) the entrypoint took a file it should refuse"
    inns gw curl -sf -m 2 http://127.0.0.1:18080/version >/dev/null || fail "(u) Headscale stopped over a refused DNS file"
    for _ in $(seq 40); do grep -q elsewhere "$WORK/hs-dns/dns.env" || break; sleep 0.5; done
    grep -q elsewhere "$WORK/hs-dns/dns.env" && fail "(u) the daemon did not put its DNS settings back"
    sleep 3
    wait_hs_dns 'split:mydomain.com:-10.8.0.1' || { hs_dns; fail "(u) Headscale did not come back with the split DNS settings"; }
    pass "(u) a Tailscale peer is a Headscale user: peer add creates it and prints a key, peer register approves an app login, every device of it gets the grant and nobody else's does unless taken with --existing, kept while Headscale is down, lost with the node; the policy follows the grants, keeps users' devices apart, is put back after a hand edit, leaves the operator's alone until --take-over; split DNS reaches Headscale through the entrypoint"
fi

# The subnet router and the phone of (w), for every hs- suite except hs-users.
if [ -n "$HS_ON" ] && [ "$SUITE" != hs-users ]; then
    # (w) The subnet router. Parallax's own tailscaled (kernel tun, as the image
    # and parallax-tailscaled.service run it), logged out; the daemon logs it in,
    # advertises the mapped network and the DNS address, and approves them. A
    # phone on Tailscale in its own namespace then reaches what its grant allows,
    # exactly what the WireGuard guest with the same grant reaches.
    TSD_UNIT="$(cd "$(dirname "$0")/../.." && pwd)/packaging/systemd/parallax-tailscaled.service"
    ROUTER_ARGS=(--state="$WORK/tsr/state" --statedir="$WORK/tsr" --socket="$TS_SOCK" --tun=tailscale0 --port=41641)
    # Started stopped and advertising nothing, as the unit and the image do (#120).
    install -m 0644 "$(dirname "$TSD_UNIT")/../tailscale/tailscaled.json" "$WORK/tailscaled.json"
    if [ "$MODE" = unit ]; then
        # parallax-tailscaled.service's sandbox, root as there, then its
        # ExecStartPost: the daemon's user may manage it.
        TSD_SANDBOX=()
        while IFS= read -r line; do
            case ${line%%=*} in
                Type | Exec* | Restart* | StateDirectory* | RuntimeDirectory*) ;;
                *) TSD_SANDBOX+=(-p "$line") ;;
            esac
        done < <(sed -n '/^\[Service\]/,/^\[/p' "$TSD_UNIT" | grep -E '^[A-Za-z]+=')
        printf '%s\n' "${TSD_SANDBOX[@]}" | grep >/dev/null '^CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW$' \
            || fail "(w) could not read the sandbox from $TSD_UNIT"
        # Root without CAP_DAC_OVERRIDE: its directory is root's, as
        # StateDirectory and RuntimeDirectory make it, and $WORK (the
        # service's) only traversable.
        chmod 0711 "$WORK"
        chown root:root "$WORK/tsr"
        chmod 0755 "$WORK/tsr"
    fi
    # Started again with the same state in (aa), (ac) and (y). "host": as the
    # host's own tailscaled, without Parallax's --config or the marker the
    # unit and the image leave next to the socket (#130).
    start_router() { # [host]
        local args=("${ROUTER_ARGS[@]}")
        rm -f "$TS_SOCK" "$TS_SOCK.parallax"
        if [ "${1:-}" != host ]; then
            args=(--config="$WORK/tailscaled.json" "${args[@]}")
            : > "$TS_SOCK.parallax"
        fi
        if [ "$MODE" = unit ]; then
            ROUTER_UNIT="${PREFIX}tailscaled-${#UNITS[@]}"
            UNITS+=("$ROUTER_UNIT")
            systemd-run --quiet --collect --unit="$ROUTER_UNIT" -p "NetworkNamespacePath=/run/netns/${PREFIX}gw" \
                -p "ReadWritePaths=$WORK" -p "StandardOutput=append:$HS/router.log" -p "StandardError=append:$HS/router.log" \
                -p "BindReadOnlyPaths=$WORK/ts-resolv.conf:/etc/resolv.conf" -p "TemporaryFileSystem=/run/dbus" \
                "${TSD_SANDBOX[@]}" "$WORK/bin/tailscaled" "${args[@]}"
        else
            # Its own pid, to stop it in (y).
            no_host_dns gw sh -c 'echo $$ > "$0"; exec "$@"' "$HS/router.pid" \
                "$WORK/bin/tailscaled" "${args[@]}" >> "$HS/router.log" 2>&1 &
            PIDS+=($!)
        fi
        for _ in $(seq 50); do [ -S "$TS_SOCK" ] && break; sleep 0.1; done
        [ -S "$TS_SOCK" ] || { cat "$HS/router.log"; fail "(w) the router's tailscaled did not start"; }
        if [ "$MODE" = unit ]; then
            # The unit's ExecStartPost, in its sandbox, with the test's user.
            systemd-run --quiet --collect --unit="${PREFIX}tailscaled-operator" -p Type=exec --wait --pipe \
                -p "NetworkNamespacePath=/run/netns/${PREFIX}gw" -p "ReadWritePaths=$WORK" "${TSD_SANDBOX[@]}" \
                "$WORK/bin/tailscale" --socket="$TS_SOCK" set --operator=nobody \
                || fail "(w) could not make the service the router's operator"
        fi
    }
    stop_router() {
        if [ "$MODE" = unit ]; then
            systemctl stop "$ROUTER_UNIT"
        else
            local pid
            pid=$(cat "$HS/router.pid")
            kill "$pid"
            for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
            kill -0 "$pid" 2>/dev/null && fail "(y) the router's tailscaled did not stop"
        fi
        return 0
    }
    # Wait for the peer-add look from family-devices to finish and enter backoff,
    # so it cannot race with start_router (reading own=false before the marker
    # exists, or getting interrupted mid-login by peer add phone below, #150).
    for _ in $(seq 40); do grep -q "subnet router:" "$WORK/daemon.log" && break; sleep 0.2; done
    start_router
    inns gw $P peer add phone --transport tailscale --grant family > /dev/null 2>&1 || fail "(w) could not add the phone's peer"
    PHONE_AUTH=$(inns gw $P export phone 2>/dev/null | sed -n 's/^tailscale up .* --accept-routes --auth-key \(hskey-auth-[^ ]*\)$/\1/p')
    [ -n "$PHONE_AUTH" ] || fail "(w) parallax export printed no login key for the Tailscale peer"
    mkdir -p "$HS/phone"
    no_host_dns tsc "$TAILSCALED" --tun=tailscale0 --state=mem: --socket="$HS/phone/sock" --statedir="$HS/phone" \
        --port=0 >> "$HS/phone.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 50); do [ -S "$HS/phone/sock" ] && break; sleep 0.1; done
    # --accept-dns=false too: the phone has no DNS of its own to set.
    printf '%s' "$PHONE_AUTH" | inns tsc timeout 30 "$TAILSCALE" --socket="$HS/phone/sock" up \
        --login-server=http://10.114.0.1:18080 --auth-key=file:/dev/stdin --hostname=phone --accept-routes \
        --accept-dns=false >/dev/null 2>&1 \
        || { tail -20 "$HS/phone.log"; fail "(w) the phone did not log in"; }
    $P config export > "$WORK/current.toml"
    router_routes() {
        hs_api GET /api/v1/node | python3 -c '
import json, sys
for n in json.load(sys.stdin)["nodes"]:
    if n["givenName"] == "parallax-gateway" and n["user"]["name"] == "parallax":
        print(",".join(sorted(n["approvedRoutes"])), ",".join(sorted(n["availableRoutes"])))'
    }
    parallax_keys() {
        hs_api GET /api/v1/preauthkey | python3 -c '
import json, sys
print(sum(k["user"]["name"] == "parallax" for k in json.load(sys.stdin)["preAuthKeys"]))'
    }
    offered() { # socket dir, route -> whether a peer serves it to that device
        { inns tsc "$TAILSCALE" --socket="$HS/$1/sock" debug netmap 2>/dev/null || true; } | python3 -c '
import json, sys
try:
    peers = json.load(sys.stdin).get("Peers") or []
except ValueError:
    sys.exit(2)
sys.exit(0 if any(sys.argv[1] in (p.get("AllowedIPs") or []) for p in peers) else 1)' "$2"
    }
    for _ in $(seq 60); do
        [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] && break
        sleep 0.5
    done
    [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] \
        || { hs_api GET /api/v1/node; tail -20 "$HS/router.log"; fail "(w) the router's routes were not advertised and approved"; }
    for _ in $(seq 60); do
        inns tsc ip route show table 52 | grep >/dev/null '^198.18.1.0/24 dev tailscale0' && break
        sleep 0.5
    done
    inns tsc ip route show table 52 | grep >/dev/null '^198.18.1.0/24 dev tailscale0' \
        || { inns tsc ip route show table 52; fail "(w) the phone has no route to the mapped network"; }
    phone() { inns tsc curl -s -m 3 "$@" || echo BLOCKED; }
    # The first packets may wait for the path between the two to be found.
    for _ in $(seq 20); do [ "$(phone http://198.18.1.1:9090/)" = gw-self ] && break; sleep 0.5; done
    [ "$(phone http://198.18.1.1:9090/)" = gw-self ] || fail "(w) phone -> the granted service on the gateway host"

    # For the sections below.
    read -r PHONE_NODE PHONE_IP < <(node_ip phone)
    user_id() { # Headscale user name -> id
        hs_api GET /api/v1/user | python3 -c '
import json, sys
print(next(u["id"] for u in json.load(sys.stdin)["users"] if u["name"] == sys.argv[1]))' "$1"
    }
    PHONE_USER=$(user_id phone)
    stop_daemon() { # what for
        local pid
        pid=$(cat "$WORK/daemon.pid")
        kill -TERM "$pid"
        for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -0 "$pid" 2>/dev/null && fail "$1: the daemon did not stop on SIGTERM"
        return 0
    }
    wait_router_back() { # what for
        for _ in $(seq 120); do
            [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] \
                && inns gw tailscale --socket="$TS_SOCK" debug prefs | grep >/dev/null '"198.18.1.0/24"' && return 0
            sleep 0.5
        done
        hs_api GET /api/v1/node; fail "$1: the router's routes did not come back"
    }
    phone_back() { # what for
        for _ in $(seq 60); do
            inns tsc ip route show table 52 | grep >/dev/null '^198.18.1.0/24 dev tailscale0' && break
            sleep 0.5
        done
        for _ in $(seq 20); do [ "$(phone http://198.18.1.1:9090/)" = gw-self ] && return 0; sleep 0.5; done
        inns tsc ip route show table 52
        inns tsc tailscale --socket="$HS/phone/sock" status || true
        inns gw tailscale --socket="$TS_SOCK" status || true
        hs_api GET /api/v1/node
        tail -20 "$WORK/daemon.log"
        echo "--- phone"; tail -40 "$HS/phone.log"; echo "--- headscale"; tail -30 "$HS/headscale.log"
        fail "$1: phone -> the granted service with the daemon up"
    }
    ad_wait() { # tries (half seconds), command...
        local n=$1; shift
        for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done
        return 1
    }
    user_key() { # Headscale user id -> a single-use pre-auth key
        hs_api POST /api/v1/preauthkey "{\"user\":\"$1\",\"reusable\":false,\"expiration\":\"2099-01-01T00:00:00Z\"}" \
            | python3 -c 'import json,sys; print(json.load(sys.stdin)["preAuthKey"]["key"])'
    }
    # (ad) points these at its ACME test CA.
    ACME_ENV=()
    # A page for listeners on every address of the gateway ((ad), (ae)).
    mkdir -p "$WORK/gwts"
    echo gw-tailnet > "$WORK/gwts/index.html"
    chmod -R a+rX "$WORK/gwts"
    ts_device() { # namespace, name, Headscale user id, login server, [tailscale up flags...]: a userspace device
        local ns=$1 name=$2 user=$3 server=$4; shift 4
        mkdir -p "$HS/$name"
        no_host_dns "$ns" "${ACME_ENV[@]}" "$TAILSCALED" --tun=userspace-networking --state=mem: \
            --socket="$HS/$name/sock" --statedir="$HS/$name" --port=0 >> "$HS/$name.log" 2>&1 &
        PIDS+=($!)
        for _ in $(seq 50); do [ -S "$HS/$name/sock" ] && break; sleep 0.1; done
        user_key "$user" | inns "$ns" timeout 30 "$TAILSCALE" --socket="$HS/$name/sock" up --login-server="$server" \
            --auth-key=file:/dev/stdin --hostname="$name" "$@" >/dev/null 2>&1 \
            || { tail -20 "$HS/$name.log"; fail "(ad) $name did not log in"; }
    }
    split_route() { # socket dir -> the resolvers its netmap gives mydomain.com
        { inns tsc "$TAILSCALE" --socket="$HS/$1/sock" debug netmap 2>/dev/null || true; } | python3 -c '
import json, sys
try:
    dns = json.load(sys.stdin).get("DNS") or {}
except ValueError:
    sys.exit(2)
routes = dns.get("Routes") or {}
print(" ".join(r.get("Addr", "") for r in routes.get("mydomain.com.") or routes.get("mydomain.com") or []))'
    }
fi

if hs_runs hs-router; then
    grep -q "logged the router in to Headscale" "$WORK/daemon.log" || fail "(w) the router's login was not logged"
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert p["NetfilterMode"] == 0 and p["NoSNAT"] and not p["CorpDNS"] and not p["RouteAll"], p' \
        || fail "(w) the router does not have its own filtering, SNAT, DNS and routes off"
    for url in http://198.18.1.1:9090/ http://198.18.1.1:9091/ http://198.18.1.1:8080/ http://198.18.1.5:8080/ http://198.18.1.5:7000/ http://9.9.9.9/; do
        [ "$(phone "$url")" = "$(curl_as $GUEST "$url")" ] || fail "(w) the phone and the guest, same grant, differ on $url"
    done
    [ "$(phone http://198.18.1.1:9091/)" = BLOCKED ] || fail "(w) the phone reached a port its grant lacks"
    ANS=$(inns tsc dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com || true)
    [ -n "$ANS" ] && [ "$ANS" = "$(inns client dig +short +time=2 +tries=1 -b $GUEST @10.8.0.1 immich.mydomain.com || true)" ] \
        || fail "(w) the phone's DNS answer for immich ('$ANS') is not the guest's"
    [ "$(inns tsc curl -s -m 3 --cacert "$CA" --resolve "immich.mydomain.com:443:$ANS" https://immich.mydomain.com/ || echo BLOCKED)" = home-immich ] \
        || fail "(w) the phone did not reach Immich through the proxy"
    [ "$(inns tsc dig +time=2 +tries=1 @10.8.0.1 other.mydomain.com | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" = REFUSED ] \
        || fail "(w) the phone looked up a name its grant lacks"
    # Activity logging, as (t) for the guest: the phone's connections, blocked
    # attempts, proxied requests and DNS queries, under its peer.
    log_settings
    g log level connections --peer phone
    g log dns on --peer phone
    # The collector starts reading within a moment of the apply; until then
    # the phone's first connections go unrecorded.
    for _ in $(seq 20); do
        phone http://198.18.1.1:9090/ >/dev/null
        $P log show --peer phone --kind opened | grep >/dev/null 'opened  tcp 198.18.1.1:9090 ' && break
        sleep 0.5
    done
    phone http://198.18.1.5:8080/ >/dev/null
    inns tsc curl -s -m 3 --cacert "$CA" --resolve "immich.mydomain.com:443:$ANS" https://immich.mydomain.com/ >/dev/null || true
    inns tsc dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com >/dev/null || true
    # Each kind is written on its own timer, and curl retries the blocked
    # connection: wait for all three.
    for _ in $(seq 20); do
        LOGS=$($P log show --peer phone --limit 1000)
        echo "$LOGS" | grep >/dev/null '  blocked  ' && echo "$LOGS" | grep >/dev/null '  request  ' \
            && echo "$LOGS" | grep >/dev/null '  query  ' && break
        sleep 0.5
    done
    # Under its peer, with the device: Headscale's node id and name for it.
    echo "$LOGS" | grep >/dev/null "  phone (device $PHONE_NODE \"phone\")  opened  tcp 198.18.1.1:9090 .*  grants family\$" \
        || { echo "$LOGS"; fail "(w) the phone's connection was not logged under its peer and device $PHONE_NODE"; }
    echo "$LOGS" | grep >/dev/null 'blocked  tcp 198.18.1.5:8080 (192.168.1.5, home)  grants family$' \
        || { echo "$LOGS"; fail "(w) the phone's blocked attempt"; }
    echo "$LOGS" | grep >/dev/null 'request  tcp 198.18.1.5:443 (192.168.1.5, home)  GET immich.mydomain.com 200  grants family$' \
        || { echo "$LOGS"; fail "(w) the phone's proxied request"; }
    echo "$LOGS" | grep >/dev/null 'query  udp 10.8.0.1:53  immich.mydomain.com. A answered  grants family$' \
        || { echo "$LOGS"; fail "(w) the phone's DNS query"; }
    g log dns inherit --peer phone
    g log level inherit --peer phone
    inns gw $P doctor > "$WORK/doctor-router" 2>&1 || true
    grep -q "^ok    tailscale router: Parallax's router is node" "$WORK/doctor-router" \
        || { cat "$WORK/doctor-router"; fail "(w) doctor does not see the router in place"; }
    pass "(w) the daemon logs the subnet router in and approves its routes; a Tailscale phone reaches what its grant allows, DNS and the proxy included, and is logged under its peer"

    # (x) Stopping Parallax takes its router's routes away before the firewall
    # goes, so a Tailscale peer never reaches a network unfiltered (#75); the
    # next start advertises them again.
    stop_daemon "(x)"
    grep -q "subnet router: withdrew its routes" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(x) the stopping daemon did not withdraw the router's routes"; }
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
assert not json.load(sys.stdin)["AdvertiseRoutes"]' || fail "(x) the router still advertises routes with Parallax stopped"
    for _ in $(seq 60); do
        inns tsc ip route show table 52 | grep >/dev/null '^198.18.1.0/24 dev tailscale0' || break
        sleep 0.5
    done
    inns tsc ip route show table 52 | grep >/dev/null '^198.18.1.0/24 dev tailscale0' \
        && fail "(x) the phone keeps its route to the mapped network with Parallax stopped"
    start_daemon 3600
    for _ in $(seq 60); do
        [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] && break
        sleep 0.5
    done
    [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] \
        || { hs_api GET /api/v1/node; fail "(x) the restarted daemon did not advertise the router's routes again"; }
    pass "(x) a stopping daemon withdraws its router's routes (the phone loses them); a restart advertises them again"


fi

if hs_runs hs-stop; then
    # (aa) After an unclean stop (SIGKILL, a crash, power loss) nothing took
    # the router's routes away (#120). A daemon whose first apply then fails
    # withdraws them before it removes what it added; a router restarted (as
    # at boot) comes up stopped and advertising nothing until a daemon brings
    # it up. A host at 198.18.1.77 on the gateway stands in for an unmapped
    # LAN's: without Parallax's firewall nothing stops the phone reaching it.
    mkdir -p "$WORK/probe"
    echo unfiltered > "$WORK/probe/index.html"
    chmod -R a+rX "$WORK/probe"
    inns gw ip link add probe0 type dummy
    inns gw ip addr add 198.18.1.77/32 dev probe0
    inns gw ip link set probe0 up
    ip netns exec "${PREFIX}gw" python3 -I -m http.server --bind 198.18.1.77 9077 --directory "$WORK/probe" >/dev/null 2>&1 &
    PROBE=$!
    PIDS+=($PROBE)
    for _ in $(seq 30); do inns gw curl -s -m 1 http://198.18.1.77:9077/ | grep >/dev/null unfiltered && break; sleep 0.2; done
    probe_reached() {
        for _ in $(seq 20); do
            [ "$(phone http://198.18.1.77:9077/)" = unfiltered ] && return 0
            sleep 0.5
        done
        return 1
    }
    # Every try: one timing out by chance doesn't count.
    probe_blocked() {
        for _ in 1 2 3; do
            [ "$(phone http://198.18.1.77:9077/)" = BLOCKED ] || return 1
        done
    }
    advertises() {
        inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
print(",".join(sorted(json.load(sys.stdin)["AdvertiseRoutes"] or [])))'
    }
    unclean_stop() { # what for
        local pid
        pid=$(cat "$WORK/daemon.pid")
        kill -KILL "$pid"
        for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -0 "$pid" 2>/dev/null && fail "$1: the daemon did not die on SIGKILL"
        # As after a reboot: the kernel's state is gone.
        inns gw nft delete table inet parallax
        inns gw ip link del wg0
    }
    phone_back "(aa)"
    unclean_stop "(aa)"
    [ "$(advertises)" = "10.8.0.1/32,198.18.1.0/24" ] || fail "(aa) the router lost its routes in an unclean stop (not the case under test)"
    probe_reached || fail "(aa) the phone can't reach the probe through the router with no firewall (the probe is broken)"
    # A first apply that fails partway, as in (n).
    ip netns exec "${PREFIX}gw" python3 -c 'import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 51820)); time.sleep(60)' &
    HOLDER=$!
    PIDS+=($HOLDER)
    for _ in $(seq 50); do inns gw ss -Hlun 'sport = :51820' | grep >/dev/null . && break; sleep 0.1; done
    inns gw ss -Hlun 'sport = :51820' | grep >/dev/null . || fail "(aa) could not hold WireGuard's port"
    if [ "$MODE" = unit ]; then
        UNITS+=("${PREFIX}held-router")
        held=(timeout 90 "${AS_UNIT[@]}" --unit="${PREFIX}held-router" --wait --pipe "$WORK/parallax"
            --db "$WORK/parallax.db" --socket "$SOCK" --tailscale-socket "$TS_SOCK" daemon -o "$WORK/out")
    else
        held=(inns gw timeout 90 $P daemon -o "$WORK/out")
    fi
    status=0
    "${held[@]}" > "$WORK/held-router.log" 2>&1 || status=$?
    case $status in 0|124) cat "$WORK/held-router.log"; fail "(aa) the daemon started with WireGuard's port taken" ;; esac
    kill "$HOLDER" 2>/dev/null || true
    wait "$HOLDER" 2>/dev/null || true
    grep -q "the first apply failed" "$WORK/held-router.log" && grep -q "subnet router: withdrew its routes" "$WORK/held-router.log" \
        || { cat "$WORK/held-router.log"; fail "(aa) a failed first apply did not withdraw the router's routes"; }
    # Withdrawn first, then the table it added removed.
    withdrew=$(grep -n "subnet router: withdrew its routes" "$WORK/held-router.log" | head -n1 | cut -d: -f1)
    removed=$(grep -n "removed table inet parallax" "$WORK/held-router.log" | head -n1 | cut -d: -f1)
    [ -n "$removed" ] && [ "$withdrew" -lt "$removed" ] \
        || { cat "$WORK/held-router.log"; fail "(aa) a failed first apply removed the table before it withdrew the router's routes"; }
    [ -z "$(advertises)" ] || fail "(aa) the router still advertises routes after a failed first apply"
    inns gw nft list table inet parallax >/dev/null 2>&1 && { cat "$WORK/held-router.log"; fail "(aa) a failed first apply left the table"; }
    probe_blocked || fail "(aa) the phone reaches the probe after a failed first apply"
    start_daemon 3600
    wait_router_back "(aa)"
    phone_back "(aa)"
    # The reboot: the router starts again on the routes it saved.
    unclean_stop "(aa)"
    stop_router
    start_router
    for _ in $(seq 50); do
        inns gw tailscale --socket="$TS_SOCK" status --json 2>/dev/null | grep >/dev/null '"BackendState": *"Stopped"' && break
        sleep 0.2
    done
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert not p["WantRunning"] and not p["AdvertiseRoutes"], p' \
        || fail "(aa) the restarted router is not stopped with no routes"
    inns gw tailscale --socket="$TS_SOCK" status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["BackendState"] == "Stopped", s["BackendState"]' || fail "(aa) the restarted router is not stopped"
    probe_blocked || fail "(aa) the phone reaches the probe through a router restarted with Parallax down"
    start_daemon 3600
    wait_router_back "(aa)"
    phone_back "(aa)"
    pass "(aa) after an unclean stop, a failed first apply withdraws the router's routes first, and a restarted router routes nothing until the daemon is back"

    # (ac) Parallax logs in only a tailscaled it started (#130): a host's own
    # starts at boot on the routes it saved, before Parallax's firewall. One an
    # older Parallax logged in (here: the router, restarted as the host's own)
    # has its routes taken away once the daemon runs, so after the next unclean
    # stop it routes nothing; logged out, it stays so.
    # Read, and empty: a failed read is no proof of no routes.
    no_routes() { local r; r=$(advertises) && [ -z "$r" ]; }
    unclean_stop "(ac)"
    stop_router
    start_router host
    [ "$(advertises)" = "10.8.0.1/32,198.18.1.0/24" ] || fail "(ac) the host's router came back without its routes (not the case under test)"
    reached=
    for _ in $(seq 3); do probe_reached && { reached=1; break; }; done
    [ -n "$reached" ] || fail "(ac) the phone can't reach the probe through the host's router with no firewall (the case under test)"
    start_daemon 3600
    for _ in $(seq 60); do no_routes && break; sleep 0.5; done
    no_routes || { tail -20 "$WORK/daemon.log"; fail "(ac) the daemon left the routes on a router it didn't start"; }
    grep -q "took the routes away from Parallax's node" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(ac) taking the routes away was not logged"; }
    for _ in $(seq 40); do grep -q "on a tailscaled Parallax didn't start" "$WORK/daemon.log" && break; sleep 0.25; done
    grep -q "on a tailscaled Parallax didn't start" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(ac) the daemon did not say to log the host's router out"; }
    # The next reboot.
    unclean_stop "(ac)"
    stop_router
    start_router host
    no_routes || fail "(ac) the host's router came back with routes"
    # Back online, as it would be at boot, before the packets count.
    for _ in $(seq 50); do
        inns gw tailscale --socket="$TS_SOCK" status --json 2>/dev/null | grep >/dev/null '"BackendState": *"Running"' && break
        sleep 0.2
    done
    inns gw tailscale --socket="$TS_SOCK" status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["BackendState"] == "Running", s["BackendState"]' || fail "(ac) the host's router did not come back online"
    probe_blocked || fail "(ac) the phone reaches the probe through the host's router with Parallax down"
    # Logged out, the host's own is left so: no key minted, no login.
    inns gw tailscale --socket="$TS_SOCK" logout >/dev/null 2>&1 || fail "(ac) could not log the router out"
    KEYS=$(parallax_keys)
    start_daemon 3600
    for _ in $(seq 40); do grep -q "Parallax didn't start it" "$WORK/daemon.log" && break; sleep 0.25; done
    grep -q "isn't logged in, and Parallax didn't start it" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(ac) the daemon did not say why it leaves the host's router logged out"; }
    # Past the quick look after a change, had there been one.
    sleep 3
    [ "$(parallax_keys)" = "$KEYS" ] || fail "(ac) Parallax minted a pre-auth key for the host's router"
    inns gw tailscale --socket="$TS_SOCK" status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["BackendState"] == "NeedsLogin", s["BackendState"]' || fail "(ac) Parallax logged the host's router in"
    # Parallax's own again, for what follows: logged in as in (w).
    stop_daemon "(ac)"
    stop_router
    start_router
    start_daemon 3600
    wait_router_back "(ac)"
    phone_back "(ac)"
    kill "$PROBE" 2>/dev/null || true
    inns gw ip link del probe0
    pass "(ac) a host's own tailscaled is never logged in, and one Parallax logged in loses its routes, so it routes nothing after an unclean stop"

fi

if hs_runs hs-features; then
    # (ad) Tailscale works as it normally would (ADR 0018): Parallax takes none
    # of its features away. The phone's user gets a second device, which the
    # phone reaches directly, with Taildrop, Tailscale SSH and MagicDNS names
    # next to Parallax's split DNS; the gateway host's own Tailscale, logged in
    # as that user, is reachable from the phone over IPv4 and IPv6 on a port no
    # grant opens; a subnet router of that user serves that user; and with
    # PEBBLE (an ACME test CA) `tailscale cert` gets a certificate through
    # Headscale's DNS-01 provider. The family user's device, same grant, gets
    # none of it.
    ACME="$WORK/acme"
    if [ -n "${PEBBLE:-}" ]; then
        # Pebble behind acme-fakes.py's proxy on the phone's side of the
        # gateway, its test lookups answered by the fake acme-dns that
        # Headscale's acmedns provider writes to. A throwaway CA for its HTTPS,
        # which devices trust through SSL_CERT_FILE.
        mkdir -p "$ACME"
        FAKES="$(cd "$(dirname "$0")" && pwd)/acme-fakes.py"
        (
            cd "$ACME"
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
                -subj /CN=parallax-acme-test-ca -keyout ca.key -out ca.pem \
                -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
            openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=pebble \
                -keyout pebble.key -out pebble.csr
            printf 'subjectAltName=IP:10.114.0.1,IP:127.0.0.1\n' > ext
            openssl x509 -req -in pebble.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
                -extfile ext -out pebble.pem
        ) >/dev/null 2>&1 || fail "(ad) could not make the ACME test CA's certificate"
        chmod -R a+rX "$ACME"
        cat > "$ACME/pebble.json" <<JSON
{"pebble": {"listenAddress": "127.0.0.1:14001", "managementListenAddress": "127.0.0.1:15000",
 "certificate": "$ACME/pebble.pem", "privateKey": "$ACME/pebble.key", "httpPort": 5002, "tlsPort": 5001,
 "ocspResponderURL": "", "externalAccountBindingRequired": false, "keyAlgorithm": "ecdsa",
 "profiles": {"default": {"description": "netns test", "validityPeriod": 86400}}}}
JSON
        echo '{"sub-phone-laptop": {"username": "acme-user", "password": "acme-pass", "name": "phone-laptop.ts.mydomain.com"}}' \
            > "$ACME/regs.json"
        ip netns exec "${PREFIX}gw" python3 -I "$FAKES" acmedns "$ACME/regs.json" 127.0.0.1:18053 127.0.0.1:15353 \
            >> "$ACME/acmedns.log" 2>&1 &
        PIDS+=($!)
        ip netns exec "${PREFIX}gw" python3 -I "$FAKES" pebble-proxy 10.114.0.1:14000 127.0.0.1:14001 \
            "$ACME/pebble.pem" "$ACME/pebble.key" "$ACME/ca.pem" >> "$ACME/proxy.log" 2>&1 &
        PIDS+=($!)
        ip netns exec "${PREFIX}gw" env PEBBLE_VA_NOSLEEP=1 "$PEBBLE" -config "$ACME/pebble.json" \
            -dnsserver 127.0.0.1:15353 >> "$ACME/pebble.log" 2>&1 &
        PIDS+=($!)
        ad_wait 60 inns tsc curl -sf -m 1 --cacert "$ACME/ca.pem" https://10.114.0.1:14000/dir -o /dev/null \
            || { tail -5 "$ACME/pebble.log" "$ACME/proxy.log"; fail "(ad) Pebble did not answer behind its proxy"; }
        ACME_ENV=(env TS_DEBUG_ACME_DIRECTORY_URL=https://10.114.0.1:14000/dir SSL_CERT_FILE="$ACME/ca.pem")
    fi
    # --accept-routes: its resolver reaches Parallax's DNS server through them.
    ts_device tsc phone-laptop "$PHONE_USER" http://10.114.0.1:18080 --ssh --accept-routes
    ts_device tsc outsider "$HS_USER" http://10.114.0.1:18080
    read -r PL_NODE PL_IP < <(node_ip phone-laptop)
    read -r OUT_NODE OUT_IP < <(node_ip outsider)
    ad_wait 60 has_peer phone phone-laptop && ad_wait 20 has_peer phone-laptop phone \
        || fail "(ad) the phone and its user's laptop don't see each other (phone: '$(ts_peers phone)', laptop: '$(ts_peers phone-laptop)')"
    sleep 2
    for p in phone phone-laptop; do
        has_peer outsider "$p" && fail "(ad) the family user's device sees the phone's user's $p"
        has_peer "$p" outsider && fail "(ad) the phone's user's $p sees the family user's device"
    done
    # Taildrop, from the phone to its user's laptop; not from someone else's.
    echo taildrop-ok > "$WORK/drop.txt"
    chmod a+r "$WORK/drop.txt"
    inns tsc timeout 30 "$TAILSCALE" --socket="$HS/phone/sock" file cp "$WORK/drop.txt" phone-laptop: >/dev/null 2>&1 \
        || fail "(ad) the phone could not send a file to its user's laptop (Taildrop)"
    mkdir -p "$WORK/dropped"
    inns tsc timeout 30 "$TAILSCALE" --socket="$HS/phone-laptop/sock" file get --wait "$WORK/dropped/" >/dev/null 2>&1 \
        && [ "$(cat "$WORK/dropped/drop.txt" 2>/dev/null)" = taildrop-ok ] \
        || fail "(ad) the laptop did not receive the phone's file (Taildrop)"
    inns tsc timeout 15 "$TAILSCALE" --socket="$HS/outsider/sock" file cp "$WORK/drop.txt" "$PL_IP:" >/dev/null 2>&1 \
        && fail "(ad) another user's device sent a file to the phone's user's laptop"
    # Tailscale SSH: the laptop's SSH policy accepts the phone, not the outsider.
    ssh_principals() { # socket dir -> node IPs its SSH policy accepts
        { inns tsc "$TAILSCALE" --socket="$HS/$1/sock" debug netmap 2>/dev/null || true; } | python3 -c '
import json, sys
try:
    rules = (json.load(sys.stdin).get("SSHPolicy") or {}).get("rules") or []
except ValueError:
    sys.exit(2)
# Every form a principal takes: a node IP, any, a user login, a node.
out = set()
for r in rules:
    if not (r.get("action") or {}).get("accept"):
        continue
    for p in r.get("principals") or []:
        if p.get("any"):
            out.add("ANY")
        for k in ("nodeIP", "userLogin", "node"):
            if p.get(k):
                out.add(p[k])
print(" ".join(sorted(out)))'
    }
    ssh_accepts() { case " $(ssh_principals "$1") " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }
    ad_wait 40 ssh_accepts phone-laptop "$PHONE_IP" \
        || fail "(ad) the laptop's Tailscale SSH policy does not accept the phone ('$(ssh_principals phone-laptop)')"
    # Read once, and only from a netmap that parsed (the phone is in it).
    PRINCIPALS=$(ssh_principals phone-laptop) || fail "(ad) could not read the laptop's SSH policy"
    case " $PRINCIPALS " in *" $PHONE_IP "*) ;; *) fail "(ad) the laptop's SSH policy lost the phone ('$PRINCIPALS')" ;; esac
    case " $PRINCIPALS " in
        *" $OUT_IP "* | *" ANY "* | *" family "*) fail "(ad) the laptop's Tailscale SSH policy accepts another user's device ('$PRINCIPALS')" ;;
    esac
    if command -v ssh >/dev/null; then
        # Its own HOME: no ssh config of the machine's root applies.
        mkdir -p "$WORK/ssh-home"
        [ "$(inns tsc env HOME="$WORK/ssh-home" timeout 30 "$TAILSCALE" --socket="$HS/phone/sock" ssh root@phone-laptop echo ssh-ok </dev/null 2>/dev/null)" = ssh-ok ] \
            || fail "(ad) the phone could not log in to its user's laptop with Tailscale SSH"
    else
        echo "SKIP: (ad) a Tailscale SSH session (no ssh client); its policy is checked above"
    fi
    # MagicDNS: each device's own resolver names its user's devices, next to
    # Parallax's split DNS for the home zone; the outsider's names neither.
    mdns() { # socket dir, name -> the A records its device's resolver gives
        { inns tsc "$TAILSCALE" --socket="$HS/$1/sock" dns query "$2." A 2>/dev/null || true; } \
            | awk '$4 == "TypeA" { print $5 }'
    }
    ad_wait 20 eval '[ "$(mdns phone-laptop phone.ts.mydomain.com)" = "$PHONE_IP" ]' \
        || fail "(ad) the laptop does not resolve the phone's MagicDNS name ('$(mdns phone-laptop phone.ts.mydomain.com)')"
    [ "$(mdns phone phone-laptop.ts.mydomain.com)" = "$PL_IP" ] \
        || fail "(ad) the phone does not resolve the laptop's MagicDNS name ('$(mdns phone phone-laptop.ts.mydomain.com)')"
    [ "$(inns tsc dig +short +time=2 +tries=1 @100.100.100.100 phone-laptop.ts.mydomain.com || true)" = "$PL_IP" ] \
        || fail "(ad) the phone's 100.100.100.100 does not answer the laptop's MagicDNS name"
    [ -z "$(mdns outsider phone-laptop.ts.mydomain.com)" ] \
        || fail "(ad) another user's device resolves the phone's user's laptop by name"
    HOME_ANS=$(inns tsc dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com || true)
    [ -n "$HOME_ANS" ] || fail "(ad) the phone no longer resolves the home name through Parallax's DNS server"
    # And through Tailscale's own resolver, which has MagicDNS and the split
    # DNS Parallax gives Headscale side by side: the device is told both, and
    # the laptop (which takes Headscale's DNS settings) gets the home name.
    [ "$(split_route phone)" = 10.8.0.1 ] || fail "(ad) the phone's netmap lacks the split DNS route to Parallax's DNS server ('$(split_route phone)')"
    ad_wait 30 eval '[ "$(mdns phone-laptop immich.mydomain.com)" = "$HOME_ANS" ]' \
        || fail "(ad) the laptop's Tailscale resolver does not send the home name to Parallax's DNS server ('$(mdns phone-laptop immich.mydomain.com)')"
    inns gw $P doctor > "$WORK/doctor-features" 2>&1 || true
    grep -q "^ok    headscale features: .*MagicDNS names under ts.mydomain.com, certificates off.*, Taildrop on" "$WORK/doctor-features" \
        || { cat "$WORK/doctor-features"; fail "(ad) doctor does not report Headscale's Tailscale features"; }
    if [ -n "${PEBBLE:-}" ]; then
        inns tsc timeout 60 "$TAILSCALE" --socket="$HS/phone-laptop/sock" cert --cert-file "$ACME/off.crt" \
            --key-file "$ACME/off.key" phone-laptop.ts.mydomain.com > "$ACME/off.out" 2>&1 \
            && fail "(ad) tailscale cert worked with Headscale's certificates off"
        grep -q "does not support getting TLS certs" "$ACME/off.out" \
            || { cat "$ACME/off.out"; fail "(ad) tailscale cert failed for another reason than certificates being off"; }
    fi

    # A subnet router of the phone's user, in a namespace of its own with a LAN
    # at 192.168.77.0/24 (its one host on lo), and a route into Parallax's
    # mapped network, both approved by the operator. The policy gives the user
    # its own LAN, and leaves out the route into Parallax's, which doctor names.
    ip link add lab0 netns "${PREFIX}gw" type veth peer name eth0 netns "${PREFIX}lab"
    inns gw ip addr add 10.115.0.1/24 dev lab0; inns gw ip link set lab0 up
    inns lab ip addr add 10.115.0.2/24 dev eth0; inns lab ip link set eth0 up
    inns lab ip route add 10.114.0.0/24 via 10.115.0.1
    inns tsc ip route add 10.115.0.0/24 via 10.114.0.1
    inns lab ip addr add 192.168.77.5/32 dev lo
    mkdir -p "$WORK/lab"
    echo lab-lan > "$WORK/lab/index.html"
    chmod -R a+rX "$WORK/lab"
    ip netns exec "${PREFIX}lab" python3 -I -m http.server --bind 192.168.77.5 9077 --directory "$WORK/lab" >/dev/null 2>&1 &
    PIDS+=($!)
    ts_device lab phone-lab "$PHONE_USER" http://10.115.0.1:18080 --advertise-routes=192.168.77.0/24,198.18.1.0/25
    read -r LAB_NODE _ < <(node_ip phone-lab)
    hs_api POST "/api/v1/node/$LAB_NODE/approve_routes" '{"routes":["192.168.77.0/24","198.18.1.0/25"]}' >/dev/null \
        || fail "(ad) could not approve the lab router's routes"
    OWN='{"src": ["phone@"], "dst": ["192.168.77.0/24"], "ip": ["*"]}'
    ad_wait 60 eval 'hs_policy | grep -F -- "$OWN" >/dev/null' \
        || { hs_policy; fail "(ad) the policy does not give the phone's user its own subnet router's LAN"; }
    hs_policy | grep -F 198.18.1.0/25 >/dev/null && { hs_policy; fail "(ad) the policy gives a route into Parallax's mapped network to the user's own router"; }
    inns gw $P doctor > "$WORK/doctor-own" 2>&1 || true
    grep -q "^warn  headscale policy: .*has a route Parallax leaves out of the policy: user phone's node \"phone-lab\" serves 198.18.1.0/25, which overlaps Parallax's own routes" "$WORK/doctor-own" \
        || { cat "$WORK/doctor-own"; fail "(ad) doctor does not say the route into Parallax's was left out"; }
    # Only the LAN from here: Headscale would offer the phone the other too.
    hs_api POST "/api/v1/node/$LAB_NODE/approve_routes" '{"routes":["192.168.77.0/24"]}' >/dev/null \
        || fail "(ad) could not take back the lab router's route into Parallax's"
    ad_wait 60 eval 'inns tsc ip route show table 52 | grep >/dev/null "^192.168.77.0/24 dev tailscale0"' \
        || { inns tsc ip route show table 52; fail "(ad) the phone has no route to its user's own LAN"; }
    ad_wait 20 eval '[ "$(phone http://192.168.77.5:9077/)" = lab-lan ]' \
        || fail "(ad) the phone did not reach a host behind its user's own subnet router"
    sleep 2
    # A control first: the outsider's netmap reads, and has its own grant's route.
    offered outsider 198.18.1.0/24 || fail "(ad) the outsider's netmap does not read or lacks its grant's route (no control)"
    rc=0; offered outsider 192.168.77.0/24 || rc=$?
    [ "$rc" = 1 ] || fail "(ad) another user's device is offered the phone's user's own LAN (or its netmap didn't read: $rc)"
    hs_api DELETE "/api/v1/node/$LAB_NODE" >/dev/null || fail "(ad) could not delete the lab router"
    phone_back "(ad)"

    if [ -n "${PEBBLE:-}" ]; then
        # Certificates on, through acmedns, with the laptop's registration;
        # the propagation check off, as nothing here is public.
        python3 - "$HS/config.yaml" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
old = "  base_domain: ts.mydomain.com\n"
assert old in s, "no base_domain line"
s = s.replace(old, old + """  certificates:
    enabled: true
  challenge:
    propagation_timeout: 0s
    provider:
      name: acmedns
      config:
        phone-laptop.ts.mydomain.com:
          username: acme-user
          password: acme-pass
          subdomain: sub-phone-laptop
          server_url: http://127.0.0.1:18053
""")
open(path, "w").write(s)
PY
        kill "$(cat "$HS/headscale.pid")"
        wait "$HS_BG" || true
        start_headscale
        cert_domain() {
            { inns tsc "$TAILSCALE" --socket="$HS/phone-laptop/sock" debug netmap 2>/dev/null || true; } | python3 -c '
import json, sys
try:
    domains = (json.load(sys.stdin).get("DNS") or {}).get("CertDomains") or []
except ValueError:
    sys.exit(2)
sys.exit(0 if "phone-laptop.ts.mydomain.com" in domains else 1)'
        }
        ad_wait 120 cert_domain || fail "(ad) the laptop was not given its certificate name after certificates were turned on"
        inns tsc timeout 120 "$TAILSCALE" --socket="$HS/phone-laptop/sock" cert --cert-file "$ACME/laptop.crt" \
            --key-file "$ACME/laptop.key" phone-laptop.ts.mydomain.com > "$ACME/cert.out" 2>&1 \
            || { cat "$ACME/cert.out"; tail -20 "$ACME/pebble.log"; cat "$ACME/acmedns.log"; fail "(ad) tailscale cert failed"; }
        openssl x509 -in "$ACME/laptop.crt" -noout -ext subjectAltName | grep >/dev/null 'DNS:phone-laptop.ts.mydomain.com$' \
            && openssl x509 -in "$ACME/laptop.crt" -noout -issuer | grep >/dev/null Pebble \
            || { openssl x509 -in "$ACME/laptop.crt" -noout -text; fail "(ad) tailscale cert did not get the laptop's name from the ACME test CA"; }
        grep -q "update phone-laptop.ts.mydomain.com: " "$ACME/acmedns.log" || fail "(ad) Headscale did not answer the challenge through acmedns"
        inns gw $P doctor > "$WORK/doctor-features" 2>&1 || true
        grep -q "^ok    headscale features: .*certificates on" "$WORK/doctor-features" \
            || { cat "$WORK/doctor-features"; fail "(ad) doctor does not report certificates on"; }
        wait_router_back "(ad)"
        phone_back "(ad)"
    else
        echo "SKIP: (ad) tailscale cert (set PEBBLE; see tests/integration/headscale-binaries.sh)"
    fi
    CERT_SAID=
    [ -n "${PEBBLE:-}" ] && CERT_SAID="; tailscale cert works through Headscale's DNS-01 provider"
    pass "(ad) Tailscale works as it normally would: a user's own devices reach each other, with Taildrop, Tailscale SSH and MagicDNS names; a user's own subnet router serves that user, and one into Parallax's routes is left out$CERT_SAID; another user's device, same grant, gets none of it"

fi

if hs_runs hs-host; then
    # (ad) part 2: the gateway host's own Tailscale, logged in by the operator
    # as the phone's user: Parallax's firewall leaves its own tailnet traffic
    # to Tailscale's policy, IPv4 and IPv6, on a port no grant opens. Not for a
    # WireGuard peer, nor another user's device.
    # Give the outsider its own namespace and kernel tailscale0 (not userspace
    # networking inside tsc, where Tailscale's UserDial falls back to the
    # kernel stack and rides phone's tailscale0 for targets absent from its netmap).
    veth wan3 gw wan0 tso
    inns gw ip addr add 10.117.0.1/24 dev wan3; inns gw ip link set wan3 up
    inns tso ip addr add 10.117.0.2/24 dev wan0; inns tso ip link set wan0 up
    inns tso ip route add 10.114.0.0/24 via 10.117.0.1
    inns tsc ip route add 10.117.0.0/24 via 10.114.0.1
    mkdir -p "$HS/host-outsider"
    no_host_dns tso "$TAILSCALED" --tun=tailscale0 --state=mem: --socket="$HS/host-outsider/sock" \
        --statedir="$HS/host-outsider" --port=0 >> "$HS/host-outsider.log" 2>&1 &
    HOST_OUT_PID=$!
    for _ in $(seq 50); do [ -S "$HS/host-outsider/sock" ] && break; sleep 0.1; done
    user_key "$HS_USER" | inns tso timeout 30 "$TAILSCALE" --socket="$HS/host-outsider/sock" up \
        --login-server=http://10.117.0.1:18080 --auth-key=file:/dev/stdin --hostname=host-outsider \
        --accept-routes --accept-dns=false >/dev/null 2>&1 \
        || { tail -20 "$HS/host-outsider.log"; fail "(ad) host-outsider did not log in"; }
    outsider() { inns tso curl -s -m 3 "$@" || echo BLOCKED; }
    # Control: prove the outsider has a live netmap and its grant's route.
    ad_wait 40 offered host-outsider 198.18.1.0/24 \
        || fail "(ad) the outsider's netmap does not read or lacks its grant's route (no control)"
    stop_daemon "(ad)"
    inns gw tailscale --socket="$TS_SOCK" logout >/dev/null 2>&1 || fail "(ad) could not log the router out"
    stop_router
    start_router host
    user_key "$PHONE_USER" | inns gw timeout 30 tailscale --socket="$TS_SOCK" up --reset \
        --login-server=http://127.0.0.1:18080 --auth-key=file:/dev/stdin --hostname=gateway-host \
        --netfilter-mode=off --accept-dns=false --operator=nobody >/dev/null 2>&1 \
        || { tail -20 "$HS/router.log"; fail "(ad) the host's tailscaled did not log in as the phone's user"; }
    start_daemon 3600
    GWH=$(hs_api GET /api/v1/node | python3 -c '
import json, sys
n = next(n for n in json.load(sys.stdin)["nodes"] if n["givenName"] == "gateway-host")
print(n["id"], next(a for a in n["ipAddresses"] if "." in a), next(a for a in n["ipAddresses"] if ":" in a))')
    read -r GWH_NODE GWH_IP GWH_IP6 <<<"$GWH"
    ip netns exec "${PREFIX}gw" python3 -I -m http.server --bind :: 9097 --directory "$WORK/gwts" >/dev/null 2>&1 &
    GWTS=$!
    PIDS+=($GWTS)
    ad_wait 30 eval '[ "$(inns gw curl -s -m 1 http://127.0.0.1:9097/ || true)" = gw-tailnet ]' || fail "(ad) the host's listener did not start"
    ad_wait 40 eval '[ "$(phone "http://$GWH_IP:9097/")" = gw-tailnet ]' \
        || fail "(ad) the phone did not reach the gateway host's own Tailscale address over IPv4"
    [ "$(phone -g "http://[$GWH_IP6]:9097/")" = gw-tailnet ] \
        || fail "(ad) the phone did not reach the gateway host's own Tailscale address over IPv6"
    [ "$(curl_as $GUEST "http://$GWH_IP:9097/")" = BLOCKED ] \
        || fail "(ad) a WireGuard peer reached the gateway host's Tailscale address"
    # Only the tailnet address: the same listener on the host's other
    # addresses stays the firewall's.
    [ "$(phone http://10.8.0.1:9097/)" = BLOCKED ] \
        || fail "(ad) the phone reached the gateway host's DNS address on a port no grant opens"
    [ "$(outsider "http://$GWH_IP:9097/")" = BLOCKED ] \
        || fail "(ad) another user's device reached the gateway host's Tailscale address over IPv4"
    [ "$(outsider -g "http://[$GWH_IP6]:9097/")" = BLOCKED ] \
        || fail "(ad) another user's device reached the gateway host's Tailscale address over IPv6"
    # Issue #155: even under an allow-all operator policy (which Parallax will
    # not overwrite), the firewall restricts host-mode tailscale0 INPUT to the
    # host router's own user's devices over both IPv4 and IPv6.
    read -r OUT_NODE OUT_IP4 OUT_IP6 PHONE_IP6 < <(hs_api GET /api/v1/node | python3 -c '
import json, sys
nodes = json.load(sys.stdin)["nodes"]
out = next(n for n in nodes if n["givenName"] == "host-outsider")
ph = next(n for n in nodes if n["givenName"] == "phone")
print(
    out["id"],
    next(a for a in out["ipAddresses"] if "." in a),
    next(a for a in out["ipAddresses"] if ":" in a),
    next(a for a in ph["ipAddresses"] if ":" in a),
)')
    ip netns exec "${PREFIX}tsc" python3 -I -m http.server --bind :: 9097 --directory "$WORK/gwts" >/dev/null 2>&1 &
    PHTS=$!
    ad_wait 30 eval '[ "$(inns tsc curl -s -m 1 http://127.0.0.1:9097/ || true)" = gw-tailnet ]' \
        || fail "(ad) the phone control listener did not start"
    hs_api PUT /api/v1/policy '{"policy": "{\"grants\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ip\": [\"*\"]}]}"}' >/dev/null \
        || fail "(ad) could not set an allow-all operator policy"
    ad_wait 40 has_peer host-outsider gateway-host && ad_wait 40 has_peer host-outsider phone \
        || fail "(ad) host-outsider did not see gateway-host and phone under the allow-all policy (no control)"
    ad_wait 20 eval 'inns tso ip route get "$GWH_IP" 2>/dev/null | grep -q tailscale0 && inns tso ip -6 route get "$GWH_IP6" 2>/dev/null | grep -q tailscale0 && inns tso ip route get "$PHONE_IP" 2>/dev/null | grep -q tailscale0 && inns tso ip -6 route get "$PHONE_IP6" 2>/dev/null | grep -q tailscale0' \
        || fail "(ad) host-outsider did not install tailscale0 routes to gateway-host and phone (no control)"
    ad_wait 40 netmap_allows_src "$TS_SOCK" "$OUT_IP4" 9097 \
        && ad_wait 40 netmap_allows_src "$TS_SOCK" "$OUT_IP6" 9097 \
        || fail "(ad) gateway-host did not receive the allow-all packet filter (no control)"
    # Positive control: host-outsider reaches phone over both IPv4 and IPv6
    # under the allow-all policy.
    ad_wait 20 eval '[ "$(outsider "http://$PHONE_IP:9097/")" = gw-tailnet ]' \
        || fail "(ad) host-outsider could not reach phone over IPv4 under the allow-all policy (no control)"
    ad_wait 20 eval '[ "$(outsider -g "http://[$PHONE_IP6]:9097/")" = gw-tailnet ]' \
        || fail "(ad) host-outsider could not reach phone over IPv6 under the allow-all policy (no control)"
    [ "$(phone "http://$GWH_IP:9097/")" = gw-tailnet ] \
        || fail "(ad) the phone lost access to gateway-host over IPv4 under an operator policy"
    [ "$(phone -g "http://[$GWH_IP6]:9097/")" = gw-tailnet ] \
        || fail "(ad) the phone lost access to gateway-host over IPv6 under an operator policy"
    [ "$(outsider "http://$GWH_IP:9097/")" = BLOCKED ] \
        || fail "(ad) another user's device reached gateway-host over IPv4 under an allow-all operator policy (#155)"
    [ "$(outsider -g "http://[$GWH_IP6]:9097/")" = BLOCKED ] \
        || fail "(ad) another user's device reached gateway-host over IPv6 under an allow-all operator policy (#155)"
    kill "$PHTS" 2>/dev/null || true
    wait "$PHTS" 2>/dev/null || true
    inns gw $P headscale policy --take-over >/dev/null 2>"$WORK/take-over-ad.err" \
        || { cat "$WORK/take-over-ad.err"; fail "(ad) could not restore Parallax's policy after allow-all check"; }
    ad_wait 40 eval '! has_peer host-outsider gateway-host' \
        || fail "(ad) host-outsider kept seeing gateway-host after --take-over"
    kill "$GWTS" 2>/dev/null || true
    # Parallax's own router again, as in (ac): confirms recovery after host mode.
    stop_daemon "(ad)"
    inns gw tailscale --socket="$TS_SOCK" logout >/dev/null 2>&1 || fail "(ad) could not log the host's tailscaled out"
    stop_router
    start_router
    start_daemon 3600
    wait_router_back "(ad)"
    phone_back "(ad)"
    tso_empty() { [ -z "$(ip netns pids "${PREFIX}tso")" ]; }
    ip netns pids "${PREFIX}tso" | xargs -r kill 2>/dev/null || true
    if ! ad_wait 10 tso_empty; then
        ip netns pids "${PREFIX}tso" | xargs -r kill -KILL 2>/dev/null || true
        ad_wait 10 tso_empty || fail "(ad) processes in tso would not end"
    fi
    wait "$HOST_OUT_PID" 2>/dev/null || true
    inns gw ip link del wan3
    inns tsc ip route del 10.117.0.0/24 via 10.114.0.1 2>/dev/null || true
    ip netns del "${PREFIX}tso"
    hs_api DELETE "/api/v1/node/$OUT_NODE" >/dev/null || fail "(ad) could not delete host-outsider's node"
    hs_api DELETE "/api/v1/node/$GWH_NODE" >/dev/null || fail "(ad) could not delete the host's node"
    pass "(ad) the gateway host's own Tailscale is reachable from its user's device over IPv4 and IPv6, not from WireGuard or another user"
fi

if hs_runs hs-parity; then
    # (ae) WireGuard's checks, over Tailscale: the proxy's bypasses (g), tiers
    # next to a colliding foreign LAN (f, h, l), nothing else on the gateway (i),
    # no IPv6 (j), a revoked grant (k). A second Tailscale peer, desk, with the
    # personal grant: a desktop in a namespace of its own (tsp), whose own LAN
    # (tsf) has a 192.168.1.5 too, as the client's in (f). Tailscale devices
    # reach the internet over their own connection: Parallax is never an exit
    # node (ADR 0017), so `internet` gives a Tailscale device nothing through
    # the gateway, and neither does anything Headscale doesn't route there.
    # A device's own tailscaled drops what it has no route for before it leaves
    # the device, so what Headscale and the router offer is checked as offered
    # (the policy, the netmap and table 52), and the firewall where packets do
    # reach the gateway's tailscale0. Processes in tsp and tsf stay out of PIDS:
    # the teardown below ends them, and cleanup ends whatever is in a namespace.
    AE_PIDS=()
    veth wan2 gw wan0 tsp
    inns gw ip addr add 10.116.0.1/24 dev wan2; inns gw ip link set wan2 up
    inns tsp ip addr add 10.116.0.2/24 dev wan0; inns tsp ip link set wan0 up
    veth lan0 tsp lan0 tsf
    inns tsp ip addr add 192.168.1.10/24 dev lan0; inns tsp ip link set lan0 up
    inns tsf ip addr add 192.168.1.5/24 dev lan0; inns tsf ip link set lan0 up
    serve tsf 0.0.0.0 8080 ts-foreign-lan
    AE_PIDS+=("${PIDS[-1]}"); unset 'PIDS[-1]'
    inns tsf dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --listen-address=192.168.1.5 --bind-interfaces \
        --address=/immich.hisdomain.com/192.168.1.5 >/dev/null 2>&1 &
    AE_PIDS+=($!)
    inns gw $P peer add desk --transport tailscale --grant personal > /dev/null 2>&1 || fail "(ae) could not add the desktop's peer"
    DESK_AUTH=$(inns gw $P export desk 2>/dev/null | sed -n 's/^tailscale up .* --auth-key \(hskey-auth-[^ ]*\)$/\1/p')
    [ -n "$DESK_AUTH" ] || fail "(ae) parallax export printed no login key for the desktop"
    mkdir -p "$HS/desk"
    no_host_dns tsp "$TAILSCALED" --tun=tailscale0 --state=mem: --socket="$HS/desk/sock" --statedir="$HS/desk" \
        --port=0 >> "$HS/desk.log" 2>&1 &
    AE_PIDS+=($!)
    for _ in $(seq 50); do [ -S "$HS/desk/sock" ] && break; sleep 0.1; done
    printf '%s' "$DESK_AUTH" | inns tsp timeout 30 "$TAILSCALE" --socket="$HS/desk/sock" up \
        --login-server=http://10.116.0.1:18080 --auth-key=file:/dev/stdin --hostname=desk --accept-routes \
        --accept-dns=false >/dev/null 2>&1 \
        || { tail -20 "$HS/desk.log"; fail "(ae) the desktop did not log in"; }
    read -r DESK_NODE DESK_IP < <(node_ip desk)
    wait_set "$DESK_IP" in || fail "(ae) the desktop's address $DESK_IP never reached the firewall"
    desk() { inns tsp curl -s -m 3 "$@" || echo BLOCKED; }
    tcp_open() { # namespace, address, port: whether a TCP connection opens
        inns "$1" python3 -I -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2).close()' \
            "$2" "$3" 2>/dev/null
    }
    # The routes in a device's table 52 (what its tailscaled sends into
    # tailscale0), sorted, the tailnet's own addresses left out; "unreadable"
    # when `ip route` fails, which no expected value matches, so a failed read
    # is never an absent route.
    ts_routes() { # namespace, 4 | 6
        local out
        out=$(inns "$1" ip -"$2" route show table 52) || { echo unreadable; return 0; }
        python3 -c '
import ipaddress, sys
tailnet = [ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")]
seen = []
for line in sys.stdin.read().splitlines():
    f = line.split()
    # throw and the like send nothing into tailscale0
    if not f or f[0] in ("throw", "unreachable", "prohibit", "blackhole"):
        continue
    if f[0] != "default" and " dev tailscale0" in line:
        net = ipaddress.ip_network(f[0], strict=False)
        if any(net.version == t.version and net.subnet_of(t) for t in tailnet):
            continue
        seen.append(f[0])
    else:
        seen.append(line.strip())
print(" ".join(sorted(seen)))' <<<"$out"
    }
    # Every route a device's netmap offers it (its peers' AllowedIPs), sorted,
    # the tailnet's own addresses left out; "unreadable" if the netmap isn't.
    offered_routes() { # socket dir
        { inns tsc "$TAILSCALE" --socket="$HS/$1/sock" debug netmap 2>/dev/null || true; } | python3 -c '
import ipaddress, json, sys
try:
    peers = json.load(sys.stdin).get("Peers") or []
except ValueError:
    print("unreadable"); sys.exit()
tailnet = [ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")]
seen = set()
for p in peers:
    for a in p.get("AllowedIPs") or []:
        net = ipaddress.ip_network(a, strict=False)
        if not any(net.version == t.version and net.subnet_of(t) for t in tailnet):
            seen.add(a)
print(" ".join(sorted(seen)))'
    }
    # What a user's devices may send to, by Headscale's policy: the comment
    # lines dropped, it's JSON.
    policy_dst() { # Headscale user -> its destinations, sorted
        local p
        p=$(hs_policy) || return 1
        python3 -c '
import json, sys
p = json.loads("\n".join(l for l in sys.stdin.read().splitlines() if not l.lstrip().startswith("//")))
user = sys.argv[1] + "@"
print(" ".join(sorted({d for g in p.get("grants", []) if user in g["src"] for d in g["dst"]})))' "$1" <<<"$p"
    }
    policy_all_dst() { # every destination the policy gives anyone, sorted
        local p
        p=$(hs_policy) || return 1
        python3 -c '
import json, sys
p = json.loads("\n".join(l for l in sys.stdin.read().splitlines() if not l.lstrip().startswith("//")))
print(" ".join(sorted({d for g in p.get("grants", []) for d in g["dst"]})))' <<<"$p"
    }
    ad_wait 60 eval '[ "$(ts_routes tsp 4)" = "10.8.0.1 198.18.1.0/24" ]' \
        || { inns tsp ip route show table 52; fail "(ae) the desktop's routes are not the DNS address and the mapped network ('$(ts_routes tsp 4)')"; }
    ad_wait 40 eval '[ "$(desk http://198.18.1.5:8080/)" = home-other ]' \
        || fail "(ae) personal over Tailscale -> 198.18.1.5:8080"

    # Personal reaches the home network and the gateway host, and public names;
    # family (the phone) none of it.
    [ "$(policy_dst desk)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ] \
        || fail "(ae) the policy gives the desktop '$(policy_dst desk)'"
    [ "$(desk http://198.18.1.1:9091/)" = gw-hidden ] || fail "(ae) personal over Tailscale -> another port on the gateway host"
    [ "$(desk http://198.18.1.1:9090/)" = gw-self ] || fail "(ae) personal over Tailscale -> the service on the gateway host"
    [ "$(desk --cacert "$CA" --resolve other.mydomain.com:443:198.18.1.5 https://other.mydomain.com/)" = home-other-vhost ] \
        || fail "(ae) personal over Tailscale -> the sibling vhost directly"
    [ "$(inns tsp dig +short +time=2 +tries=1 @10.8.0.1 example.org || true)" = 9.9.9.9 ] \
        || fail "(ae) personal (public_dns) over Tailscale could not look up a public name"
    [ "$(phone http://198.18.1.5:8080/)" = BLOCKED ] || fail "(ae) family over Tailscale reached personal's 198.18.1.5:8080"
    [ "$(phone http://198.18.1.1:9091/)" = BLOCKED ] || fail "(ae) family over Tailscale reached personal's gateway port"
    [ "$(inns tsc dig +time=2 +tries=1 @10.8.0.1 example.org | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" = REFUSED ] \
        || fail "(ae) family over Tailscale looked up a public name"
    # No exit node, for any tier, and nothing else routed: the router
    # advertises, Headscale approves, the policy gives and the devices are
    # offered and take the DNS address and the mapped network, no more (no
    # 0.0.0.0/0 or ::/0, no public, private or Docker addresses, no IPv6
    # outside the tailnet). The desktop's internet is its own (here it has none).
    [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] \
        || { hs_api GET /api/v1/node; fail "(ae) the router advertises or Headscale approves more than Parallax's routes ('$(router_routes)')"; }
    ad_wait 40 eval '[ "$(policy_all_dst)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ]' \
        || { hs_policy; fail "(ae) the policy gives destinations past Parallax's routes ('$(policy_all_dst)')"; }
    hs_policy | grep >/dev/null 'autogroup:internet\|autoApprovers' && { hs_policy; fail "(ae) the policy has an exit route or approves routes"; }
    for dev in phone desk; do
        [ "$(offered_routes $dev)" = "10.8.0.1/32 198.18.1.0/24" ] \
            || fail "(ae) $dev's netmap offers '$(offered_routes $dev)', not just Parallax's routes"
    done
    for ns in tsc tsp; do
        [ "$(ts_routes $ns 4)" = "10.8.0.1 198.18.1.0/24" ] \
            || { inns $ns ip route show table 52; fail "(ae) $ns took IPv4 routes '$(ts_routes $ns 4)', not just Parallax's"; }
        [ "$(ts_routes $ns 6)" = "" ] \
            || { inns $ns ip -6 route show table 52; fail "(ae) $ns took IPv6 routes outside the tailnet ('$(ts_routes $ns 6)')"; }
    done

    # The colliding foreign LAN: the desktop's own 192.168.1.5 and the home's
    # 198.18.1.5, both, and each name from its own resolver.
    [ "$(inns tsp dig +short +time=2 +tries=1 @192.168.1.5 immich.hisdomain.com || true)" = 192.168.1.5 ] \
        || fail "(ae) the desktop's foreign resolver did not answer"
    [ "$(inns tsp dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com || true)" = 198.18.1.5 ] \
        || fail "(ae) the home name over Tailscale did not answer in mapped space"
    [ "$(split_route desk)" = 10.8.0.1 ] || fail "(ae) the desktop's netmap lacks the split DNS route ('$(split_route desk)')"
    [ "$(desk http://192.168.1.5:8080/)" = ts-foreign-lan ] || fail "(ae) the desktop lost its own LAN's 192.168.1.5"
    [ "$(desk http://198.18.1.5:8080/)" = home-other ] || fail "(ae) the desktop lost the home's 198.18.1.5 next to its own LAN"
    [ "$(desk --cacert "$CA" --resolve immich.mydomain.com:443:198.18.1.5 https://immich.mydomain.com/)" = home-immich ] \
        || fail "(ae) immich.mydomain.com over Tailscale did not reach the home box"
    pass "(ae) over Tailscale: personal reaches the home network, the gateway host and public names, family none of it; a colliding foreign 192.168.1.5 and the home's 198.18.1.5 are both reachable, each name from its own resolver; no exit node"

    # The proxy, as in (g), from the phone: Immich by name, and nothing else on that box.
    ANS=$(inns tsc dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com || true)
    phone_https() { # name, address, [curl args...]
        local name=$1 addr=$2; shift 2
        phone --cacert "$CA" --resolve "$name:443:$addr" "$@" "https://$name/"
    }
    [ "$(phone_https immich.mydomain.com "$ANS" -w ' %{http_version}')" = "home-immich 2" ] \
        || fail "(ae) phone -> immich by name through the proxy (HTTP/2)"
    [ "$(phone_https immich.mydomain.com "$ANS" --http1.1)" = home-immich ] \
        || fail "(ae) phone -> immich by name through the proxy (HTTP/1.1)"
    [ "$(phone -k https://198.18.1.5/)" = BLOCKED ] || fail "(ae) the phone reached the raw IP (no SNI)"
    [ "$(phone_https other.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ae) the phone reached the sibling vhost"
    [ "$(phone_https other.mydomain.com 198.18.1.5 -k)" = BLOCKED ] || fail "(ae) the phone reached the sibling vhost (no verify)"
    CODE=$(phone_https immich.mydomain.com 198.18.1.5 --http1.1 -H 'Host: other.mydomain.com' -o /dev/null -w '%{http_code}')
    [ "$CODE" = 421 ] || fail "(ae) Host != SNI over Tailscale answered '$CODE'"
    CODE=$(phone_https immich.mydomain.com 198.18.1.5 --http2 -H 'Host: other.mydomain.com' -o /dev/null -w '%{http_code} %{http_version}')
    [ "$CODE" = "421 2" ] || fail "(ae) HTTP/2 :authority != SNI over Tailscale answered '$CODE'"
    # One HTTP/2 connection, three requests: Immich, the sibling's :authority,
    # Immich again. Each is checked; the connection is reused (no new connect).
    REUSE=$(inns tsc curl -s -m 5 --http2 --cacert "$CA" --resolve immich.mydomain.com:443:198.18.1.5 -o /dev/null \
        -w '%{http_code} %{num_connects}\n' https://immich.mydomain.com/ \
        --next -s -m 5 --http2 --cacert "$CA" --resolve immich.mydomain.com:443:198.18.1.5 -o /dev/null \
        -H 'Host: other.mydomain.com' -w '%{http_code} %{num_connects}\n' https://immich.mydomain.com/ \
        --next -s -m 5 --http2 --cacert "$CA" --resolve immich.mydomain.com:443:198.18.1.5 -o /dev/null \
        -w '%{http_code} %{num_connects}\n' https://immich.mydomain.com/ | tr '\n' ' ' || true)
    [ "$REUSE" = "200 1 421 0 200 0 " ] || fail "(ae) a reused HTTP/2 connection over Tailscale answered '$REUSE'"
    [ "$(phone http://198.18.1.5:443/)" = BLOCKED ] || fail "(ae) the phone spoke plain HTTP to 443"
    pass "(ae) over Tailscale the phone reaches immich by name through the proxy; raw IP, sibling vhost, Host and :authority mismatches fail, on a reused connection too"

    # Nothing else on the gateway, as in (i), where packets reach its
    # tailscale0 (the DNS address, the only one of its own Headscale routes):
    # other ports, and the proxy's port without a proxied grant. The phone,
    # which has one, opens it: the control. (i)'s Docker bridge and (j)'s
    # fd00:1::/64 are never routed to a Tailscale device, as checked above.
    for who in phone desk; do
        [ "$($who http://10.8.0.1:9091/)" = BLOCKED ] || fail "(ae) $who reached another port on the gateway's DNS address"
    done
    [ "$(phone http://10.8.0.1:9090/)" = BLOCKED ] || fail "(ae) the phone reached its gateway service on the DNS address"
    tcp_open tsc 10.8.0.1 8443 || fail "(ae) the phone (proxied grant) could not open the proxy port (the control)"
    tcp_open tsp 10.8.0.1 8443 && fail "(ae) the desktop opened the proxy port without a proxied grant"

    # The router's own tailnet addresses, IPv4 and IPv6: Parallax's firewall
    # leaves tailscale0 traffic to them to Tailscale's policy (ADR 0018), which
    # gives no user Parallax's node. A listener on every address of the
    # gateway, so a way through would answer; the phone's own user's laptop
    # still answers over IPv6 (the control; (ad) has more).
    read -r ROUTER_IP ROUTER_IP6 < <(hs_api GET /api/v1/node | python3 -c '
import json, sys
n = next(n for n in json.load(sys.stdin)["nodes"] if n["givenName"] == "parallax-gateway" and n["user"]["name"] == "parallax")
print(next(a for a in n["ipAddresses"] if "." in a), next(a for a in n["ipAddresses"] if ":" in a))')
    # (ad) leaves the control, a device of the phone's own user; on its own, (ae) adds one.
    node_ip phone-laptop >/dev/null 2>&1 || ts_device tsc phone-laptop "$PHONE_USER" http://10.114.0.1:18080
    ip netns exec "${PREFIX}gw" python3 -I -m http.server --bind :: 9098 --directory "$WORK/gwts" >/dev/null 2>&1 &
    V6=$!
    ad_wait 30 eval '[ "$(inns gw curl -s -m 1 "http://[::1]:9098/" || true)" = gw-tailnet ]' || fail "(ae) the IPv6 listener did not start"
    PL_IP6=$(hs_api GET /api/v1/node | python3 -c '
import json, sys
n = next(n for n in json.load(sys.stdin)["nodes"] if n["givenName"] == "phone-laptop")
print(next(a for a in n["ipAddresses"] if ":" in a))')
    ad_wait 20 inns tsc ping -6 -c 1 -W 2 "$PL_IP6" >/dev/null 2>&1 \
        || fail "(ae) the phone can't reach its user's laptop over IPv6 (the control)"
    for who in phone desk; do
        [ "$($who "http://$ROUTER_IP:9090/")" = BLOCKED ] || fail "(ae) $who reached the gateway through the router's tailnet address"
        [ "$($who -g "http://[$ROUTER_IP6]:9098/")" = BLOCKED ] || fail "(ae) $who reached the gateway through the router's tailnet IPv6 address"
    done
    # Issue #155: in own-router mode (user = parallax), the firewall emits no
    # tailscale0 input exception at all, so the router's tailnet IPv4 and IPv6
    # ports stay blocked even under an allow-all operator policy.
    read -r AE_PHONE_IP6 AE_DESK_IP6 < <(hs_api GET /api/v1/node | python3 -c '
import json, sys
nodes = json.load(sys.stdin)["nodes"]
ph = next(n for n in nodes if n["givenName"] == "phone")
dk = next(n for n in nodes if n["givenName"] == "desk")
print(
    next(a for a in ph["ipAddresses"] if ":" in a),
    next(a for a in dk["ipAddresses"] if ":" in a),
)')
    hs_api PUT /api/v1/policy '{"policy": "{\"grants\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ip\": [\"*\"]}]}"}' >/dev/null \
        || fail "(ae) could not set an allow-all operator policy"
    ad_wait 40 has_peer phone parallax-gateway && ad_wait 40 has_peer desk parallax-gateway \
        || fail "(ae) phone or desk did not see parallax-gateway under the allow-all policy (no control)"
    ad_wait 40 netmap_allows_src "$TS_SOCK" "$PHONE_IP" 9090 \
        && ad_wait 40 netmap_allows_src "$TS_SOCK" "$AE_PHONE_IP6" 9098 \
        && ad_wait 40 netmap_allows_src "$TS_SOCK" "$DESK_IP" 9090 \
        && ad_wait 40 netmap_allows_src "$TS_SOCK" "$AE_DESK_IP6" 9098 \
        || fail "(ae) own router did not receive the allow-all packet filter (no control)"
    ad_wait 20 eval 'inns tsc ip route get "$ROUTER_IP" 2>/dev/null | grep -q tailscale0 && inns tsc ip -6 route get "$ROUTER_IP6" 2>/dev/null | grep -q tailscale0' \
        && ad_wait 20 eval 'inns tsp ip route get "$ROUTER_IP" 2>/dev/null | grep -q tailscale0 && inns tsp ip -6 route get "$ROUTER_IP6" 2>/dev/null | grep -q tailscale0' \
        || fail "(ae) phone or desk lacks tailscale0 routes to parallax-gateway (no control)"
    for who in phone desk; do
        [ "$($who "http://$ROUTER_IP:9090/")" = BLOCKED ] || fail "(ae) $who reached own-router tailnet IPv4 under an allow-all operator policy (#155)"
        [ "$($who -g "http://[$ROUTER_IP6]:9098/")" = BLOCKED ] || fail "(ae) $who reached own-router tailnet IPv6 under an allow-all operator policy (#155)"
    done
    inns gw $P headscale policy --take-over >/dev/null 2>"$WORK/take-over-ae.err" \
        || { cat "$WORK/take-over-ae.err"; fail "(ae) could not restore Parallax's policy after allow-all check"; }
    ad_wait 40 eval '[ "$(policy_dst phone)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ]' \
        || { hs_policy; fail "(ae) Parallax's policy did not come back after --take-over"; }
    kill "$V6" 2>/dev/null || true
    wait "$V6" 2>/dev/null || true
    pass "(ae) over Tailscale nothing else on the gateway: other ports, the proxy port without a proxied grant (with one, it opens), the router's tailnet addresses (Headscale's policy); Headscale and the router route only Parallax's routes, no exit, no IPv6 past the tailnet's own"

    # A revoked grant, as in (k): the phone's connections to the LAN, the
    # gateway host and the proxy are cut at once, its name goes, and the
    # policy takes the route from its user; the desktop's survives the same change.
    cat > "$WORK/hold.py" <<'PY'
import os, socket, ssl, sys, threading, time
gate, ca, specs = sys.argv[1], sys.argv[2], sys.argv[3:]
def tcp(addr):
    s = socket.create_connection((addr, 7000), timeout=3)
    def ask(word):
        s.sendall(word + b"\n")
        return s.recv(64) == word + b"\n"
    return ask
def https(addr):
    ctx = ssl.create_default_context(cafile=ca)
    s = ctx.wrap_socket(socket.create_connection((addr, 443), timeout=3), server_hostname="immich.mydomain.com")
    def ask(_):
        s.sendall(b"GET / HTTP/1.1\r\nHost: immich.mydomain.com\r\n\r\n")
        got = b""
        while b"home-immich" not in got:
            part = s.recv(4096)
            if not part:
                return False
            got += part
        return True
    return ask
cases = [(specs[i], {"tcp": tcp, "https": https}[specs[i + 1]], specs[i + 2]) for i in range(0, len(specs), 3)]
results, opened = {}, set()
def run(name, kind, addr):
    try:
        ask = kind(addr)
        if not ask(b"one"):
            results[name] = "BROKEN"; return
        opened.add(name)
        print(f"open {name}", flush=True)
        while not os.path.exists(gate):
            time.sleep(0.1)
        results[name] = "ALIVE" if ask(b"two") else "CLOSED"
    except OSError:
        results[name] = "CLOSED" if name in opened else "BROKEN"
threads = [threading.Thread(target=run, args=c) for c in cases]
for t in threads:
    t.start()
for t in threads:
    t.join()
for name, *_ in cases:
    print(f"{name} {results.get(name, 'BROKEN')}", flush=True)
PY
    rm -f "$WORK/ts-hold"
    inns tsc python3 -I "$WORK/hold.py" "$WORK/ts-hold" "$CA" phone-lan tcp 198.18.1.5 phone-gateway tcp 198.18.1.1 \
        phone-proxy https 198.18.1.5 > "$WORK/ts-hold.out" 2>&1 &
    HOLD_PIDS=($!)
    inns tsp python3 -I "$WORK/hold.py" "$WORK/ts-hold" "$CA" desk-lan tcp 198.18.1.5 > "$WORK/ts-hold-desk.out" 2>&1 &
    HOLD_PIDS+=($!)
    held() { cat "$WORK/ts-hold.out" "$WORK/ts-hold-desk.out" 2>/dev/null; }
    ad_wait 20 eval '[ "$(held | grep -c "^open")" = 4 ]' || { held; fail "(ae) could not open the held connections"; }
    [ "$(policy_dst phone)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ] \
        || fail "(ae) the policy gives the phone '$(policy_dst phone)' before the revoke"
    g grant detach family --from phone
    touch "$WORK/ts-hold"
    ad_wait 20 eval '[ "$(held | grep -cE " (ALIVE|CLOSED|BROKEN)$")" = 4 ]' || { held; fail "(ae) the held connections never finished"; }
    wait "${HOLD_PIDS[@]}" 2>/dev/null || true
    for c in phone-lan phone-gateway phone-proxy; do
        held | grep >/dev/null "^$c CLOSED$" || { held; fail "(ae) $c survived the revoked grant"; }
    done
    held | grep >/dev/null "^desk-lan ALIVE$" || { held; fail "(ae) the desktop's connection did not survive an unrelated change"; }
    [ "$(phone_https immich.mydomain.com 198.18.1.5)" = BLOCKED ] || fail "(ae) the phone opened a new connection after the revoke"
    [ "$(inns tsc dig +time=2 +tries=1 @10.8.0.1 immich.mydomain.com | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" = REFUSED ] \
        || fail "(ae) the phone still looked up immich after the revoke"
    ad_wait 40 eval '[ "$(policy_dst phone)" = "10.8.0.1/32 autogroup:self" ]' \
        || { hs_policy; fail "(ae) the policy kept the phone's route after the revoke ('$(policy_dst phone)')"; }
    ad_wait 60 eval '[ "$(ts_routes tsc 4)" = 10.8.0.1 ]' \
        || { inns tsc ip route show table 52; fail "(ae) the phone's routes after the revoke are '$(ts_routes tsc 4)', not just the DNS address"; }
    [ "$(offered_routes phone)" = 10.8.0.1/32 ] || fail "(ae) the phone's netmap offers '$(offered_routes phone)' after the revoke"
    [ "$(policy_dst desk)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ] || fail "(ae) the revoke changed the desktop's policy"
    [ "$(desk http://198.18.1.5:8080/)" = home-other ] || fail "(ae) the desktop lost access with the phone's revoke"
    g grant attach family --to phone
    ad_wait 40 eval '[ "$(policy_dst phone)" = "10.8.0.1/32 198.18.1.0/24 autogroup:self" ]' \
        || { hs_policy; fail "(ae) the phone's route did not come back to the policy"; }
    phone_back "(ae)"
    [ "$(phone_https immich.mydomain.com "$ANS")" = home-immich ] || fail "(ae) the phone's grant was not restored"
    [ "$(inns tsc dig +short +time=2 +tries=1 @10.8.0.1 immich.mydomain.com || true)" = 198.18.1.5 ] \
        || fail "(ae) the phone's name was not restored"
    pass "(ae) over Tailscale a revoked grant cuts open connections (LAN, gateway host, proxy), the name and the policy's route; another peer's survives"

    # internet without all_networks, as in (h) and (o): over WireGuard the
    # public addresses only, never the home's public IP. Over Tailscale the
    # device's own connection: the gateway offers it the DNS address alone (no
    # network, no exit to public or private addresses, the home's public IP or
    # the Docker bridge), nor public names without public_dns.
    g peer grants desk set friend
    ad_wait 40 eval '[ "$(policy_dst desk)" = "10.8.0.1/32 autogroup:self" ]' \
        || { hs_policy; fail "(ae) the policy gives the desktop on friend '$(policy_dst desk)'"; }
    ad_wait 60 eval '[ "$(ts_routes tsp 4)" = 10.8.0.1 ]' \
        || { inns tsp ip route show table 52; fail "(ae) the desktop on friend took routes '$(ts_routes tsp 4)', not just the DNS address"; }
    [ "$(ts_routes tsp 6)" = "" ] \
        || { inns tsp ip -6 route show table 52; fail "(ae) the desktop on friend took IPv6 routes outside the tailnet ('$(ts_routes tsp 6)')"; }
    [ "$(offered_routes desk)" = 10.8.0.1/32 ] || fail "(ae) the desktop on friend is offered '$(offered_routes desk)'"
    [ "$(router_routes)" = "10.8.0.1/32,198.18.1.0/24 10.8.0.1/32,198.18.1.0/24" ] \
        || { hs_api GET /api/v1/node; fail "(ae) the router advertises or Headscale approves more than Parallax's routes ('$(router_routes)')"; }
    [ "$(desk http://198.18.1.5:8080/)" = BLOCKED ] || fail "(ae) the desktop on friend reached a configured network"
    [ "$(inns tsp dig +time=2 +tries=1 @10.8.0.1 example.org | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" = REFUSED ] \
        || fail "(ae) the desktop on friend (no public_dns) looked up a public name"
    [ "$(inns tsp dig +time=2 +tries=1 @10.8.0.1 immich.mydomain.com | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" = REFUSED ] \
        || fail "(ae) the desktop on friend looked up a home name"
    tcp_open tsc 10.8.0.1 8443 || fail "(ae) the phone (proxied grant) could not open the proxy port (the control)"
    tcp_open tsp 10.8.0.1 8443 && fail "(ae) the desktop on friend opened the proxy port"
    pass "(ae) over Tailscale internet without all_networks gets nothing through the gateway: the DNS address alone is routed (no network, no exit, no public or private addresses), no public names, no proxy port"

    # Gone again: the desktop's peer, node, user and namespaces.
    $P peer remove desk >/dev/null 2>&1 || fail "(ae) could not remove the desktop's peer"
    wait_set "$DESK_IP" out || fail "(ae) the removed desktop kept its access"
    hs_api DELETE "/api/v1/node/$DESK_NODE" >/dev/null || fail "(ae) could not delete the desktop's node"
    hs_api DELETE "/api/v1/user/$(user_id desk)" >/dev/null || fail "(ae) could not delete the desktop's Headscale user"
    # Everything in the two namespaces ended before they go: TERM, up to 5 s,
    # then KILL, each until none is left.
    ns_empty() { [ -z "$(ip netns pids "$PREFIX$1")" ]; }
    for ns in tsp tsf; do
        ip netns pids "$PREFIX$ns" | xargs -r kill 2>/dev/null || true
        if ! ad_wait 10 ns_empty "$ns"; then
            ip netns pids "$PREFIX$ns" | xargs -r kill -KILL 2>/dev/null || true
            ad_wait 10 ns_empty "$ns" || fail "(ae) processes in $ns would not end: $(ip netns pids "$PREFIX$ns" | tr '\n' ' ')"
        fi
    done
    wait "${AE_PIDS[@]}" 2>/dev/null || true
    inns gw ip link del wan2
    for ns in tsp tsf; do ip netns del "$PREFIX$ns"; done
    wait_policy 'desk@' out || { hs_policy; fail "(ae) the removed desktop's user stayed in the policy"; }
    phone_back "(ae)"

fi

if hs_runs hs-edge; then
    # (z) A stopping daemon that can't confirm its router stopped routing
    # keeps the firewall (#119): with the router's socket hidden (a stale bind
    # mount), and with the configuration moved to a Headscale that doesn't
    # know the router, which still routes for the first one.
    mv "$TS_SOCK" "$TS_SOCK.hidden"
    stop_daemon "(z)"
    inns gw nft list table inet parallax >/dev/null 2>&1 && inns gw ip link show wg0 >/dev/null 2>&1 \
        || fail "(z) the firewall or wg0 went while the router's socket was hidden"
    grep -q "could not withdraw its routes: can't reach" "$WORK/daemon.log" && grep -q "leaving the firewall and wg0 in place" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(z) a hidden router socket was not logged"; }
    mv "$TS_SOCK.hidden" "$TS_SOCK"
    start_daemon 3600
    wait_router_back "(z)"
    HS2="$WORK/hs2"
    mkdir -p "$HS2"
    sed -e "s#18080#18081#g" -e "s#$HS/#$HS2/#g" "$HS/config.yaml" > "$HS2/config.yaml"
    cp "$HS/derp.yaml" "$HS2/derp.yaml"
    inns gw sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$HS2/headscale.pid" \
        "$HEADSCALE" serve -c "$HS2/config.yaml" >> "$HS2/headscale.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 300); do inns gw curl -sf -m 1 http://127.0.0.1:18081/version >/dev/null && break; sleep 0.1; done
    install -m 0600 /dev/null "$WORK/headscale2-api.key"
    inns gw "$HEADSCALE" -c "$HS2/config.yaml" apikeys create 2>/dev/null | tail -n1 > "$WORK/headscale2-api.key"
    [ "$MODE" = unit ] && chown nobody "$WORK/headscale2-api.key"
    python3 - "$WORK/current.toml" "$WORK/moved.toml" "$WORK/headscale2-api.key" <<'PY'
import re, sys
src, dst, key = sys.argv[1:]
s = open(src).read()
s = re.sub(r'(?m)^server_url = ".*"$', 'server_url = "http://127.0.0.1:18081"', s, count=1)
s = re.sub(r'(?m)^api_key_file = ".*"$', f'api_key_file = "{key}"', s, count=1)
open(dst, "w").write(s)
PY
    apply "$WORK/moved.toml"
    for _ in $(seq 60); do
        grep -q "not as a node of Headscale at http://127.0.0.1:18081" "$WORK/daemon.log" && break
        sleep 0.5
    done
    grep -q "not as a node of Headscale at http://127.0.0.1:18081" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(z) the router was not looked at after the move"; }
    withdrew=$(grep -c "subnet router: withdrew its routes" "$WORK/daemon.log" || true)
    stop_daemon "(z)"
    [ "$(grep -c "subnet router: withdrew its routes" "$WORK/daemon.log" || true)" -gt "$withdrew" ] \
        || { tail -20 "$WORK/daemon.log"; fail "(z) the daemon did not withdraw its router after Headscale moved"; }
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
assert not json.load(sys.stdin)["AdvertiseRoutes"]' || fail "(z) the router still advertises routes after Headscale moved"
    kill "$(cat "$HS2/headscale.pid")" 2>/dev/null || true
    start_daemon 3600
    apply "$WORK/current.toml"
    wait_router_back "(z)"
    pass "(z) a stopping daemon keeps the firewall when its router's socket is hidden, and withdraws its router after Headscale moved"

    # (y) An operator's own node whose key expired, its tailscaled restarted, is
    # still theirs: no node key, but not logged out (#76). Parallax mints no key
    # and changes nothing, and says to log it in again.
    stop_daemon "(y)"
    OP_AUTH=$(hs_api POST /api/v1/preauthkey "{\"user\":\"$HS_USER\",\"reusable\":false,\"expiration\":\"$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)\"}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["preAuthKey"]["key"])')
    inns gw tailscale --socket="$TS_SOCK" logout >/dev/null 2>&1 || fail "(y) could not log the router out"
    printf '%s' "$OP_AUTH" | inns gw timeout 30 tailscale --socket="$TS_SOCK" up --reset \
        --login-server=http://127.0.0.1:18080 --auth-key=file:/dev/stdin --hostname=operator-gw \
        --netfilter-mode=off --accept-dns=false --operator=nobody >/dev/null 2>&1 \
        || { tail -20 "$HS/router.log"; fail "(y) the router did not log in as the operator's node"; }
    OP_NODE=$(hs_api GET /api/v1/node | python3 -c '
import json, sys
print(next(n["id"] for n in json.load(sys.stdin)["nodes"] if n["givenName"] == "operator-gw"))')
    hs_api POST "/api/v1/node/$OP_NODE/expire" >/dev/null || fail "(y) could not expire the operator's node"
    stop_router
    start_router host
    for _ in $(seq 50); do
        inns gw tailscale --socket="$TS_SOCK" status --json 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["BackendState"] == "NeedsLogin" and set(s["Self"]["PublicKey"][8:]) == {"0"}' 2>/dev/null && break
        sleep 0.2
    done
    inns gw tailscale --socket="$TS_SOCK" status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["BackendState"] == "NeedsLogin" and set(s["Self"]["PublicKey"][8:]) == {"0"}, s' \
        || fail "(y) the restarted router still has a node key (not the case under test)"
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert not p["LoggedOut"] and p["Config"]["NodeID"] == sys.argv[1], p' "$OP_NODE" \
        || fail "(y) the restarted router is not an expired profile (the case under test)"
    KEYS=$(parallax_keys)
    start_daemon 3600
    for _ in $(seq 40); do grep -q "log it in again" "$WORK/daemon.log" && break; sleep 0.25; done
    grep -q "this machine's own Tailscale (node $OP_NODE) is the router.*log it in again" "$WORK/daemon.log" \
        || { tail -20 "$WORK/daemon.log"; fail "(y) the daemon did not tell the operator to log their node in again"; }
    # Past the quick look after a change, had there been one.
    sleep 3
    [ "$(parallax_keys)" = "$KEYS" ] || fail "(y) Parallax minted a pre-auth key for the operator's expired node"
    inns gw tailscale --socket="$TS_SOCK" debug prefs | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert p["Hostname"] == "operator-gw" and not p["AdvertiseRoutes"], p' \
        || fail "(y) Parallax changed the operator's expired node"
    pass "(y) an operator's expired node, its tailscaled restarted, stays theirs: no key minted, nothing changed, told to log it in again"
fi
if [ -z "$HS_ON" ] && [ "$SUITE" = all ]; then
    echo "SKIP: (u), (w), (x), (z), (aa), (ac), (ad), (ae) and (y), Headscale (set HEADSCALE, TAILSCALED and TAILSCALE; see tests/integration/headscale-binaries.sh)"
fi

echo "ALL PASS"
