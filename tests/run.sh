#!/usr/bin/env bash
# Run the panel's test suites in Docker.
#
#   tests/run.sh                 every offline suite (no network, no live servers)
#   tests/run.sh --live          …plus the live ones: ACME against Pebble, an AmneziaWG
#                                handshake, NaiveProxy (Caddy build + real CONNECT), the
#                                relay daemon with real nftables + HAProxy
#   tests/run.sh chains http     only these suites (names below)
#
# The suites run on a throwaway copy of the repo (generated files never land in the
# tree), in the image `vespn-test` = the panel image + tests/Dockerfile. It is built
# when missing; set VESPN_TEST_IMAGE to use another one. Exit code: 0 = all passed.
set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMG=${VESPN_TEST_IMAGE:-vespn-test}

OFFLINE=(chains chains_ssh relay_plan race converge bot devices journal security speed traffic ui http)
LIVE=(acme awg naive relay_daemon)

live=0
want=()
for a in "$@"; do
  case "$a" in
    --live) live=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) want+=("$a") ;;
  esac
done
if [ ${#want[@]} -eq 0 ]; then
  want=("${OFFLINE[@]}")
  [ $live = 1 ] && want+=("${LIVE[@]}")
fi

if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  echo "--- building $IMG"
  docker build -q -t vespn-panel "$REPO" >/dev/null || exit 1
  docker build -q --build-arg BASE=vespn-panel -t "$IMG" "$REPO/tests" >/dev/null || exit 1
fi

WORK=$(mktemp -d)
stop_live() {  # the live suites' containers and networks (after each suite, and on exit)
  docker rm -f pebble challtestsrv awgsrv awgcli naivesrv target >/dev/null 2>&1
  docker network rm acmetest awgtest naivetest >/dev/null 2>&1
}
cleanup() {
  stop_live
  # the containers write generated files as root: remove them from inside one
  docker run --rm -v "$WORK":/w "$IMG" sh -c 'rm -rf /w/* /w/.[!.]*' >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT
stop_live  # leftovers of an interrupted run
(cd "$REPO" && git ls-files -co --exclude-standard | tar -cf - -T -) | tar -xf - -C "$WORK"
P=$WORK

docker network inspect lowmtu >/dev/null 2>&1 ||
  docker network create -o com.docker.network.driver.mtu=1300 lowmtu >/dev/null

# Offline suite: tests/<name>_test.py in the panel image, the repo copy as /p (also /t =
# tests/), a fresh DB in /data.
offline() {  # name [extra docker args...]
  local name=$1; shift
  docker run --rm --network lowmtu \
    -e PANEL_SECRET_KEY="$(head -c 32 /dev/urandom | base64)" -e DATABASE_URL=sqlite:////data/p.db \
    -e ADMIN_PASSWORD=Adm1nPass9 -e PYTHONPATH=/p -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$P":/p -v "$P/tests":/t -w /p "$@" "$IMG" \
    bash -c "mkdir -p /data && python -W ignore tests/${name}_test.py"
}

suite_http() {
  # A DB seeded by the pre-gate-pool panel (b547421), migrated and driven over HTTP.
  local old=$WORK/.old
  mkdir -p "$old" && git -C "$REPO" archive b547421 app | tar -x -C "$old" || return 1
  docker run --rm -e PANEL_SECRET_KEY="$(head -c 32 /dev/urandom | base64)" \
    -e DATABASE_URL=sqlite:////data/p.db -e SUB_BASE_URL=http://sub.test -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$P":/p -v "$old":/old:ro "$IMG" bash -c '
      mkdir -p /data
      cd /old && PYTHONPATH=/old python /p/tests/http_seed_old.py &&
      cd /p && PYTHONPATH=/p python -W ignore tests/http_test.py'
}

suite_security() {
  offline security -e KNOWN_HOSTS_FILE=/data/ssh_known_hosts -e SESSION_HTTPS_ONLY=false
}

# --- live suites: tests/live as /t, the app as /p -----------------------------
live_run() {  # docker args... -- command
  docker run --rm -e PANEL_SECRET_KEY=x -e PYTHONPATH=/p -v "$P":/p -v "$P/tests/live":/t -w /p "$@"
}

suite_acme() {
  docker network create acmetest >/dev/null
  docker run -d --name challtestsrv --network acmetest ghcr.io/letsencrypt/pebble-challtestsrv:latest \
    -defaultIPv4 127.0.0.1 -dnsserver ":8053" -management ":8055" >/dev/null || return 1
  # PEBBLE_WFE_NONCEREJECT stays at its default (5% bad nonces) — exercises our retry
  docker run -d --name pebble --network acmetest -e PEBBLE_VA_NOSLEEP=1 ghcr.io/letsencrypt/pebble:latest \
    -config test/config/pebble-config.json -dnsserver challtestsrv:8053 >/dev/null || return 1
  sleep 3
  live_run --network acmetest "$IMG" python /t/acme_test.py
}

suite_awg() {
  # Panel-generated server + client configs, a real handshake and ping (pinned image).
  local awg_img=amneziavpn/amneziawg-go:3.1.20260828 rc=0 V
  live_run "$IMG" python /t/awg_gen.py || return 1
  docker network create awgtest >/dev/null
  for V in v31 v2; do
    docker rm -f awgsrv awgcli >/dev/null 2>&1
    docker run -d --name awgsrv --network awgtest --cap-add NET_ADMIN --device /dev/net/tun \
      -v "$P/tests/live/awg/$V":/cfg:ro --entrypoint bash $awg_img \
      -c "cp /cfg/awg0.conf /tmp/awg0.conf && awg-quick up /tmp/awg0.conf && tail -f /dev/null" >/dev/null
    sleep 3
    docker run -d --name awgcli --network awgtest --cap-add NET_ADMIN --device /dev/net/tun \
      -v "$P/tests/live/awg/$V":/cfg:ro --entrypoint bash $awg_img \
      -c "cp /cfg/awgc.conf /tmp/awgc.conf && awg-quick up /tmp/awgc.conf && tail -f /dev/null" >/dev/null
    sleep 4
    docker exec awgcli ping -c 3 -W 2 10.8.1.0 >/dev/null 2>&1; local ping=$?
    local hs; hs=$(docker exec awgsrv awg show awg0 latest-handshakes 2>/dev/null | awk '{print $2}')
    if [ -n "$hs" ] && [ "$hs" != "0" ] && [ "$ping" = 0 ]; then
      echo "PASS AWG $V: handshake + ping through the tunnel"
    else
      echo "FAIL AWG $V: handshake='$hs' ping_rc=$ping"; rc=1
      docker logs awgsrv 2>&1 | tail -10
    fi
  done
  return $rc
}

suite_naive() {
  # Caddy + forwardproxy@naive built from the Dockerfile the panel ships, then a real
  # CONNECT through it to a target on a public-range test net (it refuses private ones).
  local N=$P/tests/live/naive rc=0
  live_run "$IMG" python /t/naive_gen.py || return 1
  if ! docker image inspect vespn-naive:test >/dev/null 2>&1; then
    docker build -q --network host -t vespn-naive:test "$N/build" >/dev/null || { echo "FAIL naive build"; return 1; }
  fi
  echo "PASS xcaddy build with forwardproxy@naive"
  docker run --rm -v "$N/Caddyfile.empty":/etc/caddy/Caddyfile:ro vespn-naive:test \
    caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile 2>/dev/null | grep -q '"basic_auth"\|auth_credentials' &&
    echo "PASS empty user list still gets a (random) account — never an open proxy" ||
    { echo "FAIL empty user list"; rc=1; }
  docker network create --subnet 203.0.113.0/24 naivetest >/dev/null
  docker run -d --name target --network naivetest --ip 203.0.113.10 "$IMG" python -c "
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'TARGET-OK')
http.server.HTTPServer(('0.0.0.0', 8080), H).serve_forever()" >/dev/null
  docker run -d --name naivesrv --network naivetest --network-alias n.test \
    -v "$N/Caddyfile":/etc/caddy/Caddyfile:ro -v "$N/certs":/data/certs:ro -v "$N/site":/srv/site:ro \
    vespn-naive:test caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
  sleep 4
  docker run --rm --network naivetest -v "$P/tests/live":/t "$IMG" python /t/naive_client.py || rc=1
  docker exec naivesrv caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 &&
    echo "PASS caddy reload (how the panel applies user changes)" || { echo "FAIL caddy reload"; rc=1; }
  return $rc
}

suite_relay_daemon() {
  # The relay daemon (app/remote/relay_daemon.py) on a plain Debian with nftables +
  # HAProxy: its nft rules, its HAProxy config, and real SNI routing through it.
  # DEBIAN_MIRROR=http://… replaces deb.debian.org when that is slow from here.
  live_run "$IMG" python /t/relay_export.py || return 1
  docker run --rm --cap-add NET_ADMIN -e DEBIAN_MIRROR="${DEBIAN_MIRROR:-}" -v "$P/tests/live":/t debian:12 bash -c '
    export DEBIAN_FRONTEND=noninteractive
    [ -n "$DEBIAN_MIRROR" ] && sed -i "s#http://deb.debian.org#$DEBIAN_MIRROR#g" /etc/apt/sources.list.d/debian.sources
    apt-get update -qq >/dev/null && apt-get install -y -qq python3 nftables haproxy openssl >/dev/null &&
    python3 /t/relay_daemon_test.py'
}

declare -A RESULT
fail=0
for s in "${want[@]}"; do
  echo "=== $s"
  start=$(date +%s)
  if declare -F "suite_$s" >/dev/null; then
    "suite_$s"
  elif [ -f "$P/tests/${s}_test.py" ]; then
    offline "$s"
  else
    echo "unknown suite: $s"; false
  fi
  rc=$?
  stop_live
  RESULT[$s]="$([ $rc = 0 ] && echo ok || echo FAIL) ($(( $(date +%s) - start ))s)"
  [ $rc = 0 ] || fail=1
done

echo
echo "=== summary"
for s in "${want[@]}"; do printf '  %-14s %s\n' "$s" "${RESULT[$s]}"; done
exit $fail
