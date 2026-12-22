#!/usr/bin/env bash
set -euo pipefail

ROLE="${LLARP_ROLE:-}"
NETID="${LLARP_NETID:-docknet}"
LOG_LEVEL="${LLARP_LOG_LEVEL:-info}"
PORT="${LLARP_PORT:-1090}"
WORKER_THREADS="${LLARP_WORKER_THREADS:-1}"
DATA_DIR="${LLARP_DATA_DIR:-/data}"
BOOTSTRAP_FILE="${LLARP_BOOTSTRAP_FILE:-/bootstrap/bootstrap.signed}"
CONF_FILE="${DATA_DIR}/llarpd.ini"

if [ -z "$ROLE" ]; then
  echo "ERROR: LLARP_ROLE must be set to 'bootstrap', 'relay', or 'client'" >&2
  exit 1
fi

if [ "${#NETID}" -gt 8 ]; then
  echo "ERROR: LLARP_NETID ('${NETID}') exceeds maximum length of 8 characters" >&2
  exit 1
fi

# Prevent empty LLARP_* env vars from causing config parse errors inside llarpd,
# and never pass LLARP_PUBLIC_IP (its [router]:public-ip validator rejects private IPs
# even when block-bogons=false).
unset LLARP_PUBLIC_IP
for var in $(env | awk -F= '/^LLARP_/ && $2 == "" {print $1}'); do
  unset "$var"
done

detect_ipv4() {
  local ip=""
  if command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -i 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | head -n1 || true)"
  fi
  if [ -z "$ip" ] && command -v getent >/dev/null 2>&1; then
    ip="$(getent ahostsv4 "$(hostname)" 2>/dev/null | awk '$1 !~ /^127\./ {print $1; exit}' || true)"
  fi
  if [ -z "$ip" ] && [ -r /etc/hosts ]; then
    ip="$(awk -v h="$(hostname)" '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $1 !~ /^127\./ && ($2 == h || $3 == h) {print $1; exit}' /etc/hosts || true)"
  fi
  if [ -z "$ip" ]; then
    echo "ERROR: could not determine container IPv4 address" >&2
    exit 1
  fi
  printf '%s\n' "$ip"
}

wait_for_bootstrap() {
  local waited=0
  local timeout="${LLARP_BOOTSTRAP_WAIT_TIMEOUT:-60}"
  echo "[${ROLE}] Waiting for bootstrap RC at ${BOOTSTRAP_FILE}..."
  while [ ! -s "$BOOTSTRAP_FILE" ]; do
    if [ "$waited" -ge "$timeout" ]; then
      echo "ERROR: timed out waiting for ${BOOTSTRAP_FILE}" >&2
      exit 1
    fi
    sleep 0.5
    waited=$((waited + 1))
  done
  echo "[${ROLE}] Found bootstrap RC at ${BOOTSTRAP_FILE}"
}

publish_bootstrap_rc() {
  local parent_pid="$1"
  local rc_file="${DATA_DIR}/self.signed"
  local tmp_file="${BOOTSTRAP_FILE}.tmp.$$"
  local prev_size=""
  local cur_size=""

  while kill -0 "$parent_pid" 2>/dev/null; do
    if [ -s "$rc_file" ]; then
      cur_size="$(wc -c < "$rc_file" | tr -d '[:space:]')"
      if [ -n "$prev_size" ] && [ "$cur_size" = "$prev_size" ] && [ "$cur_size" -gt 0 ]; then
        {
          printf 'l'
          cat "$rc_file"
          printf 'e'
        } > "$tmp_file"
        mv -f "$tmp_file" "$BOOTSTRAP_FILE"
        echo "[bootstrap] Published bootstrap list (${cur_size} byte RC) to ${BOOTSTRAP_FILE}"
        return 0
      fi
      prev_size="$cur_size"
    fi
    sleep 0.25
  done
}

mkdir -p "${DATA_DIR}" "${DATA_DIR}/nodedb"

case "$ROLE" in
  bootstrap)
    MY_IP="$(detect_ipv4)"
    mkdir -p "$(dirname "$BOOTSTRAP_FILE")"
    # Remove any stale RC so we only advertise the current container IP
    rm -f "${DATA_DIR}/self.signed" "$BOOTSTRAP_FILE"

    cat > "$CONF_FILE" <<EOF
[router]
data-dir=${DATA_DIR}
netid=${NETID}
block-bogons=false
worker-threads=${WORKER_THREADS}
nickname=bootstrap

[bind]
inbound=${MY_IP}:${PORT}

[bootstrap]
seed-node=true

[logging]
level=${LOG_LEVEL}
EOF

    echo "[bootstrap] Starting seed node on ${MY_IP}:${PORT} (netid=${NETID})"
    publish_bootstrap_rc "$$" &
    exec /usr/local/bin/llarpd -r "$CONF_FILE"
    ;;

  relay)
    MY_IP="$(detect_ipv4)"
    SHORT_HOST="$(hostname | cut -c1-12)"
    wait_for_bootstrap

    cat > "$CONF_FILE" <<EOF
[router]
data-dir=${DATA_DIR}
netid=${NETID}
block-bogons=false
worker-threads=${WORKER_THREADS}
nickname=relay-${SHORT_HOST}

[bind]
inbound=${MY_IP}:${PORT}

[bootstrap]
add-node=${BOOTSTRAP_FILE}

[logging]
level=${LOG_LEVEL}
EOF

    echo "[relay-${SHORT_HOST}] Starting relay on ${MY_IP}:${PORT} (netid=${NETID})"
    exec /usr/local/bin/llarpd -r "$CONF_FILE"
    ;;

  client)
    IFNAME="${LLARP_IFNAME:-llarp0}"
    IFADDR="${LLARP_IFADDR:-10.200.0.1/16}"
    DNS_BIND="${LLARP_DNS_BIND_ADDR:-127.3.2.1:53}"
    PATH_LEN="${LLARP_PATH_LEN:-4}"
    PATH_COUNT="${LLARP_PATH_COUNT:-6}"
    UNIQUE_RANGE_SIZE="${LLARP_UNIQUE_RANGE_SIZE:-32}"
    CLIENT_NAME="${LLARP_CLIENT_NAME:-client-$(hostname | cut -c1-12)}"
    PEER_CLIENT="${LLARP_PEER_CLIENT:-}"
    PING_INTERVAL="${LLARP_PING_INTERVAL:-5}"
    CLIENTS_DIR="${LLARP_CLIENTS_DIR:-/clients}"

    # Ensure ping and host are available before overriding /etc/resolv.conf
    if ! command -v ping >/dev/null 2>&1 || ! command -v host >/dev/null 2>&1; then
      if command -v apt-get >/dev/null 2>&1; then
        echo "[${CLIENT_NAME}] Installing iputils-ping and bind9-host..."
        DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends iputils-ping bind9-host >/dev/null 2>&1 || \
          echo "[${CLIENT_NAME}] WARNING: failed to install iputils-ping/bind9-host" >&2
      fi
    fi

    wait_for_bootstrap

    # Preserve original container DNS (e.g. Docker's 127.0.0.11) as upstream fallback
    # and point /etc/resolv.conf at llarpd's local DNS listener for .loki/.snode resolution.
    ORIG_RESOLV="${DATA_DIR}/resolv.conf.orig"
    if [ ! -f "$ORIG_RESOLV" ] && [ -r /etc/resolv.conf ]; then
      cp /etc/resolv.conf "$ORIG_RESOLV"
    fi

    UPSTREAM_DNS=""
    if [ -n "${LLARP_DNS_UPSTREAMS:-}" ]; then
      UPSTREAM_DNS="${LLARP_DNS_UPSTREAMS}"
    elif [ -r "$ORIG_RESOLV" ]; then
      UPSTREAM_DNS="$(awk '/^nameserver[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ && $2 != "127.3.2.1" {print $2; exit}' "$ORIG_RESOLV" || true)"
    fi

    DNS_BIND_IP="${DNS_BIND%:*}"
    if [ -w /etc/resolv.conf ] && [ -n "$DNS_BIND_IP" ]; then
      printf 'nameserver %s\n' "$DNS_BIND_IP" > /etc/resolv.conf || true
    fi

    cat > "$CONF_FILE" <<EOF
[router]
data-dir=${DATA_DIR}
netid=${NETID}
block-bogons=false
worker-threads=${WORKER_THREADS}

[bootstrap]
add-node=${BOOTSTRAP_FILE}

[network]
type=tun
ifname=${IFNAME}
ifaddr=${IFADDR}
keyfile=${DATA_DIR}/snappkey.private
reachable=true
hops=${PATH_LEN}
paths=${PATH_COUNT}
auto-routing=false
blackhole-routes=false

[paths]
unique-range-size=${UNIQUE_RANGE_SIZE}

[dns]
bind=${DNS_BIND}
upstream=${UPSTREAM_DNS}

[logging]
level=${LOG_LEVEL}
EOF

    mkdir -p "$CLIENTS_DIR"
    rm -f "${CLIENTS_DIR}/${CLIENT_NAME}.loki"

    client_peer_ping_loop() {
      local parent_pid="$1"
      local self_file="${CLIENTS_DIR}/${CLIENT_NAME}.loki"
      local self_tmp="${self_file}.tmp.$$"
      local self_addr=""

      while kill -0 "$parent_pid" 2>/dev/null; do
        if command -v host >/dev/null 2>&1; then
          self_addr="$(host -t cname localhost.loki "$DNS_BIND_IP" 2>/dev/null | awk '/is an alias for/ {sub(/\.$/, "", $NF); print $NF; exit}' || true)"
          if [ -n "$self_addr" ]; then
            printf '%s\n' "$self_addr" > "$self_tmp"
            mv -f "$self_tmp" "$self_file"
            echo "[${CLIENT_NAME}] Published local .loki address: ${self_addr}"
            break
          fi
        else
          echo "[${CLIENT_NAME}] WARNING: 'host' command unavailable; cannot resolve localhost.loki" >&2
          return 0
        fi
        sleep 1
      done

      if [ -z "$PEER_CLIENT" ] || ! command -v ping >/dev/null 2>&1; then
        return 0
      fi

      local peer_file="${CLIENTS_DIR}/${PEER_CLIENT}.loki"
      local peer_addr=""
      echo "[${CLIENT_NAME}] Waiting for ${PEER_CLIENT} .loki address at ${peer_file}..."
      while kill -0 "$parent_pid" 2>/dev/null; do
        if [ -s "$peer_file" ]; then
          peer_addr="$(head -n1 "$peer_file" | tr -d '[:space:]')"
          if [ -n "$peer_addr" ]; then
            echo "[${CLIENT_NAME}] Starting periodic ping to ${PEER_CLIENT} (${peer_addr}) every ${PING_INTERVAL}s"
            break
          fi
        fi
        sleep 1
      done

      while kill -0 "$parent_pid" 2>/dev/null && [ -n "$peer_addr" ]; do
        local out=""
        if out="$(ping -4 -n -c 1 -W 5 "$peer_addr" 2>&1)"; then
          local summary
          summary="$(printf '%s\n' "$out" | grep -E 'bytes from|rtt|round-trip' | tr '\n' ' ')"
          echo "[${CLIENT_NAME}->${PEER_CLIENT}] ping OK (${peer_addr}): ${summary}"
        else
          local err
          err="$(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
          echo "[${CLIENT_NAME}->${PEER_CLIENT}] ping pending/failed (${peer_addr}): ${err}"
        fi
        sleep "$PING_INTERVAL"
      done
    }

    echo "[${CLIENT_NAME}] Starting client (netid=${NETID}, if=${IFNAME} ${IFADDR}, hops=${PATH_LEN}, paths=${PATH_COUNT})"
    client_peer_ping_loop "$$" &
    exec /usr/local/bin/llarpd "$CONF_FILE"
    ;;

  *)
    echo "ERROR: unknown LLARP_ROLE '${ROLE}' (expected bootstrap, relay, or client)" >&2
    exit 1
    ;;
esac
