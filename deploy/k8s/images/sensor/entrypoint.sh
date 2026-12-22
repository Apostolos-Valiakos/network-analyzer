#!/bin/bash
#
# Starts and watches the sensor components inside one pod. Kubernetes restarts
# the pod if this script exits, so any component dying ends the script.
#
# Packet capture (dumpcap) and Zeek with its flow shipper run only while a
# capture runs: pcap_server.py starts and stops them (Host Files/
# capture_manager.py), on demand from PENM's Continuous Monitoring page, or all
# the time with CAPTURE_MODE=continuous. It also enforces the limits, deletes
# old captures and restarts Zeek once a day.
#
# Every 30 seconds this script re-reads the PENM pod IPs and rewrites the
# capture filter file when they change; a running capture picks it up, so
# PENM's own traffic (backend, database, UI) stays out of the capture.
#
# Environment (set by the sensor manifest):
#   CAPTURE_MODE        "on-demand" (default) or "continuous"
#   CAPTURE_DEFAULT_MINUTES  duration of a capture when none is given (10)
#   CAPTURE_MAX_MINUTES longest allowed capture (1440 = 24 h)
#   CAPTURE_MAX_BYTES   a capture stops at this size of files (2 GiB)
#   CAPTURE_INTERFACE   interface for dumpcap and Zeek (default "any")
#   EXCLUDE_DNS         headless Service that resolves to every PENM pod IP
#   EXCLUDE_PORTS       ports never captured (cluster control plane, PENM)
#   RETENTION_MINUTES   how long finished captures are kept (default 1440 =
#                       24 h; in continuous mode: how long files are kept)
#   RING_SECONDS        length of one capture file (default 3600)
#   ZEEK_RESTART_SECONDS  how often conn.log starts afresh (default 86400)
#   ENABLE_PUBLISHER    "true" starts publisher.py for the Real Time page
#   HUBBLE_ENABLED      "true" starts hubble_agent.py (pod identities from Hubble
#                       Relay, POST /v1/ingest/hubble); the Relay's address is
#                       left out of the capture
#   HUBBLE_SERVER       Hubble Relay host:port (default
#                       hubble-relay.kube-system.svc.cluster.local:80)
#   K8S_API_ENABLED     "true" starts k8s_api_agent.py (pod and Service lists from
#                       the Kubernetes API, for clusters without a reachable
#                       Hubble Relay); reads K8S_NAMESPACES; the API server's
#                       Service address is left out of the capture
#   HOST_API_URL, SECRET_TOKEN  used by zeek_agent.py, hubble_agent.py,
#                       k8s_api_agent.py and pcap_server.py

set -u

SENSOR_DIR=/app/sensor
PCAP_DIR="$SENSOR_DIR/generated_pcaps"
ZEEK_DIR=/var/lib/penm-sensor/zeek

CAPTURE_INTERFACE="${CAPTURE_INTERFACE:-any}"
EXCLUDE_DNS="${EXCLUDE_DNS:-}"
EXCLUDE_PORTS="${EXCLUDE_PORTS:-}"
# Read by pcap_server.py / capture_manager.py.
export CAPTURE_INTERFACE ZEEK_DIR
export CAPTURE_FILTER_FILE=/var/lib/penm-sensor/capture-filter
ENABLE_PUBLISHER="${ENABLE_PUBLISHER:-true}"
HUBBLE_ENABLED="${HUBBLE_ENABLED:-false}"
HUBBLE_SERVER="${HUBBLE_SERVER:-hubble-relay.kube-system.svc.cluster.local:80}"
export HUBBLE_SERVER
K8S_API_ENABLED="${K8S_API_ENABLED:-false}"

mkdir -p "$PCAP_DIR" "$ZEEK_DIR" "$(dirname "$CAPTURE_FILTER_FILE")"

log() { echo "[sensor] $*"; }

excluded_ips() {
    {
        [ -n "$EXCLUDE_DNS" ] && getent ahostsv4 "$EXCLUDE_DNS"
        # hubble_agent's own connection to Hubble Relay (its Service address)
        [ "$HUBBLE_ENABLED" = "true" ] && getent ahostsv4 "${HUBBLE_SERVER%:*}"
        # k8s_api_agent's connection to the API server (the kubernetes Service)
        [ "$K8S_API_ENABLED" = "true" ] && echo "${KUBERNETES_SERVICE_HOST:-}"
    } | awk '{ print $1 }' | sort -u | tr '\n' ' '
}

build_filter() {
    local ips="$1" parts=() terms
    if [ -n "$ips" ]; then
        terms=$(printf 'host %s or ' $ips)
        parts+=("not (${terms% or })")
    fi
    if [ -n "$EXCLUDE_PORTS" ]; then
        terms=$(printf 'port %s or ' $EXCLUDE_PORTS)
        parts+=("not (${terms% or })")
    fi
    local IFS='&'
    local joined="${parts[*]}"
    echo "${joined//&/ and }"
}

PCAP_SERVER_PID="" PUBLISHER_PID="" HUBBLE_PID="" K8S_API_PID=""

start_hubble() {
    [ "$HUBBLE_ENABLED" = "true" ] || return 0
    python3 "$SENSOR_DIR/hubble_agent.py" &
    HUBBLE_PID=$!
}

start_k8s_api() {
    [ "$K8S_API_ENABLED" = "true" ] || return 0
    python3 "$SENSOR_DIR/k8s_api_agent.py" &
    K8S_API_PID=$!
}

stop() {
    for pid in "$@"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
    done
    for pid in "$@"; do
        [ -n "$pid" ] && wait "$pid" 2>/dev/null
    done
}

alive() {
    for pid in "$@"; do
        kill -0 "$pid" 2>/dev/null || return 1
    done
}

# pcap_server.py stops dumpcap and Zeek itself when it gets TERM; a running
# capture resumes when the pod starts again.
shutdown() {
    log "stopping"
    stop "$K8S_API_PID" "$HUBBLE_PID" "$PUBLISHER_PID" "$PCAP_SERVER_PID"
    exit 0
}
trap shutdown TERM INT

write_filter() {
    printf '%s\n' "$FILTER" > "$CAPTURE_FILTER_FILE.tmp"
    mv -f "$CAPTURE_FILTER_FILE.tmp" "$CAPTURE_FILTER_FILE"
}

EXCLUDED=$(excluded_ips)
FILTER=$(build_filter "$EXCLUDED")
write_filter
log "interface=$CAPTURE_INTERFACE mode=${CAPTURE_MODE:-on-demand} filter: ${FILTER:-<none>}"

start_hubble
start_k8s_api
PORT=5005 python3 "$SENSOR_DIR/pcap_server.py" &
PCAP_SERVER_PID=$!
if [ "$ENABLE_PUBLISHER" = "true" ]; then
    python3 "$SENSOR_DIR/publisher.py" &
    PUBLISHER_PID=$!
fi

while true; do
    sleep 30 &
    wait $!

    if ! alive "$PCAP_SERVER_PID" ${PUBLISHER_PID:+"$PUBLISHER_PID"} ${HUBBLE_PID:+"$HUBBLE_PID"} ${K8S_API_PID:+"$K8S_API_PID"}; then
        log "a component exited; stopping so Kubernetes restarts the pod"
        stop "$K8S_API_PID" "$HUBBLE_PID" "$PUBLISHER_PID" "$PCAP_SERVER_PID"
        exit 1
    fi

    now_excluded=$(excluded_ips)
    if [ "$now_excluded" != "$EXCLUDED" ]; then
        EXCLUDED=$now_excluded
        FILTER=$(build_filter "$EXCLUDED")
        write_filter
        log "PENM pod IPs changed; new capture filter: ${FILTER:-<none>}"
    fi
done
