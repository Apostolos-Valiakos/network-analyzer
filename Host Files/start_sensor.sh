#!/bin/bash
#
# Starts the capture sensor on a VM or bare-metal host:
#   ./start_sensor.sh <interface>          e.g. ./start_sensor.sh enp0s3
#
# Settings come from sensor.env next to this script (copy sensor.env.example
# and chmod 600 it: it holds the shared secret). A variable already set in
# the environment wins over the file, e.g. ENABLE_PUBLISHER=false ./start_sensor.sh enp0s3
#
#   SECRET_TOKEN      required, same value as SECRET_TOKEN in the backend's .env
#   HOST_API_URL      required, the backend's flow ingest URL,
#                     e.g. http://<backend-ip>:5555/v1/ingest/zeek
#   HOST_IP           this machine's address (default: the first of hostname -I)
#   ENABLE_PUBLISHER  "false" skips publisher.py (Real Time page, port 5002)
#   CAPTURE_MODE      "on-demand" (default): dumpcap and Zeek run only while a
#                     capture started from PENM runs; "continuous": always
#   CAPTURE_DEFAULT_MINUTES, CAPTURE_MAX_MINUTES, CAPTURE_MAX_BYTES,
#   RETENTION_MINUTES, RING_SECONDS  capture limits (see sensor.env.example)
#   ZEEK_BIN          Zeek binary (default /opt/zeek/bin/zeek)
#
# pcap_server.py starts dumpcap and Zeek when a capture starts, as your user,
# so both need capture rights once (no sudo at run time):
#   sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
#   sudo setcap cap_net_raw,cap_net_admin=eip /opt/zeek/bin/zeek

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

fail() { echo -e "\n Error: $*\n"; exit 1; }

# ─── Settings ─────────────────────────────────────────────────────────────────
if [ -f sensor.env ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"                       # files edited on Windows
        case "$line" in ''|'#'*) continue ;; esac
        key="${line%%=*}"
        value="${line#*=}"
        [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
        value="${value%\"}"; value="${value#\"}"   # optional quotes
        value="${value%\'}"; value="${value#\'}"
        [ -n "${!key+set}" ] || export "$key=$value"
    done < sensor.env
fi

[ -n "${SECRET_TOKEN:-}" ] || fail "SECRET_TOKEN is not set. Put it in $SCRIPT_DIR/sensor.env (see sensor.env.example), the same value as SECRET_TOKEN in the backend's .env."
[ -n "${HOST_API_URL:-}" ] || fail "HOST_API_URL is not set. Put it in sensor.env, e.g. HOST_API_URL=http://<backend-ip>:5555/v1/ingest/zeek"
export SECRET_TOKEN HOST_API_URL

HOST_IP="${HOST_IP:-$(hostname -I | awk '{print $1}')}"
# The backend's port, from HOST_API_URL (default 5555): the sensor's own
# traffic to the backend stays out of the capture.
BACKEND_PORT=$(echo "$HOST_API_URL" | sed -nE 's#^[a-z]+://[^/:]+:([0-9]+).*#\1#p')
BACKEND_PORT="${BACKEND_PORT:-5555}"

# Activate virtual environment if present
if [ -f "$SCRIPT_DIR/venv/bin/activate" ]; then
    source "$SCRIPT_DIR/venv/bin/activate"
fi

[ -n "$1" ] || fail "No network interface provided (e.g. ./start_sensor.sh enp0s3; list them with: ip -br addr)"
INTERFACE=$1

# Modules shared with the backend: next to this script, or in ../server.
need_module() {
    [ -f "$SCRIPT_DIR/$1" ] || [ -f "$SCRIPT_DIR/../server/$1" ] \
        || fail "$1 is missing. Copy server/$1 from the repository into $SCRIPT_DIR."
}
need_module pcap_repair.py

need_module capture_manager.py
need_module nmap_plan.py

PCAP_DIR="$SCRIPT_DIR/generated_pcaps"
ZEEK_BIN="${ZEEK_BIN:-/opt/zeek/bin/zeek}"
DUMPCAP_BIN="${DUMPCAP_BIN:-/usr/bin/dumpcap}"

# Captures are kept (and a running one resumes) across restarts; pcap_server.py
# deletes them after RETENTION_MINUTES.
mkdir -p "$PCAP_DIR"

if [ ! -d "$PCAP_DIR" ] || [ ! -w "$PCAP_DIR" ]; then
    echo -e "\n[!] $PCAP_DIR is missing or not writable by $(whoami)."
    echo -e "    Fix with: sudo chown -R $(whoami): \"$PCAP_DIR\"\n"
    exit 1
fi

echo -e "\n Starting Sensor Node on interface: $INTERFACE (this host: $HOST_IP, backend: $HOST_API_URL)"

# Left out of the capture: this host's own services (5002 Real Time stream,
# 5005 pcap_server) and its traffic to the backend.
FILTER="not (host $HOST_IP and (port 5002 or port 5005 or port $BACKEND_PORT))"

# Capture rights for the programs pcap_server.py starts.
for bin in "$DUMPCAP_BIN" "$ZEEK_BIN"; do
    [ -x "$bin" ] || fail "$bin not found (set DUMPCAP_BIN / ZEEK_BIN in sensor.env)"
    getcap "$bin" 2>/dev/null | grep -q cap_net_raw \
        || fail "$bin cannot capture as $(whoami). Give it capture rights once:
    sudo setcap cap_net_raw,cap_net_admin=eip $bin"
done

export CAPTURE_INTERFACE="$INTERFACE" CAPTURE_FILTER="$FILTER" ZEEK_BIN DUMPCAP_BIN
export ZEEK_DIR="$SCRIPT_DIR/zeek"

echo -e "\n[*] Capture filter: $FILTER"
echo -e "\n[*] Capture mode: ${CAPTURE_MODE:-on-demand} (dumpcap and Zeek are started by pcap_server.py)"
echo -e "\n[*] Starting PCAP Server (Port 5005)... (log: pcap_server.log)"
python3 pcap_server.py > pcap_server.log 2>&1 &
PCAP_PID=$!

PUBLISHER_PID=""
if [ "${ENABLE_PUBLISHER:-true}" = "true" ]; then
    echo -e "\n[*] Starting Real Time publisher (Port 5002)... (log: publisher.log)"
    python3 publisher.py > publisher.log 2>&1 &
    PUBLISHER_PID=$!
fi

# pcap_server.py stops dumpcap and Zeek itself when it gets TERM.
stop_all() {
    kill $PCAP_PID $PUBLISHER_PID 2>/dev/null
    wait $PCAP_PID 2>/dev/null
}

# The backend needs pcap_server.py (port 5005): stop at once if it died.
sleep 2
if ! kill -0 $PCAP_PID 2>/dev/null; then
    echo -e "\n[!] pcap_server.py exited at start-up. Last lines of pcap_server.log:"
    tail -20 pcap_server.log
    stop_all
    exit 1
fi
if [ -n "$PUBLISHER_PID" ] && ! kill -0 "$PUBLISHER_PID" 2>/dev/null; then
    echo -e "\n[!] publisher.py exited at start-up (the rest keeps running). Last lines of publisher.log:"
    tail -10 publisher.log
fi

echo -e "\n------------------------------------------------"
echo -e "\nSensor is active! Press [CTRL+C] to stop."
echo -e "\n------------------------------------------------"

trap "echo -e '\n🛑 Shutting down sensor...'; stop_all; exit" SIGINT SIGTERM
wait
