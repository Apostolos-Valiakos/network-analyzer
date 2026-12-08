#!/bin/bash
#
# Starts the capture sensor on a VM or bare-metal host:
#   ./start_sensor.sh <interface>          e.g. ./start_sensor.sh enp0s3
#
# Settings come from sensor.env next to this script (copy sensor.env.example
# and chmod 600 it: it holds the shared secret). A variable already set in
# the environment wins over the file, e.g. DPI_ENABLED=true ./start_sensor.sh enp0s3
#
#   SECRET_TOKEN      required, same value as SECRET_TOKEN in the backend's .env
#   HOST_API_URL      required, the backend's flow ingest URL,
#                     e.g. http://<backend-ip>:5555/v1/ingest/zeek
#   HOST_IP           this machine's address (default: the first of hostname -I)
#   DPI_ENABLED       "true" starts dpi_agent.py (live DPI; needs tshark)
#   ENABLE_PUBLISHER  "false" skips publisher.py (Real Time page, port 5002)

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
[ "${DPI_ENABLED:-false}" = "true" ] && need_module role_evidence.py

PCAP_DIR="$SCRIPT_DIR/generated_pcaps"

echo -e "\n[*] Cleaning up old PCAP and log files..."
mkdir -p "$PCAP_DIR"
sudo rm -rf "$PCAP_DIR"/*
rm -f conn.log

if [ ! -d "$PCAP_DIR" ] || [ ! -w "$PCAP_DIR" ]; then
    echo -e "\n[!] $PCAP_DIR is missing or not writable by $(whoami)."
    echo -e "    Fix with: sudo chown -R $(whoami): \"$PCAP_DIR\"\n"
    exit 1
fi

echo -e "\n Starting Sensor Node on interface: $INTERFACE (this host: $HOST_IP, backend: $HOST_API_URL)"

# Left out of the capture: this host's own services (5002 Real Time stream,
# 5005 pcap_server) and its traffic to the backend.
FILTER="not (host $HOST_IP and (port 5002 or port 5005 or port $BACKEND_PORT))"

echo -e "\n[*] Capture filter: $FILTER"
echo -e "\n[*] Starting dumpcap (Ring Buffer)... (log: dumpcap.log)"
/usr/bin/dumpcap -i $INTERFACE -b filesize:500000 -b files:3 \
  -w "$PCAP_DIR/continuous_capture.pcap" \
  -f "$FILTER" > dumpcap.log 2>&1 &
DUMPCAP_PID=$!

sleep 1
if ! kill -0 $DUMPCAP_PID 2>/dev/null; then
    echo -e "\n[!] dumpcap exited immediately. Output:"
    cat dumpcap.log
fi

echo -e "\n[*] Starting Zeek..."
sudo /opt/zeek/bin/zeek -C -i $INTERFACE LogAscii::use_json=T tuning.zeek -f "$FILTER" > /dev/null 2>&1 &
ZEEK_PID=$!

sleep 2

echo -e "\n[*] Starting PCAP Server (Port 5005)... (log: pcap_server.log)"
python3 pcap_server.py > pcap_server.log 2>&1 &
PCAP_PID=$!

echo -e "\n[*] Starting Zeek Agent..."
python3 zeek_agent.py &
AGENT_PID=$!

PUBLISHER_PID=""
if [ "${ENABLE_PUBLISHER:-true}" = "true" ]; then
    echo -e "\n[*] Starting Real Time publisher (Port 5002)... (log: publisher.log)"
    python3 publisher.py > publisher.log 2>&1 &
    PUBLISHER_PID=$!
fi

# Live DPI (role evidence to /v1/ingest/dpi). Needs tshark and permission to
# capture (like dumpcap above).
DPI_PID=""
if [ "${DPI_ENABLED:-false}" = "true" ]; then
    echo -e "\n[*] Starting DPI Agent... (log: dpi_agent.log)"
    CAPTURE_INTERFACE="$INTERFACE" CAPTURE_EXCLUDE="$FILTER" \
        python3 dpi_agent.py > dpi_agent.log 2>&1 &
    DPI_PID=$!
fi

stop_all() {
    sudo kill $DUMPCAP_PID $ZEEK_PID $PCAP_PID $AGENT_PID $PUBLISHER_PID $DPI_PID 2>/dev/null
}

# The backend needs pcap_server.py (port 5005): stop at once if it died.
sleep 2
if ! kill -0 $PCAP_PID 2>/dev/null; then
    echo -e "\n[!] pcap_server.py exited at start-up. Last lines of pcap_server.log:"
    tail -20 pcap_server.log
    stop_all
    exit 1
fi
for check in "publisher.py:$PUBLISHER_PID:publisher.log" "dpi_agent.py:$DPI_PID:dpi_agent.log"; do
    name="${check%%:*}"; rest="${check#*:}"; pid="${rest%%:*}"; log="${rest#*:}"
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        echo -e "\n[!] $name exited at start-up (the rest keeps running). Last lines of $log:"
        tail -10 "$log"
    fi
done

echo -e "\n------------------------------------------------"
echo -e "\nSensor is active! Press [CTRL+C] to stop."
echo -e "\n------------------------------------------------"

trap "echo -e '\n🛑 Shutting down sensor...'; stop_all; exit" SIGINT SIGTERM
wait
