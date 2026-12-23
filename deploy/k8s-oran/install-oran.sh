#!/usr/bin/env bash
#
# install-oran.sh: builds the whole O-RAN testbed of
# docs/local/kubernetes-testbed-oran.html (steps 3-17) with one command.
#
# Standalone: copy only this file to a fresh Ubuntu 22.04 or 24.04 VM, or Linux
# Mint 21.x / 22.x (built on those; same packages) (static
# IP set, guide steps 1-2) and run it as your normal user (it calls sudo itself):
#
#   scp deploy/k8s-oran/install-oran.sh <user>@<vm>:
#   ./install-oran.sh                # asks for its inputs, then runs unattended
#   ./install-oran.sh --list         # the steps, and which are done
#   ./install-oran.sh --from core    # redo "core" and everything after it
#   ./install-oran.sh --accept-low-hardware   # continue on low CPU/RAM/disk/no AVX without asking
#   ./install-oran.sh --ran b210     # RAN on a USRP B210 instead of ZMQ (no question asked)
#
# RAN (asked at the start, or --ran zmq|b210; kept in ~/.oran-install/config):
#   zmq   CU, DU and srsUE pods, the radio simulated over ZeroMQ (default)
#   b210  CU and a DU on a USRP B210 (srsran-du-b210.yaml, radio settings of
#         deploy/k8s), real phones/routers with SIMs, added by you in the
#         Open5GS WebUI. The preflight stops if no B210 is on USB.
# Both use the O-RAN SC RIC, hw-python and the KPM xApp. Changing the RAN on a
# re-run deletes the other RAN's objects (by name, only those this script
# creates: srsran-du + srsue, or srsran-du-b210), restarts the CU, and redoes
# only the RAN steps (images: only the missing ones; ran; e2e_ue; kpm_xapp).
# The PENM sensor captures only on demand (Monitoring page, Start capture).
#
# It asks at the start for: the VM IP, the repository URL and branch, and the
# folder to clone into. It then installs the dependencies, clones this
# repository and ric-dep (pinned), installs Kubernetes 1.36 with Docker's
# containerd and Cilium (deploy/k8s-oran/00-node/install-kubernetes.sh; ric-dep's own
# installer only supports Ubuntu up to 20.04), installs the RIC platform with
# ric-dep, builds all images (hours), and deploys the core, CU/DU/srsUE, PENM,
# hw-python and the KPM xApp.
#
# Problems:
#   - Hardware below the requirements (fewer than 8 vCPUs, under 16 GB RAM,
#     under 100 GB free on /, no AVX) does not stop it: the shortfalls are
#     listed and you are asked once whether to continue. The answer is kept
#     in ~/.oran-install/config; a re-run asks again only if a value is lower
#     than the one you accepted. --accept-low-hardware continues without
#     asking. Either way the shortfalls are listed in the final report.
#   - Any other failed command or failed check STOPS the script with a report: the
#     step, the command or check, the pods that are not healthy, recent
#     warning events, and the end of the log.
#   - The end-to-end checks (NG/F1/E2 setup, srsUE gets an address and pings,
#     KPM xApp subscribes and receives indications) are the untested parts:
#     a failure there is recorded as a problem and the script carries on; all
#     problems are listed in the final report.
#
# Re-running resumes after the last step that finished (state in
# ~/.oran-install/). Fix the reported problem, then run the script again.
# Existing RIC releases (r4-*) are uninstalled and reinstalled only if this
# script installed them (~/.oran-install/ric-installed); otherwise it stops.
#
# Files it writes:
#   ~/.oran-install/install-<time>.log   everything except secrets
#   ~/.oran-install/{done,config,problems}  resume state
#   ~/oran-credentials.txt (mode 600)    the generated admin passwords; NOT in the log
#
# It edits deploy/k8s/20-penm/settings.yaml in the clone (VM IP), as the
# guide says to do by hand.
set -Eeuo pipefail

# ---------------------------------------------------------------- constants
# Kubernetes and tools (install-kubernetes.sh installs exactly these)
K8S_VERSION="1.36.8"
DOCKER_VERSION="29.10.2"
CONTAINERD_VERSION="2.4.3"
HELM_VERSION="3.14.4"
CILIUM_VERSION="1.20.5"
# dms_cli pins Flask 1.1.1 / PyYAML 5.3, which do not install on Python 3.10+
DMS_PYTHON_IMAGE="python:3.8.20-slim"
RIC_DEP_URL="https://github.com/o-ran-sc/ric-plt-ric-dep"
RIC_DEP_COMMIT="d9298b0865"
RIC_RECIPE="../RECIPE_EXAMPLE/example_recipe_oran_m_release.yaml"
APPMGR_URL="https://github.com/o-ran-sc/ric-plt-appmgr"
APPMGR_COMMIT="2f70f24239"
HW_PYTHON_URL="https://github.com/o-ran-sc/ric-app-hw-python"
HW_PYTHON_COMMIT="b06ff0b303"
# O-RAN SC hw-python 1.1.1 with SdlManager.py and SubscriptionManager.py patched
# (images/hw-python: upstream stops at start-up once a gNB is registered over E2)
HW_PYTHON_IMAGE="hw-python-patched:1.1.1-p2"
HW_PYTHON_CHART_VERSION="1.0.2"   # 1.0.0 upstream image, 1.0.1 first patch; chartmuseum refuses re-uploads
CHARTMUSEUM_IMAGE="chartmuseum/chartmuseum:v0.15.0"
SRSUE_IMSI="999700123456780"
# image -> name for build-images.sh; srsue only in ZMQ mode (images_for_mode)
declare -A IMAGE_BUILD=(
  [open5gs:2.7.6]=open5gs [open5gs-webui:2.7.6]=open5gs-webui
  [srsran-cu:25.10-zmq]=srsran-cu-zmq [srsran-du:24.10-zmq]=srsran-du-zmq
  [srsue:23.11]=srsue [kpm-mon-xapp:621ade2]=kpm-mon-xapp [hw-python-patched:1.1.1-p2]=hw-python
  [penm-backend:local]=penm-backend [penm-frontend:local]=penm-frontend [penm-sensor:local]=penm-sensor
)
IMAGE_ORDER=(open5gs:2.7.6 open5gs-webui:2.7.6 srsran-cu:25.10-zmq srsran-du:24.10-zmq
             srsue:23.11 kpm-mon-xapp:621ade2 hw-python-patched:1.1.1-p2 penm-backend:local penm-frontend:local penm-sensor:local)

# RAN objects in team-5g per mode, by name: switching mode deletes the other
# mode's. The CU (srsran-cu, srsran-cu-f1u, srsran-cu-config) is shared.
ZMQ_RAN_OBJECTS=(deployment/srsue service/srsue configmap/srsue-config
                 deployment/srsran-du service/srsran-du configmap/srsran-du-config)
B210_RAN_OBJECTS=(deployment/srsran-du-b210 configmap/srsran-du-b210-config)
# Steps redone when the RAN mode changes
RAN_STEPS=(images subscriber ran e2e_ue kpm_xapp)
# Ettus B200/B210 USB IDs (vendor:product): 0020 B200/B210, 0021 B200mini, 0022 B205mini
B210_USB_IDS="2500:0020 2500:0021 2500:0022"

DEFAULT_REPO_URL="https://github.com/Apostolos-Valiakos/network-analyzer.git"
DEFAULT_BRANCH="main"

STATE_DIR="$HOME/.oran-install"
DONE_FILE="$STATE_DIR/done"
CONFIG_FILE="$STATE_DIR/config"
PROBLEMS_FILE="$STATE_DIR/problems"
CRED_FILE="$HOME/oran-credentials.txt"
RIC_MARKER="$STATE_DIR/ric-installed"          # this script ran ric-dep's bin/install
IMAGES_MISSING_ONLY="$STATE_DIR/images-missing-only"   # set by a RAN switch
LOG="$STATE_DIR/install-$(date +%Y%m%d-%H%M%S).log"

STEPS=(packages clone_repo clone_ricdep kubernetes namespaces ric_platform
       images secrets core subscriber ran e2e_ue penm hw_python kpm_xapp)

declare -A STEP_TEXT=(
  [packages]="Install base packages (git, curl, jq, gnupg, conntrack, ...)"
  [clone_repo]="Clone this repository"
  [clone_ricdep]="Clone ric-dep at $RIC_DEP_COMMIT"
  [kubernetes]="Kubernetes $K8S_VERSION, Docker $DOCKER_VERSION, containerd $CONTAINERD_VERSION, Cilium $CILIUM_VERSION + Hubble, Helm, storage, node label"
  [namespaces]="Namespaces team-5g and team-penm, placement policy"
  [ric_platform]="RIC platform, M release (ric-dep bin/install)"
  [images]="Build all images and load them into containerd (hours)"
  [secrets]="Secrets (new hnet keys, WebUI and PENM logins)"
  [core]="Open5GS core"
  [subscriber]="srsUE subscriber in MongoDB"
  [ran]="CU, DU and srsUE pods; NG/F1/E2 setup checks"
  [e2e_ue]="srsUE attach and pings (end-to-end check)"
  [penm]="PENM (database, backend, frontend, sensor)"
  [hw_python]="hw-python xApp (dms_cli onboard + install, in a $DMS_PYTHON_IMAGE container)"
  [kpm_xapp]="KPM xApp (register with appmgr, subscribe, indications)"
)

CURRENT_STEP="preflight"
STEP_LOG_START=0      # log line where the current step's output begins
SELF="$(readlink -f "${BASH_SOURCE[0]}")"
KEEPALIVE_PID=""
ACCEPT_LOW_HW=0
RAN_FLAG=""           # --ran zmq|b210
RAN_MODE=""           # chosen RAN
DEPLOYED_RAN=""       # RAN that step ran last deployed

# ---------------------------------------------------------------- output
say()   { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()    { printf '    \033[32mOK\033[0m   %s\n' "$*"; }
note()  { printf '    ..   %s\n' "$*"; }
warn()  { printf '    \033[33mWARN\033[0m %s\n' "$*"; }

problem() {   # a soft (end-to-end) failure: record it, keep going
    printf '    \033[31mPROBLEM\033[0m %s\n' "$*"
    echo "[$CURRENT_STEP] $*" >> "$PROBLEMS_FILE"
}

# ---------------------------------------------------------------- failure report
diagnostics() {
    local kc=()
    if [ -f "$HOME/.kube/config" ]; then kc=(kubectl)
    elif sudo test -f /etc/kubernetes/admin.conf 2>/dev/null; then kc=(sudo kubectl --kubeconfig /etc/kubernetes/admin.conf)
    else return 0; fi
    echo "--- pods that are not Running/Completed or not ready:"
    "${kc[@]}" get pods -A --no-headers 2>/dev/null \
        | awk '{split($3,r,"/"); if (($4!="Running" && $4!="Completed") || ($4=="Running" && r[1]!=r[2])) print}' \
        | head -30 || true
    echo "--- recent warning events:"
    "${kc[@]}" get events -A --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null \
        | tail -15 || true
}

report_failure() {
    trap - ERR
    set +e
    local step_tail=""
    if [ -f "${LOG:-}" ]; then
        sleep 1   # let tee write the step's last lines first
        step_tail=$(tail -n "+$((STEP_LOG_START + 1))" "$LOG" | sed 's/\x1b\[[0-9;]*m//g' | tail -30)
    fi
    printf '\n\033[1;31m================ STOPPED in step "%s" ================\033[0m\n' "$CURRENT_STEP"
    echo "Step:    ${STEP_TEXT[$CURRENT_STEP]:-$CURRENT_STEP}"
    echo "Problem: $1"
    echo
    if [ -n "$step_tail" ]; then
        echo "--- last lines of this step's output:"
        echo "$step_tail"
    fi
    diagnostics
    if [ -s "$PROBLEMS_FILE" ]; then
        echo "--- problems recorded earlier (hardware, end-to-end):"
        cat "$PROBLEMS_FILE"
    fi
    echo
    echo "Full log: $LOG"
    echo "Fix the problem, then run again: $0"
    echo "(it resumes at \"$CURRENT_STEP\"; --from <step> to restart earlier)"
    exit 1
}

on_error() {
    local rc=$? line=${BASH_LINENO[0]} cmd=$BASH_COMMAND
    # A failure inside $(...) is the caller's business (its result is checked
    # there); without this, a failed lookup inside an error message or a soft
    # check would stop the whole script.
    [ "$BASH_SUBSHELL" -gt 0 ] && return 0
    report_failure "command failed (exit $rc) at line $line: $cmd"
}

fail() { report_failure "$*"; }

cleanup() {
    [ -n "$KEEPALIVE_PID" ] && kill "$KEEPALIVE_PID" 2>/dev/null || true
    jobs -p | xargs -r kill 2>/dev/null || true
}

# ---------------------------------------------------------------- helpers
# Fast-forward an existing clone to origin/$BRANCH. Local edits (such as the
# VM address in settings.yaml) are kept; if the pull cannot keep them, stop.
update_clone() {
    local before after
    before=$(git -C "$REPO_DIR" rev-parse --short HEAD)
    git -C "$REPO_DIR" fetch -q origin "$BRANCH" || fail "git fetch of $BRANCH in $REPO_DIR failed"
    if ! git -C "$REPO_DIR" merge -q --ff-only "origin/$BRANCH"; then
        fail "$REPO_DIR cannot be fast-forwarded to origin/$BRANCH (local changes or local commits in the way):
$(git -C "$REPO_DIR" status --short | head -20)
Keep your edits with: git -C $REPO_DIR stash && git -C $REPO_DIR pull --ff-only && git -C $REPO_DIR stash pop
or start over with:   rm -rf $REPO_DIR"
    fi
    after=$(git -C "$REPO_DIR" rev-parse --short HEAD)
    if [ "$before" = "$after" ]; then
        note "clone $REPO_DIR is up to date ($after)"
    else
        note "clone $REPO_DIR updated $before -> $after"
    fi
}

# The script you run must be the clone's copy: it passes versions to, and
# expects the behaviour of, the scripts in the clone.
check_same_installer() {
    local theirs="$REPO_DIR/deploy/k8s-oran/install-oran.sh"
    [ -f "$theirs" ] || return 0
    [ "$SELF" = "$(readlink -f "$theirs")" ] && return 0
    cmp -s <(tr -d '\r' < "$SELF") <(tr -d '\r' < "$theirs") || fail "this install-oran.sh ($SELF) differs from the one in the clone ($theirs).
Run the clone's copy instead:  $theirs
(or copy it over this one: cp $theirs $SELF)"
}

retry() {   # retry <seconds> <interval> <cmd...>: true once cmd succeeds
    local timeout=$1 interval=$2; shift 2
    local end=$((SECONDS + timeout))
    until "$@" >/dev/null 2>&1; do
        [ $SECONDS -ge $end ] && return 1
        sleep "$interval"
    done
}

k() { kubectl "$@"; }

pods_healthy() {   # every pod in the namespace Running+ready or Completed, at least one
    local ns=$1 out
    out=$(kubectl get pods -n "$ns" --no-headers 2>/dev/null) || return 1
    [ -n "$out" ] || return 1
    ! awk '{split($2,r,"/"); if ($3=="Completed") next; if ($3!="Running" || r[1]!=r[2]) bad=1} END {exit !bad}' <<<"$out"
}

wait_namespace() {   # wait_namespace <ns> <seconds>
    local ns=$1 t=$2
    note "waiting up to $((t / 60)) min for every pod in $ns"
    retry "$t" 10 pods_healthy "$ns" \
        || fail "pods in namespace $ns not healthy after $((t / 60)) min:
$(kubectl get pods -n "$ns" -o wide 2>&1)"
    ok "all pods in $ns are running"
}

rollout() {   # rollout <ns> <kind/name> <seconds>
    kubectl -n "$1" rollout status "$2" --timeout="$3s" \
        || fail "$2 in $1 did not become ready in $(( $3 / 60 )) min:
$(kubectl -n "$1" describe "$2" 2>&1 | tail -20)
$(kubectl -n "$1" get pods -o wide 2>&1)"
}

PF_PID=""
port_forward() {   # port_forward <ns> <svc> <localport> <remoteport>
    kubectl -n "$1" port-forward "svc/$2" "$3:$4" >/dev/null 2>&1 &
    PF_PID=$!
    retry 20 1 bash -c "exec 3<>/dev/tcp/127.0.0.1/$3" \
        || { kill "$PF_PID" 2>/dev/null; PF_PID=""; return 1; }
}
port_forward_stop() { if [ -n "$PF_PID" ]; then kill "$PF_PID" 2>/dev/null || true; fi; PF_PID=""; }

log_has() {   # log_has <ns> <deploy> <fixed string>
    local out
    out=$(kubectl -n "$1" logs "deploy/$2" --all-containers 2>/dev/null) || return 1
    grep -qF -- "$3" <<<"$out"
}

# ---------------------------------------------------------------- state
is_done()   { [ -f "$DONE_FILE" ] && grep -qx "$1" "$DONE_FILE"; }
mark_done() { echo "$1" >> "$DONE_FILE"; }

reset_from() {   # forget <step> and everything after it
    local found=0 s
    for s in "${STEPS[@]}"; do
        [ "$s" = "$1" ] && found=1
        if [ $found = 1 ] && [ -f "$DONE_FILE" ]; then
            sed -i "/^$s\$/d" "$DONE_FILE"
            [ -f "$PROBLEMS_FILE" ] && sed -i "/^\[$s\]/d" "$PROBLEMS_FILE"
        fi
    done
    [ $found = 1 ] || { echo "unknown step: $1 (see --list)" >&2; exit 2; }
}

forget_steps() {   # forget the named steps only
    local s
    for s in "$@"; do
        [ -f "$DONE_FILE" ] && sed -i "/^$s\$/d" "$DONE_FILE"
        [ -f "$PROBLEMS_FILE" ] && sed -i "/^\[$s\]/d" "$PROBLEMS_FILE"
    done
    return 0
}

images_for_mode() {   # the images this RAN mode needs, in build order
    local img
    for img in "${IMAGE_ORDER[@]}"; do
        [ "$RAN_MODE" = b210 ] && [ "$img" = srsue:23.11 ] && continue
        echo "$img"
    done
}

save_config() {
    cat > "$CONFIG_FILE" <<EOF
VM_IP=$(printf %q "$VM_IP")
REPO_URL=$(printf %q "$REPO_URL")
BRANCH=$(printf %q "$BRANCH")
REPO_DIR=$(printf %q "$REPO_DIR")
RICDEP_DIR=$(printf %q "$RICDEP_DIR")
DU_E2_NODE=$(printf %q "${DU_E2_NODE:-}")
HW_ACK=$(printf %q "${HW_ACK:-}")
RAN_MODE=$(printf %q "${RAN_MODE:-}")
DEPLOYED_RAN=$(printf %q "${DEPLOYED_RAN:-}")
EOF
}

ask() {   # ask <var> <question> <default>
    local answer
    read -r -p "$2 [$3]: " answer </dev/tty
    printf -v "$1" '%s' "${answer:-$3}"
}

ask_inputs() {
    VM_IP="" REPO_URL="" BRANCH="" REPO_DIR="" RICDEP_DIR="" DU_E2_NODE="" HW_ACK="" RAN_MODE="" DEPLOYED_RAN=""
    # shellcheck disable=SC1090
    [ -f "$CONFIG_FILE" ] && source "$CONFIG_FILE"
    local previous_ran=$RAN_MODE
    # Installs from before the RAN choice saved no RAN_MODE: they deployed ZMQ.
    [ -n "$previous_ran" ] || ! is_done ran || previous_ran=zmq
    local detected
    detected=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}' | head -1)
    echo "Inputs (Enter keeps the value in brackets):"
    ask VM_IP      "  VM IP (browser and E2 address)" "${VM_IP:-$detected}"
    ask REPO_URL   "  Repository URL" "${REPO_URL:-$DEFAULT_REPO_URL}"
    ask BRANCH     "  Branch" "${BRANCH:-$DEFAULT_BRANCH}"
    ask REPO_DIR   "  Clone into" "${REPO_DIR:-$HOME/network-analyzer}"
    ask RICDEP_DIR "  ric-dep folder" "${RICDEP_DIR:-$HOME/ric-dep}"
    if [ -n "$RAN_FLAG" ]; then
        RAN_MODE=$RAN_FLAG
        echo "  RAN: $RAN_MODE (--ran)"
    else
        ask RAN_MODE "  RAN: zmq (simulated radio + srsUE) or b210 (USRP B210, real phones)" "${RAN_MODE:-zmq}"
    fi
    [[ $VM_IP =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not an IPv4 address: $VM_IP" >&2; exit 2; }
    [[ $RAN_MODE =~ ^(zmq|b210)$ ]] || { echo "RAN must be zmq or b210, not: $RAN_MODE" >&2; exit 2; }
    if [ -n "$previous_ran" ] && [ "$previous_ran" != "$RAN_MODE" ]; then
        echo "  The RAN changes from $previous_ran to $RAN_MODE: the $previous_ran RAN pods are deleted, the CU"
        echo "  restarted, and only these steps run again: ${RAN_STEPS[*]}."
    fi
    local go
    read -r -p "Start with these values? [y/N]: " go </dev/tty
    [[ $go =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
    if [ -n "$previous_ran" ] && [ "$previous_ran" != "$RAN_MODE" ]; then
        forget_steps "${RAN_STEPS[@]}"
        touch "$IMAGES_MISSING_ONLY"
    fi
    save_config
}

# ---------------------------------------------------------------- preflight
hw_acknowledged() {   # hw_acknowledged <key> <value>: accepted before at this value or lower?
    local item
    for item in ${HW_ACK:-}; do
        [ "${item%%:*}" = "$1" ] && [ "$2" -ge "${item#*:}" ] && return 0
    done
    return 1
}

check_hardware() {   # below the requirements: list, ask once (or --accept-low-hardware), record
    local cpus mem_gb disk_gb avx=1 found=() keys=() ask_needed=0 i key value
    cpus=$(nproc)
    mem_gb=$(awk '/MemTotal/ {print int($2/1048576)}' /proc/meminfo)
    disk_gb=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
    grep -qw avx /proc/cpuinfo || avx=0

    if [ "$cpus" -lt 8 ]; then
        found+=("$cpus vCPUs; at least 8 are needed (16 recommended): builds and pods will be slow, some may not schedule"); keys+=("cpu:$cpus")
    elif [ "$cpus" -lt 16 ]; then warn "$cpus vCPUs (16 recommended)"; else ok "$cpus vCPUs"; fi
    if [ "$mem_gb" -lt 15 ]; then
        found+=("${mem_gb} GB RAM; at least 16 GB are needed (32 recommended): pods may be evicted or not schedule"); keys+=("ram:$mem_gb")
    elif [ "$mem_gb" -lt 30 ]; then warn "${mem_gb} GB RAM (32 recommended)"; else ok "${mem_gb} GB RAM"; fi
    if [ "$disk_gb" -lt 100 ]; then
        found+=("${disk_gb} GB free on /; at least 100 GB are needed (300 GB disk recommended): the image builds may run out of space"); keys+=("disk:$disk_gb")
    else ok "${disk_gb} GB free on /"; fi
    if [ "$avx" = 0 ]; then
        found+=("the CPU has no AVX: MongoDB and srsRAN will most likely crash (expose AVX/AVX2 to the VM)"); keys+=("avx:0")
    else ok "AVX available"; fi

    sed -i '/^\[preflight\]/d' "$PROBLEMS_FILE" 2>/dev/null || true
    [ ${#found[@]} -gt 0 ] || return 0

    printf '\n    \033[33mHardware below the requirements:\033[0m\n'
    for i in "${!found[@]}"; do
        key=${keys[$i]%%:*} value=${keys[$i]#*:}
        hw_acknowledged "$key" "$value" && printf '      - %s (accepted earlier)\n' "${found[$i]}" \
            || { printf '      - %s\n' "${found[$i]}"; ask_needed=1; }
    done

    if [ "$ask_needed" = 1 ]; then
        if [ "$ACCEPT_LOW_HW" = 1 ]; then
            note "continuing: --accept-low-hardware"
        else
            local go
            read -r -p "    Continue anyway? [y/N]: " go </dev/tty
            [[ $go =~ ^[Yy]$ ]] || fail "hardware below the requirements (listed above), not accepted. Fix it, or run again and answer y (or use --accept-low-hardware)"
            HW_ACK="${keys[*]}"
            save_config
            note "accepted; a re-run asks again only if a value is lower than now"
        fi
    fi
    for i in "${!found[@]}"; do problem "hardware: ${found[$i]}"; done
}

check_b210_usb() {   # an Ettus B2xx on this machine's USB (sysfs; no usbutils needed)
    local dev id found=""
    for dev in /sys/bus/usb/devices/*; do
        [ -r "$dev/idVendor" ] && [ -r "$dev/idProduct" ] || continue
        id="$(cat "$dev/idVendor"):$(cat "$dev/idProduct")"
        if [[ " $B210_USB_IDS " == *" $id "* ]]; then
            found="$id"
            break
        fi
    done
    [ -n "$found" ] || fail "RAN b210: no USRP B210 on USB (looked for $B210_USB_IDS in /sys/bus/usb/devices).
Connect it (USB 3), pass it through to the VM if this is a VM, and check with: lsusb | grep -i ettus
Or run again with --ran zmq for the simulated radio."
    local speed
    speed=$(cat "$dev/speed" 2>/dev/null || echo "?")
    ok "USRP B2xx on USB ($found, $speed Mbit/s)"
    [ "$speed" = "?" ] || [ "$speed" -ge 5000 ] || warn "the B210 is on a USB 2 link ($speed Mbit/s): 5 MHz may work, more bandwidth will not"
}

preflight() {
    say "Preflight checks"
    local release
    # Linux Mint names its own release in VERSION_ID; UBUNTU_CODENAME names
    # the Ubuntu base it is built on, which is what matters here.
    local codename pretty
    codename=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
    pretty=$(. /etc/os-release && echo "$PRETTY_NAME")
    case "$codename" in
        jammy) release=22.04 ;;
        noble) release=24.04 ;;
        *) fail "Ubuntu 22.04 or 24.04 (or Linux Mint 21.x / 22.x) is required (Kubernetes $K8S_VERSION needs cgroup v2 and containerd 2.x); this is $pretty" ;;
    esac
    if [[ $pretty == Ubuntu* ]]; then
        ok "Ubuntu $release"
    else
        ok "$pretty (built on Ubuntu $release)"
    fi
    check_hardware
    ip -4 -o addr show | grep -qw "$VM_IP" || fail "no interface has $VM_IP: $(ip -4 -br addr)"
    ok "$VM_IP is on this machine"
    [ "$RAN_MODE" != b210 ] || check_b210_usb
    local url code
    for url in https://github.com https://pkgs.k8s.io https://download.docker.com https://quay.io/v2/ https://nexus3.o-ran-sc.org:10002/v2/ \
               https://nexus3.o-ran-sc.org:10004/v2/ https://registry-1.docker.io/v2/ https://get.helm.sh; do
        code=$(curl -s -o /dev/null -m 20 -w '%{http_code}' "$url" || true)
        [ "$code" != "000" ] || fail "cannot reach $url (internet access or DNS)"
    done
    ok "internet: GitHub, pkgs.k8s.io, download.docker.com, quay.io, O-RAN SC registries, Docker Hub, get.helm.sh"
}

# ---------------------------------------------------------------- steps
step_packages() {
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
        git curl jq ca-certificates gnupg openssl conntrack open-vm-tools
    ok "base packages installed"
}

step_clone_repo() {
    if [ -d "$REPO_DIR/.git" ]; then
        local remote
        remote=$(git -C "$REPO_DIR" remote get-url origin)
        [ "$remote" = "$REPO_URL" ] || fail "$REPO_DIR is a clone of $remote, not $REPO_URL"
        [ "$(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD)" = "$BRANCH" ] \
            || fail "$REPO_DIR is on branch $(git -C "$REPO_DIR" rev-parse --abbrev-ref HEAD), not $BRANCH"
        update_clone
    else
        [ ! -e "$REPO_DIR" ] || fail "$REPO_DIR exists and is not a git clone"
        git clone -b "$BRANCH" "$REPO_URL" "$REPO_DIR"
    fi
    local f
    for f in deploy/k8s-oran/00-node/install-kubernetes.sh deploy/k8s-oran/00-node/kubeadm-config.yaml \
             deploy/k8s-oran/scripts/build-images.sh deploy/k8s-oran/images/hw-python/Dockerfile \
             deploy/k8s-oran/10-5g/srsran-du.yaml deploy/k8s-oran/10-5g/srsran-du-b210.yaml \
             deploy/k8s/images/srsran/Dockerfile; do
        [ -f "$REPO_DIR/$f" ] || fail "$f is missing on branch $BRANCH: commit and push deploy/k8s-oran first"
    done
    grep -q 'ARG ENABLE_ZEROMQ' "$REPO_DIR/deploy/k8s/images/srsran/Dockerfile" \
        || fail "deploy/k8s/images/srsran/Dockerfile on $BRANCH has no ENABLE_ZEROMQ build arg"
    chmod +x "$REPO_DIR"/deploy/k8s/scripts/*.sh "$REPO_DIR"/deploy/k8s/images/common/render.sh \
             "$REPO_DIR"/deploy/k8s/images/sensor/entrypoint.sh \
             "$REPO_DIR"/deploy/k8s-oran/00-node/*.sh "$REPO_DIR"/deploy/k8s-oran/scripts/*.sh
    check_same_installer
    ok "repository at $(git -C "$REPO_DIR" log -1 --format='%h %s')"
}

step_clone_ricdep() {
    [ -d "$RICDEP_DIR/.git" ] || git clone "$RIC_DEP_URL" "$RICDEP_DIR"
    git -C "$RICDEP_DIR" checkout -q "$RIC_DEP_COMMIT"
    [[ $(git -C "$RICDEP_DIR" rev-parse HEAD) == ${RIC_DEP_COMMIT}* ]] || fail "ric-dep is not at $RIC_DEP_COMMIT"
    [ -f "$RICDEP_DIR/RECIPE_EXAMPLE/example_recipe_oran_m_release.yaml" ] || fail "M recipe missing in ric-dep"
    ok "ric-dep at $(git -C "$RICDEP_DIR" log -1 --format='%h %ci')"
}

step_kubernetes() {
    local ks="$REPO_DIR/deploy/k8s-oran/00-node/install-kubernetes.sh" want
    for want in "K8S_VERSION:-$K8S_VERSION" "CILIUM_VERSION:-$CILIUM_VERSION" "CONTAINERD_VERSION:-$CONTAINERD_VERSION"; do
        grep -qF "\${$want}" "$ks" || fail "$ks does not match this install-oran.sh (expected default \${$want}); update the clone: git -C $REPO_DIR pull --ff-only"
    done
    note "running deploy/k8s-oran/00-node/install-kubernetes.sh (Kubernetes $K8S_VERSION, Docker $DOCKER_VERSION, containerd $CONTAINERD_VERSION)"
    VM_IP="$VM_IP" K8S_VERSION="$K8S_VERSION" DOCKER_VERSION="$DOCKER_VERSION" \
        CONTAINERD_VERSION="$CONTAINERD_VERSION" HELM_VERSION="$HELM_VERSION" CILIUM_VERSION="$CILIUM_VERSION" \
        bash "$REPO_DIR/deploy/k8s-oran/00-node/install-kubernetes.sh" \
        || fail "install-kubernetes.sh failed (its last lines are above)"
    retry 300 10 bash -c "kubectl get nodes --no-headers | grep -qw Ready" \
        || fail "the node is not Ready:
$(kubectl get nodes 2>&1)"
    local v c
    v=$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}')
    [ "$v" = "v$K8S_VERSION" ] || fail "kubelet is $v, expected v$K8S_VERSION"
    c=$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.containerRuntimeVersion}')
    [ "$c" = "containerd://$CONTAINERD_VERSION" ] || fail "container runtime is $c, expected containerd://$CONTAINERD_VERSION"
    sudo docker version --format '{{.Server.Version}}' | grep -qx "$DOCKER_VERSION" \
        || fail "Docker is $(sudo docker version --format '{{.Server.Version}}' 2>&1), expected $DOCKER_VERSION"
    sudo grep -q 'SystemdCgroup = true' /etc/containerd/config.toml || fail "containerd SystemdCgroup is not true"
    kubectl -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}' \
        | grep -q ":v$CILIUM_VERSION@\|:v$CILIUM_VERSION\$" || fail "Cilium is not $CILIUM_VERSION: $(kubectl -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}' 2>&1)"
    cilium status --wait --wait-duration 5m >/dev/null 2>&1 || fail "cilium status is not OK:
$(cilium status 2>&1 | tail -30)"
    cilium config view 2>/dev/null | grep -Eq '^enable-sctp[[:space:]]+true' || fail "SCTP is not enabled in Cilium (enable-sctp)"
    kubectl -n kube-system rollout status deploy/hubble-relay --timeout=300s >/dev/null 2>&1 \
        || fail "Hubble Relay is not running:
$(kubectl -n kube-system get pods -l k8s-app=hubble-relay 2>&1)"
    sudo helm version --short | grep -q "^v${HELM_VERSION}" || fail "Helm $HELM_VERSION not installed: $(sudo helm version --short 2>&1)"
    kubectl get storageclass local-path -o jsonpath='{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}' \
        | grep -qx true || fail "local-path is not the default StorageClass"
    kubectl get nodes -L xtrust6g-node --no-headers | grep -qw penm || fail "node label xtrust6g-node=penm missing"
    lsmod | grep -qw sctp || fail "sctp kernel module not loaded"
    wait_namespace kube-system 300
    note "watching kube-system for 3 min for restarts (a cgroup driver mismatch shows up as restarts)"
    local before after
    before=$(restart_total)
    sleep 180
    after=$(restart_total)
    [ "$after" -le "$before" ] || fail "kube-system containers restarted $((after - before)) times in 3 min:
$(kubectl get pods -n kube-system 2>&1)"
    ok "node Ready: kubelet $v, $c, Docker $DOCKER_VERSION, Cilium $CILIUM_VERSION (SCTP, Hubble Relay), Helm $HELM_VERSION, default StorageClass, label, kube-system stable"
}

restart_total() {
    kubectl get pods -n kube-system -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.restartCount}{"\n"}{end}{end}' \
        | awk '{s+=$1} END {print s+0}'
}

step_namespaces() {
    kubectl apply -f "$REPO_DIR/deploy/k8s/01-cluster/namespaces.yaml"
    for ns in team-5g team-penm; do
        [ "$(kubectl get ns "$ns" -o jsonpath='{.metadata.labels.xtrust6g-node}')" = penm ] \
            || fail "namespace $ns has no label xtrust6g-node=penm"
    done
    kubectl apply -f "$REPO_DIR/deploy/k8s/01-cluster/placement-policy.yaml"
    # The policy must refuse a pod without the node selector. The binding can
    # take a few seconds to become active; a server-side dry run stores nothing.
    local out
    if ! retry 60 5 bash -c "! kubectl -n team-5g run placement-policy-test --image=registry.k8s.io/pause:3.10 \
            --restart=Never --dry-run=server >/dev/null 2>&1"; then
        out=$(kubectl -n team-5g run placement-policy-test --image=registry.k8s.io/pause:3.10 --restart=Never --dry-run=server 2>&1)
        fail "the placement policy did not refuse a pod without nodeSelector xtrust6g-node=penm in team-5g:
$out"
    fi
    out=$(kubectl -n team-5g run placement-policy-test --image=registry.k8s.io/pause:3.10 --restart=Never --dry-run=server 2>&1 || true)
    grep -q "require-team-node-selector" <<<"$out" \
        || fail "a pod without the node selector was refused, but not by require-team-node-selector:
$out"
    kubectl -n team-5g run placement-policy-test --image=registry.k8s.io/pause:3.10 --restart=Never --dry-run=server \
        --overrides='{"spec":{"nodeSelector":{"xtrust6g-node":"penm"}}}' >/dev/null 2>&1 \
        || fail "the placement policy refused a pod that has nodeSelector xtrust6g-node=penm:
$(kubectl -n team-5g run placement-policy-test --image=registry.k8s.io/pause:3.10 --restart=Never --dry-run=server \
        --overrides='{"spec":{"nodeSelector":{"xtrust6g-node":"penm"}}}' 2>&1)"
    ok "team-5g and team-penm; placement policy refuses pods without the node selector"
}

step_ric_platform() {
    local tmpl_log="$STATE_DIR/ric-common-templates.log"
    note "chartmuseum (servecm) + ric-common templates; its output: $tmpl_log"
    # servecm keeps running in the background with this output: give it its
    # own file so it neither holds the log pipe nor fills the main log.
    sudo bash -c "cd '$RICDEP_DIR/bin' && ./install_common_templates_to_helm.sh" >"$tmpl_log" 2>&1 \
        || { tail -20 "$tmpl_log"; fail "install_common_templates_to_helm.sh failed (see $tmpl_log)"; }
    sudo helm search repo local/ric-common | grep -q ric-common \
        || { tail -20 "$tmpl_log"; fail "local/ric-common not in Helm's local repository"; }
    ok "local/ric-common in the chart repository on :8879"

    if sudo helm list -A -q | grep -q '^r4-'; then
        [ -f "$RIC_MARKER" ] || fail "RIC releases (r4-*) exist that this script did not install:
$(sudo helm list -A 2>&1 | grep -E '^NAME|r4-')
They are left alone. To replace them with this script's RIC, remove them yourself
(cd $RICDEP_DIR/bin && sudo ./uninstall), or, if this script did install them
on this machine before it kept a record, mark them: touch $RIC_MARKER"
        warn "RIC releases from an earlier run of this script found: removing them with ric-dep's bin/uninstall"
        sudo bash -c "cd '$RICDEP_DIR/bin' && ./uninstall" || warn "bin/uninstall exited non-zero"
        retry 300 10 bash -c "! kubectl get ns ricplt >/dev/null 2>&1" || warn "namespace ricplt still terminating"
    fi
    touch "$RIC_MARKER"
    sudo bash -c "cd '$RICDEP_DIR/bin' && ./install -f $RIC_RECIPE" \
        || warn "bin/install exited non-zero; checking the pods"
    wait_namespace ricplt 1500
    wait_namespace ricinfra 600
    # The CU and DU reach e2term on this Service's ClusterIP, port 36422
    # (10-5g/srsran-*.yaml), not on its NodePort: the NodePort rewrites their
    # source address to the node's.
    local port proto
    port=$(kubectl -n ricplt get svc service-ricplt-e2term-sctp-alpha -o jsonpath='{.spec.ports[0].port}')
    proto=$(kubectl -n ricplt get svc service-ricplt-e2term-sctp-alpha -o jsonpath='{.spec.ports[0].protocol}')
    [ "$port" = 36422 ] && [ "$proto" = SCTP ] || fail "e2term SCTP Service is $proto port $port, expected SCTP 36422"
    ok "RIC platform running; e2term Service on SCTP 36422 (ClusterIP)"
}

missing_images() {   # the images of this RAN mode that are not in containerd
    local img list
    list=$(sudo ctr -n k8s.io images ls -q)
    for img in $(images_for_mode); do
        grep -qx "docker.io/library/$img" <<<"$list" || echo "$img"
    done
}

step_images() {
    local wanted=() img names=() missing
    mapfile -t wanted < <(images_for_mode)
    if [ -f "$IMAGES_MISSING_ONLY" ]; then
        # After a RAN switch: build only what this mode lacks (srsUE for ZMQ).
        mapfile -t wanted < <(missing_images)
        [ ${#wanted[@]} -gt 0 ] || note "RAN $RAN_MODE: all its images are already in containerd"
    fi
    for img in "${wanted[@]}"; do names+=("${IMAGE_BUILD[$img]}"); done
    if [ ${#names[@]} -gt 0 ]; then
        note "building ${#names[@]} images (${names[*]}): this takes hours when srsRAN is among them"
        VM_IP="$VM_IP" bash "$REPO_DIR/deploy/k8s-oran/scripts/build-images.sh" "${names[@]}"
    fi
    missing=$(missing_images | xargs)
    [ -z "$missing" ] || fail "not in containerd after the build: $missing"
    rm -f "$IMAGES_MISSING_ONLY"
    ok "all $(images_for_mode | wc -l) images of RAN $RAN_MODE in containerd"
}

step_secrets() {
    note "secret output goes to $CRED_FILE (mode 600), not to the log"
    (umask 077; touch "$CRED_FILE")
    chmod 600 "$CRED_FILE"
    {
        echo "=== $(date -Is) create-secrets.sh (O-RAN testbed, $VM_IP)"
        bash "$REPO_DIR/deploy/k8s/scripts/create-secrets.sh"
    } >>"$CRED_FILE" 2>&1 || fail "create-secrets.sh failed; its output is in $CRED_FILE"
    # create-secrets.sh leaves the generated home-network private keys in a
    # temporary folder; they are in the Secret now.
    local d
    for d in $(sed -n 's/.*generating new home-network keys in \(\/tmp\/[^ ]*\).*/\1/p' "$CRED_FILE"); do
        rm -rf "$d"
    done
    kubectl -n team-5g get secret open5gs-hnet open5gs-webui-admin >/dev/null || fail "Open5GS Secrets missing"
    kubectl -n team-penm get secret penm-secrets >/dev/null || fail "penm-secrets missing"
    ok "Secrets created; passwords in $CRED_FILE"
}

smf_pfcp_ok() { log_has team-5g open5gs-smf "PFCP associated"; }

step_core() {
    local d="$REPO_DIR/deploy/k8s/10-5g"
    kubectl apply -f "$d/open5gs-config.yaml" -f "$d/mongodb-webui.yaml"
    rollout team-5g statefulset/open5gs-mongodb 600
    kubectl apply -f "$d/open5gs-nfs.yaml"
    local dep
    for dep in $(kubectl -n team-5g get deploy -o name | grep '/open5gs-'); do
        rollout team-5g "$dep" 600
    done
    ok "Open5GS pods ready"
    retry 120 5 smf_pfcp_ok || fail "the SMF never logged \"PFCP associated\" with the UPF:
$(kubectl -n team-5g logs deploy/open5gs-smf --tail=20 2>&1)"
    ok "SMF associated with the UPF"
    kubectl -n team-5g exec deploy/open5gs-upf -- ping -c2 -W3 8.8.8.8 >/dev/null \
        || fail "the UPF cannot ping 8.8.8.8 (VM internet or UPF NAT)"
    ok "UPF reaches 8.8.8.8"
}

subscriber_count() {
    kubectl -n team-5g exec open5gs-mongodb-0 -- mongosh open5gs --quiet \
        --eval "db.subscribers.countDocuments({imsi: '$SRSUE_IMSI'})" | tr -dc 0-9
}

step_subscriber() {
    if [ "$RAN_MODE" = b210 ]; then
        note "RAN b210: no srsUE subscriber; add your SIMs in the Open5GS WebUI (http://$VM_IP:30999)"
        return 0
    fi
    bash "$REPO_DIR/deploy/k8s-oran/scripts/add-srsue-subscriber.sh"
    [ "$(subscriber_count)" = 1 ] || fail "subscriber $SRSUE_IMSI not exactly once in MongoDB"
    ok "subscriber $SRSUE_IMSI present"
}

e2_nodes_json() {
    port_forward ricplt service-ricplt-e2mgr-http 13800 3800 || return 1
    local out rc=0
    out=$(curl -sf -m 10 localhost:13800/v1/nodeb/states) || rc=1
    port_forward_stop
    [ $rc = 0 ] && echo "$out"
}

e2_connected_names() {   # prints the inventory names of the CONNECTED E2 nodes
    local states names name status
    states=$(e2_nodes_json) || return 0
    names=$(jq -r '.[].inventoryName' <<<"$states" 2>/dev/null || true)
    port_forward ricplt service-ricplt-e2mgr-http 13800 3800 || return 0
    for name in $names; do
        status=$(curl -sf -m 10 "localhost:13800/v1/nodeb/$name" | jq -r '.connectionStatus // empty' 2>/dev/null || true)
        [ "$status" = CONNECTED ] && echo "$name"
    done
    port_forward_stop
}

e2_connected_count() { e2_connected_names | grep -c . || true; }

remove_ran_objects() {   # remove_ran_objects <mode>: delete that mode's RAN objects; 0 if any existed
    local objs=() o existed=1
    if [ "$1" = zmq ]; then objs=("${ZMQ_RAN_OBJECTS[@]}"); else objs=("${B210_RAN_OBJECTS[@]}"); fi
    for o in "${objs[@]}"; do
        if kubectl -n team-5g get "$o" >/dev/null 2>&1; then
            existed=0
            kubectl -n team-5g delete "$o" --wait=true --timeout=120s
        fi
    done
    if [ $existed = 0 ]; then
        local selector="app=srsran-du-b210"
        [ "$1" = zmq ] && selector="app in (srsue,srsran-du)"
        retry 180 5 bash -c "[ -z \"\$(kubectl -n team-5g get pods -l '$selector' --no-headers 2>/dev/null)\" ]" \
            || warn "the $1 RAN pods are still terminating"
        ok "removed the $1 RAN objects: ${objs[*]}"
    fi
    return $existed
}

e2_wait_connected() {   # e2_wait_connected <seconds>: prints the CONNECTED count at the end
    local n=0 end=$((SECONDS + $1))
    while [ $SECONDS -lt $end ]; do
        n=$(e2_connected_count)
        [ "$n" -ge 3 ] && break
        sleep 15
    done
    echo "$n"
}

# e2mgr rejects an E2 Setup from a node that disconnected less than 10 s ago
# ("nodeB entity disconnection in progress", E2 Setup Failure, TimeToWait 60 s;
# e2mgr's e2_setup_request_notification_handler.go), and srsRAN does not retry.
# A rollout restart brings the new pod up within those 10 s, so RAN pods are
# restarted by stopping them, waiting, and starting them again.
E2_RECONNECT_WAIT=15

restart_e2_pod() {   # restart_e2_pod <deployment> (label app=<deployment>, team-5g)
    kubectl -n team-5g scale "deploy/$1" --replicas=0
    kubectl -n team-5g wait --for=delete pod -l "app=$1" --timeout=180s >/dev/null 2>&1 || true
    sleep "$E2_RECONNECT_WAIT"
    kubectl -n team-5g scale "deploy/$1" --replicas=1
    rollout team-5g "deploy/$1" 600
}

# restart_du_pods <du deployment>: the DU, and in ZMQ mode srsUE with it.
# The ZMQ DU and srsUE each resolve the other's pod IP once, at start-up (the
# DU connects to srsUE:2001, srsUE to the DU:2000). Restarting one of them
# leaves the other on a stale IP and the radio link dead, so both are stopped
# together and started together (each waits until the other's name resolves).
restart_du_pods() {
    if [ "$1" != srsran-du ]; then restart_e2_pod "$1"; return; fi
    kubectl -n team-5g scale deploy/srsue deploy/srsran-du --replicas=0
    kubectl -n team-5g wait --for=delete pod -l app=srsue --timeout=180s >/dev/null 2>&1 || true
    kubectl -n team-5g wait --for=delete pod -l app=srsran-du --timeout=180s >/dev/null 2>&1 || true
    sleep "$E2_RECONNECT_WAIT"
    kubectl -n team-5g scale deploy/srsran-du deploy/srsue --replicas=1
    rollout team-5g deploy/srsran-du 600
    rollout team-5g deploy/srsue 600
}

restart_ran_pods() {   # restart_ran_pods <du deployment>: CU first, then the DU (and srsUE) on it
    restart_e2_pod srsran-cu
    restart_du_pods "$1"
}

step_ran() {
    local d="$REPO_DIR/deploy/k8s-oran/10-5g" other du switched=0
    if [ "$RAN_MODE" = b210 ]; then other=zmq du=srsran-du-b210; else other=b210 du=srsran-du; fi
    # Only the other mode's objects, by name; nothing else in team-5g is touched.
    remove_ran_objects "$other" && switched=1
    local cu_existed=0
    kubectl -n team-5g get deploy/srsran-cu >/dev/null 2>&1 && cu_existed=1
    kubectl apply -f "$d/srsran-cu.yaml"
    # A switch is also seen from the saved DEPLOYED_RAN, so a run that failed
    # after removing the other mode's objects still restarts the CU next time.
    if [ -n "$DEPLOYED_RAN" ] && [ "$DEPLOYED_RAN" != "$RAN_MODE" ]; then switched=1; fi
    local du_existed=0
    kubectl -n team-5g get "deploy/$du" >/dev/null 2>&1 && du_existed=1
    if [ $switched = 1 ] && [ $cu_existed = 1 ]; then
        note "restarting the CU so the new DU sets up F1 and E2 with a clean CU (stop, ${E2_RECONNECT_WAIT} s, start)"
        restart_e2_pod srsran-cu
    fi
    rollout team-5g deploy/srsran-cu 600
    if [ $switched = 1 ] && [ $du_existed = 1 ]; then
        # this mode's DU is left from a failed run: it must reconnect to the restarted CU
        restart_du_pods "$du"
    fi
    if [ "$RAN_MODE" = b210 ]; then
        kubectl apply -f "$d/srsran-du-b210.yaml"
        rollout team-5g deploy/srsran-du-b210 600
        ok "CU and B210 DU pods running"
        sleep 30   # UHD finds the device and loads the FPGA image in the first seconds
        if kubectl -n team-5g logs deploy/srsran-du-b210 2>/dev/null | grep -Eqi 'uhd error|no devices found|RuntimeError'; then
            problem "the B210 DU logged a UHD error: $(kubectl -n team-5g logs deploy/srsran-du-b210 2>/dev/null | grep -Ei 'uhd error|no devices found|RuntimeError' | head -3 | tr '\n' ' ')"
        fi
    else
        kubectl apply -f "$d/srsran-du.yaml" -f "$d/srsue.yaml"
        rollout team-5g deploy/srsran-du 600
        rollout team-5g deploy/srsue 600
        ok "CU, DU and srsUE pods running"
    fi
    DEPLOYED_RAN=$RAN_MODE
    save_config

    # End-to-end checks from here on: recorded, not fatal.
    if retry 180 5 log_has team-5g open5gs-amf "gNB-N2 accepted"; then
        ok "AMF accepted the gNB (NG Setup)"
    else
        problem "NG Setup: the AMF did not log \"gNB-N2 accepted\" within 3 min (kubectl -n team-5g logs deploy/srsran-cu)"
    fi
    if retry 180 5 bash -c "kubectl -n team-5g logs deploy/srsran-cu 2>/dev/null | grep -Ei 'f1 ?setup' >/dev/null"; then
        ok "the CU logged F1 Setup"
    else
        problem "F1 Setup: no \"F1 Setup\" in the CU log within 3 min (kubectl -n team-5g logs deploy/srsran-du)"
    fi
    local n cu_nodes
    n=$(e2_wait_connected 240)
    cu_nodes=$(e2_connected_names | grep -vc '^gnbd_' || true)
    # srsRAN does not retry an aborted or refused E2 Setup (the CU started
    # before the RIC after a reboot; e2mgr's 10 s rule after a quick restart):
    # restart the missing side once, stopped for E2_RECONNECT_WAIT seconds.
    if [ "$n" -lt 3 ] && [ "$cu_nodes" -lt 2 ]; then
        note "only $cu_nodes CU E2 node(s) CONNECTED: restarting the CU and the DU once"
        restart_ran_pods "$du"
        n=$(e2_wait_connected 240)
    elif [ "$n" -lt 3 ]; then
        note "the DU's E2 node is not CONNECTED: restarting the DU once"
        restart_du_pods "$du"
        n=$(e2_wait_connected 240)
    fi
    if [ "$n" -ge 3 ]; then ok "e2mgr: $n E2 nodes CONNECTED (DU, CU-CP, CU-UP)"
    else problem "E2: only $n of 3 E2 nodes CONNECTED in e2mgr after 4 min (DU/CU logs, e2term log in ricplt)"; fi
    # The DU's node among the CONNECTED ones (a removed DU may still be listed, disconnected)
    local states
    DU_E2_NODE=$(e2_connected_names | grep '^gnbd_' || true)
    if [ "$(wc -w <<<"$DU_E2_NODE")" = 1 ]; then
        ok "DU E2 node: $DU_E2_NODE"
    else
        states=$(e2_nodes_json || true)
        problem "could not pick the DU's E2 node (CONNECTED names starting gnbd_: '${DU_E2_NODE}'); the KPM xApp will not start. All: $(jq -c '[.[].inventoryName]' <<<"${states:-[]}" 2>/dev/null || true)"
        DU_E2_NODE=""
    fi
    save_config
}

ue_ip() {
    kubectl -n team-5g exec deploy/srsue -- ip netns exec ue1 ip -4 -o addr show tun_srsue 2>/dev/null \
        | awk '{print $4}' | cut -d/ -f1
}

ue_has_ip() { [[ $(ue_ip) == 10.45.* ]]; }

step_e2e_ue() {
    if [ "$RAN_MODE" = b210 ]; then
        note "RAN b210: no srsUE; test with a phone (SIM added in the WebUI)"
        return 0
    fi
    if ! retry 240 5 ue_has_ip; then
        problem "srsUE has no 10.45.x.x address on tun_srsue after 4 min (kubectl -n team-5g logs deploy/srsue)"
        return 0
    fi
    ok "srsUE PDU session, IP $(ue_ip)"
    kubectl -n team-5g exec deploy/srsue -- ip netns exec ue1 ip route replace default dev tun_srsue \
        || { problem "could not set the default route in netns ue1"; return 0; }
    local target
    for target in 10.45.0.1 8.8.8.8; do
        if kubectl -n team-5g exec deploy/srsue -- ip netns exec ue1 ping -c5 -W3 "$target" >/dev/null 2>&1; then
            ok "srsUE pings $target"
        else
            problem "srsUE cannot ping $target (F1-U remap, see guide step 12; or UPF NAT)"
        fi
    done
}

step_penm() {
    local p="$REPO_DIR/deploy/k8s/20-penm"
    sed -i -E "s#(https?|wss?)://[0-9]+(\.[0-9]+){3}:#\1://$VM_IP:#g" "$p/settings.yaml"
    grep -q "//$VM_IP:30555" "$p/settings.yaml" || fail "could not set $VM_IP in $p/settings.yaml"
    ok "settings.yaml uses $VM_IP (edited in the clone)"
    kubectl apply -f "$p/settings.yaml" -f "$p/postgres.yaml"
    rollout team-penm statefulset/penm-postgres 600
    kubectl apply -f "$p/backend.yaml" -f "$p/frontend.yaml"
    rollout team-penm deploy/penm-backend 600
    rollout team-penm deploy/penm-frontend 600
    kubectl apply -f "$p/sensor-rbac.yaml"
    kubectl apply -f "$REPO_DIR/deploy/k8s-oran/20-penm/sensor-rbac-ric.yaml"
    kubectl apply -f "$REPO_DIR/deploy/k8s-oran/20-penm/penm-sensor.yaml"
    rollout team-penm deploy/penm-sensor 600
    local sql="SELECT add_retention_policy('flow_statistics', INTERVAL '24 hours', if_not_exists => true);"
    retry 300 10 kubectl -n team-penm exec penm-postgres-0 -- psql -U postgres -d network_analyzer -c "$sql" \
        || fail "could not add the 24 h retention policy on flow_statistics (table missing? backend log)"
    ok "24 h retention on flow_statistics"
    retry 120 5 bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' http://$VM_IP:30080/)\" = 200 ]" \
        || fail "http://$VM_IP:30080/ does not answer 200"
    ok "PENM UI at http://$VM_IP:30080"
}

hw_python_pod() {   # the Running, not terminating hw-python pod on the patched image
    kubectl -n ricxapp get pods -o jsonpath='{range .items[*]}{.metadata.name} {.spec.containers[0].image} {.status.phase} {.metadata.deletionTimestamp}{"\n"}{end}' \
        | awk -v img="$HW_PYTHON_IMAGE" 'index($2, img) && $3 == "Running" && $4 == "" {print $1; exit}'
}
hw_python_running() { [ -n "$(hw_python_pod)" ]; }

step_hw_python() {
    # The patched image is built in "images"; installs from before it existed build it here.
    if ! sudo ctr -n k8s.io images ls -q | grep -qx "docker.io/library/$HW_PYTHON_IMAGE"; then
        note "building $HW_PYTHON_IMAGE (O-RAN SC hw-python 1.1.1, start-up patched)"
        bash "$REPO_DIR/deploy/k8s-oran/scripts/build-images.sh" hw-python
    fi
    sudo env HW_IMAGE="$HW_PYTHON_IMAGE" HW_CHART_VERSION="$HW_PYTHON_CHART_VERSION" \
         CM_IMAGE="$CHARTMUSEUM_IMAGE" \
         APPMGR_URL="$APPMGR_URL" APPMGR_COMMIT="$APPMGR_COMMIT" \
         DMS_DOCKERFILE="$REPO_DIR/deploy/k8s-oran/images/dms-cli/Dockerfile" \
         HW_URL="$HW_PYTHON_URL" HW_COMMIT="$HW_PYTHON_COMMIT" \
         bash -Eeuo pipefail -s <<'ROOT'
export HOME=/root
mkdir -p /root/charts
if ! docker inspect -f '{{.State.Running}}' xapp-charts 2>/dev/null | grep -qx true; then
    docker run --rm -u 0 -d --name xapp-charts -p 8090:8080 \
        -e DEBUG=1 -e STORAGE=local -e STORAGE_LOCAL_ROOTDIR=/charts \
        -v /root/charts:/charts "$CM_IMAGE"
fi
for i in $(seq 30); do curl -sf localhost:8090/health >/dev/null && break; sleep 2; done
curl -sf localhost:8090/health >/dev/null || { echo "chartmuseum on :8090 not healthy" >&2; exit 1; }

[ -d /root/appmgr/.git ] || git clone "$APPMGR_URL" /root/appmgr
git -C /root/appmgr checkout -q "$APPMGR_COMMIT"
DMS_IMAGE="dms-cli:$APPMGR_COMMIT"
if ! docker image inspect "$DMS_IMAGE" >/dev/null 2>&1; then
    docker build -t "$DMS_IMAGE" -f "$DMS_DOCKERFILE" /root/appmgr/xapp_orchestrater/dev/xapp_onboarder
fi
# dms_cli pins 2020 packages (Flask 1.1.1, PyYAML 5.3) that need Python 3.8:
# it runs in its own container, with the host's helm and kubeconfig.
dms_cli() {
    docker run --rm --network host \
        -v /usr/local/bin/helm:/usr/local/bin/helm:ro \
        -v /etc/kubernetes/admin.conf:/root/.kube/config:ro \
        -v "$PWD":/work -w /work \
        -e CHART_REPO_URL=http://127.0.0.1:8090 \
        "$DMS_IMAGE" "$@"
}

[ -d /root/hw-python/.git ] || git clone "$HW_URL" /root/hw-python
git -C /root/hw-python checkout -q "$HW_COMMIT"
cd /root/hw-python/init
# The locally built, patched image (containerd: docker.io/library/<name>:<tag>;
# the chart's pull policy is IfNotPresent, so nothing is pulled).
jq --arg n "library/${HW_IMAGE%%:*}" --arg t "${HW_IMAGE##*:}" --arg v "$HW_CHART_VERSION" \
   '.version = $v | .containers[0].image.registry = "docker.io"
    | .containers[0].image.name = $n | .containers[0].image.tag = $t' \
   config-file.json > config-file-penm.json

if curl -sf "localhost:8090/api/charts/hw-python/$HW_CHART_VERSION" >/dev/null; then
    echo "chart hw-python $HW_CHART_VERSION already in chartmuseum"
else
    dms_cli onboard config-file-penm.json schema.json
fi
curl -sf "localhost:8090/api/charts/hw-python/$HW_CHART_VERSION" >/dev/null \
    || { echo "chart hw-python $HW_CHART_VERSION not in chartmuseum after onboard" >&2; exit 1; }
release_chart() { helm -n ricxapp list -o json | jq -r '.[] | select(.name == "hw-python") | .chart'; }
current=$(release_chart)
if [ "$current" = "hw-python-$HW_CHART_VERSION" ]; then
    echo "hw-python $HW_CHART_VERSION already installed in ricxapp"
else
    if [ -n "$current" ]; then
        # Our own earlier release (upstream image, chart 1.0.0): replaced, nothing else.
        echo "replacing release hw-python ($current) with chart $HW_CHART_VERSION"
        helm -n ricxapp uninstall hw-python --wait
    fi
    dms_cli install hw-python "$HW_CHART_VERSION" ricxapp
fi
[ "$(release_chart)" = "hw-python-$HW_CHART_VERSION" ] \
    || { echo "helm has no hw-python $HW_CHART_VERSION release in ricxapp" >&2; exit 1; }
ROOT
    # hw-python has no HTTP server (its health check is an RMR message), so the
    # check is: the patched pod runs and its start-up raised nothing for 60 s.
    local pod="" restarts
    retry 300 10 hw_python_running \
        || fail "no Running hw-python pod with image $HW_PYTHON_IMAGE after 5 min:
$(kubectl -n ricxapp get pods 2>&1)"
    pod=$(hw_python_pod)
    sleep 60
    restarts=$(kubectl -n ricxapp get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null || echo "?")
    if kubectl -n ricxapp logs "$pod" 2>/dev/null | grep -q Traceback || [ "$restarts" != 0 ]; then
        fail "hw-python ($pod) failed at start-up (restarts: $restarts):
$(kubectl -n ricxapp logs "$pod" 2>&1 | grep -v 'RMR \[INFO\] sends' | tail -25)"
    fi
    ok "hw-python ($HW_PYTHON_IMAGE) running, no error at start-up for 60 s ($pod)"
}

appmgr_knows_kpm() {
    port_forward ricplt service-ricplt-appmgr-http 18080 8080 || return 1
    local out
    out=$(curl -sf -m 10 localhost:18080/ric/v1/xapps || true)
    port_forward_stop
    jq -e '.[] | select(.name == "kpm-mon-xapp")' <<<"${out:-[]}" >/dev/null 2>&1
}

register_kpm() {
    port_forward ricplt service-ricplt-appmgr-http 18080 8080 || return 1
    local code
    code=$(curl -s -o /dev/null -m 30 -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
        --data @"$REPO_DIR/deploy/k8s-oran/30-xapps/kpm-mon-xapp-register.json" \
        localhost:18080/ric/v1/register)
    port_forward_stop
    [[ $code == 2* ]]
}

step_kpm_xapp() {
    kubectl apply -f "$REPO_DIR/deploy/k8s-oran/30-xapps/kpm-mon-xapp.yaml"
    if retry 30 5 appmgr_knows_kpm; then
        ok "kpm-mon-xapp already registered with appmgr"
    else
        retry 60 10 register_kpm || fail "POST /ric/v1/register to appmgr did not return 2xx"
        retry 60 5 appmgr_knows_kpm || fail "appmgr does not list kpm-mon-xapp after registering"
        ok "kpm-mon-xapp registered with appmgr"
    fi

    if [ -z "${DU_E2_NODE:-}" ]; then
        problem "KPM xApp not started: the DU's E2 node ID is unknown (step ran); set it with kubectl -n ricxapp set env deploy/kpm-mon-xapp E2_NODE_ID=... and scale to 1"
        return 0
    fi
    kubectl -n ricxapp set env deploy/kpm-mon-xapp "E2_NODE_ID=$DU_E2_NODE"
    kubectl -n ricxapp scale deploy/kpm-mon-xapp --replicas=1
    # A new pod, so it subscribes again (the DU may be a new one with the same node ID)
    kubectl -n ricxapp rollout restart deploy/kpm-mon-xapp
    if ! kubectl -n ricxapp rollout status deploy/kpm-mon-xapp --timeout=300s; then
        problem "kpm-mon-xapp pod not ready after 5 min (kubectl -n ricxapp logs deploy/kpm-mon-xapp)"
        return 0
    fi
    if retry 120 5 log_has ricxapp kpm-mon-xapp "Successfully subscribed"; then
        ok "KPM xApp subscribed to $DU_E2_NODE"
    else
        problem "KPM xApp did not subscribe within 2 min (xApp, submgr and rtmgr logs)"
        return 0
    fi
    if retry 120 5 log_has ricxapp kpm-mon-xapp "RIC Indication Received"; then
        ok "KPM xApp receives RIC Indications"
    else
        problem "KPM xApp subscribed but got no RIC Indication within 2 min"
    fi
}

# ---------------------------------------------------------------- report
final_report() {
    printf '\n\033[1;32m================ Finished ================\033[0m\n'
    if [ -s "$PROBLEMS_FILE" ]; then
        printf '\033[33mProblems (hardware below the requirements, end-to-end checks; the rest is deployed):\033[0m\n'
        sed 's/^/  - /' "$PROBLEMS_FILE"
        echo "Rerun a part after fixing it, e.g.: $0 --from e2e_ue"
    else
        echo "All checks passed, including the end-to-end ones."
    fi
    cat <<EOF

PENM UI:          http://$VM_IP:30080
Open5GS WebUI:    http://$VM_IP:30999
Passwords:        $CRED_FILE (mode 600)
Log:              $LOG
KPM xApp output:  kubectl -n ricxapp logs -f deploy/kpm-mon-xapp
PENM captures:    on demand; start one on the Monitoring page (admin)
EOF
    if [ "$RAN_MODE" = b210 ]; then
        cat <<EOF
RAN:              b210 (USRP B210; DU log: kubectl -n team-5g logs -f deploy/srsran-du-b210)
Phones/routers:   add each SIM in the WebUI (Subscriber, +): PLMN 99970, band 3, DL ARFCN 368500
EOF
    else
        cat <<EOF
RAN:              zmq (simulated radio)
Test the UE:      kubectl -n team-5g exec deploy/srsue -- ip netns exec ue1 ping 8.8.8.8
EOF
    fi
}

list_steps() {
    local s
    for s in "${STEPS[@]}"; do
        printf '  %-4s %-13s %s\n' "$(is_done "$s" && echo done || echo -)" "$s" "${STEP_TEXT[$s]}"
    done
}

usage() {
    sed -n '2,/^set -Eeuo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

# ---------------------------------------------------------------- main
main() {
    local from=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --list) mkdir -p "$STATE_DIR"; list_steps; exit 0 ;;
            --from) from=${2:?--from needs a step name}; shift ;;
            --accept-low-hardware) ACCEPT_LOW_HW=1 ;;
            --ran) RAN_FLAG=${2:?--ran needs zmq or b210}; shift
                   [[ $RAN_FLAG =~ ^(zmq|b210)$ ]] || { echo "--ran must be zmq or b210" >&2; exit 2; } ;;
            -h|--help) usage; exit 0 ;;
            *) echo "unknown option: $1 (--help)" >&2; exit 2 ;;
        esac
        shift
    done
    [ "$(id -u)" != 0 ] || { echo "run as your normal user (not root); it uses sudo itself" >&2; exit 2; }
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    [ -z "$from" ] || reset_from "$from"

    ask_inputs
    if [ "$RAN_MODE" = b210 ]; then
        STEP_TEXT[images]="Build the images (no srsUE) and load them into containerd (hours)"
        STEP_TEXT[subscriber]="(b210: none; SIMs are added in the WebUI)"
        STEP_TEXT[ran]="CU and B210 DU pods; NG/F1/E2 setup checks"
        STEP_TEXT[e2e_ue]="(b210: no srsUE; test with a phone)"
    fi
    echo "sudo is needed throughout; enter your password once:"
    sudo -v </dev/tty
    ( while true; do sudo -n true 2>/dev/null; sleep 50; done ) &
    KEEPALIVE_PID=$!
    trap cleanup EXIT

    exec > >(tee -a "$LOG") 2>&1
    trap on_error ERR
    echo "install-oran.sh started $(date -Is); VM_IP=$VM_IP REPO=$REPO_URL@$BRANCH RAN=$RAN_MODE"

    preflight
    if is_done clone_repo && [ -d "$REPO_DIR/.git" ]; then
        CURRENT_STEP=clone_repo
        say "clone_repo: update the existing clone"
        update_clone
        check_same_installer
    fi
    local s
    for s in "${STEPS[@]}"; do
        if is_done "$s"; then
            note "skip $s (done earlier)"
            continue
        fi
        CURRENT_STEP=$s
        [ -f "$PROBLEMS_FILE" ] && sed -i "/^\[$s\]/d" "$PROBLEMS_FILE"
        say "$s: ${STEP_TEXT[$s]}"
        STEP_LOG_START=$(wc -l < "$LOG")
        "step_$s"
        mark_done "$s"
    done
    CURRENT_STEP="report"
    final_report
}

main "$@"
