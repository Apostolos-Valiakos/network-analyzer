#!/bin/bash
#
# Builds the O-RAN testbed's images with Docker and loads them into
# containerd's k8s.io namespace (where the kubelet looks), as
# deploy/k8s/scripts/build-images.sh does for the B210 testbed. Run it on the
# VM, from anywhere inside the repository:
#
#   VM_IP=10.16.0.x deploy/k8s-oran/scripts/build-images.sh            # all
#   VM_IP=10.16.0.x deploy/k8s-oran/scripts/build-images.sh srsue kpm-mon-xapp
#
# VM_IP: the VM address the browser uses (baked into the PENM frontend).
#
# Images:
#   open5gs:2.7.6, open5gs-webui:2.7.6   deploy/k8s/images (unchanged)
#   srsran-cu:25.10-zmq                  CU 4bf1543936, ENABLE_ZEROMQ=ON
#   srsran-du:24.10-zmq                  DU 9d5dd742a7, ENABLE_ZEROMQ=ON
#   srsue:23.11                          srsRAN_4G release_23_11, ZMQ only
#   kpm-mon-xapp:621ade2                 srsran/oran-sc-ric 621ade2 + patch
#   penm-backend/-frontend/-sensor:local the repository (unchanged)
#
# The srsRAN builds take a long time and need several GB of disk each.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGES="$REPO/deploy/k8s/images"            # shared Dockerfiles + common/render.sh
ORAN_IMAGES="$REPO/deploy/k8s-oran/images"
VM_IP="${VM_IP:-}"

ORAN_SC_RIC_COMMIT="621ade26251f69a4ad079ba98bb708d8e5aeeb98"

load() {  # docker image -> containerd k8s.io namespace
    echo "== loading $1 into containerd"
    sudo docker save "$1" | sudo ctr -n k8s.io images import -
}

build_kpm_mon_xapp() {
    local work
    work=$(mktemp -d)
    git clone https://github.com/srsran/oran-sc-ric "$work/oran-sc-ric"
    git -C "$work/oran-sc-ric" checkout "$ORAN_SC_RIC_COMMIT"
    # 1. srsRAN's runner image, unchanged.
    sudo docker build -t python-xapp-runner:621ade2 \
        "$work/oran-sc-ric/ric/images/ric-plt-xapp-frame-py"
    # 2. kpm_mon_xapp.py on top, with the xAppBase address patch.
    cp "$ORAN_IMAGES/kpm-mon-xapp/xappbase-env.patch" "$work/oran-sc-ric/"
    sudo docker build -f "$ORAN_IMAGES/kpm-mon-xapp/Dockerfile" \
        --build-arg RUNNER=python-xapp-runner:621ade2 \
        -t kpm-mon-xapp:621ade2 "$work/oran-sc-ric"
    rm -rf "$work"
}

build() {
    case "$1" in
        open5gs)
            sudo docker build -f "$IMAGES/open5gs/Dockerfile" -t open5gs:2.7.6 "$IMAGES"
            load open5gs:2.7.6 ;;
        open5gs-webui)
            sudo docker build -f "$IMAGES/open5gs-webui/Dockerfile" -t open5gs-webui:2.7.6 "$IMAGES"
            load open5gs-webui:2.7.6 ;;
        srsran-cu-zmq)
            sudo docker build -f "$IMAGES/srsran/Dockerfile" \
                --build-arg SRSRAN_COMMIT=4bf1543936 --build-arg TARGET=srscu \
                --build-arg ENABLE_ZEROMQ=ON \
                -t srsran-cu:25.10-zmq "$IMAGES"
            load srsran-cu:25.10-zmq ;;
        srsran-du-zmq)
            sudo docker build -f "$IMAGES/srsran/Dockerfile" \
                --build-arg SRSRAN_COMMIT=9d5dd742a7 --build-arg TARGET=srsdu \
                --build-arg ENABLE_ZEROMQ=ON \
                -t srsran-du:24.10-zmq "$IMAGES"
            load srsran-du:24.10-zmq ;;
        srsue)
            sudo docker build -f "$ORAN_IMAGES/srsue/Dockerfile" -t srsue:23.11 "$IMAGES"
            load srsue:23.11 ;;
        kpm-mon-xapp)
            build_kpm_mon_xapp
            load kpm-mon-xapp:621ade2 ;;
        hw-python)
            # O-RAN SC's hw-python 1.1.1 with two start-up files patched (see its Dockerfile)
            sudo docker build -t hw-python-patched:1.1.1-p2 "$ORAN_IMAGES/hw-python"
            load hw-python-patched:1.1.1-p2 ;;
        penm-backend)
            sudo docker build -t penm-backend:local "$REPO/server"
            load penm-backend:local ;;
        penm-frontend)
            : "${VM_IP:?set VM_IP to the VM address the browser uses, e.g. VM_IP=10.16.0.90}"
            sudo docker build \
                --build-arg API_BASE_URL="http://$VM_IP:30555" \
                --build-arg WS_URL="ws://$VM_IP:5002" \
                -t penm-frontend:local "$REPO"
            load penm-frontend:local ;;
        penm-sensor)
            sudo docker build -f "$IMAGES/sensor/Dockerfile" -t penm-sensor:local "$REPO"
            load penm-sensor:local ;;
        *)
            echo "unknown image: $1" >&2
            echo "known: $ALL" >&2
            exit 1 ;;
    esac
}

ALL="open5gs open5gs-webui srsran-cu-zmq srsran-du-zmq srsue kpm-mon-xapp hw-python penm-backend penm-frontend penm-sensor"

for name in ${*:-$ALL}; do
    echo "==================== $name"
    build "$name"
done

sudo ctr -n k8s.io images ls -q | grep -E 'open5gs|srsran|srsue|kpm-mon-xapp|hw-python|penm' || true
