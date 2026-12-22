#!/bin/bash
#
# Installs the single-node Kubernetes cluster for the O-RAN testbed on
# Ubuntu 22.04 or 24.04, or Linux Mint 21.x / 22.x (built on those). Replaces ric-dep's bin/install_k8s_and_helm.sh,
# which only supports Ubuntu up to 20.04 and Kubernetes 1.28 with Flannel.
#
# Run as your normal user (it calls sudo itself):
#
#   VM_IP=<static ip> ./install-kubernetes.sh
#
# Safe to run again: each part checks what is already there. It installs:
#   1. kernel modules (overlay, br_netfilter, sctp, tun) and sysctls; swap off
#   2. Docker Engine + containerd from Docker's apt repository (pinned, held)
#   3. containerd's CRI configuration: SystemdCgroup = true, the pause image
#      kubeadm expects
#   4. kubeadm, kubelet, kubectl from pkgs.k8s.io (pinned, held)
#   5. kubeadm init (kubeadm-config.yaml next to this script), kubectl for
#      root and for you, control-plane taint removed (one node)
#   6. Cilium with SCTP and Hubble Relay (kube-proxy stays; set up as on the
#      B210 testbed), the cilium and hubble CLIs, Helm, local-path-provisioner
#      (default StorageClass) and the node label xtrust6g-node=penm
set -euo pipefail

VM_IP="${VM_IP:?set VM_IP to the VM static IP}"
K8S_VERSION="${K8S_VERSION:-1.36.8}"
K8S_PKG="${K8S_VERSION}-1.1"
DOCKER_VERSION="${DOCKER_VERSION:-29.10.2}"
CONTAINERD_VERSION="${CONTAINERD_VERSION:-2.4.3}"
BUILDX_VERSION="${BUILDX_VERSION:-0.39.1}"
HELM_VERSION="${HELM_VERSION:-3.14.4}"
CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"
CILIUM_CLI_VERSION="${CILIUM_CLI_VERSION:-v0.20.3}"
HUBBLE_CLI_VERSION="${HUBBLE_CLI_VERSION:-v1.20.5}"
LOCAL_PATH_VERSION="${LOCAL_PATH_VERSION:-v0.0.30}"
NODE_LABEL_VALUE="${NODE_LABEL_VALUE:-penm}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "ERROR: $*" >&2; exit 1; }

# The Ubuntu release underneath: Ubuntu itself, or Linux Mint, whose own
# VERSION_ID/VERSION_CODENAME (e.g. 22.1 / wilma) name Mint, while
# UBUNTU_CODENAME names the Ubuntu base. Docker's repository and package
# versions use the Ubuntu ones.
. /etc/os-release
CODENAME="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
case "$CODENAME" in
    jammy) UBUNTU_VERSION=22.04 ;;
    noble) UBUNTU_VERSION=24.04 ;;
    *) die "Ubuntu 22.04 or 24.04 (or Linux Mint 21.x / 22.x) is required; this is $PRETTY_NAME" ;;
esac
DOCKER_PKG="5:${DOCKER_VERSION}-1~ubuntu.${UBUNTU_VERSION}~${CODENAME}"
CONTAINERD_PKG="${CONTAINERD_VERSION}-1~ubuntu.${UBUNTU_VERSION}~${CODENAME}"
BUILDX_PKG="${BUILDX_VERSION}-1~ubuntu.${UBUNTU_VERSION}~${CODENAME}"
K8S_MINOR="${K8S_VERSION%.*}"

# A leftover cluster from an earlier attempt with another Kubernetes version
# or another network plugin cannot be reused; checked before anything changes.
RESET_HELP="To start the cluster over (deletes it; nothing else on the VM):
    sudo kubeadm reset -f
    sudo rm -rf /etc/cni/net.d /var/lib/cni /run/flannel /root/.kube ~/.kube
    sudo ip link delete cni0 2>/dev/null; sudo ip link delete flannel.1 2>/dev/null
    sudo iptables -F && sudo iptables -t nat -F && sudo iptables -t mangle -F && sudo iptables -X
    sudo systemctl restart containerd
then run this again."
if sudo test -f /etc/kubernetes/manifests/kube-apiserver.yaml; then
    existing=$(sudo grep -oE 'kube-apiserver:v[0-9.]+' /etc/kubernetes/manifests/kube-apiserver.yaml | head -1)
    existing=${existing#kube-apiserver:v}
    [ "$existing" = "$K8S_VERSION" ] || die "a cluster from an earlier attempt runs Kubernetes ${existing:-unknown}, not ${K8S_VERSION}.
$RESET_HELP"
fi
# Ubuntu's own Docker/containerd packages conflict with Docker's docker-ce and
# containerd.io. This script does not remove them: it stops and says how.
conflicting=()
for pkg in docker.io docker-doc docker-compose podman-docker containerd runc; do
    if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
        conflicting+=("$pkg")
    fi
done
[ ${#conflicting[@]} = 0 ] || die "these installed packages conflict with Docker's docker-ce and containerd.io: ${conflicting[*]}.
Remove them yourself (containers and images of that Docker installation become unusable), then run this again:
    sudo apt-get remove ${conflicting[*]}"
others=$(sudo find /etc/cni/net.d -maxdepth 1 -type f \( -name '*.conf' -o -name '*.conflist' \) \
         ! -name '*cilium*' 2>/dev/null || true)
[ -z "$others" ] || die "network plugin configuration from an earlier attempt (not Cilium): ${others//$'\n'/, }.
$RESET_HELP"

echo "[1/9] Kernel modules, sysctls, swap"
printf 'overlay\nbr_netfilter\nsctp\ntun\n' | sudo tee /etc/modules-load.d/penm-testbed.conf >/dev/null
for m in overlay br_netfilter tun; do sudo modprobe "$m"; done
if ! sudo modprobe sctp 2>/dev/null; then
    # Some Ubuntu kernels ship SCTP in linux-modules-extra.
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "linux-modules-extra-$(uname -r)"
    sudo modprobe sctp
fi
cat <<'EOF' | sudo tee /etc/sysctl.d/99-penm-kubernetes.conf >/dev/null
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
EOF
sudo sysctl --system >/dev/null
sudo swapoff -a
sudo sed -i -E '/^[^#].*\sswap\s/ s/^/# disabled for Kubernetes: /' /etc/fstab

echo "[2/9] Docker Engine ${DOCKER_VERSION}, containerd ${CONTAINERD_VERSION}"
sudo install -m 0755 -d /etc/apt/keyrings
if [ ! -f /etc/apt/keyrings/docker.asc ]; then
    sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc
fi
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-mark unhold docker-ce docker-ce-cli containerd.io docker-buildx-plugin >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades \
    "docker-ce=${DOCKER_PKG}" "docker-ce-cli=${DOCKER_PKG}" \
    "containerd.io=${CONTAINERD_PKG}" "docker-buildx-plugin=${BUILDX_PKG}"
sudo apt-mark hold docker-ce docker-ce-cli containerd.io docker-buildx-plugin >/dev/null
sudo mkdir -p /etc/docker
cat <<'EOF' | sudo tee /etc/docker/daemon.json >/dev/null
{
  "exec-opts": ["native.cgroupdriver=systemd"],
  "log-driver": "json-file",
  "log-opts": {"max-size": "100m"},
  "features": {"containerd-snapshotter": false}
}
EOF
# containerd-snapshotter off: Docker 29 defaults new installs to its containerd
# image store; the classic store keeps `docker save` output in the format that
# scripts/build-images.sh imports into Kubernetes' containerd (ctr import).

echo "[3/9] kubeadm, kubelet, kubectl ${K8S_VERSION}"
if [ ! -f /etc/apt/keyrings/kubernetes-apt-keyring.gpg ]; then
    curl -fsSL "https://pkgs.k8s.io/core:/stable:/v${K8S_MINOR}/deb/Release.key" \
        | sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
fi
echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v${K8S_MINOR}/deb/ /" \
    | sudo tee /etc/apt/sources.list.d/kubernetes.list >/dev/null
sudo apt-get update
sudo apt-mark unhold kubelet kubeadm kubectl >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades \
    "kubelet=${K8S_PKG}" "kubeadm=${K8S_PKG}" "kubectl=${K8S_PKG}"
sudo apt-mark hold kubelet kubeadm kubectl >/dev/null
sudo systemctl enable kubelet >/dev/null

echo "[4/9] containerd: CRI on, SystemdCgroup = true, kubeadm's pause image"
# containerd.io ships a config with the CRI plugin disabled (Docker does not
# need it); start from containerd's full default instead.
pause=$(kubeadm config images list --kubernetes-version "v${K8S_VERSION}" 2>/dev/null | grep '/pause:' | head -1)
[ -n "$pause" ] || die "kubeadm did not name a pause image"
if [ -f /etc/containerd/config.toml ]; then
    sudo cp /etc/containerd/config.toml "/etc/containerd/config.toml.bak.$(date +%Y%m%d%H%M%S)"
fi
containerd config default | sudo tee /etc/containerd/config.toml >/dev/null
runc_opts="\[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc.options\]"
sudo grep -q "^[[:space:]]*${runc_opts}" /etc/containerd/config.toml \
    || die "containerd's default config has no runc options section (containerd 2.x layout expected)"
if sudo grep -q 'SystemdCgroup = ' /etc/containerd/config.toml; then
    sudo sed -i -E 's/(SystemdCgroup = ).*/\1true/' /etc/containerd/config.toml
else
    sudo sed -i -E "/^[[:space:]]*${runc_opts}/a\\            SystemdCgroup = true" /etc/containerd/config.toml
fi
sudo sed -i -E "s#^([[:space:]]*sandbox = ).*#\\1'${pause}'#" /etc/containerd/config.toml
sudo grep -q 'SystemdCgroup = true' /etc/containerd/config.toml || die "SystemdCgroup = true not set"
sudo grep -q "sandbox = '${pause}'" /etc/containerd/config.toml || die "pause image ${pause} not set"
sudo systemctl restart containerd
sudo systemctl enable --now docker >/dev/null
sudo systemctl restart docker

echo "[5/9] kubeadm init (Kubernetes ${K8S_VERSION}, API on ${VM_IP})"
if sudo test -f /etc/kubernetes/admin.conf; then
    echo "    the cluster exists already (/etc/kubernetes/admin.conf): not initialised again"
else
    sed -e "s/__VM_IP__/${VM_IP}/g" -e "s/__K8S_VERSION__/${K8S_VERSION}/g" "$HERE/kubeadm-config.yaml" \
        | sudo tee /etc/kubernetes-oran-kubeadm.yaml >/dev/null
    sudo kubeadm config images pull --config /etc/kubernetes-oran-kubeadm.yaml
    sudo kubeadm init --config /etc/kubernetes-oran-kubeadm.yaml
fi
sudo mkdir -p /root/.kube
sudo cp /etc/kubernetes/admin.conf /root/.kube/config
mkdir -p "$HOME/.kube"
sudo cp /etc/kubernetes/admin.conf "$HOME/.kube/config"
sudo chown "$(id -u):$(id -g)" "$HOME/.kube/config"
for _ in $(seq 100); do kubectl get nodes >/dev/null 2>&1 && break; sleep 3; done
kubectl get nodes >/dev/null || die "the API server did not answer 5 min after kubeadm init"
kubectl taint nodes --all node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true

echo "[6/9] Cilium ${CILIUM_VERSION} with SCTP and Hubble Relay"
# github_cli <repo> <binary> <version>: checksum-checked release binary to /usr/local/bin
github_cli() {
    local repo=$1 bin=$2 version=$3 tmp
    if "$bin" version 2>/dev/null | grep -q -- "${version#v}"; then return 0; fi
    tmp=$(mktemp -d)
    curl -fsSL -o "$tmp/$bin.tgz" "https://github.com/cilium/$repo/releases/download/$version/$bin-linux-amd64.tar.gz"
    expected=$(curl -fsSL "https://github.com/cilium/$repo/releases/download/$version/$bin-linux-amd64.tar.gz.sha256sum" | awk '{print $1}')
    echo "${expected}  $tmp/$bin.tgz" | sha256sum -c - >/dev/null || die "$bin $version download checksum mismatch"
    sudo tar -xzf "$tmp/$bin.tgz" -C /usr/local/bin "$bin"
    rm -rf "$tmp"
}
github_cli cilium-cli cilium "$CILIUM_CLI_VERSION"
github_cli hubble hubble "$HUBBLE_CLI_VERSION"
# ipam.mode=kubernetes uses kubeadm's podSubnet (10.244.0.0/16); Cilium's own
# default pool 10.0.0.0/8 would overlap the lab network and the UE pool.
# kube-proxy stays: Cilium's SCTP support cannot rewrite ports, and E2 comes
# in on NodePort 32222 -> e2term 36422, so kube-proxy does the Service NAT.
# Hubble + Relay: PENM's sensor reads flows to learn which pod owns each IP.
# L7 visibility stays off: it would send SBI traffic through Envoy.
if ! kubectl -n kube-system get daemonset cilium >/dev/null 2>&1; then
    cilium install --version "${CILIUM_VERSION}" \
        --set ipam.mode=kubernetes \
        --set kubeProxyReplacement=false \
        --set sctp.enabled=true \
        --set hubble.enabled=true \
        --set hubble.relay.enabled=true
fi
cilium status --wait --wait-duration 10m
kubectl wait --for=condition=Ready node --all --timeout=300s

echo "[7/9] Helm ${HELM_VERSION}"
if ! helm version --short 2>/dev/null | grep -q "^v${HELM_VERSION}"; then
    tmp=$(mktemp -d)
    curl -fsSLo "$tmp/helm.tgz" "https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz"
    expected=$(curl -fsSL "https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz.sha256sum" | awk '{print $1}')
    echo "${expected}  $tmp/helm.tgz" | sha256sum -c - >/dev/null || die "Helm download checksum mismatch"
    tar -xzf "$tmp/helm.tgz" -C "$tmp"
    sudo install -m 0755 "$tmp/linux-amd64/helm" /usr/local/bin/helm
    rm -rf "$tmp"
fi

echo "[8/9] Default StorageClass (local-path-provisioner ${LOCAL_PATH_VERSION})"
kubectl apply -f "https://raw.githubusercontent.com/rancher/local-path-provisioner/${LOCAL_PATH_VERSION}/deploy/local-path-storage.yaml"
kubectl patch storageclass local-path \
    -p '{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'

echo "[9/9] Node label xtrust6g-node=${NODE_LABEL_VALUE}"
kubectl label node --all "xtrust6g-node=${NODE_LABEL_VALUE}" --overwrite

echo
echo "Installed:"
echo "  $(kubectl version 2>/dev/null | grep -i server)"
echo "  containerd $(containerd --version | awk '{print $3}'), Docker $(sudo docker version --format '{{.Server.Version}}')"
echo "  Helm $(helm version --short)"
echo "  $(cilium version 2>/dev/null | grep -i 'running' | head -1)"
kubectl get nodes -L xtrust6g-node
kubectl get storageclass
