#!/bin/bash
#
# Run once, right after ric-dep's bin/install_k8s_and_helm.sh, as your normal
# user (it calls sudo itself):
#
#   ./post-ric-install.sh
#
# The ric-dep script installs Kubernetes 1.28, Docker 20.10.21 (and Ubuntu's
# containerd with it), Flannel and Helm 3.14.4 on Ubuntu 20.04. This script
# fixes two things it leaves out and adds what the testbed needs:
#
#   1. containerd SystemdCgroup = true. kubeadm sets the kubelet to the systemd
#      cgroup driver, but containerd's default runc runtime uses cgroupfs; the
#      mismatch makes pods restart at random under load.
#   2. Flannel pinned to v0.28.11. The script applies Flannel from its master
#      branch, so every install could get a different version.
#   3. kubectl for your user (the script only sets up /root/.kube).
#   4. sctp and tun kernel modules, loaded now and at boot (NGAP, F1-C and E2
#      are SCTP; srsUE needs /dev/net/tun).
#   5. local-path-provisioner v0.0.30 as the default StorageClass (PENM's
#      PostgreSQL and sensor volumes).
#   6. Node label xtrust6g-node=penm (the nodeSelector of every testbed pod).
set -euo pipefail

FLANNEL_VERSION="v0.28.11"
LOCAL_PATH_VERSION="v0.0.30"
NODE_LABEL_VALUE="${NODE_LABEL_VALUE:-penm}"

echo "[1/6] containerd: SystemdCgroup = true"
if [ -f /etc/containerd/config.toml ]; then
    sudo cp /etc/containerd/config.toml "/etc/containerd/config.toml.bak.$(date +%Y%m%d%H%M%S)"
fi
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml >/dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
# kubeadm 1.28 expects pause:3.9; containerd's default names an older one.
sudo sed -i -E 's#(sandbox_image = ).*#\1"registry.k8s.io/pause:3.9"#' /etc/containerd/config.toml
grep -q 'SystemdCgroup = true' /etc/containerd/config.toml \
    || { echo "SystemdCgroup = true not found in /etc/containerd/config.toml" >&2; exit 1; }
sudo systemctl restart containerd
sudo systemctl restart kubelet

echo "[2/6] kubectl for $(id -un)"
mkdir -p "$HOME/.kube"
sudo cp /etc/kubernetes/admin.conf "$HOME/.kube/config"
sudo chown "$(id -u):$(id -g)" "$HOME/.kube/config"

echo "    waiting for the API server after the restart"
until kubectl get nodes >/dev/null 2>&1; do sleep 3; done

echo "[3/6] Flannel ${FLANNEL_VERSION}"
kubectl apply -f "https://github.com/flannel-io/flannel/releases/download/${FLANNEL_VERSION}/kube-flannel.yml"
kubectl -n kube-flannel rollout status daemonset/kube-flannel-ds --timeout=180s

echo "[4/6] Kernel modules sctp and tun"
printf 'sctp\ntun\n' | sudo tee /etc/modules-load.d/penm-testbed.conf >/dev/null
sudo modprobe sctp
sudo modprobe tun

echo "[5/6] Default StorageClass (local-path-provisioner ${LOCAL_PATH_VERSION})"
kubectl apply -f "https://raw.githubusercontent.com/rancher/local-path-provisioner/${LOCAL_PATH_VERSION}/deploy/local-path-storage.yaml"
kubectl patch storageclass local-path \
    -p '{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'

echo "[6/6] Node label xtrust6g-node=${NODE_LABEL_VALUE}"
kubectl label node --all "xtrust6g-node=${NODE_LABEL_VALUE}" --overwrite

echo
echo "Checks:"
sudo grep -q 'cgroupDriver: systemd' /var/lib/kubelet/config.yaml \
    && echo "  kubelet: cgroupDriver systemd" || echo "  WARNING: kubelet cgroupDriver is not systemd"
lsmod | grep -qw sctp && echo "  sctp module loaded"
[ -c /dev/net/tun ] && echo "  /dev/net/tun present"
kubectl get nodes -L xtrust6g-node
kubectl -n kube-flannel get daemonset kube-flannel-ds -o jsonpath='  flannel image: {.spec.template.spec.containers[0].image}{"\n"}'
kubectl get storageclass
