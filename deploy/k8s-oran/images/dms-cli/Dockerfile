# dms_cli (O-RAN SC appmgr's xapp_onboarder) in a Python 3.8 container.
# It pins Flask 1.1.1, PyYAML 5.3 and other 2020 packages that do not install
# on Ubuntu 22.04/24.04's Python 3.10/3.12, so it cannot run from the host.
#
# Build context: appmgr's xapp_orchestrater/dev/xapp_onboarder at the pinned
# commit (install-oran.sh clones it to /root/appmgr):
#   docker build -t dms-cli:<appmgr commit> -f Dockerfile <xapp_onboarder dir>
#
# Run with --network host, the host's helm binary and kubeconfig mounted
# (dms_cli install calls `helm install`), and CHART_REPO_URL pointing at the
# chartmuseum on :8090.
FROM python:3.8.20-slim

# gcc: some pinned packages (PyYAML 5.3, pyrsistent 0.15.7) have no wheel
# for Python 3.8 and are built from source.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*

COPY . /src/xapp_onboarder
RUN pip install --no-cache-dir /src/xapp_onboarder \
 && dms_cli --help >/dev/null

WORKDIR /work
ENTRYPOINT ["dms_cli"]
