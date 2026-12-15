# srsRAN's KPM monitor xApp (xApps/python/kpm_mon_xapp.py from
# github.com/srsran/oran-sc-ric, commit 621ade2, 2025-10-14) for the
# O-RAN SC Near-RT RIC on Kubernetes.
#
# Built by deploy/k8s-oran/scripts/build-images.sh in two steps:
#   1. srsRAN's own runner image (python 3.8, RMR 4.9.4, E2AP 1.1.0,
#      ric-plt-xapp-frame-py i-release + srsRAN's patch), unchanged:
#        docker build -t python-xapp-runner:621ade2 <clone>/ric/images/ric-plt-xapp-frame-py
#   2. this file, with the oran-sc-ric clone as context and
#      xappbase-env.patch copied into it.
#
# xappbase-env.patch: xAppBase.py hard-codes its own address (10.0.2.20) and
# the subscription manager's (10.0.2.13:8088) from srsRAN's Docker Compose
# network. The patch reads them from XAPP_HOST and SUBMGR_URI instead and
# keeps the old values as defaults. Nothing else changes.
ARG RUNNER=python-xapp-runner:621ade2
FROM ${RUNNER}

# The patch's paths start with a/xApps/python/; -p3 strips that, since the
# files sit directly in /opt/xApps here. git apply works outside a repository.
COPY xApps/python /opt/xApps
COPY xappbase-env.patch /tmp/xappbase-env.patch
RUN cd /opt/xApps \
    && git apply -p3 --verbose /tmp/xappbase-env.patch \
    && grep -q 'os.environ.get("XAPP_HOST"' lib/xAppBase.py \
    && grep -q 'os.environ.get("SUBMGR_URI"' lib/xAppBase.py

WORKDIR /opt/xApps
ENTRYPOINT ["python3", "kpm_mon_xapp.py"]
