# O-RAN SC's hello-world xApp (ric-app-hw-python), image 1.1.1 from
# nexus3.o-ran-sc.org:10004, with two files of its start-up replaced.
# Upstream stops in _post_init as soon as a gNB is registered over E2, so the
# xApp never reaches its RMR loop (the pod stays Running, doing nothing):
#
#   SdlManager.py           reads e2mgr's "GNB"/"ENB" SDL entries with
#                           sdl_find_and_get(), which decodes them as msgpack;
#                           e2mgr writes protobuf ("msgpack ... ExtraData").
#                           Now a logged warning.
#   SubscriptionManager.py  json.dumps() of protobuf NbIdentity objects
#                           ("not JSON serializable"). Now uses each node's
#                           inventory name (gnbd_..., a string).
#
# Nothing else changes. Built by deploy/k8s-oran/scripts/build-images.sh
# (hw-python), loaded into containerd, and onboarded by install-oran.sh as
# docker.io/library/hw-python-patched:1.1.1-p2 (chart hw-python 1.0.2).
ARG BASE=nexus3.o-ran-sc.org:10004/o-ran-sc/ric-app-hw-python:1.1.1
FROM ${BASE}

COPY SdlManager.py SubscriptionManager.py /tmp/patch/
# Replace the installed modules wherever pip put them (site-packages/src/manager),
# then import them to prove the image still loads.
RUN for m in SdlManager SubscriptionManager; do \
        target=$(python3 -c "import importlib.util as u; print(u.find_spec('src.manager.$m').origin)") \
     && cp "/tmp/patch/$m.py" "$target" || exit 1; \
    done \
 && rm -rf /tmp/patch \
 && python3 -c "import src.manager.SdlManager, src.manager.SubscriptionManager"
