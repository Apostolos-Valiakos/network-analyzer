# O-RAN SC's hello-world xApp (ric-app-hw-python), image 1.1.1 from
# nexus3.o-ran-sc.org:10004, with one file replaced: SdlManager.py.
#
# Why: at start-up (_post_init) hw-python reads the e2Manager namespace's
# "GNB" keys with sdl_find_and_get(), which decodes them as msgpack. e2mgr
# writes those keys in its own (protobuf) format, so as soon as a gNB is
# registered over E2 the read fails ("msgpack ... ExtraData"), RMRXapp's
# constructor raises, and the xApp never serves /ric/v1/health/*. The patched
# SdlManager.py logs a warning and carries on; nothing else changes.
#
# Built by deploy/k8s-oran/scripts/build-images.sh (hw-python), loaded into
# containerd, and onboarded by install-oran.sh as
# docker.io/library/hw-python-sdlfix:1.1.1 (chart hw-python 1.0.1).
ARG BASE=nexus3.o-ran-sc.org:10004/o-ran-sc/ric-app-hw-python:1.1.1
FROM ${BASE}

COPY SdlManager.py /tmp/SdlManager.py
# Replace the installed module wherever pip put it (site-packages/src/manager),
# then import it to prove the image still loads.
RUN target=$(python3 -c "import importlib.util as u; print(u.find_spec('src.manager.SdlManager').origin)") \
 && cp /tmp/SdlManager.py "$target" \
 && rm -f /tmp/SdlManager.py \
 && python3 -c "import src.manager.SdlManager"
