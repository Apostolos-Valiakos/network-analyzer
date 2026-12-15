# srsUE from srsRAN_4G release_23_11 (commit eea87b1d89), with the ZeroMQ
# radio driver only (no UHD): it talks to the DU over TCP.
#
#   docker build -f ../../k8s-oran/images/srsue/Dockerfile -t srsue:23.11 .
#
# Context = deploy/k8s/images (for common/render.sh), as for the other
# testbed images; deploy/k8s-oran/scripts/build-images.sh does this.
FROM ubuntu:22.04

ARG SRSRAN_4G_COMMIT=eea87b1d893ae58e0b08bc381730c502024ae71f
ENV DEBIAN_FRONTEND=noninteractive

# libzmq3-dev also installs libzmq5, needed at run time. iproute2: the
# network namespace ue1. gettext-base: envsubst for render.sh.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git cmake make gcc g++ pkg-config \
        libfftw3-dev libmbedtls-dev libboost-program-options-dev \
        libconfig++-dev libsctp-dev libzmq3-dev \
        gettext-base iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# ENABLE_RF_PLUGINS=OFF links the ZMQ driver into the srsue binary (the
# default builds it as a separate plugin library that `make srsue` does not
# install). The ldd check fails the build if ZeroMQ was not found.
RUN git clone https://github.com/srsran/srsRAN_4G /src/srsran_4g \
    && cd /src/srsran_4g && git checkout "${SRSRAN_4G_COMMIT}" \
    && mkdir build && cd build \
    && cmake .. -DENABLE_WERROR=OFF -DENABLE_RF_PLUGINS=OFF -DENABLE_ZEROMQ=ON \
         -DENABLE_UHD=OFF -DENABLE_BLADERF=OFF -DENABLE_SOAPYSDR=OFF -DENABLE_SKIQ=OFF \
         -DENABLE_GUI=OFF -DENABLE_SRSENB=OFF -DENABLE_SRSEPC=OFF \
    && make -j"$(nproc)" srsue \
    && install -m 0755 srsue/src/srsue /usr/local/bin/srsue \
    && { ldd /usr/local/bin/srsue | grep -q libzmq \
         || { echo "srsue was built without the ZeroMQ driver" >&2; exit 1; }; } \
    && rm -rf /src/srsran_4g

COPY common/render.sh /usr/local/bin/render.sh
RUN chmod +x /usr/local/bin/render.sh
