# srsRAN Project CU or DU, built at an exact commit with UHD for the B210.
# The testbed runs the CU at 25.10 and the DU at 24.10, so this one Dockerfile
# is built twice:
#
#   docker build -f srsran/Dockerfile --build-arg SRSRAN_COMMIT=4bf1543936 \
#       --build-arg TARGET=srscu -t srsran-cu:25.10 .
#   docker build -f srsran/Dockerfile --build-arg SRSRAN_COMMIT=9d5dd742a7 \
#       --build-arg TARGET=srsdu -t srsran-du:24.10 .
#
# (context = deploy/k8s/images). Build on the VM that will run it: the
# compiler tunes for the CPU it builds on.
#
# ENABLE_ZEROMQ=ON adds the ZeroMQ radio driver (srsUE over TCP instead of a
# B210), used by the O-RAN testbed (deploy/k8s-oran/scripts/build-images.sh):
#
#   docker build -f srsran/Dockerfile --build-arg SRSRAN_COMMIT=9d5dd742a7 \
#       --build-arg TARGET=srsdu --build-arg ENABLE_ZEROMQ=ON -t srsran-du:24.10-zmq .
#
# The default (OFF) builds exactly what it did before.
FROM ubuntu:22.04

ARG SRSRAN_COMMIT
ARG TARGET
ARG ENABLE_ZEROMQ=OFF
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        software-properties-common gpg-agent ca-certificates git \
        cmake make gcc g++ pkg-config \
        libfftw3-dev libmbedtls-dev libsctp-dev libyaml-cpp-dev libgtest-dev \
        gettext-base iproute2 iputils-ping \
    && add-apt-repository -y ppa:ettusresearch/uhd \
    && apt-get update && apt-get install -y --no-install-recommends libuhd-dev uhd-host libboost-dev \
    && rm -rf /var/lib/apt/lists/*

# libzmq3-dev: headers to build the ZMQ driver, and libzmq5 (pulled in with it)
# at run time. Installed only when the driver is built.
RUN case "${ENABLE_ZEROMQ}" in \
        ON) apt-get update && apt-get install -y --no-install-recommends libzmq3-dev \
            && rm -rf /var/lib/apt/lists/* ;; \
        OFF) ;; \
        *) echo "ENABLE_ZEROMQ must be ON or OFF, got '${ENABLE_ZEROMQ}'" >&2; exit 1 ;; \
    esac

# libboost-dev: UHD's headers include Boost, and --no-install-recommends
# leaves it out.
# B200-series FPGA/firmware images, loaded onto the B210 when the DU starts.
RUN uhd_images_downloader -t b2xx

RUN test -n "${SRSRAN_COMMIT}" && test -n "${TARGET}" \
    && git clone https://github.com/srsran/srsRAN_Project /src/srsran \
    && cd /src/srsran && git checkout "${SRSRAN_COMMIT}" \
    && mkdir build && cd build \
    && cmake .. -DENABLE_UHD=ON -DENABLE_ZEROMQ="${ENABLE_ZEROMQ}" -DENABLE_WERROR=OFF \
    && { [ "${ENABLE_ZEROMQ}" = OFF ] || test -d lib/radio/zmq \
         || { echo "ENABLE_ZEROMQ=ON but CMake did not find ZeroMQ" >&2; exit 1; }; } \
    && make -j"$(nproc)" "${TARGET}" \
    && install -m 0755 "$(find apps -type f -name "${TARGET}" -perm -u+x | head -n 1)" /usr/local/bin/ \
    && rm -rf /src/srsran

COPY common/render.sh /usr/local/bin/render.sh
RUN chmod +x /usr/local/bin/render.sh
