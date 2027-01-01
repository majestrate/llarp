FROM scratch AS ccache

FROM debian:stable-slim AS build

RUN apt update -q -y && apt upgrade -q -y
RUN apt install -q -y libuv1-dev libsodium-dev libjemalloc-dev libcrypt-dev
RUN apt install -q -y build-essential ccache cmake git pkg-config automake libtool ninja-build
ENV CCACHE_DIR=/ccache \
    CCACHE_BASEDIR=/usr/local/src/llarp \
    CCACHE_COMPILERCHECK=content \
    CCACHE_COMPRESS=true \
    CCACHE_COMPRESSLEVEL=6 \
    CCACHE_MAXSIZE=500M
WORKDIR /usr/local/src
COPY . ./llarp
RUN --mount=type=bind,from=ccache,target=/ccache-in \
    mkdir -p /ccache \
    && if [ -n "$(ls -A /ccache-in 2>/dev/null)" ]; then cp -a /ccache-in/. /ccache/; fi \
    && mkdir -p llarp/build \
    && cd llarp \
    && ccache --zero-stats \
    && cmake -B build -S . -DNATIVE_BUILD=OFF -DWITH_SETCAP=OFF -G Ninja \
    && ninja -C build \
    && ccache --show-stats \
    && ninja -C build install

FROM scratch AS ccache-export
COPY --from=build /ccache /


FROM debian:stable-slim

RUN apt update -q -y && apt upgrade -q -y
RUN apt install -q -y --no-install-recommends libuv1-dev libsodium-dev libjemalloc-dev libcrypt1
RUN mkdir -p /var/lib/llarpd/
RUN mkdir -p /data/
COPY ./contrib/docker/entrypoint.sh /entrypoint.sh
COPY ./contrib/docker/llarpd.ini /var/lib/llarpd/llarpd.ini
COPY ./contrib/bootstrap/opennet.signed /var/lib/llarpd/bootstrap.signed
COPY --from=build /usr/local/bin/llarpd /usr/local/bin/
ENTRYPOINT ["/entrypoint.sh"]
