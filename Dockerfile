# Ready-to-run Zeek with the CODESYS V3 analyzer and detections.
#
#   docker build -t cod3-zeek .
#   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/data cod3-zeek capture.pcapng
#
# The compiled analyzer (.hlto) only loads into the Zeek/Spicy version it was
# built with, so both stages use the same pinned Zeek image.
ARG ZEEK_VERSION=9.0.2

FROM zeek/zeek:${ZEEK_VERSION} AS build
# spicyz needs a C++ compiler, which the Zeek image does not ship.
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY analyzer/ analyzer/
RUN spicyz -o /codesys.hlto \
        analyzer/codesys.spicy analyzer/codesys.evt analyzer/zeek_codesys.spicy

FROM zeek/zeek:${ZEEK_VERSION}
LABEL org.opencontainers.image.title="cod3-zeek" \
      org.opencontainers.image.description="Zeek with the CODESYS V3 analyzer and ICS detections" \
      org.opencontainers.image.source="https://github.com/f0rw4rd/cod3-zeek" \
      org.opencontainers.image.vendor="Limes Security GmbH" \
      org.opencontainers.image.licenses="BSD-3-Clause"
COPY --from=build /codesys.hlto /opt/cod3-zeek/codesys.hlto
COPY scripts/ /opt/cod3-zeek/scripts/
COPY LICENSE /opt/cod3-zeek/LICENSE
COPY docker/entrypoint.sh /usr/local/bin/cod3-zeek
# Zeek writes nothing to HOME, but an unknown -u uid has none.
ENV HOME=/tmp
WORKDIR /data
ENTRYPOINT ["cod3-zeek"]
CMD ["--help"]
