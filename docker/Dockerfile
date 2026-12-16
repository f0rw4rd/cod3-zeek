# Zeek + Spicy toolchain for building and testing the CODESYS analyzer.
# zeek/zeek ships spicyz but no C++ compiler, which spicyz needs to emit .hlto.
ARG ZEEK_TAG=lts
FROM zeek/zeek:${ZEEK_TAG}
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ make \
 && rm -rf /var/lib/apt/lists/*
