FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        iproute2 \
        iptables \
        procps \
    && rm -rf /var/lib/apt/lists/*

ENV HC_INSTALL_DIR=/usr/local/bin
RUN curl -fsSL https://releases.herdr.dev/core/install.sh | sh \
    && hc --version \
    && herdr-core --version

ENV SSH_CONNECTION="127.0.0.1 1 127.0.0.1 2"
ENV HERDR_RELAY_LOG_NO_STDERR=1
WORKDIR /work
CMD ["sleep", "infinity"]
