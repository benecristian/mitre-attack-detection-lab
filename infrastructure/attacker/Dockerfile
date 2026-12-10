# Disposable container for network-based attack simulations (S01, S06, S09).
# Runs on detlab-wazuh (192.168.56.110) and is ONLY invoked by simulation
# scripts that enforce the 192.168.56.0/24 target allowlist.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        iputils-ping \
        nmap \
        openssh-client \
        python3 \
        smbclient \
        sshpass \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
CMD ["sleep", "infinity"]
