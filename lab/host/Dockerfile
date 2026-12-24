# A virtual machine in a container. The guest has its own kernel, so auditd and AppArmor in it are real and the
# computer that runs the lab is not touched. Build from the project's root: docker build -f lab/host/Dockerfile .
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS agent
WORKDIR /src
COPY integrations/agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /ptp-agent .

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG IMAGE=https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2
ARG IMAGE_SHA512=95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42
ARG AGENT=https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.12-1_amd64.deb
ARG AGENT_SHA256=10400dd31d93939bf2720bf4d93db5818d067b23dc6cbe90d936b414ab020f6b
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils xorriso curl ca-certificates \
 && install -d /opt/lab/seed/debs \
 && curl -fsSL -o /opt/lab/debian.qcow2 "$IMAGE" \
 && echo "$IMAGE_SHA512  /opt/lab/debian.qcow2" | sha512sum -c - \
 && curl -fsSL -o /opt/lab/seed/debs/wazuh-agent.deb "$AGENT" \
 && echo "$AGENT_SHA256  /opt/lab/seed/debs/wazuh-agent.deb" | sha256sum -c - \
 && cd /opt/lab/seed/debs && apt-get download auditd libauparse0t64 libaudit1 libaudit-common libcap-ng0 lsb-release \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --no-create-home vm && install -d -o vm /var/lib/vm
COPY --from=agent /ptp-agent /opt/lab/seed/ptp-agent
COPY lab/host/seed/ /opt/lab/seed/
COPY lab/host/start.sh /opt/lab/start.sh
USER vm
CMD ["sh", "/opt/lab/start.sh"]
