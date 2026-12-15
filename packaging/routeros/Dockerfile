# Ultra-lightweight Hypha Mesh VPN + Subnet Router + Exit Node image
# Tailored for MikroTik RouterOS 7 Container, Synology/fnOS NAS, and Docker hosts.
FROM alpine:3.20

RUN apk add --no-cache iptables iproute2 ca-certificates

COPY hyphad /usr/local/bin/hyphad
COPY hyphactl  /usr/local/bin/hyphactl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0755 /usr/local/bin/hyphad /usr/local/bin/hyphactl /usr/local/bin/entrypoint.sh

VOLUME ["/config"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
