#!/usr/bin/env bash
# Install vnet into a root filesystem from a staging directory laid out like this one:
#   bin/{vnet,veilid-server,veilid-cli}  units/  nftables/  files/  share/
# and, optionally (milestone 3), bin/vnet-exporter, bin/victoria-metrics-prod and opt/grafana/.
# The Dockerfile runs it at build time; scripts/stage-playground.sh runs it on a stock VM.
# usage: install.sh <staging-dir>
set -euo pipefail
src=${1:?staging dir}

install -D -m 755 "$src/bin/vnet" /usr/local/bin/vnet
install -D -m 755 "$src/bin/veilid-server" /usr/local/bin/veilid-server
install -D -m 755 "$src/bin/veilid-cli" /usr/local/lib/vnet/veilid-cli
install -D -m 755 "$src/files/veilid-cli" /usr/local/bin/veilid-cli
if [ -f "$src/bin/vnet-exporter" ]; then
  install -D -m 755 "$src/bin/vnet-exporter" /usr/local/bin/vnet-exporter
fi

if [ -f "$src/bin/victoria-metrics-prod" ]; then
  install -D -m 755 "$src/bin/victoria-metrics-prod" /usr/local/bin/victoria-metrics
  install -d -m 700 /var/lib/victoria-metrics
fi
if [ -d "$src/opt/grafana" ]; then
  rm -rf /opt/grafana
  cp -a "$src/opt/grafana" /opt/grafana
  chown -R root:root /opt/grafana
  chmod -R go-w /opt/grafana
  id grafana >/dev/null 2>&1 ||
    useradd --system --home-dir /var/lib/grafana --no-create-home --shell /usr/sbin/nologin grafana
  install -d -o grafana -g grafana -m 750 /var/lib/grafana /var/lib/grafana/plugins /var/log/grafana
fi

install -d -m 755 /usr/share/vnet/nftables /etc/vnet
install -m 644 "$src"/nftables/*.nft /usr/share/vnet/nftables/
if [ -d "$src/share" ]; then
  cp -r "$src/share/." /usr/share/vnet/
  chmod -R a+rX,go-w /usr/share/vnet
fi
# Grafana logs an error for each provisioning folder it can't find.
if [ -d /usr/share/vnet/grafana ]; then
  install -d -m 755 /usr/share/vnet/grafana/provisioning/plugins /usr/share/vnet/grafana/provisioning/alerting
fi
install -D -m 644 "$src/files/veilid-client.conf" /root/.config/veilid/veilid-client.conf

if ! grep -q '^precedence ::ffff:0:0/96' /etc/gai.conf 2>/dev/null; then
  cat "$src/files/gai.conf.append" >> /etc/gai.conf
fi

install -m 644 "$src"/units/*.service /etc/systemd/system/
units=(vnet-egress.service vnet-net.service vnet-keyserve.service veilid.service)
# The dashboard's units are enabled only where their programs are installed.
[ -x /usr/local/bin/vnet-exporter ] && units+=(vnet-exporter.service)
[ -x /usr/local/bin/victoria-metrics ] && units+=(victoriametrics.service)
[ -x /opt/grafana/bin/grafana ] && units+=(grafana.service)
systemctl enable "${units[@]}"
echo "vnet installed: ${units[*]}"
