#!/usr/bin/env bash
# Install vnet into a root filesystem from a staging directory laid out like this one:
#   bin/vnet  units/  nftables/  files/  share/
# and, optionally, bin/vnet-exporter, bin/{veilid-server,veilid-cli}, bin/victoria-metrics-prod,
# bin/victoria-logs-prod,
# opt/grafana/ and var/lib/grafana/ (a Grafana data directory made by a first start).
# The Dockerfile puts Veilid, VictoriaMetrics, VictoriaLogs and Grafana in place in their own layers first,
# so their parts are optional here: whatever is staged is installed, and whatever is in place
# is set up. scripts/stage-playground.sh stages everything on a stock VM.
# usage: install.sh <staging-dir>
set -euo pipefail
src=${1:?staging dir}

install -D -m 755 "$src/bin/vnet" /usr/local/bin/vnet
if [ -f "$src/bin/veilid-server" ]; then
  install -D -m 755 "$src/bin/veilid-server" /usr/local/bin/veilid-server
  install -D -m 755 "$src/bin/veilid-cli" /usr/local/lib/vnet/veilid-cli
fi
[ -x /usr/local/bin/veilid-server ] && [ -x /usr/local/lib/vnet/veilid-cli ] ||
  { echo "veilid-server and veilid-cli are neither staged nor installed" >&2; exit 1; }
install -D -m 755 "$src/files/veilid-cli" /usr/local/bin/veilid-cli
if [ -f "$src/bin/vnet-exporter" ]; then
  install -D -m 755 "$src/bin/vnet-exporter" /usr/local/bin/vnet-exporter
fi

if [ -f "$src/bin/victoria-metrics-prod" ]; then
  install -D -m 755 "$src/bin/victoria-metrics-prod" /usr/local/bin/victoria-metrics
fi
if [ -x /usr/local/bin/victoria-metrics ]; then
  install -d -m 700 /var/lib/victoria-metrics
fi
if [ -f "$src/bin/victoria-logs-prod" ]; then
  install -D -m 755 "$src/bin/victoria-logs-prod" /usr/local/bin/victoria-logs
fi
if [ -x /usr/local/bin/victoria-logs ]; then
  install -d -m 700 /var/lib/victoria-logs
fi
if [ -d "$src/opt/grafana" ]; then
  rm -rf /opt/grafana
  cp -a "$src/opt/grafana" /opt/grafana
  chown -R root:root /opt/grafana
  chmod -R go-w /opt/grafana
fi
if [ -x /opt/grafana/bin/grafana ]; then
  id grafana >/dev/null 2>&1 ||
    useradd --system --home-dir /var/lib/grafana --no-create-home --shell /usr/sbin/nologin grafana
  install -d -o grafana -g grafana -m 750 /var/lib/grafana /var/lib/grafana/plugins /var/log/grafana
  if [ -d "$src/var/lib/grafana" ]; then
    cp -a "$src/var/lib/grafana/." /var/lib/grafana/
    chown -R grafana:grafana /var/lib/grafana
  fi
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
install -D -m 644 "$src/files/modules-load.conf" /etc/modules-load.d/vnet.conf
install -D -m 644 "$src/files/journal-upload.conf" /etc/systemd/journal-upload.conf
install -D -m 644 "$src/files/journal-upload-override.conf" /etc/systemd/system/systemd-journal-upload.service.d/vnet.conf

if ! grep -q '^precedence ::ffff:0:0/96' /etc/gai.conf 2>/dev/null; then
  cat "$src/files/gai.conf.append" >> /etc/gai.conf
fi

install -m 644 "$src"/units/*.service /etc/systemd/system/
units=(vnet-egress.service vnet-net.service vnet-keyserve.service veilid.service)
# The dashboard's units are enabled only where their programs are installed.
[ -x /usr/local/bin/vnet-exporter ] && units+=(vnet-exporter.service)
[ -x /usr/local/bin/victoria-metrics ] && units+=(victoriametrics.service)
[ -x /usr/local/bin/victoria-logs ] && units+=(victorialogs.service)
[ -x /opt/grafana/bin/grafana ] && units+=(grafana.service)
if [ -x /usr/lib/systemd/systemd-journal-upload ] || [ -x /lib/systemd/systemd-journal-upload ]; then
  units+=(systemd-journal-upload.service)
fi
systemctl enable "${units[@]}"
echo "vnet installed: ${units[*]}"
