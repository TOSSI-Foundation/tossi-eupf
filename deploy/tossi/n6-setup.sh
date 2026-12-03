#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# n6-setup.sh: route the UE pool to the eUPF pod and NAT it out of the node.
# eUPF does no NAT, and XDP bypasses in-pod iptables, so the node does it.
# Re-run after every eUPF pod restart (the pod IP changes on Canal). Run as root.
set -euo pipefail
NS=${NS:-tossi-core}
UE_POOL=${UE_POOL:-192.168.100.0/24}
RAN_SUBNET=${RAN_SUBNET:-172.20.0.0/16}
POD_CIDR=${POD_CIDR:-10.42.0.0/16}
MSS=${MSS:-1360}
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/rke2/rke2.yaml}
K="/var/lib/rancher/rke2/bin/kubectl -n $NS"

EIP=$($K get pod -l app.kubernetes.io/name=eupf --field-selector status.phase=Running -o jsonpath='{.items[0].status.podIP}')
[ -n "$EIP" ] || { echo "[-] no running eUPF pod"; exit 1; }
VETH=$(ip route get "$EIP" | grep -oE 'cali[a-z0-9]+' | head -1)
[ -n "$VETH" ] || { echo "[-] no host interface for $EIP"; exit 1; }

# Calico drops pod traffic with a source outside the pod IP unless allowed.
/var/lib/rancher/rke2/bin/kubectl patch felixconfiguration default --type merge \
	-p '{"spec":{"workloadSourceSpoofing":"Any"}}' >/dev/null

sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -C POSTROUTING -s "$UE_POOL" -j MASQUERADE 2>/dev/null ||
	iptables -t nat -A POSTROUTING -s "$UE_POOL" -j MASQUERADE
# GTP-U from the eUPF pod to the gNBs must keep the pod IP as source (the gNB
# checks it against the N3 address it was given), so skip the CNI masquerade.
iptables -t nat -C POSTROUTING -s "$POD_CIDR" -d "$RAN_SUBNET" -j RETURN 2>/dev/null ||
	iptables -t nat -I POSTROUTING 1 -s "$POD_CIDR" -d "$RAN_SUBNET" -j RETURN
# The eUPF adds GTP-U headers in XDP and cannot fragment, and the pod network
# MTU is 1450, so full-size TCP segments to the UE would be dropped. Clamp MSS.
for dir in -s -d; do
	iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN $dir "$UE_POOL" -j TCPMSS --set-mss "$MSS" 2>/dev/null ||
		iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN $dir "$UE_POOL" -j TCPMSS --set-mss "$MSS"
done
# systemd-networkd deletes rules it does not own when it restarts (the gnbsim
# and router roles restart it), so tell it to leave foreign rules alone.
mkdir -p /etc/systemd/networkd.conf.d
printf '[Network]\nManageForeignRoutingPolicyRules=no\n' > /etc/systemd/networkd.conf.d/tossi-eupf.conf
# Felix removes foreign routes on cali* devices in the main table; use table 200.
ip route replace "$UE_POOL" via "$EIP" dev "$VETH" table 200
ip rule list | grep -q "to $UE_POOL lookup 200" || ip rule add to "$UE_POOL" lookup 200 priority 100
echo "[+] $UE_POOL -> eUPF $EIP ($VETH), NAT on"
