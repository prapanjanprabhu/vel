#!/usr/bin/env bash
# Network policy for the browser runner host (Linux, iptables). Run as root after Docker starts and on every boot.
#
# What it enforces for traffic coming from the runner network (bridge velrunner0):
#   - web traffic (80/443) to the public internet only: private, loopback, link-local, carrier-grade NAT, cloud
#     metadata (169.254.169.254) and multicast ranges are dropped, for IPv4 and IPv6;
#   - the single gateway address:port the runner needs is allowed;
#   - DNS only to the public resolvers set in browser-runner.yml;
#   - everything else is dropped (the browser can reach nothing but websites).
#
# This is the control that does not depend on any application code: even a browser exploit that ignores the
# runner's own host policy is limited by it. NOT TESTED in CI (needs root and a Docker host); the launch checklist
# includes the verification commands at the bottom.
set -euo pipefail
GATEWAY_IP="${1:?usage: egress.sh <gateway-ip> <gateway-port>}"
GATEWAY_PORT="${2:?usage: egress.sh <gateway-ip> <gateway-port>}"
IF=velrunner0
CHAIN=VEL-RUNNER

for ipt in iptables ip6tables; do
  $ipt -N $CHAIN 2>/dev/null || $ipt -F $CHAIN
  $ipt -D DOCKER-USER -i $IF -j $CHAIN 2>/dev/null || true
  $ipt -I DOCKER-USER -i $IF -j $CHAIN
  $ipt -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done

# --- IPv4 ---
iptables -A $CHAIN -p tcp -d "$GATEWAY_IP" --dport "$GATEWAY_PORT" -j ACCEPT
iptables -A $CHAIN -p udp -d 1.1.1.1 --dport 53 -j ACCEPT
iptables -A $CHAIN -p udp -d 9.9.9.9 --dport 53 -j ACCEPT
iptables -A $CHAIN -p tcp -d 1.1.1.1 --dport 53 -j ACCEPT
iptables -A $CHAIN -p tcp -d 9.9.9.9 --dport 53 -j ACCEPT
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3; do
  iptables -A $CHAIN -d "$net" -j DROP
done
iptables -A $CHAIN -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A $CHAIN -j DROP

# --- IPv6 --- (the runner network has no IPv6; this keeps it that way if someone enables it)
ip6tables -A $CHAIN -j DROP

echo "browser runner egress policy installed on $IF"
cat <<'VERIFY'
Verify from inside the container (each must FAIL; the last must succeed):
  docker exec <runner> node -e "fetch('http://169.254.169.254/').catch(e=>console.log('blocked',e.cause?.code))"
  docker exec <runner> node -e "fetch('http://10.0.0.1/').catch(e=>console.log('blocked',e.cause?.code))"
  docker exec <runner> node -e "fetch('https://example.com/').then(r=>console.log('ok',r.status))"
VERIFY
