#!/usr/bin/env bash
# Records benign and attack traffic between Linux network namespaces.
# The bridge has no uplink and no namespace has a default route, so nothing can leave.
# Usage (as root): lab/run_lab.sh [minutes]
set -euo pipefail
cd "$(dirname "$0")/.."
minutes=${1:-14}
python=$PWD/.venv/bin/python
owner=$(stat -c %U .)
export PYTHONDONTWRITEBYTECODE=1
hosts=(web:10.66.0.10 cli1:10.66.0.21 cli2:10.66.0.22 atk:10.66.0.66)
pids=()

cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for h in "${hosts[@]}"; do ip netns del "lab-${h%%:*}" 2>/dev/null || true; done
  ip netns del lab-switch 2>/dev/null || true
}
trap cleanup EXIT

ip netns add lab-switch
ip -n lab-switch link add br0 type bridge
ip -n lab-switch link set br0 up
for h in "${hosts[@]}"; do
  name=${h%%:*}; address=${h##*:}
  ip netns add "lab-$name"
  ip -n "lab-$name" link add eth0 type veth peer name "p-$name" netns lab-switch
  ip netns exec "lab-$name" ethtool -K eth0 tso off gso off gro off tx off >/dev/null
  ip netns exec lab-switch ethtool -K "p-$name" tso off gso off gro off tx off >/dev/null
  ip -n "lab-$name" addr add "$address/24" dev eth0
  ip -n "lab-$name" link set lo up
  ip -n "lab-$name" link set eth0 up
  ip -n lab-switch link set "p-$name" master br0 up
  ip netns exec "lab-$name" tc qdisc add dev eth0 root netem delay 4ms 2ms rate 1gbit
done
[ -z "$(ip -n lab-atk route show default)" ] || { echo "attacker has a way out"; exit 1; }

mkdir -p data/lab configs/labelling
pcap=data/lab/$(date -u +%F)__run.pcap
ip netns exec lab-switch tcpdump -q -i br0 -s 128 -B 65536 -U -Z root -w "$pcap" ip & pids+=($!)
ip netns exec lab-web "$python" lab/services.py & pids+=($!)
sleep 3
deadline=$(( $(date +%s) + minutes * 60 ))
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  ip netns exec "lab-cli$(( i % 2 + 1 ))" "$python" lab/benign.py "$i" "$deadline" & pids+=($!)
done
sleep 20
ip netns exec lab-atk "$python" lab/attacks.py configs/labelling/lab.yaml
while [ "$(date +%s)" -lt "$deadline" ]; do sleep 5; done
sleep 3
chown -R "$owner": data/lab configs/labelling
ls -l "$pcap"
