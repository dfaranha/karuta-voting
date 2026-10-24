#!/usr/bin/env bash
# The emulated WAN for the trustees, as root: netem.sh on [delay = 25ms] | off.
# Delays traffic on loopback ports 14000-14015 (both directions, so a round
# trip is twice the delay); other ports, such as 15000 used for local runs,
# are unaffected.
set -e
case "${1:-}" in
on)
    tc qdisc add dev lo root handle 1: prio bands 4
    tc qdisc add dev lo parent 1:4 handle 40: netem delay "${2:-25ms}" limit 1000000
    for dir in sport dport; do
        tc filter add dev lo parent 1:0 protocol ip   prio 1 u32 match ip  $dir 14000 0xfff0 flowid 1:4
        tc filter add dev lo parent 1:0 protocol ipv6 prio 2 u32 match ip6 $dir 14000 0xfff0 flowid 1:4
    done
    tc qdisc show dev lo ;;
off)
    tc qdisc del dev lo root ;;
*)
    echo "usage: $0 on [delay] | off" >&2; exit 1 ;;
esac
