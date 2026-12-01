#!/usr/bin/env bash
# The trustees' online decryption with all preprocessing made ahead, at tau =
# 256, on localhost and with a 50 ms round trip between trustees emulated by
# netem (scripts/netem.sh: 25 ms each way on ports 14000-14015). Needs root
# for tc, through sudo (in Docker: --cap-add NET_ADMIN, run as root with
# SUDO=). Output in results-new/netem-256/.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
. eval/env.sh
unset KARUTA_CHEAT KARUTA_COLLUDE KARUTA_PROGRESS KARUTA_DEBUG_HASH KARUTA_VERIFY_SAMPLE
SUDO=${SUDO-sudo}
out=$root/results-new/netem-256
mkdir -p "$out"
make all > "$out/build.log" 2>&1
echo "== localhost ($(date +%T))"
/usr/bin/time -v env KARUTA_PORT=15000 KARUTA_PREP_AHEAD=256 scripts/e2e.sh 256 build/election 8 > "$out/local.log" 2>&1
$SUDO scripts/netem.sh on 25ms > /dev/null
trap '$SUDO scripts/netem.sh off' EXIT
echo "== netem, 50 ms round trip ($(date +%T))"
/usr/bin/time -v env KARUTA_PORT=14000 KARUTA_PREP_AHEAD=256 KARUTA_TIMEOUT=300 scripts/e2e.sh 256 build/election 8 > "$out/netem.log" 2>&1
grep -H "decryption with material" "$out/local.log" "$out/netem.log"
