#!/usr/bin/env bash
#
# Tests this shard against aioquic in both directions, with and without Retry.
#
#     tools/interop.sh CLIENT SERVER [PORT]
#
# CLIENT and SERVER are the compiled tools/interop_client.cr and
# tools/interop_server.cr. aioquic has to be installed for $PYTHON (python3).
# Fails unless every scenario of every run passes.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: tools/interop.sh CLIENT SERVER [PORT]" >&2; exit 2; }
client="$1" server="$2" port="${3:-22100}"
python="${PYTHON:-python3}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
certificates="$root/spec/fixtures"
aioquic="$root/tools/interop_aioquic.py"
work="$(mktemp -d)"
pid=
stop() { [ -z "$pid" ] || kill "$pid" 2>/dev/null || true; wait 2>/dev/null || true; pid=; }
trap 'stop; rm -rf "$work"' EXIT

# run DESCRIPTION EXPECTED_CONNECTIONS SERVER... -- CLIENT...
run() {
  local description="$1" expected="$2" command=()
  shift 2
  while [ "$1" != -- ]; do command+=("$1"); shift; done
  shift
  echo "== $description"
  "${command[@]}" >"$work/server.log" 2>&1 &
  pid=$!
  for _ in $(seq 600); do
    grep -q '^READY' "$work/server.log" && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if ! grep -q '^READY' "$work/server.log"; then
    cat "$work/server.log"
    echo "FAILED: the server did not start: $description" >&2
    exit 1
  fi
  if ! "$@" >"$work/client.log" 2>&1 ||
    [ "$(tail -n 1 "$work/client.log")" != PASSED ] ||
    [ "$(grep -c '^CONNECTED' "$work/server.log")" -lt "$expected" ]; then
    cat "$work/client.log"
    echo "-- server:"
    cat "$work/server.log"
    echo "FAILED: $description" >&2
    exit 1
  fi
  cat "$work/client.log"
  stop
}

for retry in "" --retry; do
  run "Crystal client, aioquic server $retry" 6 \
    "$python" "$aioquic" server 127.0.0.1 "$port" "$certificates/server.crt" "$certificates/server.key" ${retry:+"$retry"} -- \
    "$client" 127.0.0.1 "$port" "$certificates/ca.crt" server.example
  run "aioquic client, Crystal server $retry" 7 \
    "$server" 127.0.0.1 "$((port + 1))" "$certificates/server.crt" "$certificates/server.key" ${retry:+"$retry"} -- \
    "$python" "$aioquic" client 127.0.0.1 "$((port + 1))" "$certificates/ca.crt" server.example
done
run "Crystal client, Crystal server" 6 \
  "$server" 127.0.0.1 "$((port + 2))" "$certificates/server.crt" "$certificates/server.key" -- \
  "$client" 127.0.0.1 "$((port + 2))" "$certificates/ca.crt" server.example
echo "All interoperability tests passed"
