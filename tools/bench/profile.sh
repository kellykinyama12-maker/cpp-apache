#!/usr/bin/env bash
# Profiles cpp-apache under an h2load workload with perf (Linux/WSL).
#
#   tools/bench/profile.sh PATH [h2load args...]     e.g. profile.sh /1k.bin -c 32 -m 16
#
# SERVER_ARGS adds cpp-apache flags, e.g. SERVER_ARGS=--static-cache.
#
# Builds cpp-apache Release with symbols and frame pointers in
# build/linux-prof, serves a scratch site with files 1k.bin, 100k.bin and
# 1m.bin, records 10 s with perf, and prints the top symbols.
set -euo pipefail
URLPATH=${1:-/1k.bin}
shift || true
H2ARGS=("$@")
[[ ${#H2ARGS[@]} -eq 0 ]] && H2ARGS=(-c 32 -m 16)
PERF=${PERF:-$(ls /usr/lib/linux-tools/*/perf | head -1)}
SRC=${SRC:-$HOME/ca-linux/cpp-apache}
BUILD=$SRC/build/linux-prof
H2LOAD=${H2LOAD:-$HOME/ca-bench/bin/h2load}

cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
  "-DCMAKE_CXX_FLAGS=-g -fno-omit-frame-pointer" "-DCMAKE_C_FLAGS=-g -fno-omit-frame-pointer" >/dev/null
cmake --build "$BUILD" --target cpp-apache >/dev/null

W=$HOME/ca-prof
mkdir -p "$W/root"
for s in 1k:1024 100k:102400 1m:1048576; do
  [[ -f $W/root/${s%%:*}.bin ]] || head -c "${s##*:}" /dev/urandom >"$W/root/${s%%:*}.bin"
done
[[ -f $W/cert.pem ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/key.pem" \
  -out "$W/cert.pem" -days 30 -subj /CN=localhost 2>/dev/null
PORT=18555
taskset -c 2 "$BUILD/cpp-apache" --root="$W/root" --address=127.0.0.1 --port=$PORT --http3 \
  --tls-cert="$W/cert.pem" --tls-key="$W/key.pem" --no-access-log ${SERVER_ARGS:-} >"$W/server.log" 2>&1 &
PID=$!
trap 'kill -INT $PID 2>/dev/null || true' EXIT
sleep 1
taskset -c 8-11 "$H2LOAD" -t 4 -D 14 --alpn-list=h3 "${H2ARGS[@]}" "https://127.0.0.1:$PORT$URLPATH" >"$W/h2load.txt" 2>&1 &
H=$!
sleep 2
"$PERF" record -F 2000 -g -p $PID -o "$W/perf.data" -- sleep 10 2>/dev/null >/dev/null
wait $H || true
grep -E '^(finished|requests:)' "$W/h2load.txt"
"$PERF" report -i "$W/perf.data" --no-children --sort symbol --stdio 2>/dev/null | grep -E '^ +[0-9]' | head -40
