#!/usr/bin/env bash
# Builds and tests cpp-apache natively on Linux (WSL or a Linux host) from the
# Windows checkout. The sources are copied to the Linux file system first,
# since building on /mnt/c is many times slower.
#
#   tools/linux_build.sh [Release|Debug|asan|tsan] [ctest args...]
#
# asan: Debug with AddressSanitizer and UndefinedBehaviorSanitizer.
# tsan: ThreadSanitizer (the workers, the inboxes and shared state).
# Environment: SRC (default /mnt/c/projects/webserver), DST (default
# ~/ca-linux), CXX/CC (default g++-14/gcc-14), CA_INTEROP_PYTHON (a Python
# with aioquic for the interop test).
set -euo pipefail

MODE=${1:-Release}
shift || true
SRC=${SRC:-/mnt/c/projects/webserver}
DST=${DST:-$HOME/ca-linux}
CXX=${CXX:-g++-14}
CC=${CC:-gcc-14}

mkdir -p "$DST"
for repo in cpp-quiche cpp-apache; do
  mkdir -p "$DST/$repo"
  if command -v rsync >/dev/null; then
    rsync -a --delete --exclude /build --exclude .git --exclude __pycache__ "$SRC/$repo/" "$DST/$repo/"
  else
    (cd "$SRC/$repo" && tar --exclude=./build --exclude=./.git --exclude=__pycache__ -cf - .) |
      (cd "$DST/$repo" && tar -xf -)
  fi
done

args=(-G Ninja -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX")
case "$MODE" in
  Release) args+=(-DCMAKE_BUILD_TYPE=Release) ;;
  Debug) args+=(-DCMAKE_BUILD_TYPE=Debug -DCA_WERROR=ON) ;;
  asan)
    san="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
    args+=(-DCMAKE_BUILD_TYPE=Debug "-DCMAKE_C_FLAGS=$san" "-DCMAKE_CXX_FLAGS=$san"
           "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined")
    ;;
  tsan)
    # TSan's shadow memory needs at most 28 bits of mmap ASLR entropy
    # ("unexpected memory mapping" otherwise, on recent kernels).
    if [[ $(sysctl -n vm.mmap_rnd_bits 2>/dev/null || echo 28) -gt 28 ]]; then
      sudo sysctl -qw vm.mmap_rnd_bits=28 || echo "tsan: set vm.mmap_rnd_bits=28 first" >&2
    fi
    args+=(-DCMAKE_BUILD_TYPE=RelWithDebInfo "-DCMAKE_C_FLAGS=-fsanitize=thread" "-DCMAKE_CXX_FLAGS=-fsanitize=thread"
           "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread")
    ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
if [[ -n "${CA_INTEROP_PYTHON:-}" ]]; then args+=("-DCA_INTEROP_PYTHON=$CA_INTEROP_PYTHON"); fi

BUILD="$DST/cpp-apache/build/linux-${MODE,,}"
cmake -S "$DST/cpp-apache" -B "$BUILD" "${args[@]}" >/dev/null
cmake --build "$BUILD"
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=0}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}
export TSAN_OPTIONS=${TSAN_OPTIONS:-halt_on_error=1:second_deadlock_stack=1}
ctest --test-dir "$BUILD" --output-on-failure "$@"
